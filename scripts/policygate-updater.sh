#!/usr/bin/env bash
# PolicyGate 独立受控系统更新执行器（由 policygate-updater.path 按需触发）。
# 运行在独立 systemd cgroup 中，重启 policygate-panel / policygate-gateway 时不受中断。
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

data_dir=${DATA_DIR:-/var/lib/policygate/data}
updater_dir="$data_dir/updater"
req_file="$updater_dir/request.env"
status_file="$updater_dir/status.json"
lock_file="/run/policygate-updater.lock"
manage_bin=${POLICYGATE_MANAGE_BIN:-/usr/local/bin/policygate-manage}

# 防止目录或符号链接被篡改，且严格要求属主为 root
if [[ ! -d $updater_dir || -L $updater_dir || $(stat -c %u "$updater_dir") != 0 ]]; then
    exit 0
fi

exec 8>"$lock_file"
flock -n 8 || exit 0

if [[ ! -f $req_file || -L $req_file ]]; then
    exit 0
fi

# 严格确认请求文件属主为 root（与 panel 服务同属主）
if [[ $(stat -c %u "$req_file") != 0 ]]; then
    rm -f "$req_file"
    exit 1
fi

work_req=$(mktemp "$updater_dir/.request.XXXXXXXX")
mv -f "$req_file" "$work_req"

json_escape() {
    local s
    s=$(printf '%s' "$1" | tr '\r\n\t' '   ' | LC_ALL=C tr -d '\000-\037\177')
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

utc_now() {
    date -u +%Y-%m-%dT%H:%M:%SZ
}

write_status() {
    local id=$1 action=$2 state=$3 target=$4 progress=$5 message=$6 source=$7 rolled_back=$8 err=$9
    local tmp
    tmp=$(mktemp "$updater_dir/.status.XXXXXXXX")
    printf '{"id":"%s","action":"%s","state":"%s","target":"%s","progress":%d,"message":"%s","source":"%s","rolled_back":%s,"error":"%s","updated_at":"%s"}\n' \
        "$(json_escape "$id")" \
        "$(json_escape "$action")" \
        "$(json_escape "$state")" \
        "$(json_escape "$target")" \
        "$progress" \
        "$(json_escape "$message")" \
        "$(json_escape "$source")" \
        "$rolled_back" \
        "$(json_escape "$err")" \
        "$(utc_now)" > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$status_file"
}

req_id=""
req_action=""
req_version=""
req_snapshot=""
req_pkg_dir=""
req_pkg_file=""
req_source="manual"
pkg_cleanup_dir=""
run_log=""

# 仅逐行解析受控白名单字段，绝不 source 外部文件
while IFS='=' read -r k v || [[ -n $k ]]; do
    case $k in
        ID) req_id=$v ;;
        ACTION) req_action=$v ;;
        VERSION) req_version=$v ;;
        SNAPSHOT) req_snapshot=$v ;;
        PACKAGE_DIR) req_pkg_dir=$v ;;
        PACKAGE_FILE) req_pkg_file=$v ;;
        SOURCE) req_source=$v ;;
    esac
done < "$work_req"
rm -f "$work_req"

cleanup() {
    if [[ -n $run_log ]]; then
        rm -f "$run_log"
    fi
    if [[ -n $pkg_cleanup_dir && -d $pkg_cleanup_dir && ! -L $pkg_cleanup_dir ]]; then
        rm -rf "$pkg_cleanup_dir"
    fi
}
trap cleanup EXIT

[[ $req_id =~ ^[A-Za-z0-9_-]{4,64}$ ]] || req_id="req-$(date -u +%s)"
[[ $req_source == manual || $req_source == auto ]] || req_source="manual"

if [[ $req_action != upgrade && $req_action != rollback ]]; then
    write_status "$req_id" "$req_action" "failed" "" 0 "不支持的操作类型" "$req_source" false "不支持的更新操作"
    exit 1
fi

if [[ ! -x $manage_bin ]]; then
    write_status "$req_id" "$req_action" "failed" "${req_version:-$req_snapshot}" 0 "未找到受管升级工具" "$req_source" false "缺少 /usr/local/bin/policygate-manage"
    exit 1
fi

run_log=$(mktemp "$updater_dir/.run.XXXXXXXX")

if [[ $req_action == upgrade ]]; then
    if [[ ! $req_version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        write_status "$req_id" "upgrade" "failed" "$req_version" 0 "版本号格式不合法" "$req_source" false "版本号格式非法"
        exit 1
    fi

    cmd=("$manage_bin" upgrade --full --version "$req_version" --yes)
    if [[ -n $req_pkg_dir || -n $req_pkg_file ]]; then
        if [[ ! $req_pkg_dir =~ ^[A-Za-z0-9_-]{4,64}$ || ! $req_pkg_file =~ ^policygate-v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?-linux-(amd64|arm64)\.tar\.gz$ ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "离线更新包路径参数非法" "$req_source" false "预下载更新包路径校验失败"
            exit 1
        fi
        dl_root="$updater_dir/downloads"
        dl_dir="$dl_root/$req_pkg_dir"
        dl_pkg="$dl_dir/$req_pkg_file"
        dl_sums="$dl_dir/SHA256SUMS"
        pkg_cleanup_dir="$dl_dir"
        if [[ ! -d $dl_root || -L $dl_root || $(stat -c %u "$dl_root") != 0 || ! -d $dl_dir || -L $dl_dir || $(stat -c %u "$dl_dir") != 0 || ! -f $dl_pkg || -L $dl_pkg || $(stat -c %u "$dl_pkg") != 0 || ! -f $dl_sums || -L $dl_sums || $(stat -c %u "$dl_sums") != 0 ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "预下载更新包不完整" "$req_source" false "未找到有效的预下载更新包或校验文件"
            exit 1
        fi
        cmd=("$manage_bin" upgrade --full --version "$req_version" --package "$dl_pkg" --yes)
        write_status "$req_id" "upgrade" "running" "$req_version" 65 "正在预检现网配置、备份并原子切换版本..." "$req_source" false ""
    else
        write_status "$req_id" "upgrade" "running" "$req_version" 30 "正在下载校验更新包并原子切换版本..." "$req_source" false ""
    fi

    if "${cmd[@]}" >"$run_log" 2>&1; then
        write_status "$req_id" "upgrade" "succeeded" "$req_version" 100 "更新完成" "$req_source" false ""
        exit 0
    else
        rolled=false
        if grep -Fq "Rollback healthy" "$run_log"; then
            rolled=true
        fi
        err_line=$(grep -E 'PolicyGate:|Activation failed|Rollback healthy|failed readiness' "$run_log" | tail -n 1 || true)
        [[ -n $err_line ]] || err_line=$(tail -n 1 "$run_log" || true)
        [[ -n $err_line ]] || err_line="升级执行失败，请查看 journalctl -u policygate-updater"
        err_line=${err_line:0:220}
        if [[ $rolled == true ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "新版本健康检查未通过，已自动回退到上一版本" "$req_source" true "$err_line"
        else
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "升级失败，服务保持原版本不变" "$req_source" false "$err_line"
        fi
        exit 1
    fi
else
    if [[ ! $req_snapshot =~ ^[0-9]{8}T[0-9]{15}Z$ ]]; then
        write_status "$req_id" "rollback" "failed" "$req_snapshot" 0 "回退快照标识非法" "$req_source" false "快照名称格式非法"
        exit 1
    fi
    write_status "$req_id" "rollback" "running" "$req_snapshot" 55 "正在校验历史快照并原子切回上一版本..." "$req_source" false ""
    if "$manage_bin" rollback --to "$req_snapshot" >"$run_log" 2>&1; then
        write_status "$req_id" "rollback" "succeeded" "$req_snapshot" 100 "已无损回退至历史快照" "$req_source" true ""
        exit 0
    else
        err_line=$(grep -E 'PolicyGate:|Snapshot damaged|failed readiness' "$run_log" | tail -n 1 || true)
        [[ -n $err_line ]] || err_line=$(tail -n 1 "$run_log" || true)
        [[ -n $err_line ]] || err_line="回退执行失败，请查看 journalctl -u policygate-updater"
        err_line=${err_line:0:220}
        write_status "$req_id" "rollback" "failed" "$req_snapshot" 0 "版本回退失败" "$req_source" false "$err_line"
        exit 1
    fi
fi
