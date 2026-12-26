#!/usr/bin/env bash
# PolicyGate 独立受控系统更新执行器（由 policygate-updater.path 按需触发）。
# 运行在独立 systemd cgroup 中，重启 policygate-panel / policygate-gateway 时不受中断。
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

data_dir=${DATA_DIR:-/var/lib/policygate/data}
secrets_dir=${SECRETS_DIR:-/var/lib/policygate/secrets}
updater_dir="$data_dir/updater"
req_file="$updater_dir/request.env"
status_file="$updater_dir/status.json"
lock_file="/run/policygate-updater.lock"
manage_bin=${POLICYGATE_MANAGE_BIN:-/usr/local/bin/policygate-manage}
official_repo="https://github.com/jsl9208/policygate/releases"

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

# 读取有效代理地址：优先环境变量 SUB_FETCH_PROXY，其次读取 root 属主的 runtime_settings.json
resolve_fetch_proxy() {
    if [[ ${SUB_FETCH_PROXY:-} =~ ^(https?|socks5h?)://[^[:space:]]+$ ]]; then
        printf '%s' "$SUB_FETCH_PROXY"
        return 0
    fi
    local rt="$secrets_dir/runtime_settings.json"
    if [[ ! -d $secrets_dir || -L $secrets_dir || $(stat -c %u "$secrets_dir") != 0 ]]; then
        return 0
    fi
    if [[ ! -f $rt || -L $rt || $(stat -c %u "$rt") != 0 ]]; then
        return 0
    fi
    local val
    val=$(sed -nE 's/.*"sub_fetch_proxy"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$rt" | head -n 1 || true)
    if [[ $val =~ ^(https?|socks5h?)://[^[:space:]\"\\]+$ ]]; then
        printf '%s' "$val"
    fi
}

# 从官方固定地址独立拉取 SHA256SUMS，绝不盲信面板侧写入的校验文件；
# 若使用代理则通过 curl -K - 从 stdin 传递代理地址，避免命令行参数泄露凭据，且强制校验 HTTPS TLS 证书。
fetch_official_sums() {
    local ver=$1 dst=$2
    local url="$official_repo/download/$ver/SHA256SUMS"
    local proxy
    proxy=$(resolve_fetch_proxy)
    if [[ -n $proxy ]]; then
        if printf 'proxy = "%s"\n' "$proxy" | curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 -K - "$url" -o "$dst"; then
            return 0
        fi
    fi
    curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 "$url" -o "$dst"
}

req_id=""
req_action=""
req_version=""
req_snapshot=""
req_pkg_dir=""
req_pkg_file=""
req_source="manual"
pkg_cleanup_dir=""
verify_dir=""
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

# shellcheck disable=SC2329
cleanup() {
    if [[ -n $run_log ]]; then
        rm -f "$run_log"
    fi
    if [[ -n $verify_dir && -d $verify_dir && ! -L $verify_dir ]]; then
        rm -rf "$verify_dir"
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
        pkg_cleanup_dir="$dl_dir"
        if [[ ! -d $dl_root || -L $dl_root || $(stat -c %u "$dl_root") != 0 || ! -d $dl_dir || -L $dl_dir || $(stat -c %u "$dl_dir") != 0 || ! -f $dl_pkg || -L $dl_pkg || $(stat -c %u "$dl_pkg") != 0 ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "预下载更新包不完整" "$req_source" false "未找到有效的预下载更新包"
            exit 1
        fi

        # root 侧独立向官方 GitHub Releases 拉取 SHA256SUMS 并核验压缩包，防止面板侧伪造包与校验文件
        write_status "$req_id" "upgrade" "running" "$req_version" 50 "正在从官方源独立核验更新包 SHA256..." "$req_source" false ""
        verify_dir=$(mktemp -d /run/policygate-verify.XXXXXXXX)
        chmod 700 "$verify_dir"
        if ! fetch_official_sums "$req_version" "$verify_dir/SHA256SUMS"; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "无法从官方源独立获取 SHA256SUMS 校验文件" "$req_source" false "独立拉取官方 SHA256SUMS 失败"
            exit 1
        fi
        expected_sha=$(awk -v name="$req_pkg_file" '{f=$2; sub(/^\*/, "", f); if (f==name) print $1}' "$verify_dir/SHA256SUMS" | head -n 1)
        if [[ ! $expected_sha =~ ^[[:xdigit:]]{64}$ ]]; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "官方 SHA256SUMS 中未找到目标更新包摘要" "$req_source" false "官方校验清单缺少目标文件摘要"
            exit 1
        fi
        cp -- "$dl_pkg" "$verify_dir/$req_pkg_file"
        if ! printf '%s  %s\n' "$expected_sha" "$verify_dir/$req_pkg_file" | sha256sum -c - >/dev/null 2>&1; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "更新包未通过官方 SHA256 独立校验，已拒绝安装" "$req_source" false "独立 SHA256 校验不一致"
            exit 1
        fi

        cmd=("$manage_bin" upgrade --full --version "$req_version" --package "$verify_dir/$req_pkg_file" --yes)
        write_status "$req_id" "upgrade" "running" "$req_version" 65 "正在预检现网配置、备份并原子切换版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
    else
        write_status "$req_id" "upgrade" "running" "$req_version" 30 "正在下载校验更新包并原子切换版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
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
    write_status "$req_id" "rollback" "running" "$req_snapshot" 55 "正在校验历史快照并原子切回上一版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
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
