#!/usr/bin/env bash
# PolicyGate 独立受控系统更新执行器（由 policygate-updater.path 按需触发）。
# 运行在独立 systemd cgroup 中，重启 policygate-panel / policygate-gateway 时不受中断。
# POLICYGATE_UPDATER_CAPABILITIES=app,kernel_v1
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

app_dir=${POLICYGATE_APP_DIR:-/opt/policygate}
etc_dir=${POLICYGATE_ETC_DIR:-/etc/policygate}
state_dir=${POLICYGATE_STATE_DIR:-/var/lib/policygate-gateway}

read_root_env_value() {
    local key=$1 env_file="$etc_dir/policygate.env"
    [[ -d $etc_dir && ! -L $etc_dir && $(stat -c %u "$etc_dir") == 0 ]] || return 0
    [[ -f $env_file && ! -L $env_file && $(stat -c %u "$env_file") == 0 ]] || return 0
    local v
    v=$(awk -v key="$key" 'index($0, key "=") == 1 { v = substr($0, length(key) + 2) } END { printf "%s", v }' "$env_file")
    v=${v%$'\r'}
    if [[ ${#v} -ge 2 && ( ( ${v:0:1} == '"' && ${v: -1} == '"' ) || ( ${v:0:1} == "'" && ${v: -1} == "'" ) ) ]]; then
        v=${v:1:${#v}-2}
    fi
    printf '%s' "$v"
}

is_safe_abs_path() {
    local p=${1:-}
    [[ -n $p && $p == /* && $p != *"/../"* && $p != *"/.." && $p != *$'\n'* && $p != *$'\r'* ]]
}

resolve_managed_path() {
    local env_val=$1 env_key=$2 fallback=$3
    local val=$env_val
    if [[ -z $val ]]; then
        val=$(read_root_env_value "$env_key")
    fi
    if [[ -z $val ]]; then
        val=$fallback
    fi
    printf '%s' "$val"
}

data_dir=$(resolve_managed_path "${DATA_DIR:-}" "DATA_DIR" "/var/lib/policygate/data")
secrets_dir=$(resolve_managed_path "${SECRETS_DIR:-}" "SECRETS_DIR" "/var/lib/policygate/secrets")
gateway_config_path=$(resolve_managed_path "${GATEWAY_CONFIG_PATH:-}" "GATEWAY_CONFIG_PATH" "$state_dir/config.json")
updater_dir="$data_dir/updater"
req_file="$updater_dir/request.env"
status_file="$updater_dir/status.json"
lock_file="/run/policygate-updater.lock"
manage_bin=${POLICYGATE_MANAGE_BIN:-/usr/local/bin/policygate-manage}
official_repo="https://github.com/jsl9208/policygate/releases"
singbox_api="https://api.github.com/repos/SagerNet/sing-box/releases/tags"
max_kernel_archive_bytes=83886080
updater_min_free_kib=${POLICYGATE_UPDATER_MIN_FREE_KIB:-307200}

# 防止目录或符号链接被篡改，且严格要求属主为 root
if ! is_safe_abs_path "$data_dir" || [[ ! -d $updater_dir || -L $updater_dir || $(stat -c %u "$updater_dir") != 0 ]]; then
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
    if [[ $state == succeeded || $state == failed ]]; then
        final_status_written=1
    fi
}

trim_ws() {
    local s=${1:-}
    s=${s#"${s%%[![:space:]]*}"}
    s=${s%"${s##*[![:space:]]}"}
    printf '%s' "$s"
}

resolve_env_value() {
    local env_val=$1 env_key=$2
    local val=$env_val
    if [[ -z $val ]]; then
        val=$(read_root_env_value "$env_key")
    fi
    trim_ws "$val"
}

valid_explicit_proxy() {
    local raw=${1:-}
    [[ $raw =~ ^(https?|socks5h?)://[^[:space:]\"\\/][^[:space:]\"\\]*$ ]] || return 1
    [[ ! $raw =~ [[:cntrl:]] ]]
}

# 共享的纯 POSIX awk JSON 顶层解析与 Go encoding/json 转义解码库（兼容 gawk 与 Debian Bookworm 默认 mawk）。
# shellcheck disable=SC2016
readonly _pg_awk_json_lib='
function json_init(   i, hexstr, ch) {
    for (i = 1; i < 256; i++) {
        ord[sprintf("%c", i)] = i
    }
    hexstr = "0123456789abcdef"
    for (i = 1; i <= 16; i++) {
        ch = substr(hexstr, i, 1)
        hexval[ch] = i - 1
        hexval[toupper(ch)] = i - 1
    }
}
function pct_encode(str,   res, i, ch, code) {
    res = ""
    for (i = 1; i <= length(str); i++) {
        ch = substr(str, i, 1)
        if (ch ~ /^[A-Za-z0-9._~-]$/) {
            res = res ch
        } else {
            code = ord[ch]
            res = res sprintf("%%%02X", code)
        }
    }
    return res
}
function parse_hex4(h,   a, b, c, d) {
    if (length(h) != 4) return -1
    a = substr(h, 1, 1); b = substr(h, 2, 1); c = substr(h, 3, 1); d = substr(h, 4, 1)
    if (!(a in hexval) || !(b in hexval) || !(c in hexval) || !(d in hexval)) return -1
    return ((hexval[a] * 16 + hexval[b]) * 16 + hexval[c]) * 16 + hexval[d]
}
function encode_utf8(cp,   b1, b2, b3, b4) {
    if (cp == 0) {
        unescape_err = 1
        return sprintf("%c", 1)
    }
    if (cp < 128) return sprintf("%c", cp)
    if (cp < 2048) {
        b1 = 192 + int(cp / 64)
        b2 = 128 + (cp % 64)
        return sprintf("%c%c", b1, b2)
    }
    if (cp < 65536) {
        b1 = 224 + int(cp / 4096)
        b2 = 128 + (int(cp / 64) % 64)
        b3 = 128 + (cp % 64)
        return sprintf("%c%c%c", b1, b2, b3)
    }
    b1 = 240 + int(cp / 262144)
    b2 = 128 + (int(cp / 4096) % 64)
    b3 = 128 + (int(cp / 64) % 64)
    b4 = 128 + (cp % 64)
    return sprintf("%c%c%c%c", b1, b2, b3, b4)
}
function json_unescape(s,   res, i, c, n, cp, low) {
    unescape_err = 0
    res = ""
    n = length(s)
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\") {
            if (i >= n) { unescape_err = 1; return "" }
            i++
            c = substr(s, i, 1)
            if (c == "\"" || c == "\\" || c == "/") res = res c
            else if (c == "b") res = res sprintf("%c", 8)
            else if (c == "f") res = res sprintf("%c", 12)
            else if (c == "n") res = res "\n"
            else if (c == "r") res = res "\r"
            else if (c == "t") res = res "\t"
            else if (c == "u") {
                if (i + 4 > n) { unescape_err = 1; return "" }
                cp = parse_hex4(substr(s, i + 1, 4))
                if (cp < 0) { unescape_err = 1; return "" }
                i += 4
                if (cp >= 55296 && cp <= 56319) {
                    if (i + 6 > n || substr(s, i + 1, 2) != "\\u") {
                        unescape_err = 1; return ""
                    }
                    low = parse_hex4(substr(s, i + 3, 4))
                    if (low < 56320 || low > 57343) {
                        unescape_err = 1; return ""
                    }
                    i += 6
                    cp = 65536 + (cp - 55296) * 1024 + (low - 56320)
                } else if (cp >= 56320 && cp <= 57343) {
                    unescape_err = 1; return ""
                }
                res = res encode_utf8(cp)
            } else {
                unescape_err = 1; return ""
            }
        } else {
            res = res c
        }
    }
    return res
}
function skip_ws(s, p, n,   c) {
    while (p <= n) {
        c = substr(s, p, 1)
        if (c != " " && c != "\t" && c != "\r" && c != "\n") break
        p++
    }
    return p
}
function scan_str_end(s, p, n,   i, c, esc) {
    if (p > n || substr(s, p, 1) != "\"") return 0
    esc = 0
    for (i = p + 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (esc) { esc = 0 }
        else if (c == "\\") { esc = 1 }
        else if (c == "\"") { return i }
    }
    return 0
}
function scan_val_end(s, p, n,   c, i, d, in_str, esc) {
    if (p > n) return 0
    c = substr(s, p, 1)
    if (c == "\"") return scan_str_end(s, p, n)
    if (c == "{" || c == "[") {
        d = 0; in_str = 0; esc = 0
        for (i = p; i <= n; i++) {
            c = substr(s, i, 1)
            if (in_str) {
                if (esc) { esc = 0 }
                else if (c == "\\") { esc = 1 }
                else if (c == "\"") { in_str = 0 }
                continue
            }
            if (c == "\"") { in_str = 1; continue }
            if (c == "{" || c == "[") d++
            else if (c == "}" || c == "]") {
                d--
                if (d == 0) return i
                if (d < 0) return 0
            }
        }
        return 0
    }
    if (c == "," || c == "}" || c == "]") return 0
    for (i = p; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "," || c == "}" || c == "]" || c == " " || c == "\t" || c == "\r" || c == "\n") {
            return i - 1
        }
    }
    return n
}
function parse_obj_fields(obj, vals, kinds,   n, p, ke, k, ve, vc, vtok, sep) {
    delete vals
    delete kinds
    n = length(obj)
    p = skip_ws(obj, 1, n)
    if (p > n || substr(obj, p, 1) != "{") return 0
    p = skip_ws(obj, p + 1, n)
    if (p <= n && substr(obj, p, 1) == "}") {
        p = skip_ws(obj, p + 1, n)
        return (p > n) ? 1 : 0
    }
    while (p <= n) {
        if (substr(obj, p, 1) != "\"") return 0
        ke = scan_str_end(obj, p, n)
        if (ke == 0) return 0
        k = json_unescape(substr(obj, p + 1, ke - p - 1))
        if (unescape_err) return 0
        p = skip_ws(obj, ke + 1, n)
        if (p > n || substr(obj, p, 1) != ":") return 0
        p = skip_ws(obj, p + 1, n)
        ve = scan_val_end(obj, p, n)
        if (ve == 0) return 0
        vc = substr(obj, p, 1)
        vtok = substr(obj, p, ve - p + 1)
        if (vc == "\"") {
            kinds[k] = "string"
            vals[k] = substr(obj, p + 1, ve - p - 1)
        } else if (vc == "{") {
            kinds[k] = "object"
            vals[k] = vtok
        } else if (vc == "[") {
            kinds[k] = "array"
            vals[k] = vtok
        } else if (vtok == "null") {
            kinds[k] = "null"
            vals[k] = ""
        } else {
            kinds[k] = "other"
            vals[k] = vtok
        }
        p = skip_ws(obj, ve + 1, n)
        if (p > n) return 0
        sep = substr(obj, p, 1)
        if (sep == ",") {
            p = skip_ws(obj, p + 1, n)
            continue
        }
        if (sep == "}") {
            p = skip_ws(obj, p + 1, n)
            return (p > n) ? 1 : 0
        }
        return 0
    }
    return 0
}
'

# 读取 root 属主 JSON 文件的顶层字段（支持 Go encoding/json 常见转义与 \uXXXX/代理对解码，兼容 gawk/mawk）。
# 返回码：0=顶层键存在且为字符串（stdout 为 "<decoded>."，末尾追加哨兵 '.' 以保留尾随换行符）；
#         2=顶层键存在且为 null（stdout 为 "."）；
#         3=顶层键存在但为非字符串/非 null 类型（stdout 为 "."）；
#         1=文件无效、JSON 对象结构不合法或顶层键不存在。
read_root_json_top_field() {
    local file=$1 key=$2
    [[ -f $file && ! -L $file && $(stat -c %u "$file") == 0 ]] || return 1
    local fsize
    fsize=$(stat -c %s "$file" 2>/dev/null || echo 0)
    [[ $fsize =~ ^[0-9]+$ ]] && (( fsize > 0 && fsize <= 16777216 )) || return 1
    LC_ALL=C awk -v target="$key" "$_pg_awk_json_lib"'
    BEGIN { json_init() }
    { chunk = chunk $0 "\n"; if (++cnt == 256) { buf = buf chunk; chunk = ""; cnt = 0 } }
    END {
        buf = buf chunk
        if (!parse_obj_fields(buf, vals, kinds)) exit 1
        if (!(target in kinds)) exit 1
        if (kinds[target] == "string") {
            dec = json_unescape(vals[target])
            if (unescape_err) exit 1
            printf "%s.", dec
            exit 0
        }
        printf "."
        if (kinds[target] == "null") exit 2
        exit 3
    }' "$file"
}

read_root_json_string() {
    local file=$1 key=$2 raw=""
    if raw=$(read_root_json_top_field "$file" "$key"); then
        printf '%s' "${raw%.}"
        return 0
    fi
    return 1
}

# 从 root 属主的 sing-box 配置文件中提取首个可用的非 TLS 本地回环/通配 mixed 或 http 入站代理（纯 awk，兼容 gawk/mawk）。
# 返回码：0=找到可用本地代理；2=合法 JSON 对象且存在顶层 inbounds 数组但无可用本地入站；3=合法 JSON 对象但无数组型 inbounds（如 {} / {"outbounds":[]} / {"inbounds":null}）；1=文件不可用或非合法 JSON 对象。
extract_local_gateway_proxy_from_file() {
    local cfg=$1
    [[ -f $cfg && ! -L $cfg && $(stat -c %u "$cfg") == 0 ]] || return 1
    local fsize
    fsize=$(stat -c %s "$cfg" 2>/dev/null || echo 0)
    [[ $fsize =~ ^[0-9]+$ ]] && (( fsize > 0 && fsize <= 16777216 )) || return 1
    LC_ALL=C awk "$_pg_awk_json_lib"'
    BEGIN { json_init() }
    { chunk = chunk $0 "\n"; if (++cnt == 256) { buf = buf chunk; chunk = ""; cnt = 0 } }
    END {
        buf = buf chunk
        if (!parse_obj_fields(buf, root_vals, root_kinds)) exit 1
        if (!("inbounds" in root_kinds) || root_kinds["inbounds"] != "array") exit 3
        arr = root_vals["inbounds"]
        an = length(arr)
        ap = skip_ws(arr, 2, an - 1)
        mixed_url = ""; http_url = ""
        while (ap < an) {
            ve = scan_val_end(arr, ap, an - 1)
            if (ve == 0) break
            if (substr(arr, ap, 1) == "{") {
                top = substr(arr, ap, ve - ap + 1)
                if (parse_obj_fields(top, in_vals, in_kinds)) {
                    tp = ""
                    if (in_kinds["type"] == "string") {
                        tp = json_unescape(in_vals["type"])
                        if (unescape_err) tp = ""
                    }
                    if (tp == "mixed" || tp == "http") {
                        ok = 1
                        if (in_kinds["tls"] == "object") {
                            if (parse_obj_fields(in_vals["tls"], tls_vals, tls_kinds) && tls_kinds["enabled"] == "other" && tls_vals["enabled"] == "true") {
                                ok = 0
                            }
                        }
                        if (ok) {
                            if (in_kinds["listen_port"] != "other" || in_vals["listen_port"] !~ /^[0-9]+$/) {
                                ok = 0
                            } else {
                                port = in_vals["listen_port"] + 0
                                if (port < 1 || port > 65535) ok = 0
                            }
                        }
                        listen = ""
                        if (ok && ("listen" in in_kinds) && in_kinds["listen"] != "null") {
                            if (in_kinds["listen"] != "string") {
                                ok = 0
                            } else {
                                listen = json_unescape(in_vals["listen"])
                                if (unescape_err) ok = 0
                            }
                        }
                        host = ""
                        if (ok) {
                            if (listen == "" || listen == "127.0.0.1" || listen == "localhost" || listen == "0.0.0.0" || listen == "::") {
                                host = "127.0.0.1"
                            } else if (listen == "::1") {
                                host = "[::1]"
                            } else {
                                ok = 0
                            }
                        }
                        auth_prefix = ""
                        if (ok && ("users" in in_kinds) && in_kinds["users"] != "null") {
                            if (in_kinds["users"] != "array") {
                                ok = 0
                            } else {
                                ublk = in_vals["users"]
                                un = length(ublk)
                                up = skip_ws(ublk, 2, un - 1)
                                if (up < un) {
                                    uve = scan_val_end(ublk, up, un - 1)
                                    if (uve == 0 || substr(ublk, up, 1) != "{") {
                                        ok = 0
                                    } else {
                                        uobj = substr(ublk, up, uve - up + 1)
                                        if (!parse_obj_fields(uobj, u_vals, u_kinds) || u_kinds["username"] != "string" || u_kinds["password"] != "string") {
                                            ok = 0
                                        } else {
                                            uname = json_unescape(u_vals["username"])
                                            if (unescape_err) ok = 0
                                            if (ok) {
                                                upass = json_unescape(u_vals["password"])
                                                if (unescape_err) ok = 0
                                            }
                                            if (ok) {
                                                auth_prefix = pct_encode(uname) ":" pct_encode(upass) "@"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if (ok) {
                            cand = "http://" auth_prefix host ":" port
                            if (tp == "mixed" && mixed_url == "") mixed_url = cand
                            else if (tp == "http" && http_url == "") http_url = cand
                        }
                    }
                }
            }
            ap = skip_ws(arr, ve + 1, an - 1)
            if (ap < an && substr(arr, ap, 1) == ",") {
                ap = skip_ws(arr, ap + 1, an - 1)
            } else {
                break
            }
        }
        if (mixed_url != "") { print mixed_url; exit 0 }
        if (http_url != "") { print http_url; exit 0 }
        exit 2
    }' "$cfg"
}

is_root_dir() {
    local d=${1:-}
    is_safe_abs_path "$d" && [[ -d $d && ! -L $d && $(stat -c %u "$d") == 0 ]]
}

read_root_manifest_singbox_digest() {
    local mf=$1
    [[ -f $mf && ! -L $mf && $(stat -c %u "$mf") == 0 ]] || return 0
    local fsize
    fsize=$(stat -c %s "$mf" 2>/dev/null || echo 0)
    [[ $fsize =~ ^[0-9]+$ ]] && (( fsize > 0 && fsize <= 16777216 )) || return 0
    LC_ALL=C awk "$_pg_awk_json_lib"'
    BEGIN { json_init() }
    { chunk = chunk $0 "\n"; if (++cnt == 256) { buf = buf chunk; chunk = ""; cnt = 0 } }
    END {
        buf = buf chunk
        if (!parse_obj_fields(buf, root_vals, root_kinds)) exit 0
        if (root_kinds["digests"] != "object") exit 0
        if (!parse_obj_fields(root_vals["digests"], dig_vals, dig_kinds)) exit 0
        if (dig_kinds["singbox"] != "string") exit 0
        digest = json_unescape(dig_vals["singbox"])
        if (!unescape_err && length(digest) == 64 && digest ~ /^[0-9a-fA-F]+$/) {
            print tolower(digest)
        }
    }' "$mf"
}

verify_file_sha256() {
    local file=$1 want=$2
    [[ -f $file && ! -L $file && $(stat -c %u "$file") == 0 ]] || return 1
    [[ $want =~ ^[0-9a-fA-F]{64}$ ]] || return 1
    local got
    got=$(sha256sum "$file" 2>/dev/null | awk '{print tolower($1)}')
    [[ $got == "${want,,}" ]]
}

# 安全尝试从单个 root 属主配置文件提取本地回环代理 URL：
# 返回码：0=找到合法回环代理（已输出到 stdout）；2=合法 JSON 对象含顶层 inbounds 数组但无可用本地代理；3=合法 JSON 对象但无数组型 inbounds；1=文件不可用或非合法 JSON 对象。
try_local_proxy_config_file() {
    local cfg=$1
    is_safe_abs_path "$cfg" || return 1
    local parent
    parent=$(dirname "$cfg")
    is_root_dir "$parent" || return 1
    [[ -f $cfg && ! -L $cfg && $(stat -c %u "$cfg") == 0 ]] || return 1
    local cand="" rc=0
    if cand=$(extract_local_gateway_proxy_from_file "$cfg"); then
        rc=0
    else
        rc=$?
    fi
    if [[ $rc == 0 && $cand =~ ^http://([^[:space:]\"\\@]+@)?(127\.0\.0\.1|\[::1\]|localhost):[0-9]{1,5}$ ]]; then
        printf '%s' "$cand"
        return 0
    fi
    if [[ $rc == 2 || $rc == 3 ]]; then
        return "$rc"
    fi
    return 1
}

resolve_local_gateway_proxy() {
    local dep_mode="" gw_driver="" gw_ctl_url=""
    gw_driver=$(resolve_env_value "${GATEWAY_DRIVER:-}" "GATEWAY_DRIVER")
    gw_driver=${gw_driver,,}
    gw_ctl_url=$(resolve_env_value "${GATEWAY_CTL_URL:-}" "GATEWAY_CTL_URL")

    local rt="$secrets_dir/runtime_settings.json"
    if is_root_dir "$secrets_dir" && [[ -f $rt && ! -L $rt && $(stat -c %u "$rt") == 0 ]]; then
        local raw_val="" rt_rc=0
        if raw_val=$(read_root_json_top_field "$rt" "deployment_mode"); then
            raw_val=$(trim_ws "${raw_val%.}")
            raw_val=${raw_val,,}
            case $raw_val in
                pbr_router|side_router|client_only) dep_mode=$raw_val ;;
            esac
        fi
        if raw_val=$(read_root_json_top_field "$rt" "gateway_driver"); then
            rt_rc=0
        else
            rt_rc=$?
        fi
        if [[ $rt_rc == 0 || $rt_rc == 2 || $rt_rc == 3 ]]; then
            if [[ $rt_rc == 0 ]]; then
                raw_val=$(trim_ws "${raw_val%.}")
                raw_val=${raw_val,,}
            else
                raw_val=""
            fi
            case $raw_val in
                ""|native_agent|legacy_ssh) gw_driver=$raw_val ;;
            esac
        fi
        if raw_val=$(read_root_json_top_field "$rt" "gateway_ctl_url"); then
            rt_rc=0
        else
            rt_rc=$?
        fi
        if [[ $rt_rc == 0 || $rt_rc == 2 || $rt_rc == 3 ]]; then
            if [[ $rt_rc == 0 ]]; then
                gw_ctl_url=$(trim_ws "${raw_val%.}")
            else
                gw_ctl_url=""
            fi
        fi
    fi

    if [[ $dep_mode == client_only ]]; then
        return 0
    fi
    if [[ -n $gw_driver && $gw_driver != native_agent ]]; then
        return 0
    fi
    if [[ -n $gw_ctl_url ]]; then
        local ctl_lower=${gw_ctl_url,,}
        local sock_path=${gw_ctl_url#unix://}
        if [[ $gw_ctl_url == unix://* ]]; then
            if [[ $sock_path != /* || $sock_path == //* ]]; then
                return 0
            fi
        elif [[ $gw_ctl_url == /* && $gw_ctl_url != //* ]]; then
            :
        elif [[ ! $ctl_lower =~ ^https?://(127\.0\.0\.1|\[::1\]|localhost)(:[0-9]{1,5})?(/.*)?$ ]]; then
            return 0
        fi
    fi

    local cand="" rc=0 live_dir="$data_dir/live"

    # 1. 现行已发布 sing-box 产物（与面板 LocalFetchProxy / publishedSingbox / subdelivery.Verified 对齐）：
    #    - 若 manifest.json 声明 artifact_storage=private，强制校验 private_generation、generations/<gen>/index.json 的 generation 与 digests.singbox，以及 singbox.json 的 SHA256；错配即 fail-closed 拒绝；
    #    - 公开模式存在 manifest.json 时，强制校验 DATA_DIR/live/rendered/singbox.json（缺失时校验 DATA_DIR/live/artifacts/<digest>）的 SHA256 与 manifest.digests.singbox 一致；错配或缺失即 fail-closed 拒绝；
    #    - 若无 manifest.json 但存在 live/rendered/singbox.json（或符号链接），拒绝未验签产物（fail-closed）；否则兼容旧版 DATA_DIR/live/sing-box.json；
    #    - 已发布产物为合法 JSON 对象但无可用回环入站（含 inbounds 为空/null/缺省，rc=2 或 rc=3）时立即权威短路，绝不回退至未发布 overlay 或状态配置。
    if is_root_dir "$data_dir" && is_root_dir "$live_dir"; then
        local mf="$live_dir/manifest.json"
        if [[ -e $mf || -L $mf ]]; then
            if [[ ! -f $mf || -L $mf || $(stat -c %u "$mf") != 0 ]]; then
                return 0
            fi
            local art_storage=""
            art_storage=$(read_root_json_string "$mf" "artifact_storage" || true)
            if [[ $art_storage == private ]]; then
                local priv_gen=""
                priv_gen=$(read_root_json_string "$mf" "private_generation" || true)
                if [[ ! $priv_gen =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ || $priv_gen == *".."* ]]; then
                    return 0
                fi
                local priv_dir="$secrets_dir/remote-access/generations/$priv_gen"
                if ! is_root_dir "$secrets_dir" || ! is_root_dir "$secrets_dir/remote-access" || \
                   ! is_root_dir "$secrets_dir/remote-access/generations" || ! is_root_dir "$priv_dir"; then
                    return 0
                fi
                local idx_file="$priv_dir/index.json"
                if [[ ! -f $idx_file || -L $idx_file || $(stat -c %u "$idx_file") != 0 ]]; then
                    return 0
                fi
                local idx_gen="" idx_digest="" idx_sb_sha="" mf_digest=""
                idx_gen=$(read_root_json_string "$idx_file" "generation" || true)
                [[ $idx_gen == "$priv_gen" ]] || return 0
                idx_digest=$(read_root_manifest_singbox_digest "$idx_file")
                [[ $idx_digest =~ ^[0-9a-f]{64}$ ]] || return 0
                if idx_sb_sha=$(read_root_json_string "$idx_file" "singbox_sha256"); then
                    [[ ${idx_sb_sha,,} == "$idx_digest" ]] || return 0
                fi
                mf_digest=$(read_root_manifest_singbox_digest "$mf")
                if [[ -n $mf_digest && $mf_digest != "$idx_digest" ]]; then
                    return 0
                fi
                local priv_cfg="$priv_dir/singbox.json"
                verify_file_sha256 "$priv_cfg" "$idx_digest" || return 0
                if cand=$(try_local_proxy_config_file "$priv_cfg"); then
                    printf '%s' "$cand"
                fi
                return 0
            else
                local sb_digest="" pub_cfg=""
                sb_digest=$(read_root_manifest_singbox_digest "$mf")
                [[ $sb_digest =~ ^[0-9a-f]{64}$ ]] || return 0
                if [[ -e $live_dir/rendered || -L $live_dir/rendered ]]; then
                    is_root_dir "$live_dir/rendered" || return 0
                    if [[ -e $live_dir/rendered/singbox.json || -L $live_dir/rendered/singbox.json ]]; then
                        pub_cfg="$live_dir/rendered/singbox.json"
                    fi
                fi
                if [[ -z $pub_cfg ]]; then
                    is_root_dir "$live_dir/artifacts" || return 0
                    pub_cfg="$live_dir/artifacts/$sb_digest"
                fi
                verify_file_sha256 "$pub_cfg" "$sb_digest" || return 0
                if cand=$(try_local_proxy_config_file "$pub_cfg"); then
                    printf '%s' "$cand"
                fi
                return 0
            fi
        fi

        if [[ -L $live_dir/rendered || -e $live_dir/rendered/singbox.json || -L $live_dir/rendered/singbox.json ]]; then
            return 0
        fi

        if [[ -e $live_dir/sing-box.json || -L $live_dir/sing-box.json ]]; then
            if [[ ! -f $live_dir/sing-box.json || -L $live_dir/sing-box.json || $(stat -c %u "$live_dir/sing-box.json") != 0 ]]; then
                return 0
            fi
            if cand=$(try_local_proxy_config_file "$live_dir/sing-box.json"); then
                printf '%s' "$cand"
                return 0
            else
                rc=$?
                if [[ $rc == 2 || $rc == 3 ]]; then return 0; fi
            fi
        fi
    fi

    # 2. 未发布态策略库 overlay（与 store.OverlayPath 及 local_proxy.go 顺序一致）：
    #    SECRETS_DIR/singbox-momo-overlay.json -> SECRETS_DIR/singbox-overlay.json -> 兼容旧 DATA_DIR/singbox-overlay.json
    if is_root_dir "$secrets_dir"; then
        if [[ -e $secrets_dir/singbox-momo-overlay.json || -L $secrets_dir/singbox-momo-overlay.json ]]; then
            if cand=$(try_local_proxy_config_file "$secrets_dir/singbox-momo-overlay.json"); then
                printf '%s' "$cand"
                return 0
            else
                rc=$?
                if [[ $rc == 2 ]]; then return 0; fi
            fi
        elif [[ -e $secrets_dir/singbox-overlay.json || -L $secrets_dir/singbox-overlay.json ]]; then
            if cand=$(try_local_proxy_config_file "$secrets_dir/singbox-overlay.json"); then
                printf '%s' "$cand"
                return 0
            else
                rc=$?
                if [[ $rc == 2 ]]; then return 0; fi
            fi
        fi
    fi
    if is_root_dir "$data_dir"; then
        if cand=$(try_local_proxy_config_file "$data_dir/singbox-overlay.json"); then
            printf '%s' "$cand"
            return 0
        else
            rc=$?
            if [[ $rc == 2 ]]; then return 0; fi
        fi
    fi

    # 3. 原生网关有效配置路径（优先受管环境变量 GATEWAY_CONFIG_PATH，默认回退 state_dir/config.json）
    if cand=$(try_local_proxy_config_file "$gateway_config_path"); then
        printf '%s' "$cand"
        return 0
    fi
}

# 读取有效代理地址（与 Go 面板 config.Load + RuntimeSettingsStore.Preview 语义对齐）：
# 1. root 属主 runtime_settings.json 中的 sub_fetch_proxy（键存在即优先覆盖环境变量；显式清空为 "" 或 null 时不再回退读取环境变量，直接进入本地回环自动回退）
# 2. 若 runtime_settings.json 不存在或未包含 sub_fetch_proxy 键，则按 SUB_FETCH_PROXY -> GATEWAY_PROXY_URL（进程环境变量优先于 root 属主 policygate.env）解析
# 3. 受控本地 loopback 网关 mixed/http 入站自动回退（仅限本机原生网关与 loopback 地址）
resolve_fetch_proxy() {
    local val="" rt="$secrets_dir/runtime_settings.json"
    local panel_proxy_set=0 rc=0
    if is_root_dir "$secrets_dir" && [[ -f $rt && ! -L $rt && $(stat -c %u "$rt") == 0 ]]; then
        if val=$(read_root_json_top_field "$rt" "sub_fetch_proxy"); then
            rc=0
        else
            rc=$?
        fi
        if [[ $rc == 0 || $rc == 2 || $rc == 3 ]]; then
            panel_proxy_set=1
            val=$(trim_ws "${val%.}")
            if [[ $rc == 0 ]] && valid_explicit_proxy "$val"; then
                printf '%s' "$val"
                return 0
            fi
        fi
    fi
    if [[ $panel_proxy_set == 0 ]]; then
        val=$(resolve_env_value "${SUB_FETCH_PROXY:-}" "SUB_FETCH_PROXY")
        if valid_explicit_proxy "$val"; then
            printf '%s' "$val"
            return 0
        fi
        val=$(resolve_env_value "${GATEWAY_PROXY_URL:-}" "GATEWAY_PROXY_URL")
        if valid_explicit_proxy "$val"; then
            printf '%s' "$val"
            return 0
        fi
    fi
    resolve_local_gateway_proxy
}

create_verify_dir() {
    local action=$1 target=$2
    if [[ ! -d $app_dir || -L $app_dir || $(stat -c %u "$app_dir") != 0 ]]; then
        write_status "$req_id" "$action" "failed" "$target" 0 "应用安装目录异常，已中止校验" "$req_source" false "拒绝在非法或非 root 属主的 $app_dir 下创建校验目录"
        return 1
    fi
    local avail_kib
    avail_kib=$(df -Pk "$app_dir" | awk 'NR==2 {print $4}')
    if [[ ! $avail_kib =~ ^[0-9]+$ ]] || (( avail_kib < updater_min_free_kib )); then
        write_status "$req_id" "$action" "failed" "$target" 0 "磁盘可用空间不足（$app_dir 所在卷至少需要 300 MiB 可用空间）" "$req_source" false "工作卷 $app_dir 可用空间不足（当前 ${avail_kib:-0} KiB）"
        return 1
    fi
    verify_dir=$(mktemp -d "$app_dir/.updater-verify.XXXXXXXX")
    chmod 700 "$verify_dir"
}

# 从官方固定地址独立拉取 SHA256SUMS，绝不盲信面板侧写入的校验文件；
# 若使用代理则通过 curl -K - 从 stdin 传递代理地址，避免命令行参数泄露凭据，且强制校验 HTTPS TLS 证书。
fetch_official_sums() {
    local ver=$1 dst=$2
    local url="$official_repo/download/$ver/SHA256SUMS"
    local proxy
    proxy=$(resolve_fetch_proxy)
    if [[ -n $proxy ]]; then
        if printf 'proxy = "%s"\n' "$proxy" | curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 -K - "$url" -o "$dst" 2>/dev/null; then
            return 0
        fi
    fi
    curl -q -fsSL --noproxy '*' --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 "$url" -o "$dst"
}

fetch_official_singbox_release() {
    local ver=$1 dst=$2
    local url="$singbox_api/v$ver"
    local proxy
    proxy=$(resolve_fetch_proxy)
    if [[ -n $proxy ]]; then
        if printf 'proxy = "%s"\n' "$proxy" | curl -q -fsSL --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 \
            -H 'Accept: application/vnd.github+json' -H 'User-Agent: PolicyGate-Updater' -K - "$url" -o "$dst" 2>/dev/null; then
            return 0
        fi
    fi
    curl -q -fsSL --noproxy '*' --proto '=https' --proto-redir '=https' --max-redirs 5 --max-time 30 --retry 2 \
        -H 'Accept: application/vnd.github+json' -H 'User-Agent: PolicyGate-Updater' "$url" -o "$dst"
}

# 从官方 GitHub Release JSON 的 assets[] 中提取目标资产的 sha256 digest（纯 awk 括号深度解析，兼容 gawk/mawk，不依赖 jq/python3）。
extract_asset_sha256_digest() {
    local json_file=$1 target_name=$2
    awk -v target="$target_name" '
    { buf = buf $0 "\n" }
    END {
        s = buf
        idx = index(s, "\"assets\"")
        if (idx == 0) exit 1
        s = substr(s, idx)
        arr = index(s, "[")
        if (arr == 0) exit 1
        n = length(s)
        in_str = 0; esc = 0; depth = 0; top = ""
        for (i = arr + 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (in_str) {
                if (depth == 1) top = top c
                if (esc) { esc = 0 }
                else if (c == "\\") { esc = 1 }
                else if (c == "\"") { in_str = 0 }
                continue
            }
            if (c == "\"") {
                in_str = 1
                if (depth == 1) top = top c
                continue
            }
            if (c == "{") {
                depth++
                if (depth == 1) top = "{"
            } else if (c == "}") {
                if (depth == 1) {
                    top = top "}"
                    if (index(top, "\"name\"") > 0 && index(top, "\"" target "\"") > 0) {
                        if (match(top, /"name"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                            nm = substr(top, RSTART, RLENGTH)
                            sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", nm)
                            sub(/"$/, "", nm)
                            if (nm == target && match(top, /"digest"[[:space:]]*:[[:space:]]*"sha256:[0-9A-Fa-f]+"/)) {
                                dg = substr(top, RSTART, RLENGTH)
                                sub(/^"digest"[[:space:]]*:[[:space:]]*"sha256:/, "", dg)
                                sub(/"$/, "", dg)
                                if (length(dg) == 64) {
                                    print tolower(dg)
                                    exit 0
                                }
                            }
                        }
                    }
                    top = ""
                }
                depth--
            } else if (c == "]" && depth == 0) {
                break
            } else if (depth == 1) {
                top = top c
            }
        }
        exit 1
    }' "$json_file"
}

req_id=""
req_action=""
req_version=""
req_snapshot=""
req_pkg_dir=""
req_pkg_file=""
req_kernel_dir=""
req_archive_file=""
req_archive_sha256=""
req_kernel_sha256=""
req_source="manual"
pkg_cleanup_dir=""
verify_dir=""
run_log=""
final_status_written=0
current_target_tag=""

# 仅逐行解析受控白名单字段，绝不 source 外部文件
while IFS='=' read -r k v || [[ -n $k ]]; do
    case $k in
        ID) req_id=$v ;;
        ACTION) req_action=$v ;;
        VERSION) req_version=$v ;;
        SNAPSHOT) req_snapshot=$v ;;
        PACKAGE_DIR) req_pkg_dir=$v ;;
        PACKAGE_FILE) req_pkg_file=$v ;;
        KERNEL_DIR) req_kernel_dir=$v ;;
        ARCHIVE_FILE) req_archive_file=$v ;;
        ARCHIVE_SHA256) req_archive_sha256=$v ;;
        KERNEL_SHA256) req_kernel_sha256=$v ;;
        SOURCE) req_source=$v ;;
    esac
done < "$work_req"
rm -f "$work_req"

write_kernel_failure_status() {
    local action=$1 target_tag=$2 log_file=$3
    local rolled=false activated=false err_line=""
    if [[ -n $log_file && -f $log_file ]]; then
        if grep -Fq "Kernel rollback healthy" "$log_file"; then
            rolled=true
        fi
        if grep -Fq "Kernel activation started:" "$log_file"; then
            activated=true
        fi
        err_line=$(grep -E 'PolicyGate:|sing-box .*check failed|Kernel rollback incomplete|Kernel rollback recovery failed|Kernel activation failed|Kernel rollback healthy|failed readiness|Kernel rollback' "$log_file" | tail -n 1 || true)
        [[ -n $err_line ]] || err_line=$(tail -n 1 "$log_file" || true)
    fi
    if [[ -z $err_line ]]; then
        if [[ $action == kernel_upgrade ]]; then
            err_line="sing-box 内核更新失败，请查看 journalctl -u policygate-updater"
        else
            err_line="内核回滚失败，请查看 journalctl -u policygate-updater"
        fi
    fi
    err_line=${err_line:0:260}
    if [[ $rolled == true ]]; then
        if [[ $action == kernel_upgrade ]]; then
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "新内核健康验活未通过，已自动回滚至上一可用内核" "$req_source" true "$err_line"
        else
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "目标内核启动验活失败，已自动恢复原内核" "$req_source" true "$err_line"
        fi
    elif [[ $activated == true ]]; then
        write_status "$req_id" "$action" "failed" "$target_tag" 0 "内核切换异常中断或回滚状态未确认，请检查 journalctl -u policygate-updater 与 /opt/policygate/kernel 备份" "$req_source" false "$err_line"
    else
        if [[ $action == kernel_upgrade ]]; then
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "sing-box 内核更新未生效，现网内核保持原版本不变" "$req_source" false "$err_line"
        else
            write_status "$req_id" "$action" "failed" "$target_tag" 0 "历史内核回滚中止，现网服务保持原版本不变" "$req_source" false "$err_line"
        fi
    fi
}

write_app_failure_status() {
    local action=$1 target=$2 log_file=$3 interrupted=${4:-0}
    local rolled=false err_line=""
    if [[ $action == upgrade ]]; then
        if [[ -n $log_file && -f $log_file ]]; then
            if grep -Fq "Rollback healthy" "$log_file"; then
                rolled=true
            fi
            err_line=$(grep -E 'PolicyGate:|Activation failed|Rollback healthy|failed readiness' "$log_file" | tail -n 1 || true)
            [[ -n $err_line ]] || err_line=$(tail -n 1 "$log_file" || true)
        fi
        if [[ -z $err_line ]]; then
            if [[ $interrupted == 1 ]]; then
                err_line="升级执行异常中断，请查看 journalctl -u policygate-updater"
            else
                err_line="升级执行失败，请查看 journalctl -u policygate-updater"
            fi
        fi
        err_line=${err_line:0:220}
        if [[ $rolled == true ]]; then
            write_status "$req_id" "upgrade" "failed" "$target" 0 "新版本健康检查未通过，已自动回退到上一版本" "$req_source" true "$err_line"
        elif [[ $interrupted == 1 ]]; then
            write_status "$req_id" "upgrade" "failed" "$target" 0 "升级异常中断，状态未知，请检查服务状态与 journalctl -u policygate-updater" "$req_source" false "$err_line"
        else
            write_status "$req_id" "upgrade" "failed" "$target" 0 "升级失败，服务保持原版本不变" "$req_source" false "$err_line"
        fi
    else
        if [[ -n $log_file && -f $log_file ]]; then
            err_line=$(grep -E 'PolicyGate:|Snapshot damaged|failed readiness' "$log_file" | tail -n 1 || true)
            [[ -n $err_line ]] || err_line=$(tail -n 1 "$log_file" || true)
        fi
        if [[ -z $err_line ]]; then
            if [[ $interrupted == 1 ]]; then
                err_line="回退执行异常中断，请查看 journalctl -u policygate-updater"
            else
                err_line="回退执行失败，请查看 journalctl -u policygate-updater"
            fi
        fi
        err_line=${err_line:0:220}
        if [[ $interrupted == 1 ]]; then
            write_status "$req_id" "rollback" "failed" "$target" 0 "版本回退异常中断，状态未知，请检查服务状态与 journalctl -u policygate-updater" "$req_source" false "$err_line"
        else
            write_status "$req_id" "rollback" "failed" "$target" 0 "版本回退失败" "$req_source" false "$err_line"
        fi
    fi
}

# shellcheck disable=SC2329
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ $rc != 0 && $final_status_written == 0 ]]; then
        [[ $req_id =~ ^[A-Za-z0-9_-]{4,64}$ ]] || req_id="req-$(date -u +%s)"
        [[ $req_source == manual || $req_source == auto ]] || req_source="manual"
        case $req_action in
            kernel_upgrade|kernel_rollback)
                write_kernel_failure_status "$req_action" "${current_target_tag:-$req_version}" "$run_log" || :
                ;;
            upgrade)
                write_app_failure_status "upgrade" "${req_version}" "$run_log" 1 || :
                ;;
            rollback)
                write_app_failure_status "rollback" "${req_snapshot}" "$run_log" 1 || :
                ;;
        esac
    fi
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
trap 'exit 130' INT
trap 'exit 143' TERM

[[ $req_id =~ ^[A-Za-z0-9_-]{4,64}$ ]] || req_id="req-$(date -u +%s)"
[[ $req_source == manual || $req_source == auto ]] || req_source="manual"

if [[ $req_action != upgrade && $req_action != rollback && $req_action != kernel_upgrade && $req_action != kernel_rollback ]]; then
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
        create_verify_dir "upgrade" "$req_version" || exit 1
        if ! fetch_official_sums "$req_version" "$verify_dir/SHA256SUMS"; then
            write_status "$req_id" "upgrade" "failed" "$req_version" 0 "无法从官方源独立获取 SHA256SUMS 校验文件（受限网络请检查 sub_fetch_proxy / GATEWAY_PROXY_URL 或本地网关入站）" "$req_source" false "独立拉取官方 SHA256SUMS 失败"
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
        write_app_failure_status "upgrade" "$req_version" "$run_log"
        exit 1
    fi
elif [[ $req_action == rollback ]]; then
    if [[ ! $req_snapshot =~ ^[0-9]{8}T[0-9]{15}Z$ ]]; then
        write_status "$req_id" "rollback" "failed" "$req_snapshot" 0 "回退快照标识非法" "$req_source" false "快照名称格式非法"
        exit 1
    fi
    write_status "$req_id" "rollback" "running" "$req_snapshot" 55 "正在校验历史快照并原子切回上一版本（面板与网关将短暂重启数秒）..." "$req_source" false ""
    if "$manage_bin" rollback --to "$req_snapshot" >"$run_log" 2>&1; then
        write_status "$req_id" "rollback" "succeeded" "$req_snapshot" 100 "已无损回退至历史快照" "$req_source" true ""
        exit 0
    else
        write_app_failure_status "rollback" "$req_snapshot" "$run_log"
        exit 1
    fi
elif [[ $req_action == kernel_upgrade ]]; then
    req_ver_clean=${req_version#v}
    target_tag="v$req_ver_clean"
    if [[ ! $req_ver_clean =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$req_version" 0 "内核版本号格式不合法" "$req_source" false "内核版本号格式非法"
        exit 1
    fi
    case $(uname -m) in
        x86_64) host_arch=amd64 ;;
        aarch64|arm64) host_arch=arm64 ;;
        *)
            write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "不支持的系统架构" "$req_source" false "不支持的架构 $(uname -m)"
            exit 1 ;;
    esac
    want_archive="sing-box-${req_ver_clean}-linux-${host_arch}-musl.tar.gz"
    if [[ ! $req_kernel_dir =~ ^[A-Za-z0-9_-]{4,64}$ || $req_archive_file != "$want_archive" || ! $req_archive_sha256 =~ ^[[:xdigit:]]{64}$ || ! $req_kernel_sha256 =~ ^[[:xdigit:]]{64}$ ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "预下载内核参数校验失败" "$req_source" false "内核更新请求参数非法"
        exit 1
    fi

    kdl_root="$updater_dir/kernel-downloads"
    kdl_dir="$kdl_root/$req_kernel_dir"
    kdl_archive="$kdl_dir/$req_archive_file"
    pkg_cleanup_dir="$kdl_dir"
    if [[ ! -d $kdl_root || -L $kdl_root || $(stat -c %u "$kdl_root") != 0 || ! -d $kdl_dir || -L $kdl_dir || $(stat -c %u "$kdl_dir") != 0 || ! -f $kdl_archive || -L $kdl_archive || $(stat -c %u "$kdl_archive") != 0 ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "预下载内核压缩包不存在或属主异常" "$req_source" false "未找到有效的预下载内核归档"
        exit 1
    fi
    arc_size=$(stat -c %s "$kdl_archive" 2>/dev/null || echo 0)
    if [[ ! $arc_size =~ ^[0-9]+$ ]] || (( arc_size <= 0 || arc_size > max_kernel_archive_bytes )); then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档大小超出安全上限" "$req_source" false "内核归档大小非法"
        exit 1
    fi

    # 全部供应链校验与解包在停止/重启网关之前完成，杜绝代理自举死锁；在 /opt/policygate 同卷私有目录解包，避免 /run 空间不足或 noexec
    write_status "$req_id" "kernel_upgrade" "running" "$target_tag" 50 "正在从官方 GitHub API 独立核验 sing-box 资产摘要..." "$req_source" false ""
    create_verify_dir "kernel_upgrade" "$target_tag" || exit 1
    if ! fetch_official_singbox_release "$req_ver_clean" "$verify_dir/release.json"; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "无法从官方源独立获取 sing-box Release 摘要（受限网络请检查 sub_fetch_proxy / GATEWAY_PROXY_URL 或本地网关入站）" "$req_source" false "独立拉取官方 sing-box Release 失败"
        exit 1
    fi
    official_digest=$(extract_asset_sha256_digest "$verify_dir/release.json" "$want_archive" || true)
    if [[ ! $official_digest =~ ^[[:xdigit:]]{64}$ ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "官方 Release 缺少合法的 sha256 资产摘要，已拒绝安装" "$req_source" false "官方 asset.digest 缺失或格式非法"
        exit 1
    fi
    if [[ ${official_digest,,} != "${req_archive_sha256,,}" ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "归档摘要与官方 Release 不一致，已拒绝安装" "$req_source" false "归档 SHA256 与官方 digest 不一致"
        exit 1
    fi

    cp -- "$kdl_archive" "$verify_dir/$want_archive"
    if ! printf '%s  %s\n' "$official_digest" "$verify_dir/$want_archive" | sha256sum -c - >/dev/null 2>&1; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档未通过 SHA256 校验，已拒绝安装" "$req_source" false "独立 SHA256 校验失败"
        exit 1
    fi

    # 严格校验 tar 条目：拒绝符号链接/硬链接/设备文件/绝对路径/路径穿越，仅提取单一 sing-box 二进制
    if ! tar -tvzf "$verify_dir/$want_archive" | awk '!/^[-d]/ {bad=1} END{exit bad}'; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档包含非法链接或特殊文件，已拒绝安装" "$req_source" false "tar 条目类型校验失败"
        exit 1
    fi
    tar_entries=$(tar -tzf "$verify_dir/$want_archive")
    if grep -Eq '(^/|^\.\./|/\.\./|/\.\.$)' <<< "$tar_entries"; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档包含非法路径穿越，已拒绝安装" "$req_source" false "tar 路径安全校验失败"
        exit 1
    fi
    sb_entries=$(awk '($0 ~ /(^|\/)sing-box$/) {print}' <<< "$tar_entries")
    if [[ $(printf '%s\n' "$sb_entries" | sed '/^$/d' | wc -l) != 1 ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "内核归档中未找到唯一的 sing-box 二进制" "$req_source" false "tar 归档中 sing-box 条目异常"
        exit 1
    fi
    mkdir -p "$verify_dir/extract"
    tar --no-same-owner -xzf "$verify_dir/$want_archive" -C "$verify_dir/extract" -- "$sb_entries"
    extracted_bin="$verify_dir/extract/$sb_entries"
    if [[ ! -f $extracted_bin || -L $extracted_bin ]]; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "提取的 sing-box 二进制无效" "$req_source" false "提取产物不是常规文件"
        exit 1
    fi
    chmod 755 "$extracted_bin"
    if ! printf '%s  %s\n' "${req_kernel_sha256,,}" "$extracted_bin" | sha256sum -c - >/dev/null 2>&1; then
        write_status "$req_id" "kernel_upgrade" "failed" "$target_tag" 0 "解包出的 sing-box 摘要与预期不一致" "$req_source" false "内核二进制 SHA256 不一致"
        exit 1
    fi

    runtime_mode="stack"
    if [[ -f "$etc_dir/mode" && ! -L "$etc_dir/mode" ]]; then
        _mode_val=$(tr -d '[:space:]' < "$etc_dir/mode" 2>/dev/null || true)
        if [[ $_mode_val == aio || $_mode_val == stack ]]; then
            runtime_mode=$_mode_val
        fi
    fi
    current_target_tag=$target_tag
    if [[ $runtime_mode == aio ]]; then
        write_status "$req_id" "kernel_upgrade" "running" "$target_tag" 72 "校验通过，正在执行配置预检并重启 AIO 一体化服务切换内核（面板将短暂断连数秒后自动恢复）..." "$req_source" false ""
    else
        write_status "$req_id" "kernel_upgrade" "running" "$target_tag" 72 "校验通过，正在执行配置预检并仅重启网关切换内核（面板保持在线）..." "$req_source" false ""
    fi
    if "$manage_bin" kernel-install --file "$extracted_bin" --version "$req_ver_clean" --sha256 "$req_kernel_sha256" >"$run_log" 2>&1; then
        write_status "$req_id" "kernel_upgrade" "succeeded" "$target_tag" 100 "sing-box 内核已更新至 $target_tag" "$req_source" false ""
        exit 0
    else
        write_kernel_failure_status "kernel_upgrade" "$target_tag" "$run_log"
        exit 1
    fi
else
    req_ver_clean=${req_version#v}
    target_tag="v$req_ver_clean"
    current_target_tag=$target_tag
    if [[ ! $req_ver_clean =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        write_status "$req_id" "kernel_rollback" "failed" "$req_version" 0 "目标历史内核版本格式非法" "$req_source" false "目标版本号格式非法"
        exit 1
    fi
    runtime_mode="stack"
    if [[ -f "$etc_dir/mode" && ! -L "$etc_dir/mode" ]]; then
        _mode_val=$(tr -d '[:space:]' < "$etc_dir/mode" 2>/dev/null || true)
        if [[ $_mode_val == aio || $_mode_val == stack ]]; then
            runtime_mode=$_mode_val
        fi
    fi
    if [[ $runtime_mode == aio ]]; then
        write_status "$req_id" "kernel_rollback" "running" "$target_tag" 55 "正在执行 sing-box check 预检并切回历史内核（AIO 模式下将重启一体化服务，面板将短暂断连数秒后自动恢复）..." "$req_source" false ""
    else
        write_status "$req_id" "kernel_rollback" "running" "$target_tag" 55 "正在执行 sing-box check 预检并切换历史内核（仅重启网关，面板保持在线）..." "$req_source" false ""
    fi
    if "$manage_bin" kernel-rollback --version "$req_ver_clean" >"$run_log" 2>&1; then
        write_status "$req_id" "kernel_rollback" "succeeded" "$target_tag" 100 "sing-box 内核已回滚至 $target_tag" "$req_source" true ""
        exit 0
    else
        write_kernel_failure_status "kernel_rollback" "$target_tag" "$run_log"
        exit 1
    fi
fi
