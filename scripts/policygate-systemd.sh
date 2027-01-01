#!/usr/bin/env bash
# Native Linux deployment. Keep policy, credentials and gateway state outside releases.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
app=/opt/policygate
live=$app/current
kernel_dir=$app/kernel
kernel_current=$kernel_dir/current
kernel_max_versions=5
kernel_min_free_kib=307200
etc=/etc/policygate
envfile=$etc/policygate.env
token=$etc/gateway-ctl.token
data=/var/lib/policygate
state=/var/lib/policygate-gateway
backups=$data/backups
unitdir=/etc/systemd/system
sysfile=/etc/sysctl.d/99-policygate.conf
link=/usr/local/bin/policygate-manage
repo=https://github.com/jsl9208/policygate/releases
mode=stack network=none dns=1 port=8080 peer='' version=latest package=''
kernel='' archive='' trace='' skip_trace=0 skip_sysctl=0 scope='' to='' purge='' yes=0
kernel_file='' kernel_sha256='' kernel_target_ver=''
tmp='' previous='' previous_kernel='' stage='' snapshot='' staged_kernel_bin=''
staged_slot_active=0 staged_slot_committed=0
staged_staging_dir='' staged_slot_dir='' staged_slot_backup=''
staged_slot_was_new=0 staged_prev_target='' staged_prev_ver=''
kernel_tx_needs_restart=0
probed_singbox_version='' probed_singbox_tags='' probed_singbox_sha256=''
required_singbox_tags=(with_clash_api with_gvisor with_utls with_quic with_wireguard with_dhcp with_acme)

usage() {
    cat <<'EOF'
policygate-manage                     interactive menu (TTY)
  status | preflight [--disable-dns] [--gateway-network-mode MODE]
  install [--mode stack|aio|gateway] [--panel-port PORT] [--disable-dns] [--skip-sysctl]
          [--gateway-network-mode none|pbr-return|side-router] [--pbr-gw IPv4]
  upgrade [--panel-only|--full]
  install / upgrade options:
          [--version vX.Y.Z|latest] [--package FILE (with adjacent SHA256SUMS)]
          [--singbox-version X.Y.Z] [--singbox-archive FILE]
          [--nexttrace-bin FILE|--skip-nexttrace] [--yes]
  rollback [--to BACKUP]
  kernel-install --file BINARY --version X.Y.Z [--sha256 HEX]
  kernel-rollback --version X.Y.Z
  kernel-list
  uninstall [--keep-data|--purge] [--yes]
  check-credentials [all|gateway|panel|aio]
EOF
}

fail() { echo "PolicyGate: $*" >&2; exit 1; }
exists() { [[ -e $1 || -L $1 ]]; }
value() { awk -v key="$2" 'index($0,key"=")==1 {v=substr($0,length(key)+2)} END{print v}' "$1"; }
random_token() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; echo; }
utc_now() {
    local ts
    ts=$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ 2>/dev/null || true)
    if [[ $ts =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$ ]]; then
        printf '%s\n' "$ts"
    else
        date -u +%Y-%m-%dT%H:%M:%SZ
    fi
}

host_arch() {
    case $(uname -m) in
        x86_64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail "No release for $(uname -m). Use amd64 or arm64" ;;
    esac
}

json_escape() {
    local s
    s=$(printf '%s' "$1" | tr '\r\n\t' '   ' | LC_ALL=C tr -d '\000-\037\177')
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

is_singbox_wrapper() {
    local p=$1 header
    [[ -f $p && ! -L $p ]] || return 1
    header=$(head -n 2 "$p" 2>/dev/null) || return 1
    grep -Fq "exec $kernel_current/sing-box" <<< "$header"
}

write_singbox_wrapper() {
    local dst=$1
    cat > "$dst" <<EOF
#!/bin/sh
exec $kernel_current/sing-box "\$@"
EOF
    chmod 755 "$dst"
}

check_kernel_disk_space() {
    local probe_dir=$app
    while [[ ! -d $probe_dir && $probe_dir != / ]]; do
        probe_dir=$(dirname "$probe_dir")
    done
    local avail_kib
    avail_kib=$(df -Pk "$probe_dir" | awk 'NR==2 {print $4}')
    if [[ ! $avail_kib =~ ^[0-9]+$ ]] || (( avail_kib < kernel_min_free_kib )); then
        fail "Insufficient free disk space under $probe_dir (${avail_kib:-0} KiB available, need at least ${kernel_min_free_kib} KiB)"
    fi
}

ensure_kernel_dir() {
    [[ ! -L $app && ( ! -e $app || $(stat -c %u "$app") == 0 ) ]] ||
        fail "Refusing symlink or foreign owner at $app"
    [[ ! -L $kernel_dir && ( ! -e $kernel_dir || $(stat -c %u "$kernel_dir") == 0 ) ]] ||
        fail "Refusing symlink or foreign owner at $kernel_dir"
    install -d -m 755 "$kernel_dir"
}

verify_singbox_binary() {
    local bin=$1 expected_ver=${2:-} expected_sha=${3:-}
    host_arch
    [[ -f $bin && ! -L $bin && -x $bin ]] || fail "Candidate sing-box binary is missing or not executable: $bin"
    local magic
    magic=$(od -An -tx1 -N4 "$bin" | tr -d ' \n')
    [[ $magic == 7f454c46 ]] || fail "Candidate sing-box is not an ELF binary"

    local actual_sha
    actual_sha=$(sha256sum "$bin" | awk '{print tolower($1)}')
    [[ $actual_sha =~ ^[[:xdigit:]]{64}$ ]] || fail "Failed to compute SHA256 for candidate sing-box"
    if [[ -n $expected_sha ]]; then
        [[ $actual_sha == "${expected_sha,,}" ]] || fail "Candidate sing-box SHA256 mismatch"
    fi

    command -v readelf >/dev/null 2>&1 ||
        fail "Missing readelf (install binutils) required to verify sing-box ELF architecture and static linking"
    local hdr phdr want_machine
    hdr=$(readelf -h "$bin" 2>/dev/null) || fail "readelf failed on candidate sing-box"
    case $arch in
        amd64) want_machine="X86-64" ;;
        arm64) want_machine="AArch64" ;;
    esac
    grep -Fq "$want_machine" <<< "$hdr" || fail "Candidate sing-box ELF architecture mismatch (expected $want_machine for linux/$arch)"
    phdr=$(readelf -l "$bin" 2>/dev/null) || fail "readelf -l failed on candidate sing-box"
    if grep -Eq '^[[:space:]]*INTERP\b' <<< "$phdr"; then
        fail "Candidate sing-box is dynamically linked (PT_INTERP present); static musl binary required"
    fi

    local ver_out got_ver tags_line tag
    if command -v timeout >/dev/null 2>&1; then
        ver_out=$(timeout 5 "$bin" version 2>&1) || fail "Candidate sing-box failed to run version command"
    else
        ver_out=$("$bin" version 2>&1) || fail "Candidate sing-box failed to run version command"
    fi
    got_ver=$(awk 'tolower($1)=="sing-box" && tolower($2)=="version" {print $3; exit}' <<< "$ver_out")
    got_ver=${got_ver#v}
    [[ $got_ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "Unable to parse sing-box version from candidate output"
    if [[ -n $expected_ver && $got_ver != "${expected_ver#v}" ]]; then
        fail "Candidate sing-box version mismatch: got $got_ver, expected ${expected_ver#v}"
    fi

    tags_line=$(awk 'tolower($0) ~ /^tags:/ {sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' <<< "$ver_out")
    local normalized_tags
    normalized_tags=" $(tr ',' ' ' <<< "$tags_line" | tr -s '[:space:]' ' ') "
    for tag in "${required_singbox_tags[@]}"; do
        [[ $normalized_tags == *" $tag "* ]] || fail "Candidate sing-box missing required build tag: $tag"
    done

    probed_singbox_version=$got_ver
    probed_singbox_tags=$(tr ',' ' ' <<< "$tags_line" | xargs)
    probed_singbox_sha256=$actual_sha
}

read_meta_field() {
    local file=$1 key=$2
    [[ -f $file && ! -L $file ]] || return 0
    sed -nE "s/.*\"${key}\"[[:space:]]*:[[:space:]]*\"([^\"]+)\".*/\1/p" "$file" | head -n 1 || true
}

write_kernel_meta() {
    local slot_dir=$1 ver=$2 sha=$3 tags_space=$4 preserve_installed=${5:-1} seed_installed_at=${6:-}
    local meta=$slot_dir/meta.json
    local now installed_at=$seed_installed_at
    now=$(utc_now) || return 1
    if [[ -z $installed_at && $preserve_installed == 1 && -f $meta && ! -L $meta ]]; then
        installed_at=$(read_meta_field "$meta" "installed_at")
    fi
    [[ -n $installed_at ]] || installed_at=$now

    local tags_json="[" first=1 t
    for t in $tags_space; do
        if [[ $first == 1 ]]; then
            first=0
        else
            tags_json+=","
        fi
        tags_json+="\"$(json_escape "$t")\""
    done
    tags_json+="]"

    local mtmp
    mtmp=$(mktemp "$slot_dir/.meta.XXXXXXXX") || return 1
    if ! printf '{"version":"%s","sha256":"%s","installed_at":"%s","last_used_at":"%s","tags":%s}\n' \
        "$(json_escape "$ver")" \
        "$(json_escape "$sha")" \
        "$(json_escape "$installed_at")" \
        "$(json_escape "$now")" \
        "$tags_json" > "$mtmp" ||
        ! chmod 644 "$mtmp" ||
        ! mv -f "$mtmp" "$meta"; then
        rm -f -- "$mtmp" || :
        return 1
    fi
}

install_kernel_slot() {
    local src_bin=$1 ver=$2 sha=$3 tags_space=$4
    [[ $ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "Invalid kernel version: $ver"
    ensure_kernel_dir
    local slot_dir="$kernel_dir/v$ver"
    [[ ! -L $slot_dir && ( ! -e $slot_dir || $(stat -c %u "$slot_dir") == 0 ) ]] ||
        fail "Refusing symlink or foreign owner at $slot_dir"
    install -d -m 755 "$slot_dir"
    local btmp
    btmp=$(mktemp "$slot_dir/.sing-box.XXXXXXXX")
    cp -f "$src_bin" "$btmp"
    chmod 755 "$btmp"
    mv -f "$btmp" "$slot_dir/sing-box"
    write_kernel_meta "$slot_dir" "$ver" "$sha" "$tags_space" 1
}

switch_kernel_current() {
    local slot_dir=$1
    ensure_kernel_dir
    local nlink="$kernel_dir/.current.next.$$"
    ln -sfnT "$slot_dir" "$nlink"
    mv -Tf "$nlink" "$kernel_current"
}

stage_and_activate_kernel_slot() {
    local src_bin=$1 ver=$2 sha=$3 tags_space=$4 prev_target=${5:-} prev_ver=${6:-}
    [[ $ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "Invalid kernel version: $ver"
    ensure_kernel_dir
    local slot_dir="$kernel_dir/v$ver"
    [[ ! -L $slot_dir && ( ! -e $slot_dir || $(stat -c %u "$slot_dir") == 0 ) ]] ||
        fail "Refusing symlink or foreign owner at $slot_dir"

    local seed_installed=""
    if [[ -f $slot_dir/meta.json && ! -L $slot_dir/meta.json ]]; then
        seed_installed=$(read_meta_field "$slot_dir/meta.json" "installed_at")
    fi

    # Register staging directory immediately on creation so any early exit/signal cleans it.
    staged_staging_dir=$(mktemp -d "$kernel_dir/.staging-v${ver}.XXXXXXXX")
    chmod 755 "$staged_staging_dir"
    cp -f "$src_bin" "$staged_staging_dir/sing-box"
    chmod 755 "$staged_staging_dir/sing-box"
    write_kernel_meta "$staged_staging_dir" "$ver" "$sha" "$tags_space" 1 "$seed_installed"

    # Register uncommitted transaction state BEFORE mutating $slot_dir or $kernel_current.
    staged_slot_active=1
    staged_slot_committed=0
    staged_slot_dir=$slot_dir
    staged_slot_backup=''
    staged_prev_target=$prev_target
    staged_prev_ver=$prev_ver
    if [[ -d $slot_dir ]]; then
        staged_slot_was_new=0
        staged_slot_backup=$(mktemp -d "$kernel_dir/.rollback-v${ver}.XXXXXXXX")
        if ! mv -T "$slot_dir" "$staged_slot_backup/slot"; then
            fail "Failed to back up existing kernel slot v$ver before activation"
        fi
    else
        staged_slot_was_new=1
    fi

    if ! mv -T "$staged_staging_dir" "$slot_dir"; then
        fail "Failed to move staged kernel slot v$ver into place"
    fi
    staged_staging_dir=''

    switch_kernel_current "$slot_dir"
}

commit_staged_kernel_slot() {
    staged_slot_committed=1
    staged_slot_active=0
    kernel_tx_needs_restart=0
    if [[ -n $staged_staging_dir ]]; then
        rm -rf -- "$staged_staging_dir"
        staged_staging_dir=''
    fi
    if [[ -n $staged_slot_backup ]]; then
        rm -rf -- "$staged_slot_backup"
        staged_slot_backup=''
    fi
    staged_slot_dir=''
    staged_slot_was_new=0
    staged_prev_target=''
    staged_prev_ver=''
}

rollback_staged_kernel_slot() {
    local prev_target=${1:-$staged_prev_target}
    local target=$staged_slot_dir
    local backup=$staged_slot_backup
    local was_new=$staged_slot_was_new
    staged_slot_active=0
    staged_slot_dir=''
    staged_slot_was_new=0

    if [[ -n $staged_staging_dir ]]; then
        rm -rf -- "$staged_staging_dir" 2>/dev/null || :
        staged_staging_dir=''
    fi

    # Pure current-symlink transaction (e.g., kernel-rollback) without staged slot directory.
    if [[ -z $target ]]; then
        if [[ -n $prev_target && -d $prev_target ]]; then
            if ! switch_kernel_current "$prev_target"; then
                echo "Kernel rollback incomplete; failed to restore current symlink to $prev_target" >&2
                return 1
            fi
        fi
        return 0
    fi

    local real_target real_prev=""
    real_target=$(readlink -f "$target" 2>/dev/null || echo "$target")
    if [[ -n $prev_target ]]; then
        real_prev=$(readlink -f "$prev_target" 2>/dev/null || echo "$prev_target")
    fi

    local rc=0
    if [[ -n $prev_target && $real_prev != "$real_target" && -d $prev_target ]]; then
        if ! switch_kernel_current "$prev_target"; then
            rc=1
        fi
    fi

    if [[ $was_new == 0 ]]; then
        if [[ -n $backup && -d $backup/slot ]]; then
            local failed_dir="$backup/failed"
            if [[ -e $target || -L $target ]]; then
                if ! mv -T "$target" "$failed_dir" 2>/dev/null; then
                    rc=1
                fi
            fi
            if [[ $rc == 0 ]]; then
                if ! mv -T "$backup/slot" "$target"; then
                    rc=1
                fi
            fi
            if [[ $rc == 0 && -n $prev_target && $real_prev == "$real_target" ]]; then
                if ! switch_kernel_current "$target"; then
                    rc=1
                fi
            fi
            if [[ $rc != 0 ]]; then
                echo "Kernel rollback incomplete; backup preserved at $backup" >&2
                return 1
            fi
            rm -rf -- "$backup"
            staged_slot_backup=''
            return 0
        fi
        # Existing slot was never moved out of $target; only remove empty backup dir if created.
        if [[ -n $backup && ! -e $backup/slot ]]; then
            rm -rf -- "$backup"
            staged_slot_backup=''
        fi
        if [[ $rc != 0 ]]; then
            echo "Kernel rollback incomplete; failed to restore current symlink" >&2
            return 1
        fi
        return 0
    fi

    # Newly created slot ($was_new == 1): remove unverified slot and restore symlink state.
    if [[ -z $prev_target ]]; then
        rm -f -- "$kernel_current" || rc=1
    fi
    if [[ -e $target || -L $target ]]; then
        rm -rf -- "$target" || rc=1
    fi
    if [[ -n $backup ]]; then
        if [[ -d $backup/slot ]]; then
            echo "Kernel rollback incomplete; backup preserved at $backup" >&2
            return 1
        fi
        rm -rf -- "$backup"
        staged_slot_backup=''
    fi
    if [[ $rc != 0 ]]; then
        echo "Kernel rollback incomplete; failed to clean staged slot $target" >&2
        return 1
    fi
    return 0
}

migrate_legacy_kernel_if_needed() {
    local live_real
    live_real=$(readlink -f "$live" 2>/dev/null || echo "$live")
    if [[ ! -L $kernel_current || ! -x $kernel_current/sing-box ]]; then
        if [[ ! -f $live/bin/sing-box || -L $live/bin/sing-box ]] || is_singbox_wrapper "$live/bin/sing-box"; then
            return 0
        fi
        local ver_out got_ver tags_line sha
        if command -v timeout >/dev/null 2>&1; then
            ver_out=$(timeout 5 "$live/bin/sing-box" version 2>&1 || true)
        else
            ver_out=$("$live/bin/sing-box" version 2>&1 || true)
        fi
        got_ver=$(awk 'tolower($1)=="sing-box" && tolower($2)=="version" {print $3; exit}' <<< "$ver_out")
        got_ver=${got_ver#v}
        [[ $got_ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || got_ver="0.0.0-legacy"
        tags_line=$(awk 'tolower($0) ~ /^tags:/ {sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' <<< "$ver_out")
        tags_line=$(tr ',' ' ' <<< "$tags_line" | xargs || true)
        sha=$(sha256sum "$live/bin/sing-box" | awk '{print tolower($1)}')
        install_kernel_slot "$live/bin/sing-box" "$got_ver" "$sha" "$tags_line"
        switch_kernel_current "$kernel_dir/v$got_ver"
        echo "Migrated legacy sing-box v$got_ver to $kernel_dir/v$got_ver"
    fi
    if [[ -L $kernel_current && -x $kernel_current/sing-box && -f $live_real/bin/sing-box && ! -L $live_real/bin/sing-box ]] && ! is_singbox_wrapper "$live_real/bin/sing-box"; then
        local wrap_tmp="$live_real/bin/.sing-box.wrapper.$$"
        write_singbox_wrapper "$wrap_tmp"
        mv -f "$wrap_tmp" "$live_real/bin/sing-box"
    fi
}

prune_kernel_slots() {
    [[ -d $kernel_dir && ! -L $kernel_dir ]] || return 0
    local active_dir=""
    if [[ -L $kernel_current ]]; then
        active_dir=$(readlink -f "$kernel_current" 2>/dev/null || readlink "$kernel_current" 2>/dev/null || true)
    fi

    local d name lu ts records=()
    for d in "$kernel_dir"/v*; do
        [[ -d $d && ! -L $d ]] || continue
        name=$(basename "$d")
        [[ $name =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || continue
        lu=$(read_meta_field "$d/meta.json" "last_used_at")
        if [[ -z $lu ]]; then
            ts=$(stat -c %Y "$d" 2>/dev/null || echo 0)
            lu=$(date -u -d "@$ts" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "1970-01-01T00:00:00Z")
        fi
        records+=("$lu|$d")
    done
    (( ${#records[@]} > kernel_max_versions )) || return 0

    local sorted=()
    mapfile -t sorted < <(printf '%s\n' "${records[@]}" | LC_ALL=C sort -r)

    local keep=() entry slot real_slot
    if [[ -n $active_dir ]]; then
        keep+=("$active_dir")
    fi
    for entry in "${sorted[@]}"; do
        slot=${entry#*|}
        real_slot=$(readlink -f "$slot" 2>/dev/null || echo "$slot")
        if [[ -n $active_dir && $real_slot == "$active_dir" ]]; then
            continue
        fi
        if (( ${#keep[@]} < kernel_max_versions )); then
            keep+=("$real_slot")
        else
            rm -rf -- "$slot"
        fi
    done
}

check_kernel_binding_compat() {
    local sb_cfg=${SINGBOX_BIN:-}
    if [[ -z $sb_cfg || $sb_cfg == "$kernel_current/sing-box" ]]; then
        return 0
    fi
    if [[ $sb_cfg == "$live/bin/sing-box" ]] && is_singbox_wrapper "$live/bin/sing-box"; then
        return 0
    fi
    fail "SINGBOX_BIN ($sb_cfg) does not point to decoupled kernel path $kernel_current/sing-box. Run policygate-manage upgrade --full first"
}

check_credentials() {
    local file role=${1-all}
    if [[ $mode == gateway && $# == 0 ]]; then role=gateway; fi
    local files=("$token" "$envfile")
    case $role in
        gateway) ;;
        all|panel|aio) files+=("$etc/panel.env") ;;
        *) fail "Use check-credentials [all|gateway|panel|aio]" ;;
    esac
    for file in "${files[@]}"; do
        [[ -s $file && ! -L $file && $(stat -c %u:%a "$file") == 0:600 ]] ||
            fail "Restore a nonempty root-owned $file with chmod 600"
    done
    [[ -d $data/secrets && ! -L $data/secrets && $(stat -c %u:%a "$data/secrets") == 0:700 ]] ||
        fail "Restore root ownership and chmod 700 $data/secrets"
    if [[ ! $(stat -c %s "$token") =~ ^6[45]$ ]] || ! LC_ALL=C grep -aExq '[[:xdigit:]]{64}' < <(head -n 1 "$token"); then
        fail "Restore $token or regenerate with openssl rand -hex 32 and restart both roles"
    fi
    [[ $(value "$envfile" GATEWAY_CTL_TOKEN_FILE) == "$token" && $(value "$envfile" SECRETS_DIR) == "$data/secrets" ]] ||
        fail "Restore the managed credential paths in $envfile"
    if [[ $role != gateway ]]; then
        [[ $(value "$etc/panel.env" ADMIN_TOKEN) =~ [^[:space:]] ]] || fail "Restore ADMIN_TOKEN in $etc/panel.env"
    fi
}

services() {
    if [[ $mode == stack ]]; then
        units=(policygate-gateway.service policygate-panel.service)
    elif [[ $mode == gateway ]]; then
        units=(policygate-gateway.service)
    else
        units=(policygate-aio.service)
    fi
}

installed() {
    [[ -f $etc/mode && ! -L $etc/mode && ! -L $etc && ! -L $app && ! -L $data && ! -L $state ]] || fail "No managed installation. Run install first"
    mode=$(<"$etc/mode")
    [[ $mode == stack || $mode == aio || $mode == gateway ]] || fail "Restore $etc/mode (stack, aio or gateway)"
    services
    [[ -L $live && $(readlink "$live") =~ ^${app}/release\.[a-zA-Z0-9]+$ ]] ||
        fail "Missing managed release link $live. Check $backups before reinstalling"
}

listeners() { ss -Hlntup "sport = :$1"; }
preflight() {
    local tool busy module route
    [[ $(uname -s) == Linux ]] || fail "Use Linux with systemd (Debian/Ubuntu)"
    case $(uname -m) in
        x86_64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail "No release for $(uname -m). Use amd64 or arm64" ;;
    esac
    echo "$(grep '^PRETTY_NAME=' /etc/os-release || uname -s) linux/$arch $(uname -r)"
    for tool in systemctl curl tar gzip nft ip ss sysctl sha256sum readelf; do
        command -v "$tool" >/dev/null ||
            fail "Missing $tool. Run apt-get install systemd curl ca-certificates tar gzip nftables iproute2 procps coreutils binutils"
    done
    [[ -d /run/systemd/system ]] || fail "Boot with systemd as PID 1. Check systemctl status"
    systemctl show --property=Version || fail "Boot with systemd as PID 1. Check systemctl status"
    if [[ $scope == panel ]]; then return 0; fi
    for module in nf_tables nft_tproxy nf_tproxy_ipv4 nf_conntrack; do
        [[ -d /sys/module/$module ]] || echo "$module not listed (may be built in). If needed run modprobe $module on the host"
    done
    ip -4 rule show >/dev/null || fail "Check ip -4 rule show and LXC network permissions"
    nft list tables >/dev/null || fail "Check nft list tables. Grant CAP_NET_ADMIN in the guest or use a VM"
    if [[ $network != none && ${GATEWAY_PROXY_ENGINE:-tproxy} == tproxy ]]; then
        printf 'table inet pg_check {\nchain test {\n type filter hook prerouting priority mangle;\n meta l4proto tcp tproxy to :7895\n}\n}\n' |
            nft --check -f - || fail "Check host modprobe nft_tproxy or start with --gateway-network-mode none"
    fi
    if [[ $network == pbr_return ]]; then
        [[ -n $peer ]] || fail "Supply --pbr-gw IPv4 or use --gateway-network-mode none"
        route=$(ip -4 route get "$peer") || fail "Check ip -4 route get $peer or use --gateway-network-mode none"
        [[ $route != *" via "* && $route != *" dev lo "* ]] ||
            fail "$route. Supply an on-link --pbr-gw IPv4 or use --gateway-network-mode none"
    fi
    if [[ $action == upgrade ]]; then return 0; fi
    if [[ -L $live ]]; then
        echo "Installed port and service checks:"
        status
        return
    fi
    busy=$(listeners 53) || fail "Check ss -Hlntup 'sport = :53' with root permissions"
    if [[ -n $busy ]]; then
        echo "TCP/UDP :53 in use: $busy" >&2
        if [[ $dns == 1 ]]; then
            echo "Check systemctl status systemd-resolved or move the listed listener" >&2
            if [[ -f $etc/mode ]]; then
                fail "Set GATEWAY_BUILTIN_DNS_ENABLED=0 in the retained $envfile and retry"
            elif [[ $action == install && -t 0 && $yes == 0 ]]; then
                read -rp "Keep this listener and install without built-in DNS? [y/N] " answer
                [[ $answer == [yY] ]] || fail "Retry with --disable-dns to keep the listener"
                dns=0
            else
                fail "Retry with --disable-dns to keep the listener"
            fi
        fi
    fi
    if [[ $mode == gateway ]]; then
        busy=$(listeners 9096)
        [[ -z $busy ]] || fail "Gateway control port 9096 in use"
    else
        busy=$(listeners "$port")
        [[ -z $busy ]] || fail "Panel port in use: $busy. Choose --panel-port PORT or edit PANEL_LISTEN in the retained $envfile"
    fi
    echo "Preflight OK (network=$network, built-in DNS=$dns)"
}

fetch() {
    curl -q -fsSL --proto '=https' --retry 3 "$1" -o "$2" ||
        fail "Download failed for $1. Retry or use --package FILE with SHA256SUMS"
}

unpack() {
    local base name sums expected info
    sums=$tmp/SHA256SUMS
    if [[ -n $package ]]; then
        name=$(basename "$package")
        cp -- "$(dirname "$package")/SHA256SUMS" "$sums" || fail "Place the official SHA256SUMS next to $package"
        cp -- "$package" "$tmp/release.tar.gz"
    else
        base=$repo/download/$version
        [[ $version != latest ]] || base=$repo/latest/download
        fetch "$base/SHA256SUMS" "$sums"
        name=$(awk -v suffix="-linux-$arch.tar.gz" 'index($2,suffix) {print $2}' "$sums")
        [[ $name =~ ^policygate-v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?-linux-$arch\.tar\.gz$ ]] ||
            fail "Cannot identify linux/$arch archive. Try --version vX.Y.Z or --package FILE"
        fetch "$base/$name" "$tmp/release.tar.gz"
    fi
    expected=$(awk -v name="$name" '$2==name {print $1}' "$sums")
    [[ $expected =~ ^[[:xdigit:]]{64}$ ]] || fail "Check $name against the original SHA256SUMS"
    printf '%s  %s\n' "$expected" "$tmp/release.tar.gz" | sha256sum -c - ||
        fail "SHA256 mismatch or missing digest for $name. Download the archive and SHA256SUMS again"
    mkdir "$tmp/pkg"
    tar -tvzf "$tmp/release.tar.gz" | awk '!/^[-d]/ {bad=1} END{exit bad}' ||
        fail "Invalid archive or unexpected links. Download the official package again"
    tar --no-same-owner -xzf "$tmp/release.tar.gz" -C "$tmp/pkg"
    local file
    for file in bin/policygate frontend/dist/index.html libexec/{policygate-dataplane,fetch-singbox,fetch-nexttrace}.sh \
        checksums/{versions,singbox-checksums.txt,nexttrace-checksums.txt} etc/{bootstrap-config.json,policygate.env.example} \
        systemd/policygate-{panel,gateway,aio}.service scripts/policygate-systemd.sh; do
        [[ -s $tmp/pkg/$file ]] || fail "Missing $file. Download a complete release"
    done
    info=$("$tmp/pkg/bin/policygate" --version) || fail "Cannot run linux/$arch binary. Check architecture and mount permissions"
    echo "$info"
    [[ $info == "policygate "*" (linux/$arch) "* && ( $version == latest || $info == "policygate ${version#v} "* ) ]] ||
        fail "Expected $version linux/$arch. Check --version and --package"
}

dependencies() {
    local pins=$stage/checksums
    staged_kernel_bin=''
    if [[ $action == upgrade && -z $kernel$archive ]]; then
        if [[ -L $kernel_current && -x $kernel_current/sing-box ]]; then
            write_singbox_wrapper "$stage/bin/sing-box"
        else
            mkdir -p "$tmp/kernel-stage"
            cp -p "$live/bin/sing-box" "$tmp/kernel-stage/sing-box"
            chmod 755 "$tmp/kernel-stage/sing-box"
            staged_kernel_bin="$tmp/kernel-stage/sing-box"
            write_singbox_wrapper "$stage/bin/sing-box"
        fi
    else
        kernel=${kernel:-$(value "$pins/versions" SINGBOX_VERSION)}
        [[ $kernel =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Choose a pinned --singbox-version X.Y.Z"
        mkdir -p "$tmp/kernel-stage"
        TARGETARCH=$arch SINGBOX_VERSION=$kernel SINGBOX_SHA256='' CHECKSUM_DIR=$pins \
            SINGBOX_ARCHIVE=$archive SINGBOX_OUTPUT=$tmp/kernel-stage/sing-box "$stage/libexec/fetch-singbox.sh" ||
            fail "Use a version listed in singbox-checksums.txt and its official --singbox-archive"
        chmod 755 "$tmp/kernel-stage/sing-box"
        staged_kernel_bin="$tmp/kernel-stage/sing-box"
        write_singbox_wrapper "$stage/bin/sing-box"
    fi
    if [[ $skip_trace == 1 ]]; then return; fi
    if [[ $action == upgrade && -z $trace ]]; then
        if [[ -x $live/bin/nexttrace ]]; then
            cp -p "$live/bin/nexttrace" "$stage/bin/"
            cp -a "$live/share" "$stage/"
        fi
    else
        TARGETARCH=$arch INCLUDE_NEXTTRACE=1 NEXTTRACE_VERSION=$(value "$pins/versions" NEXTTRACE_VERSION) \
            CHECKSUM_DIR=$pins NEXTTRACE_SOURCE=$trace NEXTTRACE_OUTPUT=$stage "$stage/libexec/fetch-nexttrace.sh" ||
            fail "Supply a pinned --nexttrace-bin or use --skip-nexttrace"
    fi
}

prepare() {
    tmp=$(mktemp -d /opt/.policygate.XXXXXXXX)
    unpack
    stage=$tmp/pkg
    if [[ $scope == panel ]]; then
        # Keep every gateway path and unit at its previous version, even after reboot.
        mkdir "$tmp/mixed"
        cp -al "$live/." "$tmp/mixed/"
        rm -rf "$tmp/mixed/frontend" "$tmp/mixed/bin/policygate-panel"
        mv "$stage/frontend" "$tmp/mixed/"
        mv "$stage/bin/policygate" "$tmp/mixed/bin/policygate-panel"
        stage=$tmp/mixed
    else
        dependencies
        ln "$stage/bin/policygate" "$stage/bin/policygate-panel"
    fi
}

settings() {
    # Parse only single-line values, never source an EnvironmentFile as root.
    local key val
    while IFS='=' read -r key val || [[ -n $key ]]; do
        case $key in
            GATEWAY_*|TPROXY_*|PBR_*|TUN_*|PANEL_LISTEN|SINGBOX_BIN|SYSUPDATE_KERNEL_ENABLED)
                [[ $key =~ ^[A-Z_0-9]+$ ]] || fail "Use KEY=value in $envfile"
                export "$key=$val" ;;
        esac
    done < "$envfile"
    network=${GATEWAY_NETWORK_MODE:-none}
    dns=${GATEWAY_BUILTIN_DNS_ENABLED:-1}
    PANEL_LISTEN=${PANEL_LISTEN:-127.0.0.1:8080}
    port=${PANEL_LISTEN##*:}
    peer=${GATEWAY_PBR_GW:-}
}

check_units() {
    local unit
    for unit in "${units[@]}"; do
        cmp -s "$live/systemd/$unit" "$unitdir/$unit" ||
            fail "Local change to $unitdir/$unit. Move overrides to systemctl edit $unit and restore the original from $live/systemd"
    done
    [[ $mode != gateway ]] || return 0
    for unit in policygate-updater.service policygate-updater.path; do
        if [[ -f $unitdir/$unit ]]; then
            if [[ ! -f $live/systemd/$unit ]] || ! cmp -s "$live/systemd/$unit" "$unitdir/$unit"; then
                fail "Local change to $unitdir/$unit. Move overrides to systemctl edit $unit and restore the original from $live/systemd"
            fi
        fi
    done
}

validate_stage() {
    local config=${GATEWAY_CONFIG_PATH:-$state/config.json}
    local sb_bin=$stage/bin/sing-box
    if [[ -n $staged_kernel_bin ]]; then
        sb_bin=$staged_kernel_bin
    elif [[ -L $kernel_current && -x $kernel_current/sing-box ]]; then
        sb_bin=$kernel_current/sing-box
    fi
    bash -n "$stage/scripts/policygate-systemd.sh"
    if [[ -f $stage/scripts/policygate-updater.sh ]]; then
        bash -n "$stage/scripts/policygate-updater.sh"
    fi
    sh -n "$stage/libexec/policygate-dataplane.sh"
    [[ $mode == gateway ]] || "$stage/bin/policygate-panel" --version --role panel
    [[ $scope != panel ]] || return 0
    "$stage/bin/policygate" --version --role gateway
    "$sb_bin" check -c "$stage/etc/bootstrap-config.json" ||
        fail "Bootstrap validation failed. Choose a compatible release or --singbox-version"
    if [[ -f $config ]]; then
        "$sb_bin" check -c "$config" ||
            fail "Fix $config with the current sing-box check -c $config before retrying. Services unchanged"
    fi
}

sysctl_config() {
    printf '%s\n' '# Created by policygate-manage' net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 \
        net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0
}

configure() {
    local path key val
    for path in "$app" "$etc" "$data" "$state" "$data/data" "$data/secrets" "$backups"; do
        [[ ! -L $path && ( ! -e $path || $(stat -c %u "$path") == 0 ) ]] ||
            fail "Refusing symlink or foreign owner at $path. Restore the root-owned directory"
    done
    if [[ ! -f $etc/mode ]]; then
        for path in "$etc" "$data" "$state"; do
            if exists "$path"; then fail "Existing $path. Back it up and move it aside before installing"; fi
        done
    fi
    for path in "$app" "$link" "$unitdir"/policygate-{gateway,panel,aio}.service; do
        if exists "$path"; then fail "Existing $path. Use upgrade or move the conflicting file aside"; fi
    done
    if [[ $skip_sysctl == 0 ]]; then
        if exists "$sysfile"; then
            fail "Keeping existing $sysfile. Configure forwarding yourself and retry --skip-sysctl"
        fi
        while IFS='=' read -r key val; do
            [[ $key != \#* ]] || continue
            if [[ $(sysctl -n "$key") != "$val" ]]; then
                if ! sysctl -w "$key=$val" || [[ $(sysctl -n "$key") != "$val" ]]; then
                    fail "Apply sysctl -w $key=$val on the host (LXC), then retry or --skip-sysctl"
                fi
            fi
        done < <(sysctl_config)
        sysctl_config > "$sysfile"
    fi
    install -d -m 750 "$etc" "$data" "$state" "$app"
    install -d -m 700 "$data/secrets" "$data/data" "$backups"
    if [[ $skip_sysctl == 0 ]]; then cp "$sysfile" "$app/sysctl.conf"; fi
    if [[ ! -f $etc/mode ]]; then
        sed -e "s/^PANEL_LISTEN=.*/PANEL_LISTEN=127.0.0.1:$port/" \
            -e "s/^GATEWAY_BUILTIN_DNS_ENABLED=.*/GATEWAY_BUILTIN_DNS_ENABLED=$dns/" \
            -e "s/^GATEWAY_NETWORK_MODE=.*/GATEWAY_NETWORK_MODE=$network/" \
            -e "s/^GATEWAY_PBR_GW=.*/GATEWAY_PBR_GW=$peer/" \
            "$stage/etc/policygate.env.example" > "$envfile"
        random_token > "$token"
        if [[ $mode == gateway ]]; then
            echo 'GATEWAY_CTL_LISTEN=0.0.0.0:9096' >> "$envfile"
        else
            { printf 'ADMIN_TOKEN='; random_token; } > "$etc/panel.env"
        fi
        echo "$mode" > "$etc/mode"
    fi
    check_credentials
}

probe() {
    if [[ $1 == policygate-panel.service || $1 == policygate-aio.service ]]; then
        "$live/bin/policygate-panel" healthcheck --role panel || return 1
        [[ $1 != policygate-panel.service ]] || return 0
    fi
    "$live/bin/policygate" healthcheck --role gateway || return 1
    printf 'Authorization: Bearer %s\n' "$(<"$token")" |
        curl -q --noproxy '*' --max-time 4 -fsS -H @- --unix-socket "$GATEWAY_CTL_SOCKET" http://localhost/v1/info -o /dev/null
}

status() {
    local unit active health rc=0 status_port=$port
    if [[ $mode == gateway ]]; then status_port=9096; fi
    check_credentials
    echo "Mode: $mode ($network)"
    if [[ $mode == gateway ]]; then
        "$live/bin/policygate" --version --role gateway
    elif [[ $mode == stack ]]; then
        "$live/bin/policygate-panel" --version --role panel
        "$live/bin/policygate" --version --role gateway
    else
        "$live/bin/policygate" --version --role aio
    fi
    if [[ -L $kernel_current && -x $kernel_current/sing-box ]]; then
        "$kernel_current/sing-box" version | sed -n '1p'
    else
        "$live/bin/sing-box" version | sed -n '1p'
    fi
    if [[ -x $live/bin/nexttrace ]]; then
        "$live/bin/nexttrace" -C --version 2>&1 | sed -n '1p'
    else
        echo "nexttrace disabled"
    fi
    for unit in "${units[@]}"; do
        active=$(systemctl is-active "$unit" || :)
        health=unhealthy
        if [[ $active == active ]] && probe "$unit"; then health=healthy; else rc=1; fi
        echo "$unit $active $health"
    done
    if [[ -S $GATEWAY_CTL_SOCKET ]]; then echo "UDS $GATEWAY_CTL_SOCKET"; else echo "UDS missing"; fi
    ss -Hlntup "sport = :$status_port or sport = :53 or sport = :1053 or sport = :7895"
    return "$rc"
}

wait_ready() {
    local unit deadline=$((SECONDS+45))
    for unit in "${units[@]}"; do
        until systemctl is-active --quiet "$unit" && probe "$unit"; do
            if (( SECONDS >= deadline )) || systemctl is-failed --quiet "$unit"; then
                journalctl -u "$unit" -n 12 --no-pager >&2 || :
                fail "$unit failed readiness. Check journalctl -eu $unit and $envfile"
            fi
            sleep 1
        done
        echo "$unit healthy"
    done
}

save_snapshot() {
    local dir
    dir=$(mktemp -d "$backups/.pending.XXXXXXXX")
    cp -a "$live/." "$dir/"
    echo "$mode" > "$dir/mode"
    "$live/bin/policygate" --version > "$dir/version"
    "$live/bin/policygate-panel" --version --role panel >> "$dir/version"
    (cd "$dir" && find . -type f -print0 | xargs -0 sha256sum) > "$tmp/digests"
    mv "$tmp/digests" "$dir/manifest.sha256"
    snapshot=$backups/$(date -u +%Y%m%dT%H%M%S%NZ)
    mv "$dir" "$snapshot"
    echo "Snapshot: $snapshot"
}

restore_stage() {
    local choices backup
    if [[ -z $to ]]; then
        choices=("$backups"/[0-9]*)
        to=$(basename "${choices[-1]}")
    fi
    backup=$backups/$to
    [[ $to =~ ^[0-9]{8}T[0-9]{15}Z$ && -d $backup && ! -L $backup && $(<"$backup/mode") == "$mode" ]] ||
        fail "Select a $mode backup with rollback --to NAME from ls $backups"
    (cd "$backup" && sha256sum --quiet -c manifest.sha256) || fail "Snapshot damaged. Select another --to NAME"
    tmp=$(mktemp -d /opt/.policygate.XXXXXXXX)
    stage=$tmp/pkg
    cp -a "$backup" "$stage"
    rm "$stage"/{version,mode,manifest.sha256}
    if [[ -L $kernel_current && -x $kernel_current/sing-box ]]; then
        # Preserve the decoupled sing-box kernel across PolicyGate main-app rollbacks.
        write_singbox_wrapper "$stage/bin/sing-box"
    fi
    cat "$backup/version"
}

activate() {
    local target=$1 unit
    ln -sfnT "$target" "$tmp/next"
    mv -Tf "$tmp/next" "$live"
    if [[ $scope == panel ]]; then
        systemctl reset-failed policygate-panel.service || :
        systemctl restart policygate-panel.service
    else
        for unit in "${units[@]}"; do
            install -m 644 "$live/systemd/$unit" "$unitdir/$unit"
        done
        if [[ $mode == gateway ]]; then
            : # Standbys have no panel updater.
        elif [[ -f $live/systemd/policygate-updater.service && -f $live/systemd/policygate-updater.path && -x $live/scripts/policygate-updater.sh ]]; then
            install -m 644 "$live/systemd/policygate-updater.service" "$unitdir/policygate-updater.service"
            install -m 644 "$live/systemd/policygate-updater.path" "$unitdir/policygate-updater.path"
        else
            systemctl disable --now policygate-updater.path 2>/dev/null || :
            rm -f "$unitdir/policygate-updater.path" "$unitdir/policygate-updater.service"
        fi
        systemctl daemon-reload
        if [[ $mode != gateway && -f $unitdir/policygate-updater.path ]]; then
            systemctl enable --now policygate-updater.path
        fi
        if [[ $action == install ]]; then
            systemctl enable --now "${units[@]}"
        else
            systemctl reset-failed "${units[@]}" || :
            systemctl restart "${units[@]}"
        fi
    fi
    wait_ready
}

finish() {
    local result=$?
    trap - EXIT
    trap '' INT TERM
    set +e
    if [[ -n $staged_staging_dir ]]; then
        rm -rf -- "$staged_staging_dir" 2>/dev/null || :
        staged_staging_dir=''
    fi
    if [[ $result != 0 && -n $previous ]]; then
        echo "Activation failed. Automatically rolling back to $snapshot" >&2
        if [[ $staged_slot_active == 1 && $staged_slot_committed == 0 ]]; then
            rollback_staged_kernel_slot "${staged_prev_target:-$previous_kernel}" || :
        elif [[ -n $previous_kernel && -d $previous_kernel ]]; then
            switch_kernel_current "$previous_kernel" || :
        fi
        (set -e; activate "$previous")
        local recovery=$?
        if [[ $recovery == 0 ]]; then
            echo "Rollback healthy. Correct the error and retry upgrade" >&2
            rm -rf "$stage"
        else
            echo "Recovery failed. Check journalctl -eu 'policygate-*', then policygate-manage rollback --to ${snapshot##*/}" >&2
        fi
    elif [[ $result != 0 && $action == install && -n $stage && -L $live && -z $staged_prev_target ]]; then
        staged_slot_active=0
        echo "Inspect systemctl status 'policygate-*'. Keeping verified sing-box kernel at $kernel_current; after correction run systemctl restart ${units[*]} or policygate-manage uninstall --keep-data" >&2
    elif [[ $result != 0 && $staged_slot_active == 1 && $staged_slot_committed == 0 ]]; then
        local rb_prev=$staged_prev_target
        local rb_ver=$staged_prev_ver
        local rb_needs_restart=$kernel_tx_needs_restart
        if rollback_staged_kernel_slot "$rb_prev"; then
            if [[ $rb_needs_restart == 1 && -n $rb_prev && -d $rb_prev && -x $rb_prev/sing-box ]]; then
                echo "Automatically rolling back sing-box kernel to $rb_prev" >&2
                if [[ $action == kernel-install ]]; then
                    local psha ptags
                    psha=$(read_meta_field "$rb_prev/meta.json" "sha256")
                    ptags=$(awk 'tolower($0) ~ /^tags:/ {sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' <<< "$("$rb_prev/sing-box" version 2>&1 || true)" | tr ',' ' ' | xargs || true)
                    write_kernel_meta "$rb_prev" "$rb_ver" "${psha:-$(sha256sum "$rb_prev/sing-box" | awk '{print tolower($1)}')}" "$ptags" 1 || :
                fi
                if restart_kernel_unit && wait_kernel_ready "$rb_ver"; then
                    if [[ $action == kernel-rollback ]]; then
                        echo "Kernel rollback healthy (restored v$rb_ver)" >&2
                    else
                        echo "Kernel rollback healthy (v$rb_ver)" >&2
                    fi
                else
                    echo "Kernel rollback recovery failed. Check journalctl -eu policygate-gateway" >&2
                fi
            fi
        fi
    elif [[ $result != 0 && $action == install && -n $stage && -L $live ]]; then
        echo "Inspect systemctl status 'policygate-*'. After correction run systemctl restart ${units[*]} or policygate-manage uninstall --keep-data" >&2
    fi
    # Never delete uncommitted backup directories on error; only prune after commit.
    if [[ $staged_slot_committed == 1 && -n $staged_slot_backup ]]; then
        rm -rf -- "$staged_slot_backup"
        staged_slot_backup=''
    fi
    if [[ -n $tmp ]]; then rm -rf "$tmp"; fi
    exit "$result"
}

deploy() {
    local target
    if [[ $action == rollback ]]; then restore_stage; else prepare; fi
    validate_stage

    local staged_k_ver="" staged_k_tags="" staged_k_sha=""
    if [[ -n $staged_kernel_bin ]]; then
        # Preflight disk space and sing-box binary BEFORE creating any persistent host files/directories.
        check_kernel_disk_space
        if [[ -n $kernel$archive || $action == install ]]; then
            verify_singbox_binary "$staged_kernel_bin" "${kernel:-}" ""
            staged_k_ver=$probed_singbox_version
            staged_k_tags=$probed_singbox_tags
            staged_k_sha=$probed_singbox_sha256
        else
            # Legacy one-time migration on upgrade without explicit --singbox-version
            local ver_out
            if command -v timeout >/dev/null 2>&1; then
                ver_out=$(timeout 5 "$staged_kernel_bin" version 2>&1 || true)
            else
                ver_out=$("$staged_kernel_bin" version 2>&1 || true)
            fi
            staged_k_ver=$(awk 'tolower($1)=="sing-box" && tolower($2)=="version" {print $3; exit}' <<< "$ver_out")
            staged_k_ver=${staged_k_ver#v}
            [[ $staged_k_ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || staged_k_ver="0.0.0-legacy"
            staged_k_tags=$(awk 'tolower($0) ~ /^tags:/ {sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' <<< "$ver_out")
            staged_k_tags=$(tr ',' ' ' <<< "$staged_k_tags" | xargs || true)
            staged_k_sha=$(sha256sum "$staged_kernel_bin" | awk '{print tolower($1)}')
        fi
    fi

    if [[ $action == install ]]; then
        configure
        settings
        mkdir -p "$(dirname "$link")"
        ln -s "$live/scripts/policygate-systemd.sh" "$link"
    else
        save_snapshot
    fi
    if [[ -n $staged_kernel_bin ]]; then
        local prev_k=""
        if [[ -L $kernel_current ]]; then
            prev_k=$(readlink -f "$kernel_current" 2>/dev/null || readlink "$kernel_current" 2>/dev/null || true)
        fi
        if [[ -n $prev_k ]]; then
            previous_kernel=$prev_k
        fi
        kernel_tx_needs_restart=0
        stage_and_activate_kernel_slot "$staged_kernel_bin" "$staged_k_ver" "$staged_k_sha" "$staged_k_tags" "$previous_kernel" ""
    fi
    target=$(mktemp -d "$app/release.XXXXXXXX")
    mv -T "$stage" "$target"
    stage=$target
    if [[ $action != install ]]; then previous=$(readlink "$live"); fi
    activate "$stage"
    commit_staged_kernel_slot
    if [[ -n $previous_kernel ]]; then
        previous_kernel=''
        prune_kernel_slots
    fi
    if [[ -n $previous ]]; then
        local old=$previous
        previous=
        rm -rf "$old"
    fi
    if [[ $mode == gateway ]]; then
        echo "Gateway ready. Restrict TCP 9096 to the panel host. Join with GATEWAY_CTL_TOKEN_FILE=$token $live/bin/policygate gateway join --panel URL --token-stdin"
    else
        echo "Ready at $PANEL_LISTEN. Admin credential: $etc/panel.env"
    fi
}

probe_kernel_unit() {
    local unit=$1 expected_ver=$2
    if [[ $unit == policygate-aio.service ]]; then
        "$live/bin/policygate-panel" healthcheck --role panel || return 1
    fi
    "$live/bin/policygate" healthcheck --role gateway || return 1
    local sock=${GATEWAY_CTL_SOCKET:-/run/policygate/gateway-ctl.sock}
    local readyz info
    readyz=$(printf 'Authorization: Bearer %s\n' "$(<"$token")" |
        curl -q --noproxy '*' --max-time 4 -fsS -H @- --unix-socket "$sock" http://localhost/v1/readyz) || return 1
    grep -Eq '"status"[[:space:]]*:[[:space:]]*"ready"' <<< "$readyz" || return 1
    grep -Eq '"clash_api_ready"[[:space:]]*:[[:space:]]*true' <<< "$readyz" || return 1
    info=$(printf 'Authorization: Bearer %s\n' "$(<"$token")" |
        curl -q --noproxy '*' --max-time 4 -fsS -H @- --unix-socket "$sock" http://localhost/v1/info) || return 1
    if [[ -n $expected_ver ]]; then
        grep -Eq "\"singbox\"[[:space:]]*:[[:space:]]*\\{[^}]*\"version\"[[:space:]]*:[[:space:]]*\"v?${expected_ver//./\\.}\"" <<< "$info" || return 1
    fi
}

wait_kernel_ready() {
    local expected_ver=$1 unit
    local k_units=(policygate-gateway.service)
    if [[ $mode == aio ]]; then
        k_units=(policygate-aio.service)
    fi
    local deadline=$((SECONDS+45))
    for unit in "${k_units[@]}"; do
        until systemctl is-active --quiet "$unit" && probe_kernel_unit "$unit" "$expected_ver"; do
            if (( SECONDS >= deadline )) || systemctl is-failed --quiet "$unit"; then
                journalctl -u "$unit" -n 12 --no-pager >&2 || :
                return 1
            fi
            sleep 1
        done
        echo "$unit healthy (sing-box v$expected_ver)"
    done
    return 0
}

restart_kernel_unit() {
    if [[ $mode != aio ]]; then
        systemctl reset-failed policygate-gateway.service || :
        systemctl restart policygate-gateway.service
    else
        systemctl reset-failed policygate-aio.service || :
        systemctl restart policygate-aio.service
    fi
}

validate_kernel_configs() {
    local bin=$1
    local config=${GATEWAY_CONFIG_PATH:-$state/config.json}
    local bootstrap=${GATEWAY_BOOTSTRAP_CONFIG:-$live/etc/bootstrap-config.json}
    local err_out
    if [[ -f $bootstrap ]]; then
        if ! err_out=$("$bin" check -c "$bootstrap" 2>&1); then
            fail "sing-box bootstrap check failed: $err_out"
        fi
    fi
    if [[ -f $config ]]; then
        if ! err_out=$("$bin" check -c "$config" 2>&1); then
            fail "sing-box config check failed ($config): $err_out"
        fi
    fi
}

kernel_install() {
    [[ -n $kernel_file && -n $kernel_target_ver ]] || fail "Usage: policygate-manage kernel-install --file BINARY --version X.Y.Z [--sha256 HEX]"
    [[ $kernel_target_ver =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Invalid kernel version: $kernel_target_ver"
    [[ -z $kernel_sha256 || $kernel_sha256 =~ ^[[:xdigit:]]{64}$ ]] || fail "Invalid --sha256 digest"

    if [[ $mode != aio ]]; then
        check_credentials gateway
    else
        check_credentials all
    fi
    check_kernel_disk_space
    migrate_legacy_kernel_if_needed
    check_kernel_binding_compat

    verify_singbox_binary "$kernel_file" "$kernel_target_ver" "$kernel_sha256"
    validate_kernel_configs "$kernel_file"

    local prev_target="" prev_ver=""
    if [[ -L $kernel_current ]]; then
        prev_target=$(readlink -f "$kernel_current" 2>/dev/null || readlink "$kernel_current" 2>/dev/null || true)
        if [[ -n $prev_target && -f $prev_target/meta.json ]]; then
            prev_ver=$(read_meta_field "$prev_target/meta.json" "version")
        fi
        if [[ -z $prev_ver && -n $prev_target ]]; then
            prev_ver=$(basename "$prev_target")
            prev_ver=${prev_ver#v}
        fi
    fi

    kernel_tx_needs_restart=1
    echo "Kernel activation started: v$probed_singbox_version" >&2
    stage_and_activate_kernel_slot "$kernel_file" "$probed_singbox_version" "$probed_singbox_sha256" "$probed_singbox_tags" "$prev_target" "$prev_ver"

    if ! restart_kernel_unit || ! wait_kernel_ready "$probed_singbox_version"; then
        echo "Kernel activation failed for v$probed_singbox_version" >&2
        fail "Kernel v$probed_singbox_version failed readiness"
    fi

    commit_staged_kernel_slot
    prune_kernel_slots
    echo "Kernel ready: v$probed_singbox_version"
}

kernel_rollback() {
    [[ -n $kernel_target_ver ]] || fail "Usage: policygate-manage kernel-rollback --version X.Y.Z"
    [[ $kernel_target_ver =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "Invalid kernel version: $kernel_target_ver"

    if [[ $mode != aio ]]; then
        check_credentials gateway
    else
        check_credentials all
    fi
    check_kernel_binding_compat

    local slot_dir="$kernel_dir/v$kernel_target_ver"
    [[ -d $slot_dir && ! -L $slot_dir && $(stat -c %u "$slot_dir") == 0 ]] || fail "Target kernel slot not found: v$kernel_target_ver"
    [[ -f $slot_dir/sing-box && ! -L $slot_dir/sing-box && -x $slot_dir/sing-box && $(stat -c %u "$slot_dir/sing-box") == 0 ]] || fail "Target kernel binary missing or unsafe owner in v$kernel_target_ver"
    [[ -f $slot_dir/meta.json && ! -L $slot_dir/meta.json && $(stat -c %u "$slot_dir/meta.json") == 0 ]] || fail "Target kernel metadata missing or unsafe owner in v$kernel_target_ver"

    local expected_sha
    expected_sha=$(read_meta_field "$slot_dir/meta.json" "sha256")
    [[ $expected_sha =~ ^[[:xdigit:]]{64}$ ]] || fail "Target kernel slot v$kernel_target_ver meta.json missing valid sha256"

    local prev_target="" prev_ver="" real_target=""
    real_target=$(readlink -f "$slot_dir" 2>/dev/null || echo "$slot_dir")
    if [[ -L $kernel_current ]]; then
        prev_target=$(readlink -f "$kernel_current" 2>/dev/null || readlink "$kernel_current" 2>/dev/null || true)
        if [[ -n $prev_target && $prev_target == "$real_target" ]]; then
            fail "Kernel v$kernel_target_ver is already active"
        fi
        if [[ -n $prev_target && -f $prev_target/meta.json ]]; then
            prev_ver=$(read_meta_field "$prev_target/meta.json" "version")
        fi
        if [[ -z $prev_ver && -n $prev_target ]]; then
            prev_ver=$(basename "$prev_target")
            prev_ver=${prev_ver#v}
        fi
    fi

    verify_singbox_binary "$slot_dir/sing-box" "$kernel_target_ver" "$expected_sha"
    validate_kernel_configs "$slot_dir/sing-box"

    staged_slot_active=1
    staged_slot_committed=0
    staged_slot_dir=''
    staged_slot_backup=''
    staged_slot_was_new=0
    staged_prev_target=$prev_target
    staged_prev_ver=$prev_ver
    kernel_tx_needs_restart=1
    echo "Kernel activation started: v$probed_singbox_version" >&2
    switch_kernel_current "$slot_dir"

    if ! restart_kernel_unit || ! wait_kernel_ready "$probed_singbox_version"; then
        echo "Kernel rollback activation failed for v$probed_singbox_version" >&2
        fail "Kernel rollback to v$probed_singbox_version failed readiness"
    fi
    commit_staged_kernel_slot
    # The verified slot is already healthy. Retention metadata is best effort.
    if ! write_kernel_meta "$slot_dir" "$probed_singbox_version" "$probed_singbox_sha256" "$probed_singbox_tags" 1; then
        echo "Warning: unable to refresh last_used_at for kernel v$probed_singbox_version" >&2
    fi
    echo "Kernel rollback complete: v$probed_singbox_version"
}

kernel_list() {
    local active_dir=""
    if [[ -L $kernel_current ]]; then
        active_dir=$(readlink -f "$kernel_current" 2>/dev/null || readlink "$kernel_current" 2>/dev/null || true)
    fi
    if [[ ! -d $kernel_dir ]]; then
        echo "No decoupled kernel slots under $kernel_dir"
        return 0
    fi
    local d real_d mark ver lu sha
    for d in "$kernel_dir"/v*; do
        [[ -d $d && ! -L $d ]] || continue
        real_d=$(readlink -f "$d" 2>/dev/null || echo "$d")
        mark=" "
        [[ -n $active_dir && $real_d == "$active_dir" ]] && mark="*"
        ver=$(read_meta_field "$d/meta.json" "version")
        [[ -n $ver ]] || ver=${d##*/v}
        lu=$(read_meta_field "$d/meta.json" "last_used_at")
        sha=$(read_meta_field "$d/meta.json" "sha256")
        printf '%s v%s  last_used=%s  sha256=%s\n' "$mark" "$ver" "${lu:-unknown}" "${sha:0:12}"
    done
}

cleanup_network() {
    local script=$live/libexec/policygate-dataplane.sh tables
    "$script" clear || fail "Restore network permissions and retry uninstall. Check $script status with $envfile"
    "$script" ra-acl-clear || fail "Check nft list tables and retry uninstall with CAP_NET_ADMIN"
    tables=$(nft list tables)
    if grep -Eq '^table inet policygate_(tproxy|tun|pbr|ra_acl)$' <<< "$tables"; then
        fail "Residual PolicyGate rules. Restore the original network settings in $envfile and retry uninstall. Inspect nft list tables and ip rule"
    fi
}

uninstall() {
    local unit
    if [[ $purge == 1 ]]; then
        if [[ -t 0 ]]; then
            read -rp "Delete $data, $state and $etc permanently? Type PURGE: " answer
            [[ $answer == PURGE ]] || fail "Purge cancelled"
        elif [[ $yes == 0 ]]; then
            fail "For unattended deletion use uninstall --purge --yes. Default uninstall keeps all data"
        fi
    fi
    check_units
    systemctl disable --now "${units[@]}"
    if [[ $mode != gateway ]]; then
        systemctl disable --now policygate-updater.path 2>/dev/null || :
        systemctl stop policygate-updater.service 2>/dev/null || :
    fi
    cleanup_network
    for unit in "${units[@]}"; do rm "$unitdir/$unit"; done
    [[ $mode == gateway ]] || rm -f "$unitdir/policygate-updater.path" "$unitdir/policygate-updater.service"
    systemctl daemon-reload
    if [[ ! -L $sysfile ]] && cmp -s "$sysfile" "$app/sysctl.conf"; then rm "$sysfile"; fi
    if [[ $(readlink "$link") == "$live/scripts/policygate-systemd.sh" ]]; then rm "$link"; fi
    rm -rf "$app"
    if [[ $purge == 1 ]]; then
        rm -rf "$data" "$state" "$etc"
        echo "Removed program and data"
    else
        echo "Kept $data, $state and $etc. Reinstall to reuse settings"
    fi
    rm -f /run/policygate-manage.lock
}

menu() {
    local choice
    while true; do
        if [[ -L $live ]]; then bash "$0" status || :; else echo "PolicyGate not installed"; fi
        echo "1 Preflight   2 Install stack   3 Install AIO   4 Upgrade panel"
        echo "5 Upgrade all   6 Rollback   7 Uninstall (keep data)   8 Purge   0 Quit"
        read -rp "> " choice || return 0
        case $choice in
            1) bash "$0" preflight || : ;;
            2) bash "$0" install || : ;;
            3) bash "$0" install --mode aio || : ;;
            4) bash "$0" upgrade --panel-only || : ;;
            5) bash "$0" upgrade --full || : ;;
            6) bash "$0" rollback || : ;;
            7) bash "$0" uninstall || :; return ;;
            8) bash "$0" uninstall --purge || :; return ;;
            0) return ;;
        esac
    done
}

action=${1:-}
case $action in
    -h|--help|help) usage; exit ;;
    '') if [[ ! -t 0 ]]; then usage; exit 2; fi ;;
    preflight|install|upgrade|rollback|status|uninstall|check-credentials|kernel-install|kernel-rollback|kernel-list) ;;
    *) usage >&2; exit 2 ;;
esac
[[ $EUID == 0 ]] || fail "Run sudo $0 $*"
if [[ -z $action ]]; then menu; exit; fi
shift
if [[ $action == check-credentials ]]; then
    (( $# <= 1 )) || fail "Use check-credentials [all|gateway|panel|aio]"
    check_credentials "$@"
    exit
fi
while (($#)); do
    case $1 in
        --mode) mode=${2:?expected stack, aio or gateway}; shift ;;
        --gateway-network-mode) network=${2:?expected mode}; network=${network//-/_}; shift ;;
        --pbr-gw) peer=${2:?expected IPv4}; shift ;;
        --panel-port) port=${2:?expected port}; shift ;;
        --disable-dns) dns=0 ;;
        --skip-sysctl) skip_sysctl=1 ;;
        --version)
            if [[ $action == kernel-install || $action == kernel-rollback ]]; then
                kernel_target_ver=${2:?expected X.Y.Z}; kernel_target_ver=${kernel_target_ver#v}; shift
            else
                version=${2:?expected tag or latest}; shift
            fi ;;
        --file) kernel_file=${2:?expected binary file}; shift ;;
        --sha256) kernel_sha256=${2:?expected sha256 hex}; shift ;;
        --package) package=${2:?expected file}; shift ;;
        --singbox-version) kernel=${2:?expected version}; shift ;;
        --singbox-archive) archive=$(realpath -e -- "${2:?expected archive}"); shift ;;
        --nexttrace-bin) trace=$(realpath -e -- "${2:?expected file}"); shift ;;
        --skip-nexttrace) skip_trace=1 ;;
        --panel-only|--full)
            [[ $action == upgrade && -z $scope ]] || fail "Choose one upgrade scope: --panel-only or --full"
            scope=${1#--}
            scope=${scope%-only} ;;
        --to) to=${2:?expected backup name}; shift ;;
        --keep-data|--purge)
            [[ $action == uninstall && -z $purge ]] || fail "Choose one uninstall option: --keep-data or --purge"
            if [[ $1 == --purge ]]; then purge=1; else purge=0; fi ;;
        --yes) yes=1 ;;
        *) fail "Unknown option $1. See --help" ;;
    esac
    shift
done
scope=${scope:-full}
[[ $mode == stack || $mode == aio || $mode == gateway ]] || fail "Use --mode stack|aio|gateway"
[[ $network == none || $network == pbr_return || $network == side_router ]] || fail "Use --gateway-network-mode none|pbr-return|side-router"
[[ -z $peer || $peer =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Use --pbr-gw IPv4"
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -ge 1024 && $port -le 65535 ]] || fail "Use --panel-port 1024..65535 (panel has no low-port capability)"
[[ $version == latest || $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "Use --version latest or vX.Y.Z"
[[ $skip_trace == 0 || -z $trace ]] || fail "Choose --skip-nexttrace or --nexttrace-bin FILE"
[[ $scope != panel || ( $action == upgrade && -z $kernel$archive$trace && $skip_trace == 0 ) ]] ||
    fail "Use upgrade --panel-only without dependency options, or upgrade --full"
# Serialize only changes to the same release tree. Read-only commands and unit
# pre-start checks never take the lock.
case $action in
    install|upgrade|rollback|uninstall|kernel-install|kernel-rollback)
        command -v flock >/dev/null || fail "Install flock with apt-get install util-linux"
        exec 9>/run/policygate-manage.lock
        flock -n 9 || fail "Another deployment is in progress. Check lslocks and retry when it finishes" ;;
esac
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
case $action in
    preflight)
        if [[ -L $live ]]; then
            installed
            settings
        elif [[ -f $etc/mode ]]; then
            [[ ! -L $etc && ! -L $etc/mode ]] || fail "Restore $etc/mode as a regular file"
            mode=$(<"$etc/mode")
            [[ $mode == stack || $mode == aio || $mode == gateway ]] || fail "Restore $etc/mode (stack, aio or gateway)"
            check_credentials
            settings
        fi
        preflight ;;
    install)
        if [[ -f $etc/mode ]]; then
            [[ ! -L $etc && ! -L $etc/mode ]] || fail "Restore $etc/mode as a regular file"
            [[ ! -L $live ]] || fail "Already installed. Use policygate-manage upgrade"
            echo "Reusing existing mode, credentials and settings from $etc"
            mode=$(<"$etc/mode")
            [[ $mode == stack || $mode == aio || $mode == gateway ]] || fail "Restore $etc/mode (stack, aio or gateway)"
            check_credentials
            settings
        fi
        services
        preflight
        mkdir -p /opt
        deploy ;;
    *)
        installed
        settings
        case $action in
            status) status ;;
            uninstall) uninstall ;;
            kernel-install) kernel_install ;;
            kernel-rollback) kernel_rollback ;;
            kernel-list) kernel_list ;;
            upgrade|rollback)
                check_credentials
                [[ $scope == panel ]] || check_units
                if [[ $scope == panel && $mode != stack ]]; then fail "This mode requires upgrade --full"; fi
                if [[ $action == upgrade ]]; then preflight; fi
                deploy ;;
        esac ;;
esac
