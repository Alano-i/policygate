#!/usr/bin/env bash
# Native Linux deployment. Keep policy, credentials and gateway state outside releases.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
app=/opt/policygate
live=$app/current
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
tmp='' previous='' stage='' snapshot=''

usage() {
    cat <<'EOF'
policygate-manage                     interactive menu (TTY)
  status | preflight [--disable-dns] [--gateway-network-mode MODE]
  install [--mode stack|aio] [--panel-port PORT] [--disable-dns] [--skip-sysctl]
          [--gateway-network-mode none|pbr-return|side-router] [--pbr-gw IPv4]
  upgrade [--panel-only|--full]
  install / upgrade options:
          [--version vX.Y.Z|latest] [--package FILE (with adjacent SHA256SUMS)]
          [--singbox-version X.Y.Z] [--singbox-archive FILE]
          [--nexttrace-bin FILE|--skip-nexttrace] [--yes]
  rollback [--to BACKUP]
  uninstall [--keep-data|--purge] [--yes]
  check-credentials [all|gateway|panel|aio]
EOF
}

fail() { echo "PolicyGate: $*" >&2; exit 1; }
exists() { [[ -e $1 || -L $1 ]]; }
value() { awk -v key="$2" 'index($0,key"=")==1 {v=substr($0,length(key)+2)} END{print v}' "$1"; }
random_token() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; echo; }

check_credentials() {
    local file role=${1-all}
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
    if [[ ! $(stat -c %s "$token") =~ ^6[45]$ ]] || ! head -n 1 "$token" | LC_ALL=C grep -aExq '[[:xdigit:]]{64}'; then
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
    else
        units=(policygate-aio.service)
    fi
}

installed() {
    [[ -f $etc/mode && ! -L $etc/mode && ! -L $etc && ! -L $app && ! -L $data && ! -L $state ]] || fail "No managed installation. Run install first"
    mode=$(<"$etc/mode")
    [[ $mode == stack || $mode == aio ]] || fail "Restore $etc/mode (stack or aio)"
    services
    [[ -L $live && $(readlink "$live") =~ ^/opt/policygate/release\.[a-zA-Z0-9]+$ ]] ||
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
    busy=$(listeners "$port")
    [[ -z $busy ]] || fail "Panel port in use: $busy. Choose --panel-port PORT or edit PANEL_LISTEN in the retained $envfile"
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
    if [[ $action == upgrade && -z $kernel$archive ]]; then
        cp -p "$live/bin/sing-box" "$stage/bin/"
    else
        kernel=${kernel:-$(value "$pins/versions" SINGBOX_VERSION)}
        [[ $kernel =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Choose a pinned --singbox-version X.Y.Z"
        TARGETARCH=$arch SINGBOX_VERSION=$kernel SINGBOX_SHA256='' CHECKSUM_DIR=$pins \
            SINGBOX_ARCHIVE=$archive SINGBOX_OUTPUT=$stage/bin/sing-box "$stage/libexec/fetch-singbox.sh" ||
            fail "Use a version listed in singbox-checksums.txt and its official --singbox-archive"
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
            GATEWAY_*|TPROXY_*|PBR_*|TUN_*|PANEL_LISTEN)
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
    bash -n "$stage/scripts/policygate-systemd.sh"
    if [[ -f $stage/scripts/policygate-updater.sh ]]; then
        bash -n "$stage/scripts/policygate-updater.sh"
    fi
    sh -n "$stage/libexec/policygate-dataplane.sh"
    "$stage/bin/policygate-panel" --version --role panel
    [[ $scope != panel ]] || return 0
    "$stage/bin/policygate" --version --role gateway
    "$stage/bin/sing-box" check -c "$stage/etc/bootstrap-config.json" ||
        fail "Bootstrap validation failed. Choose a compatible release or --singbox-version"
    if [[ -f $config ]]; then
        "$stage/bin/sing-box" check -c "$config" ||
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
        { printf 'ADMIN_TOKEN='; random_token; } > "$etc/panel.env"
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
    local unit active health rc=0
    check_credentials
    echo "Mode: $mode ($network)"
    if [[ $mode == stack ]]; then
        "$live/bin/policygate-panel" --version --role panel
        "$live/bin/policygate" --version --role gateway
    else
        "$live/bin/policygate" --version --role aio
    fi
    "$live/bin/sing-box" version | sed -n '1p'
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
    ss -Hlntup "sport = :$port or sport = :53 or sport = :1053 or sport = :7895"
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
        if [[ -f $live/systemd/policygate-updater.service && -f $live/systemd/policygate-updater.path && -x $live/scripts/policygate-updater.sh ]]; then
            install -m 644 "$live/systemd/policygate-updater.service" "$unitdir/policygate-updater.service"
            install -m 644 "$live/systemd/policygate-updater.path" "$unitdir/policygate-updater.path"
        else
            systemctl disable --now policygate-updater.path 2>/dev/null || :
            rm -f "$unitdir/policygate-updater.path" "$unitdir/policygate-updater.service"
        fi
        systemctl daemon-reload
        if [[ -f $unitdir/policygate-updater.path ]]; then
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
    set +e
    if [[ $result != 0 && -n $previous ]]; then
        echo "Activation failed. Automatically rolling back to $snapshot" >&2
        (set -e; activate "$previous")
        local recovery=$?
        if [[ $recovery == 0 ]]; then
            echo "Rollback healthy. Correct the error and retry upgrade" >&2
            rm -rf "$stage"
        else
            echo "Recovery failed. Check journalctl -eu 'policygate-*', then policygate-manage rollback --to ${snapshot##*/}" >&2
        fi
    elif [[ $result != 0 && $action == install && -n $stage && -L $live ]]; then
        echo "Inspect systemctl status 'policygate-*'. After correction run systemctl restart ${units[*]} or policygate-manage uninstall --keep-data" >&2
    fi
    if [[ -n $tmp ]]; then rm -rf "$tmp"; fi
    exit "$result"
}

deploy() {
    local target
    if [[ $action == rollback ]]; then restore_stage; else prepare; fi
    validate_stage
    if [[ $action == install ]]; then
        configure
        settings
        mkdir -p /usr/local/bin
        ln -s "$live/scripts/policygate-systemd.sh" "$link"
    else
        save_snapshot
    fi
    target=$(mktemp -d "$app/release.XXXXXXXX")
    mv -T "$stage" "$target"
    stage=$target
    if [[ $action != install ]]; then previous=$(readlink "$live"); fi
    activate "$stage"
    if [[ -n $previous ]]; then
        local old=$previous
        previous=
        rm -rf "$old"
    fi
    echo "Ready at $PANEL_LISTEN. Admin credential: $etc/panel.env"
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
    systemctl disable --now policygate-updater.path 2>/dev/null || :
    systemctl stop policygate-updater.service 2>/dev/null || :
    cleanup_network
    for unit in "${units[@]}"; do rm "$unitdir/$unit"; done
    rm -f "$unitdir/policygate-updater.path" "$unitdir/policygate-updater.service"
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
    preflight|install|upgrade|rollback|status|uninstall|check-credentials) ;;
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
        --mode) mode=${2:?expected stack or aio}; shift ;;
        --gateway-network-mode) network=${2:?expected mode}; network=${network//-/_}; shift ;;
        --pbr-gw) peer=${2:?expected IPv4}; shift ;;
        --panel-port) port=${2:?expected port}; shift ;;
        --disable-dns) dns=0 ;;
        --skip-sysctl) skip_sysctl=1 ;;
        --version) version=${2:?expected tag or latest}; shift ;;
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
[[ $mode == stack || $mode == aio ]] || fail "Use --mode stack or --mode aio"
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
    install|upgrade|rollback|uninstall)
        command -v flock >/dev/null || fail "Install flock with apt-get install util-linux"
        exec 9>/run/policygate-manage.lock
        flock -n 9 || fail "Another deployment is in progress. Check lslocks and retry when it finishes" ;;
esac
trap finish EXIT
trap 'exit 130' INT TERM
case $action in
    preflight)
        if [[ -L $live ]]; then
            installed
            settings
        elif [[ -f $etc/mode ]]; then
            [[ ! -L $etc && ! -L $etc/mode ]] || fail "Restore $etc/mode as a regular file"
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
            [[ $mode == stack || $mode == aio ]] || fail "Restore $etc/mode (stack or aio)"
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
            upgrade|rollback)
                check_credentials
                [[ $scope == panel ]] || check_units
                if [[ $scope == panel && $mode != stack ]]; then fail "AIO requires upgrade --full"; fi
                if [[ $action == upgrade ]]; then preflight; fi
                deploy ;;
        esac ;;
esac
