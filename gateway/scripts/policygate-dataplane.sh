#!/bin/sh
# /usr/local/libexec/policygate-dataplane.sh
# Idempotent dual-mode transparent proxy dataplane setup & atomic cleanup
# for PolicyGate Native Gateway (TProxy + nftables primary engine, TUN side-router fallback).
#
# Subcommands: apply | reconcile | ra-acl-apply | ra-acl-clear | tun-route | clear | status
#
# Orthogonal fwmark & routing table allocation (zero bit overlap):
#   0x0001 / table 100 / pref 1000 : TProxy local delivery to sing-box
#   0x0002 / table 101 / pref 1100 : TUN fallback policy routing (side_router only)
#   0x0200 (dec 512)               : sing-box outbound anti-loop mark (route.default_mark)
#   0x1000 / table 90  / pref 2000 : PBR symmetric return routing (pbr_return only)
#   0x4200 (0x4000 | 0x0200)       : Managed Remote Access LAN-only direct outbound (`ra-lan`)
#   0x8200 (0x8000 | 0x0200)       : Managed Remote Access direct public exit (`ra-exit`)
set -eu
export LC_ALL=C

MODE="${GATEWAY_NETWORK_MODE:-pbr_return}"         # pbr_return | side_router | none
ENGINE="${GATEWAY_PROXY_ENGINE:-tproxy}"           # tproxy | tun
LAN_IFACE="${GATEWAY_LAN_IFACE:-}"
TRANSIT_IFACE="${GATEWAY_TRANSIT_IFACE:-}"
PBR_GW="$(printf '%s' "${GATEWAY_PBR_GW:-}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
# The transit gateway normally sends the probes. An explicit empty peer opts out.
PBR_PEER_IP="${PBR_PEER_IP-$PBR_GW}"
LAN_SUBNET="${GATEWAY_LAN_SUBNET:-192.168.1.0/24}"
LAN_IP="${GATEWAY_LAN_IP:-}"
DNS_PORT="${GATEWAY_DNS_PORT:-1053}"
DNS_PROTO=udp
case "$(printf '%s' "${GATEWAY_BUILTIN_DNS_ENABLED:-0}" | tr '[:upper:]' '[:lower:]')" in
  1|true)
    if [ -z "${GATEWAY_DNS_PORT:-}" ] || [ "$DNS_PORT" = 53 ]; then
      dns_listen="${GATEWAY_BUILTIN_DNS_LISTEN:-:53}"
      DNS_PORT="${dns_listen##*:}"
      case "$DNS_PORT" in
        ''|*[!0-9]*) echo "Invalid built-in DNS port" >&2; exit 1 ;;
      esac
      DNS_PROTO="{ udp, tcp }"
    fi
    ;;
esac
TPROXY_PORT="${GATEWAY_TPROXY_PORT:-7895}"
DNS_BYPASS_IPS="${GATEWAY_DNS_BYPASS_IPS:-}"
INTERCEPT_EXT_DNS="${GATEWAY_INTERCEPT_EXT_DNS:-1}"
BYPASS_CIDRS="${GATEWAY_BYPASS_CIDRS:-127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,224.0.0.0/4,255.255.255.255}"
TUN_IFACE="${GATEWAY_TUN_IFACE:-tun0}"
ENABLE_IPV6="${GATEWAY_ENABLE_IPV6:-0}"

TPROXY_TABLE="${TPROXY_TABLE:-100}"
TPROXY_MARK="0x0001"
TPROXY_PREF="${TPROXY_PREF:-1000}"

TUN_TABLE="${TUN_TABLE:-101}"
TUN_MARK="0x0002"
TUN_PREF="${TUN_PREF:-1100}"

BYPASS_MARK="0x0200"

PBR_TABLE="${PBR_RETURN_TABLE:-${PBR_TABLE:-90}}"
PBR_MARK="0x1000"
PBR_PREF="${PBR_PREF:-2000}"
IFACE_STATE_DIR="${GATEWAY_DATAPLANE_STATE_DIR:-/run/policygate}"
IFACE_STATE="$IFACE_STATE_DIR/dataplane-ifaces.state"

PBR_READY_RETRIES="${GATEWAY_PBR_READY_RETRIES:-8}"
case "$PBR_READY_RETRIES" in
  ''|*[!0-9]*) PBR_READY_RETRIES=8 ;;
esac
PBR_READY_INTERVAL="${GATEWAY_PBR_READY_INTERVAL:-1}"
case "$PBR_READY_INTERVAL" in
  ''|0|*[!0-9]*) PBR_READY_INTERVAL=1 ;;
esac
PBR_RETRY_ENABLED=0
pbr_retries_left="$PBR_READY_RETRIES"

# Optional Managed Remote Access per-packet secondary ACL (disabled by default; zero impact when off)
RA_ACL_ENABLED="${GATEWAY_RA_ACL_ENABLED:-0}"
RA_LAN_MARK="0x4200"
RA_EXIT_MARK="0x8200"
RA_MARK_MASK="0xc000"
RA_LAN_CIDRS_V4="${GATEWAY_RA_LAN_CIDRS_V4:-}"
RA_LAN_CIDRS_V6="${GATEWAY_RA_LAN_CIDRS_V6:-}"
RA_LAN_PORTS="${GATEWAY_RA_LAN_PORTS:-}"
RA_LAN_OIFACE="${GATEWAY_RA_LAN_OIFACE:-}"
RA_EXIT_ENABLED="${GATEWAY_RA_EXIT_ENABLED:-0}"
RA_EXIT_CIDRS_V4="${GATEWAY_RA_EXIT_CIDRS_V4:-}"
RA_WAN_OIFACE="${GATEWAY_RA_WAN_OIFACE:-}"
RA_PROTECTED_V4="${GATEWAY_RA_PROTECTED_V4:-0.0.0.0/8,127.0.0.0/8,169.254.0.0/16,169.254.169.254/32,198.18.0.0/15,224.0.0.0/4,240.0.0.0/4,255.255.255.255/32}"
RA_PROTECTED_V6="${GATEWAY_RA_PROTECTED_V6:-::/128,::1/128,::ffff:0:0/96,64:ff9b::/96,fe80::/10,ff00::/8,fd00:ec2::254/128}"
RA_GATEWAY_MGMT_PORTS="${GATEWAY_RA_GATEWAY_MGMT_PORTS:-}"
RA_GATEWAY_HOSTS_V4="${GATEWAY_RA_GATEWAY_HOSTS_V4:-}"
RA_GATEWAY_HOSTS_V6="${GATEWAY_RA_GATEWAY_HOSTS_V6:-}"

is_truthy() {
  case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|on) return 0 ;;
    *) return 1 ;;
  esac
}

log_info() {
  printf '[policygate-dataplane] %s\n' "$*"
}

log_err() {
  printf '[policygate-dataplane] ERROR: %s\n' "$*" >&2
}

# Write sysctl via /proc/sys directly (works in minimal debian:bookworm-slim without procps
# and handles VLAN interface names containing dots cleanly).
set_proc_sysctl() {
  proc_path="$1"
  val="$2"
  [ -e "$proc_path" ] || return 0
  cur="$(cat "$proc_path" 2>/dev/null || true)"
  if [ "$cur" = "$val" ]; then
    return 0
  fi
  if ! (printf '%s\n' "$val" > "$proc_path") 2>/dev/null; then
    log_info "WARN: unable to write ${proc_path}=${val} (current=${cur}; /proc/sys may be read-only in unprivileged container — set on host or via container --sysctl)"
  fi
}

apply_sysctls() {
  set_proc_sysctl /proc/sys/net/ipv4/ip_forward 1
  set_proc_sysctl /proc/sys/net/ipv4/conf/all/rp_filter 0
  set_proc_sysctl /proc/sys/net/ipv4/conf/default/rp_filter 0
  set_proc_sysctl /proc/sys/net/ipv4/conf/all/send_redirects 0
  set_proc_sysctl /proc/sys/net/ipv4/conf/default/send_redirects 0

  if [ -n "$LAN_IFACE" ]; then
    set_proc_sysctl "/proc/sys/net/ipv4/conf/${LAN_IFACE}/rp_filter" 0
    set_proc_sysctl "/proc/sys/net/ipv4/conf/${LAN_IFACE}/send_redirects" 0
  fi
  if [ -n "$TRANSIT_IFACE" ]; then
    set_proc_sysctl "/proc/sys/net/ipv4/conf/${TRANSIT_IFACE}/rp_filter" 0
    set_proc_sysctl "/proc/sys/net/ipv4/conf/${TRANSIT_IFACE}/send_redirects" 0
  fi
  if is_truthy "$ENABLE_IPV6"; then
    set_proc_sysctl /proc/sys/net/ipv6/conf/all/forwarding 1
  fi
}

infer_default_iface() {
  ip -4 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "dev" && i < NF) { print $(i+1); exit }}'
}

resolve_transit_iface_once() {
  [ "$MODE" = pbr_return ] && [ "$TRANSIT_IFACE" = auto ] || return 0
  # A default route via another router does not identify an on-link transit peer.
  if ! route="$(ip -4 route get "$PBR_GW" 2>&1)"; then
    TRANSIT_RESOLVE_ERR="$route"
    return 1
  fi
  resolved="$(printf '%s\n' "$route" | awk '
    NR == 1 {
      for (i=1; i<=NF; i++) {
        if ($i == "via") exit
        if ($i == "dev") dev=$(i+1)
      }
      if (dev != "lo") print dev
    }')"
  if [ -z "$resolved" ]; then
    TRANSIT_RESOLVE_ERR="no on-link transit interface for $PBR_GW"
    return 1
  fi
  TRANSIT_IFACE="$resolved"
  TRANSIT_RESOLVE_ERR=""
}

resolve_transit_iface() {
  [ "$MODE" = pbr_return ] && [ "$TRANSIT_IFACE" = auto ] || return 0
  TRANSIT_RESOLVE_ERR=""
  while :; do
    if resolve_transit_iface_once; then
      return 0
    fi
    if [ "$PBR_RETRY_ENABLED" -eq 1 ] && [ "$pbr_retries_left" -gt 0 ]; then
      pbr_retries_left=$((pbr_retries_left - 1))
      sleep "$PBR_READY_INTERVAL"
      continue
    fi
    if [ -n "$TRANSIT_RESOLVE_ERR" ]; then
      log_err "$TRANSIT_RESOLVE_ERR"
    fi
    return 1
  done
}

resolve_lan_iface_once() {
  [ "$LAN_IFACE" = auto ] || return 0
  resolved="$(ip -4 -o addr show | awk -v transit="$TRANSIT_IFACE" -v lan="$LAN_IP" '
    $3 == "inet" {
      sub(/@.*/, "", $2)
      split($4, addr, "/")
      if ($2 != "lo" && $2 != transit && (!lan || addr[1] == lan)) { print $2; exit }
    }')"
  [ -n "$resolved" ] || return 1
  LAN_IFACE="$resolved"
}

resolve_lan_iface() {
  [ "$LAN_IFACE" = auto ] || return 0
  while :; do
    if resolve_lan_iface_once; then
      return 0
    fi
    if [ "$PBR_RETRY_ENABLED" -eq 1 ] && [ "$pbr_retries_left" -gt 0 ]; then
      pbr_retries_left=$((pbr_retries_left - 1))
      sleep "$PBR_READY_INTERVAL"
      continue
    fi
    log_err "no matching IPv4 LAN interface"
    return 1
  done
}

format_bypass_cidrs() {
  raw="$1"
  out=""
  old_ifs="$IFS"
  IFS=", "
  for cidr in $raw; do
    [ -n "$cidr" ] || continue
    if [ -z "$out" ]; then
      out="$cidr"
    else
      out="${out}, ${cidr}"
    fi
  done
  IFS="$old_ifs"
  printf '%s' "$out"
}

build_dns_bypass_rules() {
  iface="$1"
  if [ -z "$DNS_BYPASS_IPS" ]; then
    return 0
  fi
  old_ifs="$IFS"
  IFS=", "
  for ip_addr in $DNS_BYPASS_IPS; do
    [ -n "$ip_addr" ] || continue
    if [ -n "$iface" ]; then
      printf '        iifname "%s" ip saddr %s meta l4proto { udp, tcp } th dport 53 return\n' "$iface" "$ip_addr"
    else
      printf '        ip saddr %s meta l4proto { udp, tcp } th dport 53 return\n' "$ip_addr"
    fi
  done
  IFS="$old_ifs"
}

build_pbr_peer_dns_rule() {
  case "$PBR_PEER_IP" in ''|*[!0-9.]*) return 0 ;; esac
  addrs="$(ip -4 -o addr show dev "$TRANSIT_IFACE" primary 2>/dev/null)" || return 0
  PBR_LOCAL_IP="$(printf '%s\n' "$addrs" | awk -v peer="$PBR_PEER_IP" '
    function unicast(ip, octet, i) {
      if (split(ip, octet, /[.]/) != 4) return 0
      for (i = 1; i <= 4; i++)
        if (octet[i] !~ /^[0-9]+$/ || octet[i] ~ /^0./ || octet[i] > 255) return 0
      return octet[1] > 0 && octet[1] != 127 && octet[1] < 224
    }
    BEGIN { if (!unicast(peer)) exit }
    $3 == "inet" {
      split($4, addr, "/")
      if (!unicast(addr[1])) next
      if (!first) first = addr[1]
      if (addr[2] == 32) next
      # NetworkManager also marks ordinary host addresses noprefixroute.
      if (!subnet) subnet = addr[1]
      if (!/ noprefixroute( |$)/) { preferred = addr[1]; exit }
    }
    END {
      if (preferred) print preferred
      else if (subnet) print subnet
      else if (first) print first
    }')"
  [ -n "$PBR_LOCAL_IP" ] && [ "$PBR_LOCAL_IP" != "$PBR_PEER_IP" ] || return 0
  # Match the reply source of a wildcard DNS listener so conntrack can reverse the DNAT.
  printf '        iifname "%s" ip saddr %s meta l4proto { tcp, udp } th dport 53 counter dnat ip to %s:%s\n' \
    "$TRANSIT_IFACE" "$PBR_PEER_IP" "$PBR_LOCAL_IP" "$DNS_PORT"
}

replace_ip_rule() {
  family="$1"
  pref="$2"
  mark="$3"
  table="$4"
  while ip "$family" rule del pref "$pref" fwmark "${mark}/${mark}" table "$table" 2>/dev/null; do
    :
  done
  ip "$family" rule add pref "$pref" fwmark "${mark}/${mark}" lookup "$table"
}

# Missing rules and routes are expected on repeated cleanup, especially
# after a nonpersistent TUN disappears. Report other failures after trying
# all scoped deletions.
cleanup_failed=0
cleanup_error() {
  case "$1" in
    *"No such file or directory"*|*"No such process"*|*"Cannot find device"*|*"can't find device"*|*"FIB table does not exist"*) return 0 ;;
  esac
  log_err "cleanup failed: $1"
  cleanup_failed=1
}

delete_optional() {
  if ! detail="$("$@" 2>&1)"; then
    cleanup_error "$detail"
  fi
}

clear_ip_rule() {
  family="$1"
  pref="$2"
  mark="$3"
  table="$4"
  while detail="$(ip "$family" rule del pref "$pref" fwmark "${mark}/${mark}" table "$table" 2>&1)"; do
    :
  done
  cleanup_error "$detail"
}

# Accept canonical decimal IDs only, including for clear (no octal aliases).
validate_tables() {
  for id in "$TPROXY_TABLE" "$TUN_TABLE" "$PBR_TABLE"; do
    case "$id" in
      ""|0*|*[!0-9]*|253|254|255) log_err "invalid or reserved routing table: $id"; exit 1 ;;
    esac
    [ "$id" -le 4294967295 ] || { log_err "routing table out of range"; exit 1; }
  done
  if [ "$TPROXY_TABLE" = "$TUN_TABLE" ] || [ "$PBR_TABLE" = "$TPROXY_TABLE" ] || [ "$PBR_TABLE" = "$TUN_TABLE" ]; then
    log_err "routing table IDs must be distinct"
    exit 1
  fi
}

clear_ra_acl() {
  delete_optional nft delete table inet policygate_ra_acl
}

# Replace only our tagged rules, in one transaction per existing Docker chain.
# Always clean both families, even after IPv6 has been disabled.
sync_docker_user_rules() {
  for docker_family in ip ip6; do
    if ! listing="$(nft -a list chain "$docker_family" filter DOCKER-USER 2>/dev/null)"; then
      continue
    fi
    chain="$docker_family filter DOCKER-USER"
    deletes="$(printf '%s\n' "$listing" | awk -v chain="$chain" '
      /[[:space:]]comment "policygate_fwd"[[:space:]]+# handle [0-9]+$/ {
        print "delete rule", chain, "handle", $NF
      }')"
    inserts=""
    if [ "$1" = apply ] && { [ "$docker_family" = ip ] || is_truthy "$ENABLE_IPV6"; }; then
      if [ "$MODE" = pbr_return ]; then
        inserts="$(cat <<EOF
insert rule $chain iifname "$TRANSIT_IFACE" oifname "$LAN_IFACE" counter accept comment "policygate_fwd"
insert rule $chain iifname "$LAN_IFACE" oifname "$TRANSIT_IFACE" ct state established,related counter accept comment "policygate_fwd"
EOF
)"
      else
        # A blanket LAN hairpin accept would bypass unrelated host rules.
        proto=icmp
        [ "$docker_family" = ip ] || proto=icmpv6
        inserts="$(cat <<EOF
insert rule $chain iifname "$LAN_IFACE" oifname "$LAN_IFACE" $proto type echo-request counter accept comment "policygate_fwd"
insert rule $chain iifname "$LAN_IFACE" oifname "$LAN_IFACE" $proto type echo-reply ct state established counter accept comment "policygate_fwd"
EOF
)"
      fi
    fi
    [ -n "$deletes$inserts" ] || continue
    if ! nft -f - <<EOF
$deletes
$inserts
EOF
    then
      cleanup_error "could not update $chain"
    fi
  done
}

# Record only interfaces used by a successful full PBR apply. A missing
# runtime file (e.g. a read-only /run) must not disable route-only repair.
record_pbr_ifaces() {
  [ "$MODE" = pbr_return ] || return 0
  iface_tmp=''
  if mkdir -p "$IFACE_STATE_DIR" &&
     iface_tmp="$(mktemp "$IFACE_STATE.XXXXXX")" &&
     printf '%s %s\n' "$TRANSIT_IFACE" "$LAN_IFACE" > "$iface_tmp" &&
     mv -f "$iface_tmp" "$IFACE_STATE"; then
    return 0
  fi
  [ -z "$iface_tmp" ] || rm -f "$iface_tmp" || true
  log_info "WARN: unable to record PBR interfaces in $IFACE_STATE"
}

pbr_ifaces_unchanged() {
  [ -r "$IFACE_STATE" ] || return 0
  read -r old_transit old_lan < "$IFACE_STATE" || return 0
  [ "$old_transit" = "$TRANSIT_IFACE" ] && [ "$old_lan" = "$LAN_IFACE" ]
}

clear_rules() {
  rm -f "$IFACE_STATE" || log_info "WARN: unable to clear $IFACE_STATE"
  if is_truthy "$RA_ACL_ENABLED"; then
    clear_ra_acl
  fi
  case "$MODE:$ENGINE" in
    none:*) return 0 ;;
    side_router:tun)
      delete_optional nft delete table inet policygate_tun
      clear_ip_rule -4 "$TUN_PREF" "$TUN_MARK" "$TUN_TABLE"
      delete_optional ip -4 route del default dev "$TUN_IFACE" table "$TUN_TABLE"
      return 0 ;;
    side_router:tproxy|pbr_return:tproxy) ;;
    *) log_err "invalid network mode or engine"; exit 1 ;;
  esac
  sync_docker_user_rules clear
  delete_optional nft delete table inet policygate_tproxy
  clear_ip_rule -4 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE"
  delete_optional ip -4 route del local default dev lo table "$TPROXY_TABLE"
  if is_truthy "$ENABLE_IPV6"; then
    clear_ip_rule -6 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE"
    delete_optional ip -6 route del local default dev lo table "$TPROXY_TABLE"
  fi
  if [ "$MODE" = "pbr_return" ]; then
    delete_optional nft delete table inet policygate_pbr
    clear_ip_rule -4 "$PBR_PREF" "$PBR_MARK" "$PBR_TABLE"
    if resolve_transit_iface 2>/dev/null && [ -n "$PBR_GW" ] && [ -n "$TRANSIT_IFACE" ]; then
      delete_optional ip -4 route del default via "$PBR_GW" dev "$TRANSIT_IFACE" table "$PBR_TABLE"
    fi
    if [ -n "$PBR_GW" ]; then
      delete_optional ip -4 route del default via "$PBR_GW" table "$PBR_TABLE"
    fi
    delete_optional ip -4 route flush table "$PBR_TABLE"
  fi
}

validate_inputs() {
  case "$MODE" in
    pbr_return|side_router|none) ;;
    *)
      log_err "unsupported GATEWAY_NETWORK_MODE='${MODE}' (expected pbr_return | side_router | none)"
      exit 1
      ;;
  esac

  case "$ENGINE" in
    tproxy|tun) ;;
    *)
      log_err "unsupported GATEWAY_PROXY_ENGINE='${ENGINE}' (expected tproxy | tun)"
      exit 1
      ;;
  esac

  if [ "$MODE" = "none" ]; then
    return 0
  fi

  # Fail-Closed: TUN fallback is only permitted in side_router mode to avoid
  # symmetric PBR return conntrack mismatch on multi-NIC transit topologies.
  if [ "$ENGINE" = "tun" ] && [ "$MODE" = "pbr_return" ]; then
    log_err "GATEWAY_PROXY_ENGINE=tun is not supported with GATEWAY_NETWORK_MODE=pbr_return; use tproxy for pbr_return or switch to side_router"
    exit 1
  fi

  if [ "$ENGINE" = "tproxy" ]; then
    case "$TPROXY_PORT" in
      ""|0*|*[!0-9]*|??????*)
        log_err "invalid GATEWAY_TPROXY_PORT='${TPROXY_PORT}'"
        exit 1
        ;;
    esac
    if [ "$TPROXY_PORT" -lt 1 ] || [ "$TPROXY_PORT" -gt 65535 ]; then
      log_err "GATEWAY_TPROXY_PORT out of range: ${TPROXY_PORT}"
      exit 1
    fi
  fi

  if [ "$MODE" = "pbr_return" ]; then
    if [ -z "$TRANSIT_IFACE" ]; then
      log_err "GATEWAY_TRANSIT_IFACE is required in pbr_return mode"
      exit 1
    fi
    if [ -z "$PBR_GW" ]; then
      log_err "GATEWAY_PBR_GW is required in pbr_return mode"
      exit 1
    fi
    resolve_transit_iface
    resolve_lan_iface
    if [ -z "$LAN_IFACE" ] || [ "$LAN_IFACE" = "$TRANSIT_IFACE" ]; then
      log_err "pbr_return requires a LAN interface distinct from transit"
      exit 1
    fi
    while ! ip link show "$TRANSIT_IFACE" >/dev/null 2>&1; do
      if [ "$PBR_RETRY_ENABLED" -eq 1 ] && [ "$pbr_retries_left" -gt 0 ]; then
        pbr_retries_left=$((pbr_retries_left - 1))
        sleep "$PBR_READY_INTERVAL"
        continue
      fi
      log_err "transit interface '${TRANSIT_IFACE}' not found"
      exit 1
    done
  else
    resolve_lan_iface
    if [ -z "$LAN_IFACE" ]; then
      LAN_IFACE="$(infer_default_iface)"
    fi
    if [ -z "$LAN_IFACE" ]; then
      log_err "GATEWAY_LAN_IFACE is required in side_router mode (and could not be inferred)"
      exit 1
    fi
    if ! ip link show "$LAN_IFACE" >/dev/null 2>&1; then
      log_err "LAN interface '${LAN_IFACE}' not found"
      exit 1
    fi
  fi
  validate_nft_iface GATEWAY_LAN_IFACE "$LAN_IFACE"
  validate_nft_iface GATEWAY_TRANSIT_IFACE "$TRANSIT_IFACE"
}

replace_pbr_return_route() {
  while :; do
    if route_err="$(ip -4 route replace default via "$PBR_GW" dev "$TRANSIT_IFACE" table "$PBR_TABLE" 2>&1)"; then
      return 0
    fi
    if [ "$PBR_RETRY_ENABLED" -eq 1 ] && [ "$pbr_retries_left" -gt 0 ]; then
      pbr_retries_left=$((pbr_retries_left - 1))
      sleep "$PBR_READY_INTERVAL"
      continue
    fi
    if [ -n "$route_err" ]; then
      printf '%s\n' "$route_err" >&2
    fi
    log_err "failed to install PBR return route via ${PBR_GW} dev ${TRANSIT_IFACE} table ${PBR_TABLE}"
    return 1
  done
}

apply_pbr_return_table() {
  replace_pbr_return_route
  replace_ip_rule -4 "$PBR_PREF" "$PBR_MARK" "$PBR_TABLE"

  dns_bypass_rules="$(build_dns_bypass_rules "$TRANSIT_IFACE")"
  dstnat_block=""
  if is_truthy "$INTERCEPT_EXT_DNS" && [ -n "$LAN_IP" ]; then
    peer_dns_rule="$(build_pbr_peer_dns_rule)"
    dstnat_block="$(cat <<EOF
    chain dstnat {
        type nat hook prerouting priority dstnat; policy accept;
        meta mark & $BYPASS_MARK == $BYPASS_MARK return
${dns_bypass_rules}
        iifname "$TRANSIT_IFACE" fib daddr type { local, broadcast, anycast, multicast } return
${peer_dns_rule}
        iifname "$TRANSIT_IFACE" ip saddr $LAN_SUBNET meta l4proto $DNS_PROTO th dport 53 counter dnat ip to $LAN_IP:$DNS_PORT
    }
EOF
)"
  fi

  nft -f - <<EOF
table inet policygate_pbr
delete table inet policygate_pbr
table inet policygate_pbr {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "$TRANSIT_IFACE" ct direction original ct mark set ct mark | $PBR_MARK counter
        iifname != "$TRANSIT_IFACE" ct direction reply ct mark & $PBR_MARK == $PBR_MARK meta mark set meta mark | $PBR_MARK counter
    }
${dstnat_block}
    # TProxy terminates locally and proxy-originated connections lack the transit mark.
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "$LAN_IFACE" ct direction original ct mark & $PBR_MARK == $PBR_MARK counter masquerade
    }
    chain output {
        type route hook output priority mangle; policy accept;
        ct direction reply ct mark & $PBR_MARK == $PBR_MARK meta mark set meta mark | $PBR_MARK counter
    }
}
EOF
}

apply_tproxy() {
  if [ "$MODE" = "pbr_return" ]; then
    IN_IFACE="$TRANSIT_IFACE"
    apply_pbr_return_table
  else
    IN_IFACE="$LAN_IFACE"
  fi

  ip -4 route replace local default dev lo table "$TPROXY_TABLE"
  replace_ip_rule -4 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE"

  ipv6_rules=""
  if is_truthy "$ENABLE_IPV6"; then
    ip -6 route replace local default dev lo table "$TPROXY_TABLE" 2>/dev/null || true
    replace_ip_rule -6 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE" 2>/dev/null || true
    ipv6_rules="$(cat <<EOF
        ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } return
        meta l4proto tcp tproxy ip6 to :$TPROXY_PORT meta mark set meta mark | $TPROXY_MARK counter accept
        meta l4proto udp tproxy ip6 to :$TPROXY_PORT meta mark set meta mark | $TPROXY_MARK counter accept
EOF
)"
  fi

  bypass_cidrs_nft="$(format_bypass_cidrs "$BYPASS_CIDRS")"
  dns_bypass_tproxy="$(build_dns_bypass_rules "")"

  # In side_router mode, optionally hijack hardcoded external DNS to LAN_IP:DNS_PORT
  # while strictly bypassing 0x0200 anti-loop mark and GATEWAY_DNS_BYPASS_IPS (e.g. AdGuard Home).
  side_dstnat_block=""
  if [ "$MODE" = "side_router" ] && is_truthy "$INTERCEPT_EXT_DNS" && [ -n "$LAN_IP" ]; then
    dns_bypass_side="$(build_dns_bypass_rules "$LAN_IFACE")"
    side_dstnat_block="$(cat <<EOF
    chain dstnat {
        type nat hook prerouting priority dstnat; policy accept;
        iifname != "$LAN_IFACE" return
        meta mark & $BYPASS_MARK == $BYPASS_MARK return
${dns_bypass_side}
        fib daddr type { local, broadcast, anycast, multicast } return
        ip saddr $LAN_SUBNET meta l4proto $DNS_PROTO th dport 53 counter dnat ip to $LAN_IP:$DNS_PORT
    }
EOF
)"
  fi

  # Priority -90 executes strictly after dstnat (-100), so DNATed DNS enters local delivery cleanly.
  nft -f - <<EOF
table inet policygate_tproxy
delete table inet policygate_tproxy
table inet policygate_tproxy {
${side_dstnat_block}
    chain prerouting {
        type filter hook prerouting priority -90; policy accept;
        iifname != "$IN_IFACE" return
        meta mark & $BYPASS_MARK == $BYPASS_MARK return
${dns_bypass_tproxy}
        fib daddr type { local, broadcast, anycast, multicast } return
        ip daddr { ${bypass_cidrs_nft} } return
        meta l4proto tcp tproxy ip to :$TPROXY_PORT meta mark set meta mark | $TPROXY_MARK counter accept
        meta l4proto udp tproxy ip to :$TPROXY_PORT meta mark set meta mark | $TPROXY_MARK counter accept
${ipv6_rules}
    }
    # Drop direct TCP/UDP traffic targeting the local TProxy port (IPv4 & IPv6) so clients,
    # port scanners, or local processes cannot trigger sing-box recursive self-dial OOM loops.
    # Legitimate TProxy-intercepted packets target non-local remote IPs and carry TPROXY_MARK.
    chain input {
        type filter hook input priority filter; policy accept;
        meta l4proto { tcp, udp } th dport $TPROXY_PORT fib daddr type { local, broadcast, anycast, multicast } counter drop
        meta l4proto { tcp, udp } th dport $TPROXY_PORT meta mark & $TPROXY_MARK != $TPROXY_MARK counter drop
    }
    chain output {
        type filter hook output priority filter; policy accept;
        meta l4proto { tcp, udp } th dport $TPROXY_PORT fib daddr type { local, broadcast, anycast, multicast } counter drop
    }
}
EOF

  sync_docker_user_rules apply
  [ "$cleanup_failed" = 0 ] || exit 1
  log_info "applied engine=tproxy mode=${MODE} in_iface=${IN_IFACE} tproxy_port=${TPROXY_PORT} ipv6=${ENABLE_IPV6}"
}

apply_tun_routes() {
  bypass_cidrs_nft="$(format_bypass_cidrs "$BYPASS_CIDRS")"
  dns_bypass_tun="$(build_dns_bypass_rules "")"

  replace_ip_rule -4 "$TUN_PREF" "$TUN_MARK" "$TUN_TABLE"
  if ip link show "$TUN_IFACE" >/dev/null 2>&1; then
    ip -4 route replace default dev "$TUN_IFACE" table "$TUN_TABLE"
  else
    log_info "TUN interface '${TUN_IFACE}' is not up yet; policy rule pref ${TUN_PREF} (table ${TUN_TABLE}) prepared"
  fi

  nft -f - <<EOF
table inet policygate_tun
delete table inet policygate_tun
table inet policygate_tun {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname != "$LAN_IFACE" return
        meta mark & $BYPASS_MARK == $BYPASS_MARK return
${dns_bypass_tun}
        fib daddr type { local, broadcast, anycast, multicast } return
        ip daddr { ${bypass_cidrs_nft} } return
        meta nfproto ipv4 meta mark set meta mark | $TUN_MARK counter
    }
}
EOF

  log_info "applied engine=tun mode=${MODE} lan_iface=${LAN_IFACE} tun_iface=${TUN_IFACE} table=${TUN_TABLE}"
}

validate_nft_cidr_list() {
  label="$1"
  raw="$2"
  old_ifs="$IFS"
  IFS=", "
  for item in $raw; do
    [ -n "$item" ] || continue
    case "$item" in
      *[!0-9a-fA-F.:/]*)
        IFS="$old_ifs"
        log_err "invalid CIDR in ${label}: ${item}"
        exit 1
        ;;
      0.0.0.0/0|::/0)
        IFS="$old_ifs"
        log_err "default route CIDR forbidden in ${label}: ${item}"
        exit 1
        ;;
    esac
  done
  IFS="$old_ifs"
}

validate_nft_port_list() {
  label="$1"
  raw="$2"
  old_ifs="$IFS"
  IFS=", "
  for p in $raw; do
    [ -n "$p" ] || continue
    case "$p" in
      ""|*[!0-9]*)
        IFS="$old_ifs"
        log_err "invalid port in ${label}: ${p}"
        exit 1
        ;;
    esac
    if [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
      IFS="$old_ifs"
      log_err "port out of range in ${label}: ${p}"
      exit 1
    fi
  done
  IFS="$old_ifs"
}

validate_nft_iface() {
  label="$1"
  iface="$2"
  [ -n "$iface" ] || return 0
  case "$iface" in
    *[!a-zA-Z0-9_.:-]*)
      log_err "invalid interface name in ${label}: ${iface}"
      exit 1
      ;;
  esac
}

validate_ra_gateway_mgmt_ports() {
  raw="$1"
  out=""
  ctl_port=""
  if [ -n "${GATEWAY_CTL_LISTEN:-}" ]; then
    case "${GATEWAY_CTL_LISTEN}" in
      *:*)
        cand="${GATEWAY_CTL_LISTEN##*:}"
        case "$cand" in
          ''|0*|*[!0-9]*|??????*) ;;
          *) [ "$cand" -ge 1 ] && [ "$cand" -le 65535 ] && ctl_port="$cand" ;;
        esac
        ;;
    esac
  fi
  builtin_dns_port=""
  if is_truthy "${GATEWAY_BUILTIN_DNS_ENABLED:-0}"; then
    builtin_listen="${GATEWAY_BUILTIN_DNS_LISTEN:-:53}"
    case "$builtin_listen" in
      *:*)
        cand="${builtin_listen##*:}"
        case "$cand" in
          ''|0*|*[!0-9]*|??????*) ;;
          *) [ "$cand" -ge 1 ] && [ "$cand" -le 65535 ] && builtin_dns_port="$cand" ;;
        esac
        ;;
    esac
  fi
  old_ifs="$IFS"
  IFS=", "
  for p in $raw; do
    [ -n "$p" ] || continue
    case "$p" in
      ""|0*|*[!0-9]*|??????*)
        IFS="$old_ifs"
        log_err "invalid port in GATEWAY_RA_GATEWAY_MGMT_PORTS: ${p}"
        exit 1
        ;;
    esac
    if [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
      IFS="$old_ifs"
      log_err "port out of range in GATEWAY_RA_GATEWAY_MGMT_PORTS: ${p}"
      exit 1
    fi
    if [ "$p" = "53" ] || [ "$p" = "1053" ] || [ "$p" = "7890" ] || [ "$p" = "7895" ] || [ "$p" = "9095" ] ||
       [ "$p" = "$DNS_PORT" ] || [ "$p" = "$TPROXY_PORT" ] ||
       { [ -n "$ctl_port" ] && [ "$p" = "$ctl_port" ]; } ||
       { [ -n "$builtin_dns_port" ] && [ "$p" = "$builtin_dns_port" ]; }; then
      IFS="$old_ifs"
      log_err "forbidden control/proxy port in GATEWAY_RA_GATEWAY_MGMT_PORTS: ${p}"
      exit 1
    fi
    case ",${out}," in
      *",${p},"*) ;;
      *)
        if [ -z "$out" ]; then
          out="$p"
        else
          out="${out},${p}"
        fi
        ;;
    esac
  done
  IFS="$old_ifs"
  printf '%s' "$out"
}

normalize_ra_gateway_hosts_v4() {
  raw="$1"
  [ -n "$raw" ] || return 0
  if ! normalized="$(printf '%s\n' "$raw" | awk '
    BEGIN { bad = 0; n = 0 }
    {
      gsub(/,/, " ")
      for (i = 1; i <= NF; i++) {
        tok = $i
        if (tok == "") continue
        addr = tok
        if (index(tok, "/") > 0) {
          if (split(tok, parts, "/") != 2 || parts[2] != "32") { bad = 1; exit 1 }
          addr = parts[1]
        }
        if (split(addr, o, /[.]/) != 4) { bad = 1; exit 1 }
        for (j = 1; j <= 4; j++) {
          if (o[j] !~ /^[0-9]+$/ || o[j] ~ /^0./ || o[j] + 0 > 255) { bad = 1; exit 1 }
          v[j] = o[j] + 0
        }
        if (v[1] == 0 || v[1] == 127 || v[1] >= 224) { bad = 1; exit 1 }
        if (v[1] == 169 && v[2] == 254) { bad = 1; exit 1 }
        if (v[1] == 198 && (v[2] == 18 || v[2] == 19)) { bad = 1; exit 1 }
        canon = addr "/32"
        if (!seen[canon]++) {
          list[++n] = canon
        }
      }
    }
    END {
      if (bad) exit 1
      for (i = 1; i <= n; i++) {
        printf "%s%s", (i > 1 ? "," : ""), list[i]
      }
    }')"
  then
    log_err "invalid or forbidden IPv4 host in GATEWAY_RA_GATEWAY_HOSTS_V4/GATEWAY_LAN_IP: ${raw}"
    exit 1
  fi
  printf '%s' "$normalized"
}

normalize_ra_gateway_hosts_v6() {
  raw="$1"
  [ -n "$raw" ] || return 0
  if ! normalized="$(printf '%s\n' "$raw" | awk '
    function hexval(s,   k, c, d, val) {
      if (s !~ /^[0-9a-fA-F]{1,4}$/) return -1
      val = 0
      s = tolower(s)
      for (k = 1; k <= length(s); k++) {
        c = substr(s, k, 1)
        d = index("0123456789abcdef", c) - 1
        if (d < 0) return -1
        val = val * 16 + d
      }
      return val
    }
    BEGIN { bad = 0; n = 0 }
    {
      gsub(/,/, " ")
      for (i = 1; i <= NF; i++) {
        tok = $i
        if (tok == "") continue
        addr = tok
        if (index(tok, "/") > 0) {
          if (split(tok, parts, "/") != 2 || parts[2] != "128") { bad = 1; exit 1 }
          addr = parts[1]
        }
        if (addr !~ /^[0-9a-fA-F:]+$/ || index(addr, ":::") > 0) { bad = 1; exit 1 }
        dc = index(addr, "::")
        if (dc > 0) {
          left = substr(addr, 1, dc - 1)
          right = substr(addr, dc + 2)
          if (index(right, "::") > 0) { bad = 1; exit 1 }
          nl = (left == "" ? 0 : split(left, lg, ":"))
          nr = (right == "" ? 0 : split(right, rg, ":"))
          if (nl + nr >= 8) { bad = 1; exit 1 }
          for (j = 1; j <= 8; j++) g[j] = 0
          for (j = 1; j <= nl; j++) {
            val = hexval(lg[j]); if (val < 0) { bad = 1; exit 1 }; g[j] = val
          }
          for (j = 1; j <= nr; j++) {
            val = hexval(rg[j]); if (val < 0) { bad = 1; exit 1 }; g[8 - nr + j] = val
          }
        } else {
          if (split(addr, ag, ":") != 8) { bad = 1; exit 1 }
          for (j = 1; j <= 8; j++) {
            val = hexval(ag[j]); if (val < 0) { bad = 1; exit 1 }; g[j] = val
          }
        }
        # Reject ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, fe80::/10, ff00::/8, fd00:ec2::254/128
        if (g[1]==0 && g[2]==0 && g[3]==0 && g[4]==0 && g[5]==0 && g[6]==0 && g[7]==0 && (g[8]==0 || g[8]==1)) { bad = 1; exit 1 }
        if (g[1]==0 && g[2]==0 && g[3]==0 && g[4]==0 && g[5]==0 && g[6]==65535) { bad = 1; exit 1 }
        if (g[1]==100 && g[2]==65435 && g[3]==0 && g[4]==0 && g[5]==0 && g[6]==0) { bad = 1; exit 1 }
        if (g[1] >= 65152 && g[1] <= 65215) { bad = 1; exit 1 }
        if (g[1] >= 65280) { bad = 1; exit 1 }
        if (g[1]==64768 && g[2]==3778 && g[3]==0 && g[4]==0 && g[5]==0 && g[6]==0 && g[7]==0 && g[8]==596) { bad = 1; exit 1 }
        canon = tolower(addr) "/128"
        if (!seen[canon]++) {
          list[++n] = canon
        }
      }
    }
    END {
      if (bad) exit 1
      for (i = 1; i <= n; i++) {
        printf "%s%s", (i > 1 ? "," : ""), list[i]
      }
    }')"
  then
    log_err "invalid or forbidden IPv6 host in GATEWAY_RA_GATEWAY_HOSTS_V6: ${raw}"
    exit 1
  fi
  printf '%s' "$normalized"
}

apply_ra_acl() {
  is_truthy "$RA_ACL_ENABLED" || return 0

  prot_v4_raw="$RA_PROTECTED_V4"
  prot_v6_raw="$RA_PROTECTED_V6"
  if [ -n "$LAN_IP" ]; then
    prot_v4_raw="${prot_v4_raw},${LAN_IP}/32"
  fi
  if [ -n "$PBR_GW" ]; then
    prot_v4_raw="${prot_v4_raw},${PBR_GW}/32"
  fi

  gw_mgmt_ports_clean=""
  gw_mgmt_ports_nft=""
  gw_hosts_v4_clean=""
  gw_hosts_v6_clean=""
  gw_hosts_v4_nft=""
  gw_hosts_v6_nft=""
  ra_gw_mgmt_rules=""
  if [ -n "$RA_GATEWAY_MGMT_PORTS" ]; then
    gw_mgmt_ports_clean="$(validate_ra_gateway_mgmt_ports "$RA_GATEWAY_MGMT_PORTS")"
    if [ -n "$gw_mgmt_ports_clean" ]; then
      gw_mgmt_ports_nft="$(format_bypass_cidrs "$gw_mgmt_ports_clean")"
      gw_hosts_v4_src="$RA_GATEWAY_HOSTS_V4"
      if [ -z "$gw_hosts_v4_src" ] && [ -z "$RA_GATEWAY_HOSTS_V6" ] && [ -n "$LAN_IP" ]; then
        gw_hosts_v4_src="$LAN_IP"
      fi
      gw_hosts_v4_clean="$(normalize_ra_gateway_hosts_v4 "$gw_hosts_v4_src")"
      gw_hosts_v6_clean="$(normalize_ra_gateway_hosts_v6 "$RA_GATEWAY_HOSTS_V6")"
      if [ -z "$gw_hosts_v4_clean" ] && [ -z "$gw_hosts_v6_clean" ]; then
        log_err "GATEWAY_RA_GATEWAY_MGMT_PORTS requires at least one valid unicast host IP (GATEWAY_LAN_IP or GATEWAY_RA_GATEWAY_HOSTS_V4/V6)"
        exit 1
      fi
      if [ -n "$gw_hosts_v4_clean" ]; then
        old_ifs="$IFS"
        IFS=","
        for h in $gw_hosts_v4_clean; do
          [ -n "$h" ] || continue
          case ",${prot_v4_raw}," in
            *",${h},"*) ;;
            *) prot_v4_raw="${prot_v4_raw},${h}" ;;
          esac
        done
        IFS="$old_ifs"
        gw_hosts_v4_nft="$(format_bypass_cidrs "$gw_hosts_v4_clean")"
        ra_gw_mgmt_rules="${ra_gw_mgmt_rules}        meta mark & ${RA_LAN_MARK} == ${RA_LAN_MARK} fib daddr type local meta l4proto tcp ip daddr { ${gw_hosts_v4_nft} } tcp dport { ${gw_mgmt_ports_nft} } counter accept
"
      fi
      if [ -n "$gw_hosts_v6_clean" ]; then
        old_ifs="$IFS"
        IFS=","
        for h in $gw_hosts_v6_clean; do
          [ -n "$h" ] || continue
          case ",${prot_v6_raw}," in
            *",${h},"*) ;;
            *) prot_v6_raw="${prot_v6_raw},${h}" ;;
          esac
        done
        IFS="$old_ifs"
        gw_hosts_v6_nft="$(format_bypass_cidrs "$gw_hosts_v6_clean")"
        ra_gw_mgmt_rules="${ra_gw_mgmt_rules}        meta mark & ${RA_LAN_MARK} == ${RA_LAN_MARK} fib daddr type local meta l4proto tcp ip6 daddr { ${gw_hosts_v6_nft} } tcp dport { ${gw_mgmt_ports_nft} } counter accept
"
      fi
    fi
  fi

  validate_nft_cidr_list "GATEWAY_RA_PROTECTED_V4" "$prot_v4_raw"
  validate_nft_cidr_list "GATEWAY_RA_PROTECTED_V6" "$prot_v6_raw"
  validate_nft_cidr_list "GATEWAY_RA_LAN_CIDRS_V4" "$RA_LAN_CIDRS_V4"
  validate_nft_cidr_list "GATEWAY_RA_LAN_CIDRS_V6" "$RA_LAN_CIDRS_V6"
  validate_nft_cidr_list "GATEWAY_RA_EXIT_CIDRS_V4" "$RA_EXIT_CIDRS_V4"
  validate_nft_port_list "GATEWAY_RA_LAN_PORTS" "$RA_LAN_PORTS"
  validate_nft_iface "GATEWAY_RA_LAN_OIFACE" "$RA_LAN_OIFACE"
  validate_nft_iface "GATEWAY_RA_WAN_OIFACE" "$RA_WAN_OIFACE"

  prot_v4_nft="$(format_bypass_cidrs "$prot_v4_raw")"
  prot_v6_nft="$(format_bypass_cidrs "$prot_v6_raw")"
  lan_v4_nft="$(format_bypass_cidrs "$RA_LAN_CIDRS_V4")"
  lan_v6_nft="$(format_bypass_cidrs "$RA_LAN_CIDRS_V6")"
  ports_nft="$(format_bypass_cidrs "$RA_LAN_PORTS")"

  lan_oif_expr=""
  if [ -n "$RA_LAN_OIFACE" ]; then
    lan_oif_expr="oifname \"${RA_LAN_OIFACE}\" "
  fi
  port_expr=""
  if [ -n "$ports_nft" ]; then
    port_expr="th dport { ${ports_nft} } "
  fi

  ra_lan_rules=""
  if [ -n "$lan_v4_nft" ]; then
    ra_lan_rules="${ra_lan_rules}        meta mark & ${RA_LAN_MARK} == ${RA_LAN_MARK} ${lan_oif_expr}meta l4proto { tcp, udp } ip daddr { ${lan_v4_nft} } ${port_expr}counter accept
"
  fi
  if [ -n "$lan_v6_nft" ]; then
    ra_lan_rules="${ra_lan_rules}        meta mark & ${RA_LAN_MARK} == ${RA_LAN_MARK} ${lan_oif_expr}meta l4proto { tcp, udp } ip6 daddr { ${lan_v6_nft} } ${port_expr}counter accept
"
  fi
  ra_lan_rules="${ra_lan_rules}        meta mark & ${RA_LAN_MARK} == ${RA_LAN_MARK} counter drop"

  wan_oif_expr=""
  if [ -n "$RA_WAN_OIFACE" ]; then
    wan_oif_expr="oifname \"${RA_WAN_OIFACE}\" "
  fi

  ra_exit_rules=""
  if is_truthy "$RA_EXIT_ENABLED"; then
    exit_non_public="10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24"
    exit_v4_nft="$(format_bypass_cidrs "$RA_EXIT_CIDRS_V4")"
    ra_exit_rules="        meta mark & ${RA_EXIT_MARK} == ${RA_EXIT_MARK} ip daddr { ${exit_non_public} } counter drop
"
    if [ -n "$exit_v4_nft" ]; then
      ra_exit_rules="${ra_exit_rules}        meta mark & ${RA_EXIT_MARK} == ${RA_EXIT_MARK} ${wan_oif_expr}meta l4proto { tcp, udp } ip daddr { ${exit_v4_nft} } counter accept
"
    else
      ra_exit_rules="${ra_exit_rules}        meta mark & ${RA_EXIT_MARK} == ${RA_EXIT_MARK} ${wan_oif_expr}meta nfproto ipv4 meta l4proto { tcp, udp } counter accept
"
    fi
    ra_exit_rules="${ra_exit_rules}        meta mark & ${RA_EXIT_MARK} == ${RA_EXIT_MARK} counter drop"
  else
    ra_exit_rules="        meta mark & ${RA_EXIT_MARK} == ${RA_EXIT_MARK} counter drop"
  fi

  nft -f - <<EOF
table inet policygate_ra_acl
delete table inet policygate_ra_acl
table inet policygate_ra_acl {
    chain output {
        type filter hook output priority 5; policy accept;
        meta mark & ${RA_MARK_MASK} == 0 return
${ra_gw_mgmt_rules}        fib daddr type { local, broadcast, anycast, multicast } counter drop
        ip daddr { ${prot_v4_nft} } counter drop
        ip6 daddr { ${prot_v6_nft} } counter drop
${ra_lan_rules}
${ra_exit_rules}
        meta mark & ${RA_MARK_MASK} != 0 counter drop
    }
}
EOF

  log_info "applied inet policygate_ra_acl (lan_v4=$([ -n "$lan_v4_nft" ] && echo yes || echo no) lan_v6=$([ -n "$lan_v6_nft" ] && echo yes || echo no) exit=${RA_EXIT_ENABLED} gw_mgmt=$([ -n "$gw_mgmt_ports_nft" ] && echo yes || echo no))"
}

show_status() {
  printf 'mode=%s engine=%s\n' "$MODE" "$ENGINE"
  printf '%s\n' '--- ip rules ---'
  ip -4 rule show 2>/dev/null | grep -E "lookup (${TPROXY_TABLE}|${PBR_TABLE}|${TUN_TABLE})|fwmark" || true
  printf '%s\n' '--- policy routes ---'
  ip -4 route show table "$TPROXY_TABLE" 2>/dev/null || true
  ip -4 route show table "$PBR_TABLE" 2>/dev/null || true
  ip -4 route show table "$TUN_TABLE" 2>/dev/null || true
  printf '%s\n' '--- nftables ---'
  nft list table inet policygate_pbr 2>/dev/null || true
  nft list table inet policygate_tproxy 2>/dev/null || true
  nft list table inet policygate_tun 2>/dev/null || true
  nft list table inet policygate_ra_acl 2>/dev/null || true
}

route_present() {
  family="$1"
  table="$2"
  prefix="$3"
  routes="$(ip "$family" route show table "$table" 2>/dev/null || true)"
  printf '%s\n' "$routes" | awk -v prefix="$prefix" '
    {
      gsub(/[[:space:]]+/, " ")
      sub(/^ /, "")
      sub(/ $/, "")
      line = $0 " "
      if (index(line, prefix " ") == 1 && index(" " line, " linkdown ") == 0) {
        found = 1
        exit 0
      }
    }
    END { exit(found ? 0 : 1) }'
}

ensure_ip_rule() {
  family="$1"
  pref="$2"
  mark="$3"
  table="$4"
  rules="$(ip "$family" -N rule show 2>/dev/null || ip "$family" rule show 2>/dev/null || true)"
  count="$(printf '%s\n' "$rules" | awk -v pref="${pref}:" -v mark="$mark" -v table="$table" '
    function norm_hex(s) {
      s = tolower(s)
      sub(/^0x/, "", s)
      sub(/^0+/, "", s)
      return s == "" ? "0" : s
    }
    BEGIN { want = norm_hex(mark); c = 0 }
    $1 == pref && $2 == "from" && $3 == "all" && $4 == "fwmark" && $6 == "lookup" && $7 == table {
      n = split($5, parts, "/")
      if (n == 2 && norm_hex(parts[1]) == want && norm_hex(parts[2]) == want) c++
    }
    END { print c }')"
  if [ "$count" -eq 1 ]; then
    return 0
  fi
  if [ "$count" -eq 0 ]; then
    ip "$family" rule add pref "$pref" fwmark "${mark}/${mark}" lookup "$table"
    return 0
  fi
  replace_ip_rule "$family" "$pref" "$mark" "$table"
}

reconcile_dataplane() {
  if [ "$MODE" = "none" ]; then
    return 0
  fi
  PBR_RETRY_ENABLED=0
  validate_inputs
  case "$MODE:$ENGINE" in
    pbr_return:tproxy)
      if pbr_ifaces_unchanged && nft list table inet policygate_pbr >/dev/null 2>&1 && nft list table inet policygate_tproxy >/dev/null 2>&1; then
        if ! route_present -4 "$PBR_TABLE" "default via ${PBR_GW} dev ${TRANSIT_IFACE}"; then
          ip -4 route replace default via "$PBR_GW" dev "$TRANSIT_IFACE" table "$PBR_TABLE"
        fi
        ensure_ip_rule -4 "$PBR_PREF" "$PBR_MARK" "$PBR_TABLE"
        if ! route_present -4 "$TPROXY_TABLE" "local default dev lo"; then
          ip -4 route replace local default dev lo table "$TPROXY_TABLE"
        fi
        ensure_ip_rule -4 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE"
        if is_truthy "$ENABLE_IPV6"; then
          if ! route_present -6 "$TPROXY_TABLE" "local default dev lo"; then
            ip -6 route replace local default dev lo table "$TPROXY_TABLE" 2>/dev/null || true
          fi
          ensure_ip_rule -6 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE" 2>/dev/null || true
        fi
        log_info "reconciled routes/rules engine=tproxy mode=${MODE} transit_iface=${TRANSIT_IFACE} ipv6=${ENABLE_IPV6}"
        return 0
      fi
      apply_sysctls
      apply_tproxy
      apply_ra_acl
      record_pbr_ifaces
      ;;
    side_router:tproxy)
      if nft list table inet policygate_tproxy >/dev/null 2>&1; then
        if ! route_present -4 "$TPROXY_TABLE" "local default dev lo"; then
          ip -4 route replace local default dev lo table "$TPROXY_TABLE"
        fi
        ensure_ip_rule -4 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE"
        if is_truthy "$ENABLE_IPV6"; then
          if ! route_present -6 "$TPROXY_TABLE" "local default dev lo"; then
            ip -6 route replace local default dev lo table "$TPROXY_TABLE" 2>/dev/null || true
          fi
          ensure_ip_rule -6 "$TPROXY_PREF" "$TPROXY_MARK" "$TPROXY_TABLE" 2>/dev/null || true
        fi
        log_info "reconciled routes/rules engine=tproxy mode=${MODE} lan_iface=${LAN_IFACE} ipv6=${ENABLE_IPV6}"
        return 0
      fi
      apply_sysctls
      apply_tproxy
      apply_ra_acl
      ;;
    side_router:tun)
      if nft list table inet policygate_tun >/dev/null 2>&1; then
        ensure_ip_rule -4 "$TUN_PREF" "$TUN_MARK" "$TUN_TABLE"
        if ip link show "$TUN_IFACE" >/dev/null 2>&1; then
          if ! route_present -4 "$TUN_TABLE" "default dev ${TUN_IFACE}"; then
            ip -4 route replace default dev "$TUN_IFACE" table "$TUN_TABLE"
          fi
        fi
        log_info "reconciled routes/rules engine=tun mode=${MODE} tun_iface=${TUN_IFACE}"
        return 0
      fi
      apply_sysctls
      apply_tun_routes
      apply_ra_acl
      ;;
  esac
}

validate_tables
case "${1:-apply}" in
  apply)
    if [ "$MODE" = "pbr_return" ]; then
      PBR_RETRY_ENABLED=1
    fi
    validate_inputs
    if [ "$MODE" = "none" ]; then
      log_info "mode=none: skipping dataplane setup"
      apply_ra_acl
      exit 0
    fi
    apply_sysctls
    if [ "$ENGINE" = "tproxy" ]; then
      apply_tproxy
    else
      apply_tun_routes
    fi
    apply_ra_acl
    record_pbr_ifaces
    ;;
  reconcile)
    reconcile_dataplane
    ;;
  ra-acl-apply)
    RA_ACL_ENABLED="1"
    apply_ra_acl
    ;;
  ra-acl-clear)
    clear_ra_acl
    [ "$cleanup_failed" = 0 ] || exit 1
    log_info "cleared PolicyGate remote-access ACL rules"
    ;;
  tun-route)
    [ "$MODE:$ENGINE" = side_router:tun ] || { log_err "tun-route requires side_router:tun"; exit 1; }
    ip link show dev "$TUN_IFACE" >/dev/null
    ip -4 route replace default dev "$TUN_IFACE" table "$TUN_TABLE"
    ;;
  clear)
    clear_rules
    [ "$cleanup_failed" = 0 ] || exit 1
    log_info "cleared PolicyGate dataplane rules"
    ;;
  status)
    show_status
    ;;
  *)
    log_err "usage: $0 {apply|reconcile|ra-acl-apply|ra-acl-clear|tun-route|clear|status}"
    exit 1
    ;;
esac
