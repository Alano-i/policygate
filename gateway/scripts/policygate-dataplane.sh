#!/bin/sh
# /usr/local/libexec/policygate-dataplane.sh
# Idempotent dual-mode transparent proxy dataplane setup & atomic cleanup
# for PolicyGate Native Gateway (TProxy + nftables primary engine, TUN side-router fallback).
#
# Subcommands: apply | tun-route | clear | status
#
# Orthogonal fwmark & routing table allocation (zero bit overlap):
#   0x0001 / table 100 / pref 1000 : TProxy local delivery to sing-box
#   0x0002 / table 101 / pref 1100 : TUN fallback policy routing (side_router only)
#   0x0200 (dec 512)               : sing-box outbound anti-loop mark (route.default_mark)
#   0x1000 / table 90  / pref 2000 : PBR symmetric return routing (pbr_return only)
set -eu
export LC_ALL=C

MODE="${GATEWAY_NETWORK_MODE:-pbr_return}"         # pbr_return | side_router | none
ENGINE="${GATEWAY_PROXY_ENGINE:-tproxy}"           # tproxy | tun
LAN_IFACE="${GATEWAY_LAN_IFACE:-}"
TRANSIT_IFACE="${GATEWAY_TRANSIT_IFACE:-}"
PBR_GW="$(printf '%s' "${GATEWAY_PBR_GW:-}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
LAN_SUBNET="${GATEWAY_LAN_SUBNET:-192.168.1.0/24}"
LAN_IP="${GATEWAY_LAN_IP:-}"
DNS_PORT="${GATEWAY_DNS_PORT:-1053}"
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

resolve_transit_iface() {
  [ "$MODE" = pbr_return ] && [ "$TRANSIT_IFACE" = auto ] || return 0
  # A default route via another router does not identify an on-link transit peer.
  route="$(ip -4 route get "$PBR_GW")" || return 1
  TRANSIT_IFACE="$(printf '%s\n' "$route" | awk '
    NR == 1 {
      for (i=1; i<=NF; i++) {
        if ($i == "via") exit
        if ($i == "dev") dev=$(i+1)
      }
      if (dev != "lo") print dev
    }')"
  [ -n "$TRANSIT_IFACE" ] || { log_err "no on-link transit interface for $PBR_GW"; return 1; }
}

resolve_lan_iface() {
  [ "$LAN_IFACE" = auto ] || return 0
  LAN_IFACE="$(ip -4 -o addr show | awk -v transit="$TRANSIT_IFACE" -v lan="$LAN_IP" '
    $3 == "inet" {
      sub(/@.*/, "", $2)
      split($4, addr, "/")
      if ($2 != "lo" && $2 != transit && (!lan || addr[1] == lan)) { print $2; exit }
    }')"
  [ -n "$LAN_IFACE" ] || { log_err "no matching IPv4 LAN interface"; return 1; }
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

clear_rules() {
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
    if ! resolve_transit_iface; then
      cleanup_failed=1
    elif [ -n "$PBR_GW" ] && [ -n "$TRANSIT_IFACE" ]; then
      delete_optional ip -4 route del default via "$PBR_GW" dev "$TRANSIT_IFACE" table "$PBR_TABLE"
    fi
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
    if ! ip link show "$TRANSIT_IFACE" >/dev/null 2>&1; then
      log_err "transit interface '${TRANSIT_IFACE}' not found"
      exit 1
    fi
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
}

apply_pbr_return_table() {
  ip route replace default via "$PBR_GW" dev "$TRANSIT_IFACE" table "$PBR_TABLE"
  replace_ip_rule -4 "$PBR_PREF" "$PBR_MARK" "$PBR_TABLE"

  dns_bypass_rules="$(build_dns_bypass_rules "$TRANSIT_IFACE")"
  dstnat_block=""
  if is_truthy "$INTERCEPT_EXT_DNS" && [ -n "$LAN_IP" ]; then
    dstnat_block="$(cat <<EOF
    chain dstnat {
        type nat hook prerouting priority dstnat; policy accept;
        meta mark & $BYPASS_MARK == $BYPASS_MARK return
${dns_bypass_rules}
        iifname "$TRANSIT_IFACE" fib daddr type { local, broadcast, anycast, multicast } return
        iifname "$TRANSIT_IFACE" ip saddr $LAN_SUBNET meta l4proto udp th dport 53 counter dnat ip to $LAN_IP:$DNS_PORT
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

  # In side_router mode, optionally hijack hardcoded external UDP/53 to LAN_IP:DNS_PORT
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
        ip saddr $LAN_SUBNET meta l4proto udp th dport 53 counter dnat ip to $LAN_IP:$DNS_PORT
    }
EOF
)"
  fi

  # Priority -90 executes strictly after dstnat (-100), so DNATed UDP/53 enters local delivery cleanly.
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
}
EOF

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
        meta mark set meta mark | $TUN_MARK counter
    }
}
EOF

  log_info "applied engine=tun mode=${MODE} lan_iface=${LAN_IFACE} tun_iface=${TUN_IFACE} table=${TUN_TABLE}"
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
}

validate_tables
case "${1:-apply}" in
  apply)
    validate_inputs
    if [ "$MODE" = "none" ]; then
      log_info "mode=none: skipping dataplane setup"
      exit 0
    fi
    apply_sysctls
    if [ "$ENGINE" = "tproxy" ]; then
      apply_tproxy
    else
      apply_tun_routes
    fi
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
    log_err "usage: $0 {apply|tun-route|clear|status}"
    exit 1
    ;;
esac
