#!/bin/sh
# Symmetric return routing & UDP/53 DNAT for UniFi PBR -> OpenWrt/sing-box gateways.
# Reads parameters from /etc/pbr-return.env.
set -e

ENV_FILE="${PBR_RETURN_ENV:-/etc/pbr-return.env}"
if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi

IFACE="${PBR_IFACE:-br0-lan.90}"
GW="${PBR_GW:-10.20.0.1}"
TABLE="${PBR_RETURN_TABLE:-${PBR_TABLE:-90}}"
case "$TABLE" in
  ""|0*|*[!0-9]*|253|254|255|"${TPROXY_TABLE:-100}"|"${TUN_TABLE:-101}")
    echo "Invalid, reserved or conflicting PBR routing table" >&2; exit 1 ;;
esac
[ "$TABLE" -le 4294967295 ] || exit 1
MARK="${PBR_MARK:-0x1000}"
PREF="${PBR_PREF:-2000}"
LAN_SUBNET="${LAN_SUBNET:-192.168.1.0/24}"
LAN_IP="${LAN_IP:-192.168.1.2}"
DNS_PORT="${DNS_PORT:-1053}"
DNS_BYPASS_IPS="${DNS_BYPASS_IPS:-}"

build_bypass_rules() {
  if [ -z "$DNS_BYPASS_IPS" ]; then
    return 0
  fi
  OLD_IFS="$IFS"
  IFS=", "
  for ip in $DNS_BYPASS_IPS; do
    [ -n "$ip" ] || continue
    printf '        iifname "%s" ip saddr %s meta l4proto udp th dport 53 return\n' "$IFACE" "$ip"
  done
  IFS="$OLD_IFS"
}

apply_rules() {
  ip link show "$IFACE" >/dev/null 2>&1 || return 0
  ip route replace default via "$GW" dev "$IFACE" table "$TABLE"
  if ! ip rule show | grep -q "fwmark ${MARK}/${MARK} lookup ${TABLE}"; then
    ip rule add pref "$PREF" fwmark "${MARK}/${MARK}" lookup "$TABLE"
  fi

  BYPASS_RULES="$(build_bypass_rules)"

  nft -f - << EOF
table inet pbr_return
delete table inet pbr_return
table inet pbr_return {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "$IFACE" ct direction original ct mark set ct mark | $MARK counter
        iifname != "$IFACE" ct direction reply ct mark & $MARK == $MARK meta mark set meta mark | $MARK counter
    }
    chain dstnat {
        # Runs at priority dstnat (-100), before transparent proxy dstnat rules.
        # DNATs LAN UDP/53 queries arriving on $IFACE to $LAN_IP:$DNS_PORT so sing-box's
        # unconnected reply matches the conntrack tuple, ct mark $MARK, and reverse DNAT.
        type nat hook prerouting priority dstnat; policy accept;
${BYPASS_RULES}
        iifname "$IFACE" fib daddr type { local, broadcast, anycast, multicast } return
        iifname "$IFACE" ip saddr $LAN_SUBNET meta l4proto udp th dport 53 counter dnat ip to $LAN_IP:$DNS_PORT
    }
    chain output {
        type route hook output priority mangle; policy accept;
        ct direction reply ct mark & $MARK == $MARK meta mark set meta mark | $MARK counter
    }
}
EOF
}

clear_rules() {
  nft delete table inet pbr_return 2>/dev/null || true
  ip rule del pref "$PREF" fwmark "${MARK}/${MARK}" table "$TABLE" 2>/dev/null || true
  ip route del default via "$GW" dev "$IFACE" table "$TABLE" 2>/dev/null || true
}

case "${1:-start}" in
  start|reload|restart) apply_rules ;;
  stop) clear_rules ;;
  status)
    ip rule | grep -E "lookup ${TABLE}|fwmark" || true
    ip route show table "$TABLE" || true
    nft list table inet pbr_return 2>/dev/null || echo "pbr_return table not loaded"
    ;;
  *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 1 ;;
esac
