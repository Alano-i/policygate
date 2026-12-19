package contract

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func runDataplane(t *testing.T, action string, env ...string) string {
	t.Helper()
	script, err := os.ReadFile("../../scripts/policygate-dataplane.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Run the real dispatch and capture nft transactions without touching host networking.
	const stubs = `
exec 3>&1
apply_sysctls() { :; }
ip() {
 case "$*" in
 *"rule del"*) echo "No such process" >&2; return 1 ;;
 "-4 -o addr show dev transit0")
   [ -n "${TRANSIT_ADDRS:-}" ] || return 1
   printf '%s\n' "$TRANSIT_ADDRS" ;;
 esac
}
nft() {
 case "$*" in
 "-a list chain "*" filter DOCKER-USER")
   [ "${DOCKER:-no}" = yes ] || return 1
   cat <<'EOF'
  counter accept comment "policygate_fwd" # handle 11
  counter accept comment "policygate_fwd_other" # handle 12
  counter accept comment "policygate_fwd" # handle 13
  return # handle 14
EOF
   ;;
 "-f -") cat ;;
 *) echo "$*" >&3 ;;
 esac
}
`
	source := strings.Replace(string(script), "\nvalidate_tables\n", stubs+"\nvalidate_tables\n", 1)
	if source == string(script) {
		t.Fatal("missing dataplane dispatch")
	}
	cmd := exec.Command("sh", "-s", "--", action)
	cmd.Stdin = strings.NewReader(source)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "GATEWAY_LAN_IFACE=lan0",
		"GATEWAY_TRANSIT_IFACE=transit0", "GATEWAY_PBR_GW=192.0.2.1"}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

func TestDataplanePBRPeerDNS(t *testing.T) {
	const addrs = `TRANSIT_ADDRS=2: transit0 inet 192.0.2.2/24 scope global transit0
2: transit0 inet 192.0.2.3/24 scope global secondary transit0`
	const localReturn = `iifname "transit0" fib daddr type { local, broadcast, anycast, multicast } return`
	base := []string{"GATEWAY_NETWORK_MODE=pbr_return", "GATEWAY_LAN_IP=198.51.100.1", "GATEWAY_LAN_SUBNET=198.51.100.0/24"}
	if out := runDataplane(t, "apply", append(base, addrs, "GATEWAY_INTERCEPT_EXT_DNS=0")...); strings.Contains(out, "chain dstnat") {
		t.Fatalf("unexpected DNAT with DNS interception disabled:\n%s", out)
	}
	for _, tc := range []struct {
		name, port, lanProto string
		env                  []string
		wantPeer             bool
	}{
		{"builtin", "53", "{ udp, tcp }", []string{addrs, "GATEWAY_BUILTIN_DNS_ENABLED=1", "PBR_PEER_IP=192.0.2.1"}, true},
		{"gateway peer", "1053", "udp", []string{addrs}, true},
		{"custom port", "5353", "udp", []string{addrs, "GATEWAY_DNS_PORT=5353"}, true},
		{"empty peer", "1053", "udp", []string{addrs, "PBR_PEER_IP="}, false},
		{"invalid peer", "1053", "udp", []string{addrs, "PBR_PEER_IP=192.0.2.999"}, false},
		{"same address", "1053", "udp", []string{addrs, "PBR_PEER_IP=192.0.2.2"}, false},
		{"lookup failed", "1053", "udp", nil, false},
		{"invalid local", "1053", "udp", []string{"TRANSIT_ADDRS=2: transit0 inet 192.0.2.999/24"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runDataplane(t, "apply", append(base, tc.env...)...)
			_, pbr, _ := strings.Cut(out, "table inet policygate_pbr {")
			_, dstnat, _ := strings.Cut(pbr, "chain dstnat {")
			dstnat, _, _ = strings.Cut(dstnat, "    }")
			lan := `iifname "transit0" ip saddr 198.51.100.0/24 meta l4proto ` + tc.lanProto + " th dport 53 counter dnat ip to 198.51.100.1:" + tc.port
			if !strings.Contains(dstnat, lan+"\n") {
				t.Fatalf("missing LAN rule %q in:\n%s", lan, out)
			}
			if !tc.wantPeer {
				if strings.Count(out, "counter dnat ip to") != 1 {
					t.Fatalf("expected only LAN DNAT:\n%s", out)
				}
				return
			}
			peer := `iifname "transit0" ip saddr 192.0.2.1 meta l4proto { tcp, udp } th dport 53 counter dnat ip to 192.0.2.2:` + tc.port
			_, afterLocal, _ := strings.Cut(dstnat, localReturn)
			if !strings.Contains(afterLocal, peer+"\n") || strings.Count(out, "counter dnat ip to") != 2 {
				t.Fatalf("expected peer rule %q after local bypass in:\n%s", peer, out)
			}
		})
	}
}

func TestDataplaneForwarding(t *testing.T) {
	run := func(mode, engine, action, ipv6, docker string) string {
		t.Helper()
		return runDataplane(t, action, "GATEWAY_NETWORK_MODE="+mode, "GATEWAY_PROXY_ENGINE="+engine,
			"GATEWAY_ENABLE_IPV6="+ipv6, "DOCKER="+docker)
	}
	requireOnce := func(out, rule string) {
		t.Helper()
		if strings.Count(out, rule) != 1 {
			t.Fatalf("expected once %q in:\n%s", rule, out)
		}
	}
	pbr := run("pbr_return", "tproxy", "apply", "1", "yes")
	requireOnce(pbr, `chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "lan0" ct direction original ct mark & 0x1000 == 0x1000 counter masquerade`)
	clear := run("pbr_return", "tproxy", "clear", "0", "yes")
	requireOnce(clear, "delete table inet policygate_pbr")
	side := run("side_router", "tproxy", "apply", "0", "yes")
	for _, out := range []string{pbr, clear, side} {
		for _, family := range []string{"ip", "ip6"} {
			prefix := "delete rule " + family + " filter DOCKER-USER handle "
			requireOnce(out, prefix+"11")
			requireOnce(out, prefix+"13")
		}
		if strings.Count(out, "delete rule") != 4 {
			t.Fatalf("unexpected deletions:\n%s", out)
		}
	}
	for _, family := range []string{"ip", "ip6"} {
		prefix := "insert rule " + family + " filter DOCKER-USER "
		requireOnce(pbr, prefix+`iifname "transit0" oifname "lan0" counter accept comment "policygate_fwd"`)
		requireOnce(pbr, prefix+`iifname "lan0" oifname "transit0" ct state established,related counter accept comment "policygate_fwd"`)
	}
	requireOnce(side, `insert rule ip filter DOCKER-USER iifname "lan0" oifname "lan0" icmp type echo-request counter accept`)
	if strings.Contains(side, "insert rule ip6") || strings.Contains(side, "masquerade") || strings.Contains(clear, "insert rule") {
		t.Fatalf("unexpected forwarding:\n%s\n%s", side, clear)
	}
	for _, out := range []string{run("pbr_return", "tproxy", "apply", "1", "no"), run("pbr_return", "tproxy", "clear", "1", "no"), run("side_router", "tun", "apply", "0", "yes")} {
		if strings.Contains(out, "DOCKER-USER") {
			t.Fatalf("unexpected Docker change:\n%s", out)
		}
	}
}
