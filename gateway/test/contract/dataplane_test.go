package contract

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func runDataplaneRaw(t *testing.T, action string, env ...string) (string, error) {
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
	return string(out), err
}

func runDataplane(t *testing.T, action string, env ...string) string {
	t.Helper()
	out, err := runDataplaneRaw(t, action, env...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return out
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

func TestDataplaneTProxyDirectLoopGuard(t *testing.T) {
	extractBlock := func(t *testing.T, src, header, endMarker string) string {
		t.Helper()
		_, rest, ok := strings.Cut(src, header)
		if !ok {
			t.Fatalf("missing %q in:\n%s", header, src)
		}
		block, _, ok := strings.Cut(rest, endMarker)
		if !ok {
			t.Fatalf("missing closing %q for %q in:\n%s", endMarker, header, src)
		}
		return block
	}

	for _, tc := range []struct {
		name string
		mode string
		ipv6 string
		port string
		env  []string
	}{
		{"pbr_return default port ipv4", "pbr_return", "0", "7895", nil},
		{"pbr_return custom port ipv6", "pbr_return", "1", "18950", []string{"GATEWAY_TPROXY_PORT=18950"}},
		{"side_router default port ipv4", "side_router", "0", "7895", nil},
		{"side_router custom port ipv6", "side_router", "1", "28950", []string{"GATEWAY_TPROXY_PORT=28950"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := append([]string{
				"GATEWAY_NETWORK_MODE=" + tc.mode,
				"GATEWAY_PROXY_ENGINE=tproxy",
				"GATEWAY_ENABLE_IPV6=" + tc.ipv6,
			}, tc.env...)
			out := runDataplane(t, "apply", env...)
			tproxyTable := extractBlock(t, out, "table inet policygate_tproxy {\n", "\n}\n") + "\n"

			if tc.port != "7895" && strings.Contains(tproxyTable, "7895") {
				t.Fatalf("found hardcoded default port 7895 in policygate_tproxy table for custom port %s:\n%s", tc.port, tproxyTable)
			}

			prerouting := extractBlock(t, tproxyTable, "    chain prerouting {\n", "    }\n")
			for _, want := range []string{
				"fib daddr type { local, broadcast, anycast, multicast } return",
				"meta l4proto tcp tproxy ip to :" + tc.port + " meta mark set meta mark | 0x0001 counter accept",
				"meta l4proto udp tproxy ip to :" + tc.port + " meta mark set meta mark | 0x0001 counter accept",
			} {
				if !strings.Contains(prerouting, want) {
					t.Fatalf("missing prerouting rule %q in:\n%s", want, prerouting)
				}
			}
			for _, want6 := range []string{
				"meta l4proto tcp tproxy ip6 to :" + tc.port + " meta mark set meta mark | 0x0001 counter accept",
				"meta l4proto udp tproxy ip6 to :" + tc.port + " meta mark set meta mark | 0x0001 counter accept",
			} {
				has := strings.Contains(prerouting, want6)
				if (tc.ipv6 == "1") != has {
					t.Fatalf("ipv6=%s rule %q presence=%t in:\n%s", tc.ipv6, want6, has, prerouting)
				}
			}

			// Guard must live inside inet table policygate_tproxy so both IPv4 and IPv6
			// direct connections to the dual-stack TProxy listener are dropped even when ENABLE_IPV6=0,
			// while normal TProxy traffic (non-local daddr + TPROXY_MARK 0x0001) passes cleanly.
			inputChain := extractBlock(t, tproxyTable, "    chain input {\n", "    }\n")
			for _, want := range []string{
				"type filter hook input priority filter; policy accept;",
				"meta l4proto { tcp, udp } th dport " + tc.port + " fib daddr type { local, broadcast, anycast, multicast } counter drop",
				"meta l4proto { tcp, udp } th dport " + tc.port + " meta mark & 0x0001 != 0x0001 counter drop",
			} {
				if strings.Count(inputChain, want) != 1 {
					t.Fatalf("expected input rule %q once in:\n%s", want, inputChain)
				}
			}
			if strings.Contains(inputChain, "th dport "+tc.port+" counter drop") {
				t.Fatalf("input chain must not unconditionally drop TProxy-marked remote traffic on port %s:\n%s", tc.port, inputChain)
			}

			outputChain := extractBlock(t, tproxyTable, "    chain output {\n", "    }\n")
			for _, want := range []string{
				"type filter hook output priority filter; policy accept;",
				"meta l4proto { tcp, udp } th dport " + tc.port + " fib daddr type { local, broadcast, anycast, multicast } counter drop",
			} {
				if strings.Count(outputChain, want) != 1 {
					t.Fatalf("expected output rule %q once in:\n%s", want, outputChain)
				}
			}
			if strings.Contains(outputChain, "th dport "+tc.port+" counter drop") {
				t.Fatalf("output chain must not drop outbound connections to remote servers on port %s:\n%s", tc.port, outputChain)
			}

			// clear deletes inet policygate_tproxy atomically, removing prerouting/input/output together.
			clearOut := runDataplane(t, "clear", env...)
			if strings.Count(clearOut, "delete table inet policygate_tproxy") != 1 {
				t.Fatalf("expected atomic deletion of policygate_tproxy on clear:\n%s", clearOut)
			}
		})
	}

	t.Run("non-tproxy modes omit guard", func(t *testing.T) {
		for _, env := range [][]string{
			{"GATEWAY_NETWORK_MODE=side_router", "GATEWAY_PROXY_ENGINE=tun"},
			{"GATEWAY_NETWORK_MODE=none", "GATEWAY_PROXY_ENGINE=tproxy"},
		} {
			out := runDataplane(t, "apply", env...)
			if strings.Contains(out, "policygate_tproxy") || strings.Contains(out, "th dport 7895") {
				t.Fatalf("unexpected tproxy guard for %v:\n%s", env, out)
			}
		}
	})

	t.Run("invalid tproxy port fails closed", func(t *testing.T) {
		for _, bad := range []string{"0", "65536", "100000", "99999999999999999999", "07895", "abc", "7895; drop"} {
			out, err := runDataplaneRaw(t, "apply",
				"GATEWAY_NETWORK_MODE=side_router",
				"GATEWAY_PROXY_ENGINE=tproxy",
				"GATEWAY_TPROXY_PORT="+bad,
			)
			if err == nil {
				t.Fatalf("expected error for GATEWAY_TPROXY_PORT=%q, got output:\n%s", bad, out)
			}
		}
		// clear does not require a valid apply port so cleanup always succeeds.
		clearOut := runDataplane(t, "clear",
			"GATEWAY_NETWORK_MODE=side_router",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"GATEWAY_TPROXY_PORT=invalid",
		)
		if !strings.Contains(clearOut, "delete table inet policygate_tproxy") {
			t.Fatalf("expected clear to delete policygate_tproxy:\n%s", clearOut)
		}
	})
}
