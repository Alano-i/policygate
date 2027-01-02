package contract

import (
	"os"
	"os/exec"
	"path/filepath"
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
 "-4 -o addr show dev transit0 primary")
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
		"GATEWAY_DATAPLANE_STATE_DIR=" + t.TempDir(),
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
		{"floating address first", "1053", "udp", []string{"TRANSIT_ADDRS=2: transit0 inet 192.0.2.250/32 scope global noprefixroute transit0\n2: transit0 inet 192.0.2.2/24 scope global transit0"}, true},
		{"NetworkManager after floating address", "1053", "udp", []string{"TRANSIT_ADDRS=2: transit0 inet 192.0.2.250/32 scope global noprefixroute transit0\n2: transit0 inet 192.0.2.2/24 brd 192.0.2.255 scope global noprefixroute transit0"}, true},
		{"prefer ordinary primary", "1053", "udp", []string{"TRANSIT_ADDRS=2: transit0 inet 192.0.2.250/24 scope global noprefixroute transit0\n2: transit0 inet 192.0.2.2/24 scope global transit0"}, true},
		{"only host route", "1053", "udp", []string{"TRANSIT_ADDRS=2: transit0 inet 192.0.2.2/32 scope global noprefixroute transit0"}, true},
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

func runDataplaneWithStubs(t *testing.T, action, stubs string, env ...string) (string, error) {
	t.Helper()
	script, err := os.ReadFile("../../scripts/policygate-dataplane.sh")
	if err != nil {
		t.Fatal(err)
	}
	source := strings.Replace(string(script), "\nvalidate_tables\n", "\n"+stubs+"\nvalidate_tables\n", 1)
	if source == string(script) {
		t.Fatal("missing dataplane dispatch")
	}
	cmd := exec.Command("sh", "-s", "--", action)
	cmd.Stdin = strings.NewReader(source)
	cmd.Env = append([]string{
		"PATH=/usr/bin:/bin",
		"GATEWAY_DATAPLANE_STATE_DIR=" + t.TempDir(),
		"GATEWAY_LAN_IFACE=lan0",
		"GATEWAY_TRANSIT_IFACE=transit0",
		"GATEWAY_PBR_GW=192.0.2.1",
	}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestDataplanePBRReadyRetry(t *testing.T) {
	dir := t.TempDir()
	const stubs = `
exec 3>&1
apply_sysctls() { :; }
sleep() { echo "SLEEP:$*" >&3; }
ip() {
  case "$*" in
    *"rule del"*) echo "No such process" >&2; return 1 ;;
    "-4 route get 192.0.2.1")
      n=0
      [ -f "$STATE_DIR/route_get_n" ] && n="$(cat "$STATE_DIR/route_get_n")"
      n=$((n + 1))
      printf '%s\n' "$n" > "$STATE_DIR/route_get_n"
      if [ "$n" -le "${FAIL_ROUTE_GET:-0}" ]; then
        echo "RTNETLINK answers: Network is unreachable" >&2
        return 2
      fi
      echo "192.0.2.1 dev transit0 src 192.0.2.2 uid 0"
      return 0 ;;
    "-4 route replace default via 192.0.2.1 dev transit0 table 90")
      n=0
      [ -f "$STATE_DIR/route_rep_n" ] && n="$(cat "$STATE_DIR/route_rep_n")"
      n=$((n + 1))
      printf '%s\n' "$n" > "$STATE_DIR/route_rep_n"
      if [ "$n" -le "${FAIL_ROUTE_REP:-0}" ]; then
        echo "Error: Nexthop has invalid gateway." >&2
        return 2
      fi
      echo "IP:$*" >&3
      return 0 ;;
    "-4 -o addr show")
      n=0
      [ -f "$STATE_DIR/lan_addr_n" ] && n="$(cat "$STATE_DIR/lan_addr_n")"
      n=$((n + 1))
      printf '%s\n' "$n" > "$STATE_DIR/lan_addr_n"
      if [ "$n" -gt "${FAIL_LAN_ADDR:-0}" ]; then
        echo "2: lan0 inet 198.51.100.2/24 scope global lan0"
      fi
      echo "3: transit0 inet 192.0.2.2/24 scope global transit0"
      return 0 ;;
    *)
      echo "IP:$*" >&3
      return 0 ;;
  esac
}
nft() {
  case "$*" in
    "-a list chain "*" filter DOCKER-USER") return 1 ;;
    "-f -") cat >/dev/null; echo "NFT:apply" >&3 ;;
    *) echo "NFT:$*" >&3 ;;
  esac
}
`

	t.Run("immediate success has zero sleep", func(t *testing.T) {
		state := t.TempDir()
		out, err := runDataplaneWithStubs(t, "apply", stubs,
			"STATE_DIR="+state,
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if strings.Contains(out, "SLEEP:") {
			t.Fatalf("expected zero sleeps on immediate success, got:\n%s", out)
		}
		if !strings.Contains(out, "IP:-4 route replace default via 192.0.2.1 dev transit0 table 90") {
			t.Fatalf("expected ip -4 route replace call, got:\n%s", out)
		}
	})

	t.Run("transient nexthop error retries and succeeds", func(t *testing.T) {
		state := t.TempDir()
		out, err := runDataplaneWithStubs(t, "apply", stubs,
			"STATE_DIR="+state,
			"FAIL_ROUTE_REP=2",
			"GATEWAY_PBR_READY_RETRIES=5",
			"GATEWAY_PBR_READY_INTERVAL=1",
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
		)
		if err != nil {
			t.Fatalf("expected retry success, got %v\n%s", err, out)
		}
		if got := strings.Count(out, "SLEEP:1"); got != 2 {
			t.Fatalf("expected 2 retries/sleeps, got %d:\n%s", got, out)
		}
	})

	t.Run("auto transit route get retries and succeeds", func(t *testing.T) {
		state := t.TempDir()
		out, err := runDataplaneWithStubs(t, "apply", stubs,
			"STATE_DIR="+state,
			"FAIL_ROUTE_GET=2",
			"GATEWAY_TRANSIT_IFACE=auto",
			"GATEWAY_LAN_IFACE=auto",
			"GATEWAY_PBR_READY_RETRIES=5",
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
		)
		if err != nil {
			t.Fatalf("expected auto transit retry success, got %v\n%s", err, out)
		}
		if got := strings.Count(out, "SLEEP:1"); got != 2 {
			t.Fatalf("expected 2 sleeps for auto transit resolve, got %d:\n%s", got, out)
		}
	})

	t.Run("auto lan waits using shared pbr retry budget", func(t *testing.T) {
		state := t.TempDir()
		out, err := runDataplaneWithStubs(t, "apply", stubs,
			"STATE_DIR="+state,
			"FAIL_ROUTE_GET=1",
			"FAIL_LAN_ADDR=2",
			"GATEWAY_TRANSIT_IFACE=auto",
			"GATEWAY_LAN_IFACE=auto",
			"GATEWAY_PBR_READY_RETRIES=5",
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
		)
		if err != nil {
			t.Fatalf("expected auto lan retry success, got %v\n%s", err, out)
		}
		if got := strings.Count(out, "SLEEP:1"); got != 3 {
			t.Fatalf("expected 3 total sleeps (1 transit + 2 lan), got %d:\n%s", got, out)
		}
	})

	t.Run("retries exhausted fails closed with real error", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "apply", stubs,
			"STATE_DIR="+dir,
			"FAIL_ROUTE_REP=99",
			"GATEWAY_PBR_READY_RETRIES=2",
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
		)
		if err == nil {
			t.Fatalf("expected fail-closed non-zero exit, got:\n%s", out)
		}
		if !strings.Contains(out, "Error: Nexthop has invalid gateway.") {
			t.Fatalf("expected original ip error in output, got:\n%s", out)
		}
		if got := strings.Count(out, "SLEEP:1"); got != 2 {
			t.Fatalf("expected 2 sleeps before failing closed, got %d:\n%s", got, out)
		}
	})

	t.Run("retries=0 fails immediately without sleep", func(t *testing.T) {
		state := t.TempDir()
		out, err := runDataplaneWithStubs(t, "apply", stubs,
			"STATE_DIR="+state,
			"FAIL_ROUTE_REP=1",
			"GATEWAY_PBR_READY_RETRIES=0",
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
		)
		if err == nil {
			t.Fatalf("expected immediate failure with retries=0, got:\n%s", out)
		}
		if strings.Contains(out, "SLEEP:") {
			t.Fatalf("expected zero sleeps when retries=0, got:\n%s", out)
		}
	})
}

func TestDataplaneReconcile(t *testing.T) {
	const stubs = `
exec 3>&1
apply_sysctls() { echo "SYSCTL" >&3; }
ip() {
  case "$*" in
    "-4 route get 192.0.2.1")
      if [ "${FAIL_TRANSIT_RESOLVE:-0}" = "1" ]; then
        echo "RTNETLINK answers: Network is unreachable" >&2
        return 2
      fi
      echo "192.0.2.1 dev ${TRANSIT_DEV:-transit0}" ;;
    "-4 -o addr show") echo "2: ${LAN_DEV:-lan0} inet 192.168.1.2/24" ;;
    "-4 -N rule show"|"-4 rule show")
      [ -n "${RULES_V4:-}" ] && printf '%s\n' "$RULES_V4"
      return 0 ;;
    "-6 -N rule show"|"-6 rule show")
      [ -n "${RULES_V6:-}" ] && printf '%s\n' "$RULES_V6"
      return 0 ;;
    "-4 route show table 90")
      [ -n "${ROUTE_90:-}" ] && printf '%s\n' "$ROUTE_90"
      return 0 ;;
    "-4 route show table 100")
      [ -n "${ROUTE_100_V4:-}" ] && printf '%s\n' "$ROUTE_100_V4"
      return 0 ;;
    "-6 route show table 100")
      [ -n "${ROUTE_100_V6:-}" ] && printf '%s\n' "$ROUTE_100_V6"
      return 0 ;;
    "-4 route show table 101")
      [ -n "${ROUTE_101:-}" ] && printf '%s\n' "$ROUTE_101"
      return 0 ;;
    *"rule del"*)
      echo "IP:$*" >&3
      echo "No such process" >&2
      return 1 ;;
    "link show tun0")
      [ "${HAS_TUN_LINK:-1}" = "1" ] && return 0 || return 1 ;;
    *)
      echo "IP:$*" >&3
      return 0 ;;
  esac
}
nft() {
  case "$*" in
    "list table inet policygate_pbr")
      [ "${HAS_PBR_TABLE:-1}" = "1" ] && return 0 || return 1 ;;
    "list table inet policygate_tproxy")
      [ "${HAS_TPROXY_TABLE:-1}" = "1" ] && return 0 || return 1 ;;
    "list table inet policygate_tun")
      [ "${HAS_TUN_TABLE:-1}" = "1" ] && return 0 || return 1 ;;
    "-a list chain "*" filter DOCKER-USER") return 1 ;;
    "-f -")
      echo "NFT_APPLY_BEGIN" >&3
      cat >&3
      echo "NFT_APPLY_END" >&3 ;;
    *) echo "NFT:$*" >&3 ;;
  esac
}
`

	t.Run("PBR auto interfaces survive bounce and rebuild on rename", func(t *testing.T) {
		dir := t.TempDir()
		state := filepath.Join(dir, "dataplane-ifaces.state")
		run := func(action, transit, lan string) string {
			t.Helper()
			out, err := runDataplaneWithStubs(t, action, stubs,
				"GATEWAY_DATAPLANE_STATE_DIR="+dir, "GATEWAY_TRANSIT_IFACE=auto", "GATEWAY_LAN_IFACE=auto",
				"TRANSIT_DEV="+transit, "LAN_DEV="+lan, "GATEWAY_LAN_IP=192.168.1.2")
			if err != nil {
				t.Fatalf("%s failed: %v\n%s", action, err, out)
			}
			if action != "clear" {
				if raw, err := os.ReadFile(state); err != nil || string(raw) != transit+" "+lan+"\n" {
					t.Fatalf("%s recorded %q: %v", action, raw, err)
				}
			}
			return out
		}
		run("apply", "transit0", "lan0")
		for _, tc := range []struct {
			transit, lan string
			rebuild      bool
		}{
			{"transit0", "lan0", false},
			{"br.10", "lan0", true},
			{"br.10", "lan1", true},
			{"br.10", "lan1", false},
		} {
			out := run("reconcile", tc.transit, tc.lan)
			if !strings.Contains(out, "route replace default via 192.0.2.1 dev "+tc.transit+" table 90") ||
				strings.Contains(out, "NFT_APPLY_BEGIN") != tc.rebuild {
				t.Fatalf("unexpected repair for %+v:\n%s", tc, out)
			}
			if tc.rebuild {
				for _, want := range []string{"table inet policygate_pbr", "table inet policygate_tproxy",
					"iifname != \"" + tc.transit + "\" return", "dnat ip to 192.168.1.2:1053"} {
					if !strings.Contains(out, want) {
						t.Fatalf("missing %q after interface change:\n%s", want, out)
					}
				}
			}
		}
		run("clear", "br.10", "lan1")
		run("clear", "br.10", "lan1")
		if _, err := os.Stat(state); !os.IsNotExist(err) {
			t.Fatalf("clear left interface state: %v", err)
		}
	})

	t.Run("state write failure only warns", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runDataplaneWithStubs(t, "apply", stubs, "GATEWAY_DATAPLANE_STATE_DIR="+file)
		if err != nil || !strings.Contains(out, "WARN: unable to record") {
			t.Fatalf("apply should only warn: %v\n%s", err, out)
		}
	})

	t.Run("pbr_return only missing table 90 route leaves healthy tproxy rule and route untouched", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"GATEWAY_ENABLE_IPV6=1",
			"HAS_PBR_TABLE=1",
			"HAS_TPROXY_TABLE=1",
			"ROUTE_90=",
			"ROUTE_100_V4=local default dev lo scope host",
			"ROUTE_100_V6=local default dev lo metric 1024 pref medium",
			"RULES_V4=1000: from all fwmark 0x1/0x1 lookup 100\n2000: from all fwmark 0x1000/0x1000 lookup 90",
			"RULES_V6=1000: from all fwmark 0x1/0x1 lookup 100",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if strings.Contains(out, "NFT_APPLY_BEGIN") || strings.Contains(out, "delete table") || strings.Contains(out, "SYSCTL") {
			t.Fatalf("reconcile must not rebuild nftables or sysctls when tables exist:\n%s", out)
		}
		if !strings.Contains(out, "IP:-4 route replace default via 192.0.2.1 dev transit0 table 90") {
			t.Fatalf("expected missing table 90 route to be restored:\n%s", out)
		}
		for _, forbidden := range []string{
			"rule del",
			"rule add",
			"table 100",
		} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("reconcile must not touch healthy rules/routes (%q found):\n%s", forbidden, out)
			}
		}
	})

	t.Run("pbr_return tables present restores all missing routes and rules without deleting rules", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"GATEWAY_ENABLE_IPV6=1",
			"HAS_PBR_TABLE=1",
			"HAS_TPROXY_TABLE=1",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if strings.Contains(out, "NFT_APPLY_BEGIN") || strings.Contains(out, "delete table") || strings.Contains(out, "SYSCTL") || strings.Contains(out, "rule del") {
			t.Fatalf("reconcile must not rebuild nftables or delete absent rules:\n%s", out)
		}
		for _, want := range []string{
			"IP:-4 route replace default via 192.0.2.1 dev transit0 table 90",
			"IP:-4 rule add pref 2000 fwmark 0x1000/0x1000 lookup 90",
			"IP:-4 route replace local default dev lo table 100",
			"IP:-4 rule add pref 1000 fwmark 0x0001/0x0001 lookup 100",
			"IP:-6 route replace local default dev lo table 100",
			"IP:-6 rule add pref 1000 fwmark 0x0001/0x0001 lookup 100",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in reconcile output:\n%s", want, out)
			}
		}
	})

	t.Run("pbr_return missing table falls back to full apply", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"HAS_PBR_TABLE=0",
			"HAS_TPROXY_TABLE=1",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if !strings.Contains(out, "SYSCTL") || !strings.Contains(out, "table inet policygate_pbr") || !strings.Contains(out, "table inet policygate_tproxy") {
			t.Fatalf("expected full fallback apply when pbr table missing:\n%s", out)
		}
	})

	t.Run("pbr_return clear flushes table 90 even when auto transit interface is down", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "clear", stubs,
			"GATEWAY_NETWORK_MODE=pbr_return",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"GATEWAY_TRANSIT_IFACE=auto",
			"FAIL_TRANSIT_RESOLVE=1",
		)
		if err != nil {
			t.Fatalf("clear must succeed and flush table 90 even when transit iface is down: %v\n%s", err, out)
		}
		for _, want := range []string{
			"NFT:delete table inet policygate_pbr",
			"IP:-4 route del default via 192.0.2.1 table 90",
			"IP:-4 route flush table 90",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("expected %q during down-iface clear:\n%s", want, out)
			}
		}
	})

	t.Run("side_router tproxy tables present restores only routes and rules", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=side_router",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"HAS_TPROXY_TABLE=1",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if strings.Contains(out, "NFT_APPLY_BEGIN") {
			t.Fatalf("unexpected nft rebuild in side_router tproxy reconcile:\n%s", out)
		}
		if !strings.Contains(out, "IP:-4 route replace local default dev lo table 100") {
			t.Fatalf("missing tproxy route restore:\n%s", out)
		}
	})

	t.Run("side_router tproxy missing table falls back to full apply", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=side_router",
			"GATEWAY_PROXY_ENGINE=tproxy",
			"HAS_TPROXY_TABLE=0",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if !strings.Contains(out, "SYSCTL") || !strings.Contains(out, "table inet policygate_tproxy") {
			t.Fatalf("expected full fallback apply when tproxy table missing:\n%s", out)
		}
	})

	t.Run("side_router tun table present restores rule and route when tun up", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=side_router",
			"GATEWAY_PROXY_ENGINE=tun",
			"HAS_TUN_TABLE=1",
			"HAS_TUN_LINK=1",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if strings.Contains(out, "NFT_APPLY_BEGIN") {
			t.Fatalf("unexpected nft rebuild in side_router tun reconcile:\n%s", out)
		}
		for _, want := range []string{
			"IP:-4 rule add pref 1100 fwmark 0x0002/0x0002 lookup 101",
			"IP:-4 route replace default dev tun0 table 101",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in tun reconcile output:\n%s", want, out)
			}
		}
	})

	t.Run("side_router tun missing table falls back to full apply", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=side_router",
			"GATEWAY_PROXY_ENGINE=tun",
			"HAS_TUN_TABLE=0",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if !strings.Contains(out, "SYSCTL") || !strings.Contains(out, "table inet policygate_tun") {
			t.Fatalf("expected full fallback apply when tun table missing:\n%s", out)
		}
	})

	t.Run("none mode is a no-op", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "reconcile", stubs,
			"GATEWAY_NETWORK_MODE=none",
		)
		if err != nil {
			t.Fatalf("unexpected error in none mode: %v\n%s", err, out)
		}
		if strings.Contains(out, "IP:") || strings.Contains(out, "NFT") || strings.Contains(out, "SYSCTL") {
			t.Fatalf("mode=none reconcile must not touch rules/routes:\n%s", out)
		}
	})
}

func TestDataplaneRAACLGatewayMgmtPorts(t *testing.T) {
	const stubs = `
exec 3>&1
nft() {
  case "$*" in
    "-f -")
      echo "NFT_BEGIN" >&3
      cat >&3
      echo "NFT_END" >&3 ;;
    *) echo "NFT:$*" >&3 ;;
  esac
}
`

	t.Run("default off leaves local drop first with zero host exceptions", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "ra-acl-apply", stubs,
			"GATEWAY_LAN_IP=192.0.2.10",
			"GATEWAY_RA_LAN_CIDRS_V4=192.0.2.0/24",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		if strings.Contains(out, "fib daddr type local meta l4proto tcp") {
			t.Fatalf("default off must not emit host mgmt accept rule:\n%s", out)
		}
		if !strings.Contains(out, "fib daddr type { local, broadcast, anycast, multicast } counter drop") {
			t.Fatalf("missing local drop rule:\n%s", out)
		}
	})

	t.Run("opt-in IPv4 auto falls back to GATEWAY_LAN_IP and keeps host in protected drop", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "ra-acl-apply", stubs,
			"GATEWAY_LAN_IP=192.0.2.10",
			"GATEWAY_RA_LAN_CIDRS_V4=192.0.2.0/24",
			"GATEWAY_RA_GATEWAY_MGMT_PORTS=8080, 22, 8080",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		wantRule := "meta mark & 0x4200 == 0x4200 fib daddr type local meta l4proto tcp ip daddr { 192.0.2.10/32 } tcp dport { 8080, 22 } counter accept"
		idxAccept := strings.Index(out, wantRule)
		idxDrop := strings.Index(out, "fib daddr type { local, broadcast, anycast, multicast } counter drop")
		if idxAccept < 0 || idxDrop < 0 || idxAccept >= idxDrop {
			t.Fatalf("expected TCP host mgmt accept strictly before local drop:\n%s", out)
		}
		if strings.Contains(out, "0x8200") && strings.Contains(out, "0x8200 fib daddr type local") {
			t.Fatalf("ra-exit mark 0x8200 must never receive local host exception:\n%s", out)
		}
		if got := strings.Count(out, "192.0.2.10/32"); got != 2 {
			t.Fatalf("expected 192.0.2.10/32 once in accept and once (deduped) in protected drop, got %d:\n%s", got, out)
		}
	})

	t.Run("opt-in explicit IPv4 and IPv6 hosts emit dual-stack TCP rules and preserve protected drop", func(t *testing.T) {
		out, err := runDataplaneWithStubs(t, "ra-acl-apply", stubs,
			"GATEWAY_LAN_IP=192.0.2.10",
			"GATEWAY_RA_LAN_CIDRS_V4=192.0.2.0/24",
			"GATEWAY_RA_GATEWAY_MGMT_PORTS=8080",
			"GATEWAY_RA_GATEWAY_HOSTS_V4=192.0.2.10,198.51.100.4/32",
			"GATEWAY_RA_GATEWAY_HOSTS_V6=2001:db8::10/128",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v\n%s", err, out)
		}
		for _, want := range []string{
			"meta mark & 0x4200 == 0x4200 fib daddr type local meta l4proto tcp ip daddr { 192.0.2.10/32, 198.51.100.4/32 } tcp dport { 8080 } counter accept",
			"meta mark & 0x4200 == 0x4200 fib daddr type local meta l4proto tcp ip6 daddr { 2001:db8::10/128 } tcp dport { 8080 } counter accept",
			"198.51.100.4/32",
			"2001:db8::10/128",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in nft output:\n%s", want, out)
			}
		}
		localDropIdx := strings.Index(out, "fib daddr type { local, broadcast, anycast, multicast } counter drop")
		if localDropIdx < 0 {
			t.Fatalf("missing local drop rule in nft output:\n%s", out)
		}
		afterLocalDrop := out[localDropIdx:]
		for _, host := range []string{"198.51.100.4/32", "2001:db8::10/128"} {
			if got := strings.Count(out, host); got != 2 {
				t.Fatalf("expected %s twice (accept + protected drop), got %d:\n%s", host, got, out)
			}
			if !strings.Contains(afterLocalDrop, host) {
				t.Fatalf("expected %s in protected drop after local drop rule:\n%s", host, out)
			}
		}
	})

	t.Run("fail-closed on forbidden ports, invalid hosts, or empty host set", func(t *testing.T) {
		cases := []struct {
			name string
			env  []string
		}{
			{"port 53", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_RA_GATEWAY_MGMT_PORTS=53"}},
			{"port 1053", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_RA_GATEWAY_MGMT_PORTS=1053"}},
			{"port 7890", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_RA_GATEWAY_MGMT_PORTS=7890"}},
			{"port 7895", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_RA_GATEWAY_MGMT_PORTS=7895"}},
			{"port 9095", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_RA_GATEWAY_MGMT_PORTS=9095"}},
			{"custom DNS_PORT", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_DNS_PORT=5353", "GATEWAY_RA_GATEWAY_MGMT_PORTS=5353"}},
			{"custom TPROXY_PORT", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_TPROXY_PORT=7899", "GATEWAY_RA_GATEWAY_MGMT_PORTS=7899"}},
			{"custom GATEWAY_CTL_LISTEN", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_CTL_LISTEN=127.0.0.1:9099", "GATEWAY_RA_GATEWAY_MGMT_PORTS=9099"}},
			{"builtin DNS alongside custom DNS_PORT", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_DNS_PORT=1054", "GATEWAY_BUILTIN_DNS_ENABLED=1", "GATEWAY_BUILTIN_DNS_LISTEN=:5353", "GATEWAY_RA_GATEWAY_MGMT_PORTS=5353"}},
			{"leading zero port", []string{"GATEWAY_LAN_IP=192.0.2.10", "GATEWAY_RA_GATEWAY_MGMT_PORTS=08080"}},
			{"loopback v4", []string{"GATEWAY_RA_GATEWAY_HOSTS_V4=127.0.0.1/32", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"link-local v4", []string{"GATEWAY_RA_GATEWAY_HOSTS_V4=169.254.169.254/32", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"fakeip v4", []string{"GATEWAY_RA_GATEWAY_HOSTS_V4=198.18.0.1/32", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"subnet v4", []string{"GATEWAY_RA_GATEWAY_HOSTS_V4=192.0.2.0/24", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"loopback v6", []string{"GATEWAY_RA_GATEWAY_HOSTS_V6=::1/128", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"link-local v6", []string{"GATEWAY_RA_GATEWAY_HOSTS_V6=fe80::1/128", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"multicast v6", []string{"GATEWAY_RA_GATEWAY_HOSTS_V6=ff02::1/128", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"4-in-6", []string{"GATEWAY_RA_GATEWAY_HOSTS_V6=::ffff:192.0.2.10/128", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"metadata v6", []string{"GATEWAY_RA_GATEWAY_HOSTS_V6=fd00:ec2::254/128", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"subnet v6", []string{"GATEWAY_RA_GATEWAY_HOSTS_V6=2001:db8::/64", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
			{"missing host IP", []string{"GATEWAY_LAN_IP=", "GATEWAY_RA_GATEWAY_MGMT_PORTS=8080"}},
		}
		for _, tc := range cases {
			out, err := runDataplaneWithStubs(t, "ra-acl-apply", stubs, tc.env...)
			if err == nil {
				t.Fatalf("case %q expected fail-closed non-zero exit, got:\n%s", tc.name, out)
			}
			if strings.Contains(out, "NFT_BEGIN") {
				t.Fatalf("case %q must fail before calling nft:\n%s", tc.name, out)
			}
		}
	})
}
