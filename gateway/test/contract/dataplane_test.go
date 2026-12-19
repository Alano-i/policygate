package contract

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDataplaneForwarding(t *testing.T) {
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
 esac
}
nft() {
 case "$*" in
 "-a list chain "*" filter DOCKER-USER")
   [ "$DOCKER" = yes ] || return 1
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
	run := func(mode, engine, action, ipv6, docker string) string {
		t.Helper()
		cmd := exec.Command("sh", "-s", "--", action)
		cmd.Stdin = strings.NewReader(source)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "GATEWAY_NETWORK_MODE=" + mode, "GATEWAY_PROXY_ENGINE=" + engine,
			"GATEWAY_ENABLE_IPV6=" + ipv6, "DOCKER=" + docker, "GATEWAY_LAN_IFACE=lan0", "GATEWAY_TRANSIT_IFACE=transit0", "GATEWAY_PBR_GW=192.0.2.1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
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
