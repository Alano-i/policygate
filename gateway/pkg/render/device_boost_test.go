package render

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestGatewayDeviceRoutes(t *testing.T) {
	for _, version := range []string{"1.12.25", "1.13.6", "1.14.9"} {
		t.Run(version, func(t *testing.T) {
			raw, err := Render([]byte(`{
                "compat":"` + version + `",
                "proxies":[{"type":"socks","tag":"sample","server":"10.0.0.1","server_port":443}],
                "overlay":{"route_prepend_rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"},{"port":53,"action":"hijack-dns"}]},
                "config":{
                    "route":{"rules":[{"domain":"example.test","outbound":"sample"}]},
                    "client_routes":[{"match":{"source_ip_cidr":["192.168.1.0/24"]},"to":"direct"}],
                    "rules":[{"type":"inline","tag":"site","domain":["example.test"],"outbound":"sample"}]
                }
            }`))
			var result struct{ Content string }
			if err != nil || json.Unmarshal(raw, &result) != nil {
				t.Fatal(err)
			}
			base := []byte(result.Content)
			for _, bad := range []string{"GLOBAL", helper, "sample", "block", "dns-out", "REJECT", "ra-exit", "missing"} {
				if slices.Contains(DeviceTargets(base), bad) {
					t.Fatal(bad)
				}
			}
			boosted, e := WithDeviceRoutes(base, []DeviceRoute{{netip.MustParsePrefix("192.168.1.0/25"), direct}, {netip.MustParsePrefix("192.168.1.50/32"), auto}})
			if e != nil {
				t.Fatal(e)
			}
			val, err := decode(json.NewDecoder(bytes.NewReader(boosted)), 0)
			if err != nil {
				t.Fatal(err)
			}
			route := asObj(val).sub("route")
			rules := route.objects("rules")
			if len(rules) != 12 || rules[1].s("action") != "hijack-dns" || rules[2].s("action") != "hijack-dns" ||
				!rules[3].yes("ip_is_private") || rules[3].s("outbound") != direct || rules[4].s("clash_mode") != "direct" || rules[5].s("clash_mode") != "global" ||
				!rules[6].has("ip_cidr") || len(rules[6].list("source_ip_cidr")) != 2 || rules[6].s("outbound") != direct ||
				rules[7].s("source_ip_cidr") != "192.168.1.50/32" || rules[7].s("outbound") != auto ||
				rules[8].s("source_ip_cidr") != "192.168.1.0/25" || !rules[9].has("domain") || rules[10].s("source_ip_cidr") != "192.168.1.0/24" ||
				!rules[11].has("rule_set") || route.s("final") == "" {
				t.Fatal(pretty(route))
			}
			if dir := os.Getenv("POLICYGATE_KERNEL_DIR"); dir != "" {
				path := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, boosted, 0600); err != nil {
					t.Fatal(err)
				}
				out, err := exec.Command(filepath.Join(dir, "sing-box-"+version), "check", "-c", path).CombinedOutput()
				if err != nil || len(bytes.TrimSpace(out)) != 0 {
					t.Fatalf("check: %v %s", err, out)
				}
				t.Log("sing-box check passed without output")
			}
		})
	}
}
