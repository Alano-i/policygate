package publish

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/pkg/render"
)

func TestAdvancedClients(t *testing.T) {
	var p api.M
	if err := yaml.Unmarshal([]byte(`
settings: {bittorrent_direct: true, block_quic: true}
regions: {list: []}
scenes: []
routes:
 - {ip_cidr: ["192.0.2.0/24", "2001:db8::/32"], to: REJECT}
 - {port: [80], port_range: ["6881-6889"], to: REJECT}
 - {network: udp, port: [443], to: DIRECT}
 - {network: tcp, to: REJECT}
 - {protocol: [ssh], port: [22], to: REJECT}
 - {tag: sample, domain_suffix: [example.test], network: tcp, port: [8443], to: REJECT}
 - {ip_cidr: ["192.0.2.0/24"], port: [443], to: REJECT}
 - {ip_cidr: ["2001:db8::/32"], network: udp, to: REJECT}
 - {ip_cidr: ["192.0.2.0/24", "2001:db8::/32"], port: [80,443], to: REJECT}
 - {geoip: cn, network: tcp, to: REJECT}
client_routes:
 - {tag: sample-client, match: {source_ip_cidr: ["192.0.2.1"]}, to: DIRECT}
final: DIRECT
`), &p); err != nil {
		t.Fatal(err)
	}
	c := compiler.ForPublish(p, nil)
	if !c.OK {
		t.Fatal(c.Errors)
	}
	for _, target := range []string{"singbox", "clash", "surge"} {
		req, _ := json.Marshal(api.M{
			"config": c.Rules,
			"target": target,
			"overlay": api.M{"route_prepend_rules": []api.M{
				{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}},
				{"action": "hijack-dns", "protocol": "dns"},
			}},
		})
		data, err := render.Render(req)
		var response api.M
		if err != nil || json.Unmarshal(data, &response) != nil {
			t.Fatal(err)
		}
		raw := api.S(response, "content")
		const direct = "🎯 全球直连"
		if target == "singbox" {
			doc := singbox(raw, api.M{})
			rules := api.Arr(api.Obj(doc["route"])["rules"])
			if len(rules) != 19 {
				t.Fatal(raw)
			}
			if !slices.Contains(api.Strings(api.Obj(rules[0])["sniffer"]), "bittorrent") ||
				api.Obj(rules[4])["clash_mode"] != "global" || api.Obj(rules[5])["protocol"] != "bittorrent" || api.Obj(rules[5])["outbound"] != direct ||
				api.Obj(rules[6])["action"] != "reject" || api.Obj(rules[6])["protocol"] != "quic" || api.Obj(rules[6])["port"] != nil ||
				api.Obj(rules[7])["action"] != "reject" || api.Obj(rules[7])["network"] != "udp" || api.Obj(rules[7])["port"] != float64(443) || api.Obj(rules[7])["protocol"] != nil ||
				api.Obj(rules[8])["source_ip_cidr"] == nil || api.Obj(rules[9])["ip_cidr"] == nil || !slices.Equal(api.Strings(api.Obj(rules[10])["port_range"]), []string{"6881:6889"}) ||
				api.Obj(rules[11])["network"] != "udp" || api.Obj(rules[13])["protocol"] == nil || api.Obj(rules[14])["rule_set"] != "sample" {
				t.Fatal(raw)
			}
			withPort, withNetwork := api.Obj(rules[15]), api.Obj(rules[16])
			if !slices.Equal(api.Strings(withPort["ip_cidr"]), []string{"192.0.2.0/24"}) ||
				!slices.Equal(api.Arr(withPort["port"]), []any{float64(443)}) ||
				!slices.Equal(api.Strings(withNetwork["ip_cidr"]), []string{"2001:db8::/32"}) ||
				withNetwork["network"] != "udp" || api.Obj(rules[18])["rule_set"] != "geoip-cn" {
				t.Fatal(rules[15:])
			}
			continue
		}
		network, port, reject := "NETWORK", "DST-PORT", "REJECT"
		if target == "surge" {
			if !surge(raw, "") {
				t.Fatal(raw)
			}
			network, port, reject = "PROTOCOL", "DEST-PORT", "REJECT-NO-DROP"
		} else if !clash(raw, "") {
			t.Fatal(raw)
		}
		udp := "AND,((" + network + ",UDP),(" + port + ",443)),"
		for _, want := range []string{
			udp + reject,
			"AND,((IP-CIDR,192.0.2.0/24,no-resolve),(" + port + ",443)),REJECT",
			"AND,((" + network + ",UDP),(IP-CIDR6,2001:db8::/32,no-resolve)),REJECT",
			"AND,((OR,((IP-CIDR,192.0.2.0/24,no-resolve),(IP-CIDR6,2001:db8::/32,no-resolve))),(OR,((" + port + ",80),(" + port + ",443)))),REJECT",
			",no-resolve),(" + network + ",TCP)),REJECT",
			"IP-CIDR,192.0.2.0/24,REJECT,no-resolve",
			"IP-CIDR6,2001:db8::/32,REJECT,no-resolve",
			port + ",80,REJECT",
			port + ",6881-6889,REJECT",
			udp + direct,
			network + ",TCP,REJECT",
			"AND,((DOMAIN-SUFFIX,example.test),(" + network + ",TCP),(" + port + ",8443)),REJECT",
		} {
			if !strings.Contains(raw, want) {
				t.Errorf("%s missing %s\n%s", target, want, raw)
			}
		}
		if strings.Contains(raw, ")),REJECT,no-resolve") || strings.Contains(raw, port+",22,") || strings.Contains(raw, "bittorrent") || strings.Contains(raw, "# [skipped: policy") || strings.Index(raw, udp+reject) > strings.Index(raw, "IP-CIDR,192.0.2.0/24") {
			t.Fatal(raw)
		}
	}
}
