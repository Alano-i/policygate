package compiler

import (
	"slices"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/rulesets"
)

func TestAdvancedValidation(t *testing.T) {
	p := api.M{"regions": api.M{"list": []any{}}, "scenes": []any{}, "routes": []any{}, "final": "DIRECT"}
	for _, key := range []string{"bittorrent_direct", "block_quic"} {
		p["settings"] = api.M{key: "true"}
		if Compile(p).OK {
			t.Fatal("allowed nonboolean", key)
		}
	}
	delete(p, "settings")
	for k, values := range map[string][]any{
		"ip_cidr":    {"192.0.2.1/33", "2001:db8::/129", "example.test", "::1%zone"},
		"port":       {0, 65536, 1.1, "80", true},
		"port_range": {"1", "0:2", "100-10", "1:1", "9:65536", 1},
		"protocol":   {"any", "TCP", true},
		"network":    {"http", "TCP", "", nil},
	} {
		for _, v := range append(values, []any{}) {
			raw := v
			if k != "network" {
				raw = []any{v}
			}
			p["routes"] = []any{api.M{k: raw, "to": "DIRECT"}}
			if Compile(p).OK {
				t.Errorf("accepted %s %v", k, v)
			}
		}
	}
	p["routes"] = []any{
		api.M{"ip_cidr": []any{"192.0.2.1", "2001:db8::a/64"}, "to": "DIRECT"},
		api.M{"port": []any{1, 65535, float64(443)}, "port_range": []any{"6881-6889", "1:65535"}, "network": "udp", "to": "REJECT"},
		api.M{"protocol": []any{"tls"}, "geosite": "test", "to": "REJECT"},
		api.M{"tag": "conditional", "domain_suffix": []any{"example.test"}, "network": "udp", "to": "REJECT"},
		api.M{"tag": "plain", "domain_suffix": []any{"example.test"}, "to": "DIRECT"},
	}
	result := ForPublish(p, nil)
	if !result.OK {
		t.Fatal(result.Errors)
	}
	rules := result.Rules["rules"].([]api.M)
	if !slices.Equal(api.Strings(rules[0]["ip_cidr"]), []string{"192.0.2.1/32", "2001:db8::/64"}) ||
		!slices.Equal(api.Strings(rules[1]["port_range"]), []string{"6881:6889", "1:65535"}) {
		t.Fatal(rules)
	}
	meta, issues := analyze(p)
	if len(issues) != 0 || meta[2]["singbox_only"] != true || meta[2]["surge_ok"] != false {
		t.Fatal(meta, issues)
	}
	sim, err := simulate(p, "www.example.test", nil, &rulesets.Index{})
	if err != nil || sim["target"] != "DIRECT" || sim["decision"] != "conditional" ||
		api.Obj(sim["matched_rule"])["index"] != 4 || api.Obj(sim["preceding_conditions"])["count"] != 3 ||
		len(sim["available_inline_groups"].([]api.M)) != 1 {
		t.Fatal(sim, err)
	}
}
