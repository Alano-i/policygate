package render

import "testing"

func TestExitOutbounds(t *testing.T) {
	type m = map[string]any
	policy := m{"groups": []m{{"id": "group", "children": []string{"empty", "region"}}}, "regions": []m{{"id": "region", "filter": "^hop", "prefer": "2"}}}
	nodes := []m{
		{"tag": "dest", "type": "trojan", "detour": "group", "routing_mark": 1, "domain_strategy": "ipv4_only"},
		{"tag": "hop1", "type": "socks"},
		{"tag": "hop2", "type": "socks", "detour": "edge"},
		{"tag": "edge", "type": "http", "domain_strategy": "ipv4_only", "tls": m{"kernel_tx": true, "kernel_rx": true, "enabled": true}},
	}
	for _, ver := range []string{"1.12.25", "1.13.6", "1.14.9"} {
		out, err := ExitOutbounds(policy, nodes, "dest", ver)
		if err != nil || len(out) != 3 || out[0]["detour"] != "hop2" || out[1]["detour"] != "edge" || out[2]["tag"] != "edge" {
			t.Fatalf("bad slice: %v %v", out, err)
		}
		if out[0]["routing_mark"] != nil || out[0]["domain_strategy"] != nil || out[2]["domain_resolver"].(m)["server"] != "bootstrap" || nodes[0]["detour"] != "group" {
			t.Error("wrong normalization")
		}
		tls := out[2]["tls"].(m)
		if len(tls) != 1 || tls["enabled"] != true || len(nodes[3]["tls"].(m)) != 3 {
			t.Errorf("%s: probe should strip both kernel TLS options without changing the original", ver)
		}
	}
	for _, via := range []string{"missing", "empty", "dest", "group"} {
		nodes[0]["detour"] = via
		if _, err := ExitOutbounds(policy, nodes[:1], "dest", "1.14.9"); err == nil {
			t.Error("unresolved detour", via)
		}
	}
}
