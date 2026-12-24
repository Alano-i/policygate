package publish

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func TestDetourPublishBySource(t *testing.T) {
	s := fixture(t)
	write := func(file string, data []api.M) {
		t.Helper()
		if err := store.WriteJSON(filepath.Join(s.SecretsDir, file), data); err != nil {
			t.Fatal(err)
		}
	}
	node := func(tag, via string) api.M {
		return api.M{"tag": tag, "type": "trojan", "server": "192.0.2.1", "server_port": 443,
			"password": "fixture", "detour": via, "bind_interface": "fixture0"}
	}
	write("subscriptions.json", []api.M{{"id": "feed", "enabled": true}})
	write(nodeparser.Cache("feed"), []api.M{
		node("retained", "DIRECT"), node("broken", "missing"), node("unknown", "第三方分组"),
		node("loop-a", "loop-b"), node("loop-b", "loop-a"), node("tail", "broken"),
	})
	j := s.compile()
	if !j.result.OK || !strings.Contains(strings.Join(j.result.Warnings, " "), "外部订阅中有 5 个节点") {
		t.Fatalf("unexpected subscription diagnostics: %v %v", j.result.Errors, j.result.Warnings)
	}
	if _, ok := j.nodes[0]["detour"]; ok || j.nodes[0]["bind_interface"] != "fixture0" {
		t.Fatal("cached DIRECT should retain direct dial settings")
	}
	if err := s.render(j); err != nil {
		t.Fatal(err)
	}
	for target, raw := range j.rendered {
		if !strings.Contains(raw, "retained") {
			t.Fatalf("%s dropped DIRECT node", target)
		}
		for _, via := range []string{"broken", "unknown", "loop-a", "loop-b", "tail"} {
			if strings.Contains(raw, via) {
				t.Errorf("%s retained invalid subscription node %s", target, via)
			}
		}
	}
	if res := s.Auto(context.Background(), "test"); res["applied"] != true {
		t.Fatal("external detour blocked automatic publish", res["errors"])
	}
	// Reusing a feed tag moves the feed node to a suffixed name. Its
	// original name now belongs to a manual node and must block publication.
	write("nodes.json", []api.M{{"id": "manual", "enabled": true, "outbound": node("broken", "missing")}})
	res := s.Auto(context.Background(), "test")
	if res["applied"] != false || res["passed"] != false || !strings.Contains(strings.Join(api.Strings(res["errors"]), " "), "节点「broken」") {
		t.Fatal("manual detour not blocked", res["errors"])
	}
}

func TestNodeDetourClientValidation(t *testing.T) {
	nodes := []api.M{{"tag": "HK", "type": "shadowsocks", "server": "192.0.2.1", "server_port": 443, "password": "fixture", "method": "aes-128-gcm"}}
	for i, typ := range []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls"} {
		via := "HK"
		if i%2 == 1 {
			via = "香港"
		}
		nodes = append(nodes, api.M{
			"tag": "US-" + typ, "type": typ, "server": "landing.example.test", "server_port": 443,
			"detour": via, "domain_resolver": "invalid", "default_domain_resolver": "invalid", "bind_interface": "invalid",
			"routing_mark": 123, "domain_strategy": "ipv4_only", "tcp_fast_open": true,
		})
	}
	nodes = append(nodes, api.M{"tag": "tail", "type": "trojan", "server": "192.0.2.3", "server_port": 443, "detour": "US-tuic"})
	nodes = append(nodes, api.M{"tag": "direct-dial", "type": "trojan", "server": "192.0.2.4", "server_port": 443,
		"detour": "direct", "domain_resolver": "local", "bind_interface": "fixture0"})
	compile := func(target, version string) string {
		t.Helper()
		input, err := json.Marshal(api.M{"target": target, "compat": version, "proxies": nodes,
			"config": api.M{"regions": []api.M{{"id": "香港", "filter": "^HK"}}}})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := render.Render(input)
		if err != nil {
			t.Fatal(err)
		}
		var out struct{ Content string }
		if err = json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Content
	}
	for _, version := range []string{"1.12.25", "1.13.6", "1.14.9"} {
		raw := compile("singbox", version)
		doc := singbox(raw, nil)
		if doc == nil || strings.Count(raw, `"detour":`) != 8 || !strings.Contains(raw, `"bind_interface": "fixture0"`) || !strings.Contains(raw, `"domain_resolver": "local"`) {
			t.Fatalf("%s: invalid sing-box chain: %s", version, raw)
		}
		for _, item := range api.Arr(doc["outbounds"]) {
			o := api.Obj(item)
			if via := api.S(o, "detour"); via != "" {
				for _, k := range []string{"domain_resolver", "default_domain_resolver", "domain_strategy", "routing_mark", "bind_interface", "tcp_fast_open"} {
					if _, ok := o[k]; ok {
						t.Errorf("%s: retained %s on %s", version, k, o["tag"])
					}
				}
			}
		}
	}
	if out := compile("clash", ""); !clash(out, "") || strings.Count(out, "dialer-proxy:") != 8 || !strings.Contains(out, "dialer-proxy: '香港'") {
		t.Fatal("invalid Clash detour", out)
	}
	if out := compile("surge", ""); !surge(out, "") || strings.Count(out, "underlying-proxy=") != 6 || !strings.Contains(out, ", underlying-proxy=香港\n") || !strings.Contains(out, ", underlying-proxy=HK\n") || !strings.Contains(out, "US-vless = vless, landing.example.test, 443, username=, underlying-proxy=HK\n") || strings.Contains(out, "tail") || strings.Contains(out, "US-tuic") {
		t.Fatal("invalid Surge detour", out)
	}
}
