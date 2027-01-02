package compiler

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/rulesets"
)

func TestClientRouteValidation(t *testing.T) {
	p := domainPolicy()
	route := api.M{"tag": "tv", "to": "DIRECT"}
	p["client_routes"] = []any{route}
	checkError := func(want string) {
		t.Helper()
		got := Compile(p)
		if got.OK || !strings.Contains(strings.Join(got.Errors, "\n"), want) {
			t.Fatalf("expected %q for %v, got %v", want, route, got.Errors)
		}
	}
	route["match"] = api.M{"domain": []any{"example.com"}}
	checkError("缺少有效匹配条件")
	match := api.M{"source_ip_cidr": []any{"192.168.1.50"}}
	route["match"] = match
	for _, bad := range []any{"overseas_default", "ALL", "direct", 1, false, nil} {
		route["scope"] = bad
		checkError("scope")
	}
	for _, scope := range []string{"", "all", "non_direct"} {
		route["scope"] = scope
		got := Compile(p)
		if !got.OK || api.S(got.Rules["client_routes"].([]api.M)[0], "scope") != scope {
			t.Fatal(got)
		}
	}
	delete(route, "scope")
	for key, values := range map[string][]any{
		"domain": {"example.com", []any{123}}, "domain_suffix": {[]any{" "}},
		"geosite": {"netflix", []any{false}}, "rule_set": {[]any{"missing"}, "site"},
		"ip_cidr":    {[]any{"192.0.2.1/33"}, []any{"bad-ip"}, "192.0.2.1"},
		"port":       {[]any{0}, []any{65536}, []any{1.5}, []any{"80"}, 443},
		"port_range": {[]any{"10-20"}, []any{"9:9"}, []any{"0:10"}, []any{"1:65536"}, []any{"22:11"}},
		"network":    {"TCP", "sctp", []any{"tcp"}, false},
	} {
		for _, value := range values {
			match[key] = value
			checkError(key)
		}
		delete(match, key)
	}
	for _, name := range []string{"domain", "domain_suffix"} {
		match[name] = []any{"example.com"}
		for _, group := range []string{"geosite", "rule_set"} {
			match[group] = []any{"netflix"}
			checkError("拆成两条")
			delete(match, group)
		}
		delete(match, name)
	}
}

func TestClientRouteDefinitions(t *testing.T) {
	p := domainPolicy()
	p["routes"] = []any{
		api.M{"geosite": "cn", "to": "DIRECT"},
		api.M{"tag": "custom", "custom": api.M{"urls": api.M{"singbox": "https://example.com/list.srs"}}, "to": "proxy"},
	}
	api.Obj(p["route"])["rule_set"] = []any{api.M{"tag": "native", "type": "inline"}}
	p["dns"] = api.M{"rules": []any{api.M{"rule_set": []any{"geosite-netflix"}}}}
	match := api.M{"source_ip_cidr": []any{"192.168.1.50"}, "geosite": []any{"cn", "netflix", "netflix"}, "ip_cidr": []any{"203.0.113.1", "2001:db8::a/64"}, "network": "tcp", "port": []any{1, 65535}, "port_range": []any{"1:65535"}}
	client := api.M{"tag": "tv", "to": "REJECT", "match": match, "scope": "non_direct"}
	p["client_routes"] = []any{
		api.M{"tag": "ref", "to": "proxy", "match": api.M{"source_hostname": []any{"tv"}, "rule_set": []any{"custom", "native", "geosite-netflix"}}},
		client,
	}
	got := Compile(p)
	if !got.OK || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "已忽略 scope") {
		t.Fatal(got)
	}
	clients := got.Rules["client_routes"].([]api.M)
	m := api.Obj(clients[1]["match"])
	if clients[1]["scope"] != nil || !slices.Equal(api.Strings(m["geosite"]), []string{"cn", "netflix"}) ||
		!slices.Equal(api.Strings(m["ip_cidr"]), []string{"203.0.113.1/32", "2001:db8::/64"}) ||
		m["network"] != "tcp" || len(api.Arr(m["port"])) != 2 || api.Strings(m["port_range"])[0] != "1:65535" {
		t.Fatal(clients)
	}
	client["enabled"] = false
	got = Compile(p)
	if got.OK || !strings.Contains(strings.Join(got.Errors, "\n"), "未定义的 rule_set：geosite-netflix") {
		t.Fatal(got)
	}
}

func TestClientRouteDraftAndRename(t *testing.T) {
	mux, state := newCommentTestEnv(t)
	const draft = `regions: {list: []}
scenes: [{name: proxy, options: [DIRECT]}]
routes: []
final: DIRECT
client_routes:
  - tag: legacy
    match: {source_ip_cidr: [192.168.1.50]}
    to: proxy
  - tag: overseas
    scope: non_direct # 保留直连
    match: {source_hostname: [tv]}
    to: proxy
  - tag: exception
    match:
      source_ip_cidr: [192.168.1.50]
      geosite: [netflix] # 流媒体
    to: proxy
`
	if err := state.WritePolicy([]byte(draft)); err != nil {
		t.Fatal(err)
	}
	p, _, err := state.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if legacy := Compile(p).Rules["client_routes"].([]api.M)[0]; legacy["scope"] != nil || len(legacy) != 5 {
		t.Fatal(legacy)
	}
	api.Obj(api.Arr(p["client_routes"])[2])["why"] = "TV"
	code, out := doPolicyJSON(t, mux, "PUT", "/api/policy", api.M{"policy": p})
	if code != 200 || api.Obj(out["compile"])["ok"] != true {
		t.Fatal(code, out)
	}
	code, out = doPolicyJSON(t, mux, "POST", "/api/policy/rename-group", api.M{"kind": "scene", "old_name": "proxy", "new_name": "changed"})
	yaml := api.S(out, "raw_yaml")
	if code != 200 || api.Obj(out["compile"])["ok"] != true || strings.Count(yaml, "scope:") != 1 ||
		!strings.Contains(yaml, "# 保留直连") || !strings.Contains(yaml, "# 流媒体") || !strings.Contains(yaml, "netflix") ||
		api.Int(api.Obj(api.Obj(out["rename"])["updated_refs"])["client_routes"]) != 3 {
		t.Fatal(code, out)
	}
}

func TestClientDomainSource(t *testing.T) {
	_, state := newCommentTestEnv(t)
	wire := func(tag byte, s string) string { return string([]byte{tag, byte(len(s))}) + s }
	category := func(name, domain string) string {
		return wire(10, wire(10, name)+wire(18, "\x08\x02"+wire(18, domain)))
	}
	data := category("CN", "bilibili.com") + category("NETFLIX", "netflix.com")
	if err := os.WriteFile(filepath.Join(state.DataDir, "cache/geosite.dat"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	idx := rulesets.Register(mux, state, nil)
	Register(mux, state, idx, nil)
	const draft = `regions: {list: []}
scenes:
  - {name: 🇺🇲 美国, options: [DIRECT]}
  - {name: 🇹🇼 台湾, options: [DIRECT]}
routes:
  - {tag: user-direct, domain_suffix: [direct.example], to: DIRECT}
  - {tag: global-video, domain_suffix: [youtube.com], to: REJECT}
  - {geosite: cn, to: DIRECT}
  - {geoip: cn, to: DIRECT}
client_routes:
  - tag: overseas
    scope: non_direct
    match: {source_ip_cidr: [192.168.1.50, "2001:db8::/64"]}
    to: 🇺🇲 美国
  - tag: video
    match: {source_ip_cidr: [192.168.1.50], geosite: [netflix]}
    to: 🇹🇼 台湾
final: DIRECT
`
	if err := state.WritePolicy([]byte(draft)); err != nil {
		t.Fatal(err)
	}
	const endpoint = "/api/policy/test-domain"
	for _, bad := range []any{"192.0.2.1/24", "1.2.3.999", "fe80::1%en0", "tv", 12} {
		code, out := doPolicyJSON(t, mux, "POST", endpoint, api.M{"query": "example.com", "source_ip": bad})
		if code != 400 || !strings.Contains(api.S(out, "detail"), "source_ip") {
			t.Fatal(bad, code, out)
		}
	}
	const tv = "192.168.1.50"
	for _, tc := range []struct{ source, host, target, decision string }{
		{tv, "192.168.1.10", direct, "matched"},
		{tv, "netflix.com", "🇹🇼 台湾", "matched"},
		{tv, "bilibili.com", direct, "matched"},
		{tv, "www.direct.example", direct, "matched"},
		{tv, "youtube.com", "🇺🇲 美国", "conditional"},
		{tv, "openai.com", "🇺🇲 美国", "conditional"},
		{tv, "hulu.com", "🇺🇲 美国", "conditional"},
		{"2001:db8::50", "example.com", "🇺🇲 美国", "conditional"},
		{"192.168.1.51", "youtube.com", "REJECT", "matched"},
		{"192.168.1.51", "netflix.com", "DIRECT", "final"},
		{"", "youtube.com", "REJECT", "conditional"},
	} {
		code, got := doPolicyJSON(t, mux, "POST", endpoint, api.M{"query": tc.host, "source_ip": tc.source})
		clients := api.Obj(got["clients"])
		if code != 200 || got["target"] != tc.target || got["decision"] != tc.decision || api.Obj(clients["singbox"])["target"] != tc.target {
			t.Fatalf("%+v: %d %+v", tc, code, got)
		}
		if tc.host == "youtube.com" && (api.Obj(clients["clash"])["target"] != "REJECT" || api.Obj(clients["surge"])["target"] != "REJECT") {
			t.Fatal(clients)
		}
		if tc.decision == "conditional" {
			reason := api.S(api.Obj(got["preceding_conditions"]), "first_reason")
			if !strings.Contains(reason, "设备分流") || tc.source != "" && !strings.Contains(reason, "geoip-cn") {
				t.Fatal(tc, reason)
			}
		}
	}
}
