package compiler

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
)

func simulate(p api.M, query string, nodes []api.M, idx *rulesets.Index) (api.M, *api.Failure) {
	return simulateDraft(p, query, netip.Addr{}, nodeparser.Inventory{Nodes: nodes}, nil, nil, idx)
}

func domainPolicy(rules ...any) api.M {
	return api.M{
		"regions": api.M{"list": []any{}}, "scenes": []any{api.M{"name": "proxy", "options": []any{auto}}},
		"routes": []any{}, "route": api.M{"rules": rules, "final": direct}, "final": "proxy",
	}
}

func testSimulation(t *testing.T, p api.M, query string) api.M {
	t.Helper()
	got, err := simulate(p, query, nil, &rulesets.Index{})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestDomainNativePrecedence(t *testing.T) {
	p := domainPolicy(api.M{"domain_suffix": "example.com", "outbound": direct})
	for _, panel := range []string{"proxy", "REJECT"} {
		if panel == "REJECT" {
			p["routes"] = []any{api.M{"tag": "sample", "domain": []any{"www.example.com"}, "to": panel}}
		}
		got := testSimulation(t, p, "https://WWW.Example.com./path")
		r := api.Obj(got["matched_rule"])
		clients := api.Obj(got["clients"])
		if got["decision"] != "matched" || got["target"] != direct || got["host"] != "www.example.com" || r["index"] != -1 || r["source"] != "native" || r["source_index"] != 0 || r["ident"] != "domain_suffix: example.com" ||
			api.Obj(clients["singbox"])["target"] != direct || api.Obj(clients["clash"])["target"] != panel || api.Obj(clients["surge"])["target"] != panel {
			t.Fatal(got)
		}
	}
}

func TestDomainPredicates(t *testing.T) {
	const host = "www.example.com"
	other := api.M{"domain": "elsewhere.example"}
	yes := api.M{"domain_suffix": "example.com"}
	maybe := api.M{"source_ip_cidr": "192.0.2.0/24"}
	logical := func(mode string, rules ...any) api.M {
		return api.M{"type": "logical", "mode": mode, "rules": rules}
	}
	for _, tc := range []struct {
		name string
		rule api.M
		want string
	}{
		{"exact scalar", api.M{"domain": "WWW.example.COM."}, "matched"},
		{"exact array", api.M{"domain": []string{"elsewhere.example", host}}, "matched"},
		{"suffix apex", api.M{"domain_suffix": host}, "matched"},
		{"suffix subdomain", api.M{"domain_suffix": []string{".example.COM."}}, "matched"},
		{"suffix leading dot excludes apex", api.M{"domain_suffix": "." + host}, "final"},
		{"suffix label boundary", api.M{"domain_suffix": "ample.com"}, "final"},
		{"keyword scalar", api.M{"domain_keyword": "EXam"}, "matched"},
		{"keyword array", api.M{"domain_keyword": []string{"absent", "amp"}}, "matched"},
		{"regex array", api.M{"domain_regex": []string{"[", "^www[.]example[.]com$"}}, "matched"},
		{"regex case preserved", api.M{"domain_regex": "^WWW"}, "final"},
		{"invalid regex", api.M{"domain_regex": "["}, "uncertain"},
		{"domain or", api.M{"domain": "absent.example", "domain_suffix": ".example.com"}, "matched"},
		{"destination or", api.M{"domain": host, "ip_cidr": "192.0.2.0/24"}, "matched"},
		{"unresolved destination or", api.M{"domain": "absent.example", "ip_cidr": "192.0.2.0/24"}, "uncertain"},
		{"source and", api.M{"domain_suffix": "example.com", "source_ip_cidr": "192.0.2.0/24"}, "uncertain"},
		{"source and miss", api.M{"domain": "absent.example", "source_ip_cidr": "192.0.2.0/24"}, "final"},
		{"port and", api.M{"domain": host, "port": 443}, "uncertain"},
		{"protocol and miss", api.M{"domain": "absent.example", "protocol": "tls"}, "final"},
		{"unknown predicate", api.M{"domain": host, "unrecognized": true}, "uncertain"},
		{"inverted hit", api.M{"domain": host, "invert": true}, "final"},
		{"inverted miss", api.M{"domain": "elsewhere.example", "invert": true}, "matched"},
		{"inverted unknown", api.M{"port": 443, "invert": true}, "uncertain"},
		{"logical or", logical("or", maybe, yes), "matched"},
		{"logical and", logical("and", maybe, other), "final"},
		{"nested true", logical("and", yes, logical("or", other, yes)), "matched"},
		{"nested unknown", logical("or", other, logical("and", maybe, yes)), "uncertain"},
		{"logical invert", api.M{"type": "logical", "mode": "and", "rules": []any{other, maybe}, "invert": true}, "matched"},
		{"invalid mode", logical("invalid", yes), "uncertain"},
		{"reject options", api.M{"domain": host, "method": "drop", "no_drop": true}, "matched"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.rule["action"] = "reject"
			got := testSimulation(t, domainPolicy(tc.rule), host)
			if got["decision"] != tc.want || tc.want == "matched" && (got["target"] != "REJECT" || api.Obj(got["matched_rule"])["index"] != -1) {
				t.Fatal(got)
			}
		})
	}
}

func TestDomainGuardsAndFiltering(t *testing.T) {
	p := domainPolicy(
		api.M{"action": "resolve"}, api.M{"action": "route-options"}, api.M{"action": "sniff"},
		api.M{"action": "hijack-dns", "port": 53},
		api.M{"protocol": []string{"dns"}, "action": "reject"},
		api.M{"inbound": []string{"dns-in"}, "outbound": direct},
		api.M{"ip_is_private": true, "outbound": direct},
		api.M{"clash_mode": "global", "action": "reject"},
		api.M{"domain_suffix": "example.com", "outbound": "missing"},
	)
	p["settings"] = api.M{"bittorrent_direct": true, "block_quic": true}
	got := testSimulation(t, p, "www.example.com")
	if got["decision"] != "final" || got["target"] != "proxy" || got["matched_rule"] != nil || got["is_final_fallback"] != true || api.Obj(got["preceding_conditions"])["count"] != 0 {
		t.Fatal(got)
	}
	// Handwritten rules resembling the synthetic guards are still predicates.
	for _, r := range []api.M{
		{"protocol": "bittorrent"}, {"network": "udp", "port": 443}, {"protocol": []string{"dns", "http"}},
		{"inbound": []string{"dns-in", "other"}}, {"inbound": "dedicated"},
	} {
		r["action"] = "reject"
		if got := testSimulation(t, domainPolicy(r), "example.com"); got["decision"] != "uncertain" {
			t.Fatal(r, got)
		}
	}
	p = domainPolicy(api.M{"domain": "example.com", "outbound": "missing"}, api.M{"domain": "example.com", "action": "route", "outbound": direct})
	if got := testSimulation(t, p, "example.com"); api.Obj(got["matched_rule"])["source_index"] != 1 {
		t.Fatal(got)
	}
}

func TestDomainUncertainty(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"ip_cidr", "192.0.2.0/24"}, {"source_ip_cidr", "192.0.2.0/24"}, {"rule_set", "geoip-cn"}, {"rule_set", "custom"},
	} {
		first := api.M{tc.key: tc.value, "outbound": direct}
		if tc.key == "rule_set" {
			first["domain"] = "example.com"
		}
		last := api.M{"domain": "example.com", "action": "reject"}
		p := domainPolicy(first, last)
		route := api.Obj(p["route"])
		if tc.key == "rule_set" {
			route["rule_set"] = []any{api.M{"type": "remote", "tag": tc.value, "url": "https://example.org/list.srs"}}
		}
		got := testSimulation(t, p, "example.com")
		conditions := api.Obj(got["preceding_conditions"])
		if got["decision"] != "conditional" || got["target"] != "REJECT" || api.Obj(got["matched_rule"])["source_index"] != 1 ||
			conditions["count"] != 1 || conditions["first_source"] != "native" || conditions["first_source_index"] != 0 ||
			len(api.Strings(conditions["reasons"])) != 1 || !strings.Contains(api.S(conditions, "first_reason"), "原生 #1") {
			t.Fatal(got)
		}
		got = testSimulation(t, p, "other.example")
		client := api.Obj(api.Obj(got["clients"])["singbox"])
		if got["decision"] != "uncertain" || got["matched_rule"] != nil || got["target"] != "" || got["is_final_fallback"] != false ||
			got["possible_final"] != "proxy" || len(api.Strings(got["possible_final_chain"])) == 0 || len(got["chain"].([]string)) != 0 ||
			got["default_exit"] != "" || client["status"] != "warn" || api.S(client, "warn") == "" {
			t.Fatal(got)
		}
		first["outbound"] = "proxy"
		if got := testSimulation(t, p, "other.example"); got["decision"] != "final" || api.Obj(got["preceding_conditions"])["count"] != 0 {
			t.Fatal(got)
		}
		first["outbound"] = direct
		p["routes"] = []any{api.M{"tag": "panel", "domain": []any{"other.example"}, "why": "test", "to": "DIRECT"}}
		got = testSimulation(t, p, "other.example")
		r := api.Obj(got["matched_rule"])
		if got["decision"] != "matched" || r["source"] != "panel" || r["source_index"] != 0 || r["index"] != 0 || r["note"] != "test" || got["target"] != "DIRECT" {
			t.Fatal(got)
		}
	}
}

func TestInlineRuleSets(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule api.M
		want string
	}{
		{"empty child", api.M{"rule_set": "empty"}, "uncertain"},
		{"empty sibling", api.M{"rule_set": "partial"}, "uncertain"},
		{"merged destination", api.M{"domain": "absent.example", "rule_set": "one"}, "matched"},
		{"merged outer hit", api.M{"domain": "www.example.com", "rule_set": "address"}, "matched"},
		{"match source", api.M{"domain": "www.example.com", "rule_set": "address", "rule_set_ip_cidr_match_source": true}, "uncertain"},
		{"multi-rule and miss", api.M{"domain": "absent.example", "rule_set": "many"}, "final"},
		{"logical inline", api.M{"rule_set": "many"}, "matched"},
		{"inverted inline", api.M{"rule_set": "inverse"}, "final"},
		{"tag union", api.M{"rule_set": []string{"missing", "one"}}, "matched"},
		{"unresolved tag", api.M{"rule_set": []string{"inverse", "missing"}}, "uncertain"},
		{"unknown tag invert", api.M{"rule_set": "missing", "invert": true}, "uncertain"},
		{"invalid recursive set", api.M{"rule_set": "recursive"}, "uncertain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.rule["outbound"] = direct
			p := domainPolicy(tc.rule)
			api.Obj(p["route"])["rule_set"] = []any{
				api.M{"type": "inline", "tag": "empty", "rules": []any{api.M{}}},
				api.M{"type": "inline", "tag": "partial", "rules": []any{api.M{"domain": []any{}}, api.M{"domain": "absent.example"}}},
				api.M{"type": "inline", "tag": "one", "rules": []any{api.M{"domain_suffix": "example.com"}}},
				api.M{"type": "inline", "tag": "address", "rules": []any{api.M{"ip_cidr": "192.0.2.0/24"}}},
				api.M{"type": "inline", "tag": "inverse", "rules": []any{api.M{"domain_suffix": "example.com", "invert": true}}},
				api.M{"type": "inline", "tag": "recursive", "rules": []any{api.M{"rule_set": []string{"recursive", "recursive"}}}},
				api.M{"type": "inline", "tag": "many", "rules": []any{
					api.M{"port": 80},
					api.M{"type": "logical", "mode": "and", "rules": []any{api.M{"domain_keyword": "www"}, api.M{"domain_suffix": "example.com"}}},
				}},
			}
			if got := testSimulation(t, p, "www.example.com"); got["decision"] != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestSavedDraftOverlayAndReadOnly(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	idx := rulesets.Register(http.NewServeMux(), state, nil)
	if err := st.SaveOverlay(api.M{"route_prepend_rules": []any{
		api.M{"domain": "example.com", "outbound": "missing"},
		api.M{"domain": "example.com", "action": "reject"},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.WritePolicy([]byte("routes: []\nroute:\n  rules: [{domain: example.com, outbound: GLOBAL}]\nfinal: DIRECT")); err != nil {
		t.Fatal(err)
	}
	got, fail := TestDomain(state, idx, "example.com")
	r := api.Obj(got["matched_rule"])
	if fail != nil || r["source"] != "overlay" || r["source_index"] != 1 || r["index"] != -1 || got["target"] != "REJECT" ||
		!slices.Equal(api.Strings(api.Obj(api.Obj(got["per_client"])["clash"])["chain"]), []string{direct}) {
		t.Fatal(got, fail)
	}
	if err := st.WritePolicy([]byte("routes: []\nfinal: DIRECT\nclient_routes: [{tag: sample, to: REJECT, match: {source_hostname: [fixture]}}]")); err != nil {
		t.Fatal(err)
	}
	if got, fail := TestDomain(state, idx, "other.example"); fail != nil || got["decision"] != "final" {
		t.Fatal(got, fail)
	}
	if err := state.Settings.SavePanelData(api.M{"target_singbox_version": "1.14"}); err != nil {
		t.Fatal(err)
	}
	got, fail = TestDomain(state, idx, "other.example")
	conditions := api.Obj(got["preceding_conditions"])
	if fail != nil || got["decision"] != "uncertain" || conditions["first_source"] != "builtin" || conditions["first_source_index"] != -1 || !strings.Contains(api.S(conditions, "first_reason"), "source_hostname") {
		t.Fatal(got, fail)
	}
	path := filepath.Join(st.SecretsDir, "nodes.json")
	legacy := `[{"type":"direct"}]`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(mux, state, idx, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/policy/test-domain", strings.NewReader(`{"query":"example.com"}`)))
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body.String())
	}
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("node file rewritten", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != legacy {
		t.Fatal("node file changed")
	}
}

func TestDomainUnloadedGeositeAndEffectiveFinal(t *testing.T) {
	p := domainPolicy()
	p["routes"] = []any{api.M{"geosite": "sample", "to": "DIRECT"}}
	got := testSimulation(t, p, "example.com")
	if got["decision"] != "uncertain" || got["index_backed"] != false || got["possible_final"] != "proxy" || api.Obj(got["preceding_conditions"])["first_source"] != "panel" {
		t.Fatal(got)
	}
	p = domainPolicy()
	p["final"] = "missing"
	api.Obj(p["route"])["final"] = "GLOBAL"
	got = testSimulation(t, p, "example.com")
	if got["decision"] != "final" || got["target"] != direct {
		t.Fatal(got)
	}
	got = testSimulation(t, p, "::")
	r := api.Obj(got["matched_rule"])
	if got["decision"] != "matched" || r["source"] != "builtin" || r["source_index"] != -1 || r["index"] != -1 {
		t.Fatal(got)
	}
}

func TestDomainPartialPanelDraft(t *testing.T) {
	p := domainPolicy()
	p["routes"] = []any{api.M{"to": "DIRECT"}, api.M{"tag": "sample", "domain": []any{"example.com"}, "to": "REJECT"}}
	got := testSimulation(t, p, "example.com")
	r := api.Obj(got["matched_rule"])
	if got["decision"] != "matched" || r["source"] != "panel" || r["index"] != 1 || r["source_index"] != 1 || got["target"] != "REJECT" {
		t.Fatal(got)
	}
	p["routes"] = []any{api.M{"tag": "empty-group", "domain": []any{}, "to": "REJECT"}}
	if got := testSimulation(t, p, "example.com"); got["decision"] != "uncertain" || got["matched_rule"] != nil {
		t.Fatal(got)
	}
}

func TestDomainLiteralIP(t *testing.T) {
	p := domainPolicy(api.M{"domain_regex": ".+", "domain_keyword": "1", "action": "reject"})
	if got := testSimulation(t, p, "1.1.1.1"); got["decision"] != "final" {
		t.Fatal(got)
	}
}

func TestDomainGeositeDestination(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wire := func(tag byte, s string) string { return string([]byte{tag, byte(len(s))}) + s }
	data := wire(10, wire(10, "SAMPLE")+wire(18, "\x08\x02"+wire(18, "fixture.example")))
	if err := os.WriteFile(filepath.Join(st.DataDir, "cache/geosite.dat"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	idx := rulesets.Register(http.NewServeMux(), &api.State{PolicyStore: st}, nil).Index()
	p := domainPolicy()
	p["routes"] = []any{api.M{"geosite": "sample", "ip_cidr": []any{"192.0.2.0/24"}, "to": "DIRECT"}}
	check := func(host, source, detail string) {
		t.Helper()
		got, fail := simulate(p, host, nil, idx)
		if fail != nil || got["decision"] != "matched" || api.Obj(got["matched_rule"])["source"] != source || !strings.Contains(api.S(got, "match_detail"), detail) {
			t.Fatal(got, fail)
		}
	}
	check("www.fixture.example", "panel", "geosite.dat 索引命中")
	native := api.M{"domain": "absent.example", "rule_set": "geosite-sample", "action": "reject"}
	api.Obj(p["route"])["rules"] = []any{native}
	check("www.fixture.example", "native", "geosite.dat 索引命中")
	delete(native, "domain")
	native["invert"] = true
	check("other.example", "native", "取反 geosite:sample")
}

func TestSimulateDraftGatesSnellExitOnGatewayCompat(t *testing.T) {
	p := api.M{
		"regions": api.M{
			"list": []any{
				api.M{"name": "英国", "filter": "UK"},
			},
		},
		"scenes": []any{
			api.M{"name": "专线", "options": []any{"英国", "DIRECT"}},
		},
		"routes": []any{
			api.M{"tag": "uk-route", "domain": []any{"uk.example.com"}, "to": "专线"},
		},
		"final": "DIRECT",
	}
	inv := nodeparser.Inventory{
		Nodes: []api.M{
			{
				"type": "snell", "tag": "UK-Snell-v5", "server": "198.51.100.25", "server_port": 47781,
				"psk": "v5StrongSecretKey", "version": 5, "reuse": true,
			},
		},
	}
	idx := &rulesets.Index{}

	// 低于 1.14.0（或未探测基线）时，sing-box 端不得将 Snell 选为出口，应自动回退到下一个候选 DIRECT；Surge 端正常选出 UK-Snell-v5。
	compat112 := api.M{"semver": "1.12.0", "major": 1, "minor": 12, "patch": 0, "source": "safe_baseline_112", "features": api.M{"snell_outbound": false}}
	res112, fail112 := simulateDraft(p, "uk.example.com", netip.Addr{}, inv, api.M{}, compat112, idx)
	if fail112 != nil {
		t.Fatal(fail112)
	}
	sb112 := api.Obj(api.Obj(res112["per_client"])["singbox"])
	surge112 := api.Obj(api.Obj(res112["per_client"])["surge"])
	if sb112["exit"] == "UK-Snell-v5" || sb112["exit"] != direct {
		t.Fatalf("expected sing-box 1.12 simulation to skip UK-Snell-v5 and fall back to DIRECT, got: %+v", sb112)
	}
	if surge112["exit"] != "UK-Snell-v5" {
		t.Fatalf("expected surge simulation to select UK-Snell-v5, got: %+v", surge112)
	}

	// 已探测确认 sing-box 1.14.13 时，sing-box 端准确选出 UK-Snell-v5。
	compat114 := api.M{"semver": "1.14.13", "major": 1, "minor": 14, "patch": 13, "source": "native_agent_live", "features": api.M{"snell_outbound": true}}
	res114, fail114 := simulateDraft(p, "uk.example.com", netip.Addr{}, inv, api.M{}, compat114, idx)
	if fail114 != nil {
		t.Fatal(fail114)
	}
	sb114 := api.Obj(api.Obj(res114["per_client"])["singbox"])
	if sb114["exit"] != "UK-Snell-v5" {
		t.Fatalf("expected sing-box 1.14.13 simulation to select UK-Snell-v5, got: %+v", sb114)
	}
}
