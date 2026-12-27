package compiler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/pkg/render"
)

func TestValidation(t *testing.T) {
	const base = "regions: {list: []}\nscenes: []\nroutes: []\nfinal: DIRECT\n"
	for _, extra := range []string{
		"devices: {a: {}, A: {}}", "devices: {../bad: {}}", "dns: {timeout: 0s}", "dns: {optimistic: {enabled: bad}}", "dns: {rules: [{rule_set: [missing]}]}", "dns: {evaluate_cn_fallback: {enabled: true}}", "route: {dhcp_lease_files: [/etc/../host]}", "route: {default_domain_resolver: missing}", "client_routes: [{tag: test, to: DIRECT, match: {source_ip_cidr: [bad]}}]",
	} {
		var p api.M
		if e := yaml.Unmarshal([]byte(base+extra), &p); e != nil {
			t.Fatal(e)
		}
		if Compile(p).OK {
			t.Errorf("accepted %s", extra)
		}
	}
	var p api.M
	yaml.Unmarshal([]byte(base), &p)
	p["scenes"] = []any{api.M{"name": "a", "options": []any{"b"}}, api.M{"name": "b", "options": []any{"a"}}}
	if Compile(p).OK {
		t.Fatal("cyclic dependency")
	}
	p["scenes"] = []any{}
	p["routes"] = []any{
		api.M{"tag": "x", "domain_suffix": []any{"Example.ORG."}, "to": "DIRECT"},
		api.M{"tag": "x", "domain": []any{"API.eXample.Org"}, "to": "DIRECT"},
	}
	_, issues := analyze(p)
	if len(issues) != 2 || issues[1]["code"] != "shadowed_inline" {
		t.Fatal("missing conflict")
	}
}

func TestCanonicalPolicy(t *testing.T) {
	if matches("domain_keyword", "", "api.test") || matches("domain_keyword", "x", "") || matches("domain_suffix", ".", "api.test") || !matches("domain", ".Test.", "TEST.") {
		t.Fatal("domain normalization")
	}
	keys := strings.Fields("version settings regions scenes routes final dns devices client_routes extra")
	p := api.M{}
	for _, key := range keys {
		p[key] = api.M{"name": key}
	}
	raw, err := marshalPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	fields := root.Content[0].Content
	if len(fields) != len(keys)*2 {
		t.Fatal("lost fields")
	}
	for i, k := range keys {
		if fields[i*2].Value != k || fields[i*2+1].Content[1].Value != k {
			t.Errorf("misplaced %s", k)
		}
	}
}

type successfulHEAD struct{}

func (successfulHEAD) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
}
func TestEmptyListSuggestion(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = successfulHEAD{}
	defer func() { http.DefaultTransport = orig }()
	for _, arg := range []any{"", []any{}, nil} {
		res, err := probe(httptest.NewRequest("POST", "/", nil), api.M{"category": "example", "surge_list": arg}, rulesets.Fetcher{})
		if err != nil || res["suggested_surge_list"] != "Example" {
			t.Errorf("missing suggestion for %v", arg)
		}
	}
}

func TestRegionGroupTypesAndRender(t *testing.T) {
	p := api.M{
		"regions": api.M{
			"probe_interval": "45s",
			"list": []any{
				api.M{"name": "hk-default", "filter": "^HK"},
				api.M{"name": "jp-selector", "filter": "^JP", "type": "selector"},
				api.M{"name": "us-select", "filter": "^US", "type": "select"},
				api.M{"name": "sg-urltest", "filter": "^SG", "type": "urltest"},
				api.M{"name": "tw-url-test", "filter": "^TW", "type": "url-test"},
				api.M{"name": "eu-unknown", "filter": "^EU", "type": "unknown-type"},
			},
		},
		"scenes": []any{
			api.M{"name": "scene-default", "options": []any{"hk-default", "jp-selector"}},
			api.M{"name": "scene-select", "type": "select", "options": []any{"us-select", "DIRECT"}},
			api.M{"name": "scene-fallback", "type": "fallback", "options": []any{"hk-default", "sg-urltest"}},
			api.M{"name": "scene-urltest", "type": "url-test", "options": []any{"sg-urltest", "tw-url-test"}},
		},
		"routes": []any{},
		"final":  "scene-default",
	}

	res := Compile(p)
	if !res.OK {
		t.Fatalf("compile failed: %v", res.Errors)
	}

	warnings := strings.Join(res.Warnings, "\n")
	if strings.Count(warnings, "已按 fallback 处理") != 1 || !strings.Contains(warnings, "区域 eu-unknown 的 type \"unknown-type\" 未知") {
		t.Fatalf("unexpected region warnings: %v", res.Warnings)
	}
	compiledRegions := map[string]api.M{}
	for _, item := range res.Rules["regions"].([]api.M) {
		compiledRegions[api.S(item, "id")] = item
	}
	wantRegions := []struct {
		id          string
		typ         string
		hasInterval bool
	}{
		{"hk-default", "fallback", true},
		{"jp-selector", "selector", false},
		{"us-select", "selector", false},
		{"sg-urltest", "urltest", true},
		{"tw-url-test", "urltest", true},
		{"eu-unknown", "fallback", true},
	}
	for _, tc := range wantRegions {
		g, ok := compiledRegions[tc.id]
		if !ok {
			t.Fatalf("missing compiled region %q", tc.id)
		}
		if got := api.S(g, "type"); got != tc.typ {
			t.Errorf("region %q type = %q, want %q", tc.id, got, tc.typ)
		}
		_, hasInterval := g["interval"]
		if hasInterval != tc.hasInterval {
			t.Errorf("region %q has interval = %v, want %v (group=%v)", tc.id, hasInterval, tc.hasInterval, g)
		}
		if tc.hasInterval && g["interval"] != "45s" {
			t.Errorf("region %q interval = %v, want 45s", tc.id, g["interval"])
		}
	}

	compiledScenes := map[string]api.M{}
	for _, item := range res.Rules["groups"].([]api.M) {
		compiledScenes[api.S(item, "id")] = item
	}
	for id, want := range map[string]string{
		"scene-default":  "selector",
		"scene-select":   "selector",
		"scene-fallback": "fallback",
		"scene-urltest":  "urltest",
	} {
		if got := api.S(compiledScenes[id], "type"); got != want {
			t.Errorf("scene %q type = %q, want %q", id, got, want)
		}
	}

	proxies := []api.M{
		{"tag": "HK-1", "type": "trojan", "server": "198.51.100.1", "server_port": 443, "password": "secret"},
		{"tag": "JP-1", "type": "trojan", "server": "198.51.100.2", "server_port": 443, "password": "secret"},
		{"tag": "JP-2", "type": "trojan", "server": "198.51.100.3", "server_port": 443, "password": "secret"},
		{"tag": "US-1", "type": "trojan", "server": "198.51.100.4", "server_port": 443, "password": "secret"},
		{"tag": "SG-1", "type": "trojan", "server": "198.51.100.5", "server_port": 443, "password": "secret"},
	}

	renderTarget := func(target string) string {
		t.Helper()
		req, err := json.Marshal(api.M{
			"target":  target,
			"config":  res.Rules,
			"proxies": proxies,
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := render.Render(req)
		if err != nil {
			t.Fatalf("render %s failed: %v", target, err)
		}
		var out struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Content
	}

	// 1. sing-box
	var singBoxConfig struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(renderTarget("singbox")), &singBoxConfig); err != nil {
		t.Fatal(err)
	}
	sbByTag := map[string]map[string]any{}
	for _, ob := range singBoxConfig.Outbounds {
		if tag, _ := ob["tag"].(string); tag != "" {
			sbByTag[tag] = ob
		}
	}
	for _, id := range []string{"jp-selector", "us-select"} {
		ob := sbByTag[id]
		if ob == nil {
			t.Fatalf("sing-box missing region %q", id)
		}
		if ob["type"] != "selector" {
			t.Errorf("sing-box %q type = %v, want selector", id, ob["type"])
		}
		for _, forbidden := range []string{"url", "interval", "default"} {
			if _, exists := ob[forbidden]; exists {
				t.Errorf("sing-box %q should not contain %q: %v", id, forbidden, ob)
			}
		}
	}
	if !slices.Equal(api.Strings(sbByTag["jp-selector"]["outbounds"]), []string{"JP-1", "JP-2"}) {
		t.Errorf("sing-box jp-selector outbounds = %v", sbByTag["jp-selector"]["outbounds"])
	}
	if sbByTag["hk-default"]["default"] != "HK-1" {
		t.Errorf("sing-box hk-default fallback default = %v, want HK-1", sbByTag["hk-default"]["default"])
	}
	if sbByTag["sg-urltest"]["type"] != "urltest" || sbByTag["sg-urltest"]["url"] == nil || sbByTag["sg-urltest"]["interval"] != "45s" {
		t.Errorf("sing-box sg-urltest unexpected: %v", sbByTag["sg-urltest"])
	}

	// 2. Clash
	var clashDoc struct {
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(renderTarget("clash")), &clashDoc); err != nil {
		t.Fatal(err)
	}
	clashByName := map[string]map[string]any{}
	for _, g := range clashDoc.ProxyGroups {
		if name, _ := g["name"].(string); name != "" {
			clashByName[name] = g
		}
	}
	for _, id := range []string{"jp-selector", "us-select"} {
		g := clashByName[id]
		if g == nil {
			t.Fatalf("clash missing region %q", id)
		}
		if g["type"] != "select" {
			t.Errorf("clash %q type = %v, want select", id, g["type"])
		}
		for _, forbidden := range []string{"url", "interval", "tolerance"} {
			if _, exists := g[forbidden]; exists {
				t.Errorf("clash %q should not contain %q: %v", id, forbidden, g)
			}
		}
	}
	if clashByName["hk-default"]["type"] != "fallback" || clashByName["hk-default"]["url"] == nil || clashByName["hk-default"]["interval"] != 45 {
		t.Errorf("clash hk-default unexpected: %v", clashByName["hk-default"])
	}
	if clashByName["sg-urltest"]["type"] != "url-test" || clashByName["sg-urltest"]["url"] == nil || clashByName["sg-urltest"]["interval"] != 45 {
		t.Errorf("clash sg-urltest unexpected: %v", clashByName["sg-urltest"])
	}

	// 3. Surge
	surgeLines := map[string]string{}
	inProxyGroup := false
	for _, line := range strings.Split(renderTarget("surge"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inProxyGroup = trimmed == "[Proxy Group]"
			continue
		}
		if !inProxyGroup || trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, " = "); ok {
			surgeLines[name] = trimmed
		}
	}
	if got, want := surgeLines["jp-selector"], "jp-selector = select, JP-1, JP-2"; got != want {
		t.Errorf("surge jp-selector = %q, want %q", got, want)
	}
	if got, want := surgeLines["us-select"], "us-select = select, US-1"; got != want {
		t.Errorf("surge us-select = %q, want %q", got, want)
	}
	if !strings.HasPrefix(surgeLines["hk-default"], "hk-default = fallback, HK-1, url = ") || !strings.Contains(surgeLines["hk-default"], ", interval = 45, timeout = 5") {
		t.Errorf("surge hk-default unexpected: %q", surgeLines["hk-default"])
	}
	if !strings.HasPrefix(surgeLines["sg-urltest"], "sg-urltest = url-test, SG-1, url = ") || !strings.Contains(surgeLines["sg-urltest"], ", interval = 45, tolerance = 100") {
		t.Errorf("surge sg-urltest unexpected: %q", surgeLines["sg-urltest"])
	}
}

func TestSelectorRegionSkipsURLValidationAndCopy(t *testing.T) {
	t.Run("selector_regions_ignore_invalid_and_legacy_urls", func(t *testing.T) {
		p := api.M{
			"regions": api.M{
				"list": []any{
					api.M{"name": "jp-invalid-url", "filter": "^JP", "type": "selector", "url": "not-a-url"},
					api.M{"name": "us-legacy-url", "filter": "^US", "type": "select", "url": "https://www.gstatic.com/generate_204"},
					api.M{"name": "hk-valid-fallback", "filter": "^HK", "type": "fallback", "url": "https://www.gstatic.com/generate_204"},
					api.M{"name": "sg-valid-urltest", "filter": "^SG", "type": "urltest", "url": "http://cp.cloudflare.com/generate_204"},
				},
			},
			"scenes": []any{},
			"routes": []any{},
			"final":  "DIRECT",
		}

		res := Compile(p)
		if !res.OK {
			t.Fatalf("expected compile OK, got errors: %v", res.Errors)
		}
		compiledRegions := map[string]api.M{}
		for _, item := range res.Rules["regions"].([]api.M) {
			compiledRegions[api.S(item, "id")] = item
		}
		for _, id := range []string{"jp-invalid-url", "us-legacy-url"} {
			g, ok := compiledRegions[id]
			if !ok {
				t.Fatalf("missing compiled region %q", id)
			}
			if got := api.S(g, "type"); got != "selector" {
				t.Errorf("region %q type = %q, want selector", id, got)
			}
			if _, hasURL := g["url"]; hasURL {
				t.Errorf("selector region %q should not include url in compiled output: %v", id, g)
			}
		}
		if got := api.S(compiledRegions["hk-valid-fallback"], "url"); got != "https://www.gstatic.com/generate_204" {
			t.Errorf("fallback region url = %q, want https://www.gstatic.com/generate_204", got)
		}
		if got := api.S(compiledRegions["sg-valid-urltest"], "url"); got != "http://cp.cloudflare.com/generate_204" {
			t.Errorf("urltest region url = %q, want http://cp.cloudflare.com/generate_204", got)
		}
	})

	t.Run("non_selector_regions_reject_invalid_url", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			typ  string
		}{
			{name: "default-fallback", typ: ""},
			{name: "explicit-fallback", typ: "fallback"},
			{name: "urltest", typ: "urltest"},
			{name: "url-test", typ: "url-test"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reg := api.M{"name": tc.name, "filter": "^HK", "url": "not-a-url"}
				if tc.typ != "" {
					reg["type"] = tc.typ
				}
				p := api.M{
					"regions": api.M{"list": []any{reg}},
					"scenes":  []any{},
					"routes":  []any{},
					"final":   "DIRECT",
				}
				res := Compile(p)
				if res.OK {
					t.Fatalf("expected compile error for %s with invalid url", tc.name)
				}
				if !strings.Contains(strings.Join(res.Errors, "\n"), "策略组 "+tc.name+" URL 无效") {
					t.Fatalf("unexpected errors: %v", res.Errors)
				}
			})
		}
	})
}

func TestFallbackPolicyCompilationAndValidation(t *testing.T) {
	t.Run("valid_fallback_globals_and_intervals", func(t *testing.T) {
		p := api.M{
			"regions": api.M{
				"probe_interval":         "45s",
				"fallback_max_failed":    4,
				"fallback_recover_times": 3,
				"fallback_cooldown":      "2m",
				"fallback_auto_failback": false,
				"list": []any{
					api.M{"name": "hk-default", "filter": "^HK"},
					api.M{"name": "us-custom", "filter": "^US", "type": "fallback", "interval": "30s"},
				},
			},
			"scenes": []any{
				api.M{"name": "scene-fb-default", "type": "fallback", "options": []any{"hk-default", "us-custom"}},
				api.M{"name": "scene-fb-custom", "type": "fallback", "interval": "90s", "options": []any{"us-custom", "DIRECT"}},
			},
			"routes": []any{},
			"final":  "scene-fb-default",
		}
		res := Compile(p)
		if !res.OK {
			t.Fatalf("expected compile OK, got errors: %v", res.Errors)
		}
		fb := api.Obj(res.Rules["fallback"])
		if fb == nil {
			t.Fatalf("expected rules.fallback to be populated")
		}
		if fb["max_failed_times"] != 4 || fb["recover_success_times"] != 3 || fb["switch_cooldown"] != "2m" || fb["auto_failback"] != false {
			t.Fatalf("unexpected rules.fallback: %v", fb)
		}
		byRegion := map[string]api.M{}
		for _, r := range res.Rules["regions"].([]api.M) {
			byRegion[api.S(r, "id")] = r
		}
		if byRegion["hk-default"]["interval"] != "45s" || byRegion["us-custom"]["interval"] != "30s" {
			t.Fatalf("unexpected region intervals: hk=%v us=%v", byRegion["hk-default"]["interval"], byRegion["us-custom"]["interval"])
		}
		byScene := map[string]api.M{}
		for _, g := range res.Rules["groups"].([]api.M) {
			byScene[api.S(g, "id")] = g
		}
		if byScene["scene-fb-default"]["interval"] != "45s" || byScene["scene-fb-custom"]["interval"] != "90s" {
			t.Fatalf("unexpected scene intervals: default=%v custom=%v", byScene["scene-fb-default"]["interval"], byScene["scene-fb-custom"]["interval"])
		}
	})

	t.Run("invalid_fallback_parameters_rejected", func(t *testing.T) {
		p := api.M{
			"regions": api.M{
				"fallback_max_failed":    0,
				"fallback_recover_times": 99,
				"fallback_cooldown":      "0s",
				"fallback_auto_failback": "yes",
				"list": []any{
					api.M{"name": "hk-bad", "filter": "^HK", "type": "fallback", "interval": "2s"},
				},
			},
			"scenes": []any{
				api.M{"name": "scene-bad", "type": "fallback", "interval": "3h", "options": []any{"hk-bad"}},
			},
			"routes": []any{},
			"final":  "scene-bad",
		}
		res := Compile(p)
		if res.OK {
			t.Fatalf("expected compile errors for invalid fallback fields")
		}
		joined := strings.Join(res.Errors, "\n")
		for _, want := range []string{
			"regions.fallback_max_failed",
			"regions.fallback_recover_times",
			"regions.fallback_cooldown",
			"regions.fallback_auto_failback",
			"区域 hk-bad interval 无效",
			"场景 scene-bad interval 无效",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing expected error %q in %q", want, joined)
			}
		}
	})

	t.Run("non-string interval and fallback_cooldown rejected", func(t *testing.T) {
		p := api.M{
			"regions": api.M{
				"fallback_cooldown": 30,
				"list": []any{
					api.M{"name": "hk-num", "filter": "^HK", "type": "fallback", "interval": 45},
				},
			},
			"scenes": []any{
				api.M{"name": "scene-bool", "type": "fallback", "interval": true, "options": []any{"hk-num"}},
			},
			"routes": []any{},
			"final":  "scene-bool",
		}
		res := Compile(p)
		if res.OK {
			t.Fatalf("expected compile errors for non-string interval/fallback_cooldown")
		}
		joined := strings.Join(res.Errors, "\n")
		for _, want := range []string{
			"regions.fallback_cooldown",
			"区域 hk-num interval 无效",
			"场景 scene-bool interval 无效",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing expected error %q in %q", want, joined)
			}
		}
	})
}

func TestSmartGroupTypeCompilationAndValidation(t *testing.T) {
	t.Run("region_smart_and_auto_type_compile", func(t *testing.T) {
		p := api.M{
			"regions": api.M{
				"probe_interval": "45s",
				"auto_type":      " Smart ",
				"auto_interval":  "15m",
				"auto_tolerance": 80,
				"list": []any{
					api.M{"name": "hk-smart", "filter": "^HK", "type": "smart", "url": "https://probe.example.test/generate_204"},
					api.M{"name": "jp-smart-norm", "filter": "^JP", "type": " Smart ", "interval": "30s"},
				},
			},
			"scenes": []any{
				api.M{"name": "scene-default", "options": []any{"hk-smart", "jp-smart-norm"}},
			},
			"routes": []any{},
			"final":  "scene-default",
		}
		res := Compile(p)
		if !res.OK {
			t.Fatalf("expected compile OK, got errors: %v", res.Errors)
		}
		if len(res.Warnings) != 0 {
			t.Fatalf("unexpected warnings: %v", res.Warnings)
		}
		byID := map[string]api.M{}
		for _, item := range res.Rules["regions"].([]api.M) {
			byID[api.S(item, "id")] = item
		}
		if got := byID["hk-smart"]; got["type"] != "smart" || got["interval"] != "45s" || got["url"] != "https://probe.example.test/generate_204" {
			t.Fatalf("unexpected hk-smart: %+v", got)
		}
		if got := byID["jp-smart-norm"]; got["type"] != "smart" || got["interval"] != "30s" {
			t.Fatalf("unexpected jp-smart-norm: %+v", got)
		}
		if got := byID[auto]; got["type"] != "smart" || got["interval"] != "15m" || got["tolerance"] != 80 {
			t.Fatalf("unexpected auto region: %+v", got)
		}
	})

	t.Run("auto_type_defaults_and_aliases", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			hasKey  bool
			val     any
			want    string
			wantErr bool
		}{
			{name: "omitted", hasKey: false, want: "urltest"},
			{name: "empty", hasKey: true, val: "   ", want: "urltest"},
			{name: "urltest", hasKey: true, val: "urltest", want: "urltest"},
			{name: "url-test", hasKey: true, val: "URL-TEST", want: "urltest"},
			{name: "smart", hasKey: true, val: "smart", want: "smart"},
			{name: "unknown", hasKey: true, val: "fallback", wantErr: true},
			{name: "non-string", hasKey: true, val: 123, wantErr: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reg := api.M{"list": []any{}}
				if tc.hasKey {
					reg["auto_type"] = tc.val
				}
				p := api.M{"regions": reg, "scenes": []any{}, "routes": []any{}, "final": "DIRECT"}
				res := Compile(p)
				if tc.wantErr {
					if res.OK {
						t.Fatalf("expected compile error for auto_type=%v", tc.val)
					}
					if !strings.Contains(strings.Join(res.Errors, "\n"), "regions.auto_type") {
						t.Fatalf("expected regions.auto_type error, got %v", res.Errors)
					}
					return
				}
				if !res.OK {
					t.Fatalf("unexpected compile errors: %v", res.Errors)
				}
				var gotAuto api.M
				for _, item := range res.Rules["regions"].([]api.M) {
					if api.S(item, "id") == auto {
						gotAuto = item
					}
				}
				if gotAuto == nil || api.S(gotAuto, "type") != tc.want {
					t.Fatalf("auto region = %+v, want type %q", gotAuto, tc.want)
				}
			})
		}
	})

	t.Run("smart_region_rejects_invalid_url", func(t *testing.T) {
		p := api.M{
			"regions": api.M{
				"list": []any{
					api.M{"name": "hk-smart-bad-url", "filter": "^HK", "type": "smart", "url": "not-a-url"},
				},
			},
			"scenes": []any{},
			"routes": []any{},
			"final":  "DIRECT",
		}
		res := Compile(p)
		if res.OK || !strings.Contains(strings.Join(res.Errors, "\n"), "策略组 hk-smart-bad-url URL 无效") {
			t.Fatalf("expected invalid URL error, got ok=%v errors=%v", res.OK, res.Errors)
		}
	})

	t.Run("scene_rejects_smart_type", func(t *testing.T) {
		for _, rawType := range []string{"smart", " Smart ", "SMART"} {
			t.Run(strings.TrimSpace(rawType), func(t *testing.T) {
				p := api.M{
					"regions": api.M{"list": []any{}},
					"scenes": []any{
						api.M{"name": "scene-smart", "type": rawType, "options": []any{"DIRECT"}},
					},
					"routes": []any{},
					"final":  "scene-smart",
				}
				res := Compile(p)
				if res.OK {
					t.Fatalf("expected compile error for scene type %q", rawType)
				}
				if !strings.Contains(strings.Join(res.Errors, "\n"), "场景 scene-smart 不支持 smart 类型") {
					t.Fatalf("unexpected errors for scene type %q: %v", rawType, res.Errors)
				}
			})
		}
	})
}
