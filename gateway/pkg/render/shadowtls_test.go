package render

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestShadowTLSCompatibilityMatrix(t *testing.T) {
	b64JSON := base64.RawStdEncoding.EncodeToString([]byte(`{"host":"cdn.example.com","password":"stls-secret","version":3,"alpn":["h2","http/1.1"]}`))

	cases := []struct {
		name        string
		tag         string
		server      string
		port        any
		method      string
		ssPass      string
		opts        string
		wantSingbox bool
		wantClash   bool
		wantSurge   bool
		wantVer     int
	}{
		{
			name:        "v3-ss2022-all-clients",
			tag:         "HK-STLS-v3",
			server:      "198.51.100.10",
			port:        443,
			method:      "2022-blake3-aes-128-gcm",
			ssPass:      "AAAAAAAAAAAAAAAAAAAAAA==",
			opts:        "host=www.example.com;password=stls-pass;version=3",
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
			wantVer:     3,
		},
		{
			name:        "v2-aes256-all-clients",
			tag:         "HK-STLS-v2",
			server:      "node.example.test",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        "host=cdn.example.test;password=stls-pass;version=2",
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
			wantVer:     2,
		},
		{
			name:        "v1-singbox-and-clash-only",
			tag:         "HK-STLS-v1",
			server:      "198.51.100.11",
			port:        443,
			method:      "aes-128-gcm",
			ssPass:      "ss-secret",
			opts:        "host=www.example.com;version=1",
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
			wantVer:     1,
		},
		{
			name:        "base64-json-opts",
			tag:         "HK-STLS-b64",
			server:      "198.51.100.12",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        b64JSON,
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
			wantVer:     3,
		},
		{
			name:        "v3-missing-password-rejected",
			tag:         "HK-STLS-nopw",
			server:      "198.51.100.13",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        "host=www.example.com;version=3",
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
			wantVer:     3,
		},
		{
			name:        "missing-host-surge-only",
			tag:         "HK-STLS-nohost",
			server:      "node.example.test",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        "password=stls-pass;version=3",
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   true,
			wantVer:     3,
		},
		{
			name:        "unsupported-version-4-rejected",
			tag:         "HK-STLS-v4",
			server:      "198.51.100.14",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        "host=www.example.com;password=stls-pass;version=4",
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
			wantVer:     0,
		},
		{
			name:        "unsupported-ss2022-cipher-rejected-on-surge",
			tag:         "HK-STLS-chacha",
			server:      "198.51.100.15",
			port:        443,
			method:      "2022-blake3-chacha20-poly1305",
			ssPass:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			opts:        "host=www.example.com;password=stls-pass;version=3",
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
			wantVer:     3,
		},
		{
			name:        "surge-comma-injection-rejected",
			tag:         "HK-STLS-inject",
			server:      "198.51.100.16",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        "host=www.example.com;password=bad,tfo=true;version=3",
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
			wantVer:     3,
		},
		{
			name:        "surge-empty-ss-password-rejected",
			tag:         "HK-STLS-empty-ss-pw",
			server:      "198.51.100.17",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "   ",
			opts:        "host=www.example.com;password=stls-pass;version=3",
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
			wantVer:     3,
		},
		{
			name:        "raw-json-with-semicolon-password",
			tag:         "HK-STLS-json-semi",
			server:      "198.51.100.18",
			port:        443,
			method:      "aes-256-gcm",
			ssPass:      "ss-secret",
			opts:        `{"host":"cdn.example.com","password":"pw;with;semi","version":3}`,
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
			wantVer:     3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := ParseShadowTLSPluginOpts(tc.opts)
			if tc.wantVer != 0 && spec.Version != tc.wantVer {
				t.Fatalf("version = %d, want %d (spec=%+v)", spec.Version, tc.wantVer, spec)
			}
			if got := SingboxShadowTLSCompatible(spec); got != tc.wantSingbox {
				t.Fatalf("SingboxShadowTLSCompatible = %v, want %v", got, tc.wantSingbox)
			}
			if got := ClashShadowTLSCompatible(spec); got != tc.wantClash {
				t.Fatalf("ClashShadowTLSCompatible = %v, want %v", got, tc.wantClash)
			}
			if got := SurgeShadowTLSCompatible(spec, tc.tag, tc.server, tc.port, tc.method, tc.ssPass); got != tc.wantSurge {
				t.Fatalf("SurgeShadowTLSCompatible = %v, want %v", got, tc.wantSurge)
			}
			if tc.name == "raw-json-with-semicolon-password" && spec.Password != "pw;with;semi" {
				t.Fatalf("semicolon password corrupted: got %q", spec.Password)
			}
		})
	}
}

func TestShadowTLSThreeClientBatchRender(t *testing.T) {
	cfg := map[string]any{
		"dns": map[string]any{
			"servers": map[string]any{
				"public": map[string]any{"type": "udp", "server": "203.0.113.53"},
			},
		},
		"regions": []map[string]any{
			{"id": "香港", "type": "urltest", "filter": "HK"},
		},
		"groups": []map[string]any{
			{"id": "🚀 默认代理", "type": "selector", "children": []string{"香港", "🎯 全球直连"}},
		},
		"final": "🚀 默认代理",
	}
	proxies := []map[string]any{
		{
			"type":            "shadowsocks",
			"tag":             "HK-STLS-01",
			"server":          "node1.example.test",
			"server_port":     443,
			"method":          "2022-blake3-aes-128-gcm",
			"password":        "AAAAAAAAAAAAAAAAAAAAAA==",
			"plugin":          "shadow-tls",
			"plugin_opts":     "host=www.example.com;password=stls-pass-1;version=3;client-fingerprint=chrome;alpn=h2,http/1.1;skip-cert-verify=true",
			"domain_strategy": "ipv4_only",
		},
		{
			// Existing node colliding with default helper tag "HK-STLS-01__shadowtls".
			"type":        "socks",
			"tag":         "HK-STLS-01__shadowtls",
			"server":      "198.51.100.20",
			"server_port": 1080,
		},
		{
			"type":        "shadowsocks",
			"tag":         "HK-STLS-Chained",
			"server":      "198.51.100.21",
			"server_port": 443,
			"method":      "aes-256-gcm",
			"password":    "ss-pass-2",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=cdn.example.com;password=stls-pass-2;version=2",
			"detour":      "Relay-SG",
		},
		{
			"type":        "socks",
			"tag":         "Relay-SG",
			"server":      "198.51.100.22",
			"server_port": 1080,
		},
		{
			"type":        "shadowsocks",
			"tag":         "HK-STLS-v1",
			"server":      "198.51.100.23",
			"server_port": 443,
			"method":      "aes-128-gcm",
			"password":    "ss-pass-v1",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=legacy.example.com;version=1",
		},
		{
			"type":        "shadowsocks",
			"tag":         "HK-STLS-Broken",
			"server":      "198.51.100.24",
			"server_port": 443,
			"method":      "aes-256-gcm",
			"password":    "ss-pass-bad",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=broken.example.com;version=3",
		},
	}

	reqBytes, err := json.Marshal(map[string]any{
		"batch": []map[string]any{
			{"id": "singbox", "target": "singbox", "compat": "1.14.9", "config": cfg, "proxies": proxies},
			{"id": "clash", "target": "clash", "config": cfg, "proxies": proxies},
			{"id": "surge", "target": "surge", "config": cfg, "proxies": proxies},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	respBytes, err := Render(reqBytes)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var resp struct {
		OK      bool              `json:"ok"`
		Results map[string]string `json:"results"`
		Meta    struct {
			Degradations []struct {
				CapabilityID string `json:"capability_id"`
				Action       string `json:"action"`
				Target       string `json:"target"`
			} `json:"degradations"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected render response: err=%v body=%s", err, string(respBytes))
	}

	// 1. sing-box: verify expanded shadowsocks + shadowtls outbounds, collision avoidance,
	// chained detour transfer, dial option transfer, group isolation, and invalid degradation.
	var singboxDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(resp.Results["singbox"]), &singboxDoc); err != nil {
		t.Fatalf("unmarshal sing-box JSON failed: %v", err)
	}
	byTag := map[string]map[string]any{}
	for _, ob := range singboxDoc.Outbounds {
		tag, _ := ob["tag"].(string)
		if byTag[tag] != nil {
			t.Fatalf("duplicate outbound tag in sing-box output: %s", tag)
		}
		byTag[tag] = ob
	}

	ss01 := byTag["HK-STLS-01"]
	if ss01 == nil {
		t.Fatalf("missing HK-STLS-01 shadowsocks outbound")
	}
	if ss01["plugin"] != nil || ss01["plugin_opts"] != nil || ss01["server"] != nil || ss01["server_port"] != nil || ss01["domain_resolver"] != nil {
		t.Fatalf("HK-STLS-01 should strip plugin/server/dial fields: %+v", ss01)
	}
	helper01Tag, _ := ss01["detour"].(string)
	if helper01Tag != "HK-STLS-01__shadowtls-2" {
		t.Fatalf("expected collision-free helper tag HK-STLS-01__shadowtls-2, got %q", helper01Tag)
	}
	stls01 := byTag[helper01Tag]
	if stls01 == nil || stls01["type"] != "shadowtls" || stls01["server"] != "node1.example.test" || stls01["version"] != float64(3) || stls01["password"] != "stls-pass-1" {
		t.Fatalf("unexpected shadowtls helper outbound: %+v", stls01)
	}
	if dr, ok := stls01["domain_resolver"].(map[string]any); !ok || dr["server"] != "public" || dr["strategy"] != "ipv4_only" {
		t.Fatalf("expected domain_strategy adapted to domain_resolver on shadowtls helper, got: %+v", stls01["domain_resolver"])
	}
	tls01, _ := stls01["tls"].(map[string]any)
	utls01, _ := tls01["utls"].(map[string]any)
	if tls01["enabled"] != true || tls01["server_name"] != "www.example.com" || tls01["insecure"] != true || utls01["fingerprint"] != "chrome" {
		t.Fatalf("unexpected shadowtls tls block: %+v", tls01)
	}

	// Verify chained detour moves onto shadowtls helper.
	ssChained := byTag["HK-STLS-Chained"]
	stlsChainedTag, _ := ssChained["detour"].(string)
	stlsChained := byTag[stlsChainedTag]
	if stlsChained == nil || stlsChained["type"] != "shadowtls" || stlsChained["detour"] != "Relay-SG" || stlsChained["version"] != float64(2) {
		t.Fatalf("expected chained detour transferred to shadowtls helper: ss=%+v stls=%+v", ssChained, stlsChained)
	}

	// Verify v1 omits password.
	ssV1 := byTag["HK-STLS-v1"]
	stlsV1 := byTag[ssV1["detour"].(string)]
	if stlsV1 == nil || stlsV1["version"] != float64(1) || stlsV1["password"] != nil {
		t.Fatalf("expected v1 shadowtls without password: %+v", stlsV1)
	}

	// Verify broken node omitted with degradation record.
	if byTag["HK-STLS-Broken"] != nil {
		t.Fatalf("broken shadow-tls node should be omitted from sing-box output")
	}
	degraded := false
	for _, d := range resp.Meta.Degradations {
		if d.CapabilityID == "shadowsocks_shadow_tls" && d.Action == "omit_safely" && d.Target == "HK-STLS-Broken" {
			degraded = true
		}
	}
	if !degraded {
		t.Fatalf("expected shadowsocks_shadow_tls degradation for HK-STLS-Broken, got %+v", resp.Meta.Degradations)
	}

	// Verify helper shadowtls tags never leak into user groups/selectors.
	for _, groupTag := range []string{"香港", manual, auto, "GLOBAL"} {
		g := byTag[groupTag]
		if g == nil {
			t.Fatalf("missing group %s", groupTag)
		}
		for _, member := range g["outbounds"].([]any) {
			if member == helper01Tag || member == stlsChainedTag || member == ssV1["detour"] {
				t.Fatalf("shadowtls helper %v leaked into group %s", member, groupTag)
			}
		}
	}

	// 2. Clash: integer version (not quoted string), top-level client-fingerprint, broken omitted.
	clashOut := resp.Results["clash"]
	if !strings.Contains(clashOut, "plugin: 'shadow-tls'") ||
		!strings.Contains(clashOut, "version: 3\n") ||
		!strings.Contains(clashOut, "client-fingerprint: 'chrome'") ||
		!strings.Contains(clashOut, "host: 'www.example.com'") ||
		!strings.Contains(clashOut, "password: 'stls-pass-1'") {
		t.Fatalf("clash output missing expected shadow-tls fields:\n%s", clashOut)
	}
	if strings.Contains(clashOut, "version: '3'") {
		t.Fatalf("clash shadow-tls version must be an integer, not a quoted string:\n%s", clashOut)
	}
	if strings.Contains(clashOut, "HK-STLS-Broken") {
		t.Fatalf("broken shadow-tls node must be omitted from clash output:\n%s", clashOut)
	}

	// 3. Surge: v3 and chained v2 rendered with shadow-tls-*; v1 and broken omitted.
	surgeOut := resp.Results["surge"]
	want01 := "HK-STLS-01 = ss, node1.example.test, 443, encrypt-method=2022-blake3-aes-128-gcm, password=AAAAAAAAAAAAAAAAAAAAAA==, udp-relay=true, shadow-tls-password=stls-pass-1, shadow-tls-version=3, shadow-tls-sni=www.example.com"
	wantChained := "HK-STLS-Chained = ss, 198.51.100.21, 443, encrypt-method=aes-256-gcm, password=ss-pass-2, udp-relay=true, shadow-tls-password=stls-pass-2, shadow-tls-version=2, shadow-tls-sni=cdn.example.com, underlying-proxy=Relay-SG"
	if !strings.Contains(surgeOut, want01) {
		t.Fatalf("surge output missing expected v3 line:\nwant: %s\ngot:\n%s", want01, surgeOut)
	}
	if !strings.Contains(surgeOut, wantChained) {
		t.Fatalf("surge output missing expected chained v2 line:\nwant: %s\ngot:\n%s", wantChained, surgeOut)
	}
	if strings.Contains(surgeOut, "HK-STLS-v1") || strings.Contains(surgeOut, "HK-STLS-Broken") {
		t.Fatalf("surge output must exclude v1 and broken shadow-tls nodes:\n%s", surgeOut)
	}
}

func TestShadowTLSExitOutboundsAndAnalyzeDetours(t *testing.T) {
	type m = map[string]any
	policy := m{
		"regions": []m{{"id": "香港", "filter": "HK"}},
		"groups":  []m{{"id": "🚀 默认代理", "children": []string{"香港"}}},
	}
	nodes := []m{
		{
			"tag": "HK-STLS", "type": "shadowsocks", "server": "node.example.test", "server_port": 443,
			"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==",
			"plugin": "shadow-tls", "plugin_opts": "host=www.example.com;password=stls-pass;version=3",
			"domain_strategy": "ipv4_only",
		},
		{
			"tag": "HK-STLS-Via", "type": "shadowsocks", "server": "198.51.100.30", "server_port": 443,
			"method": "aes-256-gcm", "password": "ss-pass",
			"plugin": "shadow-tls", "plugin_opts": "host=cdn.example.com;password=stls-pass-2;version=3",
			"detour": "Relay",
		},
		{
			"tag": "Relay", "type": "socks", "server": "198.51.100.31", "server_port": 1080,
		},
		{
			"tag": "Landing-Via-STLS", "type": "socks", "server": "198.51.100.32", "server_port": 1080,
			"detour": "HK-STLS",
		},
	}

	// AnalyzeDetours must preserve user-visible tags and Surge/Clash sets without false problems.
	report := AnalyzeDetours(policy, nodes)
	if len(report.Problems) != 0 {
		t.Fatalf("unexpected detour problems: %+v", report.Problems)
	}
	if !report.Surge["HK-STLS"] || !report.Clash["HK-STLS"] || !report.Surge["HK-STLS-Via"] {
		t.Fatalf("expected HK-STLS nodes in Surge/Clash reports: surge=%+v clash=%+v", report.Surge, report.Clash)
	}
	for _, tag := range report.Targets.Nodes {
		if strings.Contains(tag, "__shadowtls") {
			t.Fatalf("helper tag leaked into DownloadOptions.Nodes: %+v", report.Targets.Nodes)
		}
	}

	// 1. Direct shadow-tls landing node.
	out, err := ExitOutbounds(policy, nodes, "HK-STLS", "1.14.9")
	if err != nil || len(out) != 2 {
		t.Fatalf("expected 2 outbounds for direct shadow-tls exit probe, got len=%d err=%v out=%+v", len(out), err, out)
	}
	if out[0]["tag"] != "HK-STLS" || out[0]["type"] != "shadowsocks" || out[0]["server"] != nil || out[0]["detour"] != "HK-STLS__shadowtls" {
		t.Fatalf("unexpected shadowsocks exit outbound: %+v", out[0])
	}
	if out[1]["tag"] != "HK-STLS__shadowtls" || out[1]["type"] != "shadowtls" || out[1]["server"] != "node.example.test" || out[1]["domain_resolver"].(m)["server"] != "bootstrap" {
		t.Fatalf("unexpected shadowtls exit outbound: %+v", out[1])
	}

	// 2. Chained shadow-tls landing node through Relay.
	out, err = ExitOutbounds(policy, nodes, "HK-STLS-Via", "1.14.9")
	if err != nil || len(out) != 3 {
		t.Fatalf("expected 3 outbounds for chained shadow-tls exit probe, got len=%d err=%v out=%+v", len(out), err, out)
	}
	if out[0]["detour"] != "HK-STLS-Via__shadowtls" || out[1]["type"] != "shadowtls" || out[1]["detour"] != "Relay" || out[2]["tag"] != "Relay" {
		t.Fatalf("unexpected chained shadow-tls exit slice: %+v", out)
	}

	// 3. Regular landing node relayed through a shadow-tls node.
	out, err = ExitOutbounds(policy, nodes, "Landing-Via-STLS", "1.14.9")
	if err != nil || len(out) != 3 {
		t.Fatalf("expected 3 outbounds for landing-via-stls exit probe, got len=%d err=%v out=%+v", len(out), err, out)
	}
	if out[0]["detour"] != "HK-STLS" || out[1]["detour"] != "HK-STLS__shadowtls" || out[2]["type"] != "shadowtls" {
		t.Fatalf("unexpected landing-via-stls exit slice: %+v", out)
	}
}
