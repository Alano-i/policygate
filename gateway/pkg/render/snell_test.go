package render

import (
	"encoding/json"
	"strings"
	"testing"

	goyaml "go.yaml.in/yaml/v3"
)

func TestSnellCompatibilityMatrix(t *testing.T) {
	validV6PSK := "SnellV6SecretKey123"
	maxV6PSK := strings.Repeat("k", 255)

	cases := []struct {
		name        string
		spec        SnellSpec
		wantSingbox bool
		wantClash   bool
		wantSurge   bool
	}{
		{
			name: "v2-no-obfs-clash-and-surge-only",
			spec: SnellSpec{
				Tag: "HK-Snell-v2", Server: "198.51.100.10", Port: 6160,
				PSK: "shortpsk", Version: 2,
			},
			wantSingbox: false,
			wantClash:   true,
			wantSurge:   true,
		},
		{
			name: "v3-tls-obfs-clash-and-surge-only",
			spec: SnellSpec{
				Tag: "HK-Snell-v3", Server: "198.51.100.10", Port: 6160,
				PSK: "shortpsk", Version: 3, HasReuse: true, Reuse: true, TFO: true,
				Obfs: "tls", ObfsHost: "cdn.example.com",
			},
			wantSingbox: false,
			wantClash:   true,
			wantSurge:   true,
		},
		{
			name: "v2-http-obfs-with-uri-surge-only",
			spec: SnellSpec{
				Tag: "HK-Snell-v2-uri", Server: "198.51.100.11", Port: 6160,
				PSK: "shortpsk", Version: 2, Obfs: "http", ObfsHost: "cdn.example.com", ObfsURI: "/health",
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   true,
		},
		{
			name: "v5-with-udp-port-surge-only",
			spec: SnellSpec{
				Tag: "HK-Snell-UDP", Server: "198.51.100.12", Port: 6160,
				PSK: "shortpsk", Version: 5, UDPPort: 6161,
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   true,
		},
		{
			name: "v4-http-obfs-all-three-compatible",
			spec: SnellSpec{
				Tag: "SG-Snell-v4", Server: "198.51.100.13", Port: 6160,
				PSK: "v4secret", Version: 4, Obfs: "http", ObfsHost: "example.com",
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
		},
		{
			name: "v5-standard-all-three-compatible",
			spec: SnellSpec{
				Tag: "UK-Snell-v5", Server: "198.51.100.14", Port: 47781,
				PSK: "v5secret", Version: 5, HasReuse: true, Reuse: true,
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
		},
		{
			name: "v4-tls-obfs-rejected-by-surge-only",
			spec: SnellSpec{
				Tag: "SG-Snell-v4-tls", Server: "198.51.100.13", Port: 6160,
				PSK: "v4secret", Version: 4, Obfs: "tls", ObfsHost: "example.com",
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
		},
		{
			name: "v5-mode-rejected-everywhere",
			spec: SnellSpec{
				Tag: "JP-Snell-v5-bad", Server: "198.51.100.14", Port: 6160,
				PSK: "v5secret", Version: 5, Mode: "default",
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
		},
		{
			name: "v6-full-features-all-three-compatible",
			spec: SnellSpec{
				Tag: "JP-Snell-v6", Server: "198.51.100.15", Port: 6160,
				PSK: validV6PSK, Version: 6, HasReuse: true, Reuse: true, TFO: true,
				Mode: "unshaped", DNSIPPreference: "prefer-ipv4",
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
		},
		{
			name: "v6-userkey-singbox-and-clash-only",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-user", Server: "198.51.100.15", Port: 6160,
				PSK: validV6PSK, UserKey: "u-01", Version: 6,
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
		},
		{
			name: "v6-max-255-byte-psk-allowed",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-max", Server: "198.51.100.15", Port: 6160,
				PSK: maxV6PSK, Version: 6,
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   true,
		},
		{
			name: "v6-short-11-byte-psk-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-short", Server: "198.51.100.15", Port: 6160,
				PSK: "12345678901", Version: 6,
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
		},
		{
			name: "v6-256-byte-psk-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-long", Server: "198.51.100.15", Port: 6160,
				PSK: maxV6PSK + "x", Version: 6,
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
		},
		{
			name: "v6-with-obfs-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-obfs", Server: "198.51.100.15", Port: 6160,
				PSK: validV6PSK, Version: 6, Obfs: "http",
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
		},
		{
			name: "control-char-injection-rejected-everywhere",
			spec: SnellSpec{
				Tag: "Inject", Server: "198.51.100.16", Port: 6160,
				PSK: "abcdefghijkl\nmalicious: true", Version: 6,
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
		},
		{
			name: "psk-comma-injection-rejected-by-surge",
			spec: SnellSpec{
				Tag: "InjectComma", Server: "198.51.100.16", Port: 6160,
				PSK: "abcdefghijkl, tfo=true", Version: 6,
			},
			wantSingbox: true,
			wantClash:   true,
			wantSurge:   false,
		},
		{
			name: "surrounding-whitespace-rejected-everywhere",
			spec: SnellSpec{
				Tag: "Whitespace", Server: " 198.51.100.16 ", Port: 6160,
				PSK: "abcdefghijkl", Version: 6,
			},
			wantSingbox: false,
			wantClash:   false,
			wantSurge:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SingboxSnellCompatible(tc.spec); got != tc.wantSingbox {
				t.Fatalf("SingboxSnellCompatible(%s) = %v, want %v", tc.name, got, tc.wantSingbox)
			}
			if got := ClashSnellCompatible(tc.spec); got != tc.wantClash {
				t.Fatalf("ClashSnellCompatible(%s) = %v, want %v", tc.name, got, tc.wantClash)
			}
			if got := SurgeSnellCompatible(tc.spec); got != tc.wantSurge {
				t.Fatalf("SurgeSnellCompatible(%s) = %v, want %v", tc.name, got, tc.wantSurge)
			}
		})
	}
}

func TestSnellThreeClientRenderAcrossKernelVersionsAndExitProbe(t *testing.T) {
	cfg := map[string]any{
		"dns": map[string]any{
			"servers": map[string]any{
				"local": map[string]any{"type": "udp", "server": "223.5.5.5"},
			},
			"final": "local",
		},
		"regions": []map[string]any{
			{"id": "英国", "type": "urltest", "filter": "UK"},
		},
		"groups": []map[string]any{
			{"id": "🚀 默认代理", "type": "selector", "children": []string{"英国", "Snell专线", "🎯 全球直连"}},
			{"id": "Snell专线", "type": "selector", "children": []string{"UK-Snell-v5", "JP-Snell-v6"}},
		},
		"rules": []map[string]any{
			{"type": "inline", "tag": "snell-only-rule", "rules": []map[string]any{{"domain_suffix": []string{"snell.example.com"}}}, "outbound": "Snell专线"},
		},
		"final": "🚀 默认代理",
	}
	proxies := []map[string]any{
		{
			"type": "snell", "tag": "HK-Snell-v2", "server": "198.51.100.20", "server_port": 6160,
			"psk": "v2secretkey", "version": 2,
		},
		{
			"type": "snell", "tag": "HK-Snell-v3", "server": "198.51.100.21", "server_port": 6160,
			"psk": "v3secretkey", "version": 3, "reuse": true, "tfo": true,
			"obfs": "tls", "obfs_host": "cdn.example.com",
		},
		{
			"type": "snell", "tag": "UK-Snell-v5", "server": "198.51.100.22", "server_port": 47781,
			"psk": "v5StrongSecretKey", "version": 5, "reuse": true, "tfo": true,
			"obfs": "http", "obfs_host": "example.com",
		},
		{
			"type": "snell", "tag": "JP-Snell-v6", "server": "198.51.100.23", "server_port": 6160,
			"psk": "SnellV6StrongSecretKey", "version": 6, "reuse": false, "tfo": true,
			"mode": "unshaped", "dns_ip_preference": "prefer-ipv4",
			"detour": "UK-Snell-v5",
		},
	}

	reqBytes, err := json.Marshal(map[string]any{
		"batch": []map[string]any{
			{"id": "singbox_legacy", "target": "singbox", "compat": "1.13.5", "config": cfg, "proxies": proxies},
			{"id": "singbox_114", "target": "singbox", "compat": "1.14.13", "config": cfg, "proxies": proxies},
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
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected render response: err=%v body=%s", err, string(respBytes))
	}

	// 1. sing-box < 1.14.0：安全跳过全部 Snell 节点并裁剪空分组，零悬空引用。
	legacyOut := resp.Results["singbox_legacy"]
	if strings.Contains(legacyOut, `"type": "snell"`) || strings.Contains(legacyOut, "UK-Snell-v5") || strings.Contains(legacyOut, "Snell专线") {
		t.Fatalf("sing-box 1.13 must omit snell nodes and pruned groups:\n%s", legacyOut)
	}

	// 2. sing-box 1.14+：跳过 v2/v3，原生保留 v5 (version->4, obfs_mode, tcp_fast_open) 与 v6 (mode, detour 剥离拨号项)。
	modernOut := resp.Results["singbox_114"]
	if strings.Contains(modernOut, "HK-Snell-v2") || strings.Contains(modernOut, "HK-Snell-v3") {
		t.Fatalf("sing-box 1.14 must skip Snell v1-v3:\n%s", modernOut)
	}
	var modernDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(modernOut), &modernDoc); err != nil {
		t.Fatalf("invalid sing-box 1.14 JSON: %v", err)
	}
	byTag := map[string]map[string]any{}
	for _, o := range modernDoc.Outbounds {
		if tag, _ := o["tag"].(string); tag != "" {
			byTag[tag] = o
		}
	}
	ukOut := byTag["UK-Snell-v5"]
	if ukOut == nil || ukOut["type"] != "snell" || ukOut["version"] != float64(4) || ukOut["obfs_mode"] != "http" || ukOut["obfs_host"] != "example.com" || ukOut["tcp_fast_open"] != true || ukOut["obfs"] != nil || ukOut["tfo"] != nil {
		t.Fatalf("unexpected sing-box 1.14 UK-Snell-v5 outbound schema: %+v", ukOut)
	}
	jpOut := byTag["JP-Snell-v6"]
	if jpOut == nil || jpOut["type"] != "snell" || jpOut["version"] != float64(6) || jpOut["mode"] != "unshaped" || jpOut["detour"] != "UK-Snell-v5" || jpOut["tcp_fast_open"] != nil || jpOut["domain_resolver"] != nil {
		t.Fatalf("unexpected sing-box 1.14 chained JP-Snell-v6 outbound schema: %+v", jpOut)
	}
	if byTag["英国"] == nil || byTag["Snell专线"] == nil {
		t.Fatalf("expected 英国 and Snell专线 groups to be active on sing-box 1.14")
	}

	// 3. Mihomo (Clash)：结构化解析 YAML，逐个校验 v2 (udp: false) 及 v3/v5/v6 (udp: true) 与专属参数。
	clashOut := resp.Results["clash"]
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := goyaml.Unmarshal([]byte(clashOut), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash YAML failed: %v\n%s", err, clashOut)
	}
	clashByTag := map[string]map[string]any{}
	for _, p := range clashDoc.Proxies {
		if name, _ := p["name"].(string); name != "" {
			clashByTag[name] = p
		}
	}
	if p2 := clashByTag["HK-Snell-v2"]; p2 == nil || p2["version"] != 2 || p2["udp"] != false {
		t.Fatalf("expected HK-Snell-v2 with udp=false in Clash output, got: %+v", p2)
	}
	if p3 := clashByTag["HK-Snell-v3"]; p3 == nil || p3["version"] != 3 || p3["udp"] != true {
		t.Fatalf("expected HK-Snell-v3 with udp=true in Clash output, got: %+v", p3)
	}
	if p5 := clashByTag["UK-Snell-v5"]; p5 == nil || p5["version"] != 5 || p5["udp"] != true {
		t.Fatalf("expected UK-Snell-v5 with udp=true in Clash output, got: %+v", p5)
	}
	if p6 := clashByTag["JP-Snell-v6"]; p6 == nil || p6["version"] != 6 || p6["udp"] != true || p6["mode"] != "unshaped" || p6["ip-version"] != "ipv4-prefer" {
		t.Fatalf("expected JP-Snell-v6 with udp=true, mode=unshaped, ip-version=ipv4-prefer in Clash output, got: %+v", p6)
	}

	// 4. Surge：精确断言 v2、v3、v5、v6 全部 4 条代理声明均完整保留。
	surgeOut := resp.Results["surge"]
	for _, wantLine := range []string{
		"HK-Snell-v2 = snell, 198.51.100.20, 6160, psk=v2secretkey, version=2",
		"HK-Snell-v3 = snell, 198.51.100.21, 6160, psk=v3secretkey, version=3, reuse=true, tfo=true, obfs=tls, obfs-host=cdn.example.com",
		"UK-Snell-v5 = snell, 198.51.100.22, 47781, psk=v5StrongSecretKey, version=5, reuse=true, tfo=true, obfs=http, obfs-host=example.com",
		"JP-Snell-v6 = snell, 198.51.100.23, 6160, psk=SnellV6StrongSecretKey, version=6, reuse=false, tfo=true, mode=unshaped, dns-ip-preference=prefer-ipv4, underlying-proxy=UK-Snell-v5",
	} {
		if !strings.Contains(surgeOut, wantLine) {
			t.Fatalf("surge output missing expected line %q:\n%s", wantLine, surgeOut)
		}
	}

	// 5. ExitOutbounds：1.14.13 成功生成隔离探测出站链，1.13.5 安全拒绝。
	if _, err := ExitOutbounds(cfg, proxies, "UK-Snell-v5", "1.13.5"); err == nil {
		t.Fatal("expected ExitOutbounds to reject Snell on sing-box 1.13.5")
	}
	exitChain, err := ExitOutbounds(cfg, proxies, "JP-Snell-v6", "1.14.13")
	if err != nil || len(exitChain) != 2 || exitChain[0]["tag"] != "JP-Snell-v6" || exitChain[1]["tag"] != "UK-Snell-v5" || exitChain[1]["version"] != float64(4) {
		t.Fatalf("unexpected ExitOutbounds Snell chain on 1.14.13: err=%v chain=%+v", err, exitChain)
	}
}
