package render

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSnellCompatibilityMatrix(t *testing.T) {
	validV6PSK := "SnellV6SecretKey123"
	maxV6PSK := strings.Repeat("k", 255)

	cases := []struct {
		name      string
		spec      SnellSpec
		wantSurge bool
		wantClash bool
	}{
		{
			name: "v3-tls-obfs-both-compatible",
			spec: SnellSpec{
				Tag: "HK-Snell-v3", Server: "198.51.100.10", Port: 6160,
				PSK: "shortpsk", Version: 3, HasReuse: true, Reuse: true, TFO: true,
				Obfs: "tls", ObfsHost: "cdn.example.com",
			},
			wantSurge: true,
			wantClash: true,
		},
		{
			name: "v2-http-obfs-with-uri-surge-only",
			spec: SnellSpec{
				Tag: "HK-Snell-v2", Server: "198.51.100.11", Port: 6160,
				PSK: "shortpsk", Version: 2, Obfs: "http", ObfsHost: "cdn.example.com", ObfsURI: "/health",
			},
			wantSurge: true,
			wantClash: false,
		},
		{
			name: "v3-with-udp-port-surge-only",
			spec: SnellSpec{
				Tag: "HK-Snell-UDP", Server: "198.51.100.12", Port: 6160,
				PSK: "shortpsk", Version: 3, UDPPort: 6161,
			},
			wantSurge: true,
			wantClash: false,
		},
		{
			name: "v4-http-obfs-allowed",
			spec: SnellSpec{
				Tag: "SG-Snell-v4", Server: "198.51.100.13", Port: 6160,
				PSK: "v4secret", Version: 4, Obfs: "http", ObfsHost: "example.com",
			},
			wantSurge: true,
			wantClash: false,
		},
		{
			name: "v4-tls-obfs-rejected",
			spec: SnellSpec{
				Tag: "SG-Snell-v4-bad", Server: "198.51.100.13", Port: 6160,
				PSK: "v4secret", Version: 4, Obfs: "tls",
			},
			wantSurge: false,
			wantClash: false,
		},
		{
			name: "v5-mode-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v5-bad", Server: "198.51.100.14", Port: 6160,
				PSK: "v5secret", Version: 5, Mode: "default",
			},
			wantSurge: false,
			wantClash: false,
		},
		{
			name: "v6-full-features-allowed",
			spec: SnellSpec{
				Tag: "JP-Snell-v6", Server: "198.51.100.15", Port: 6160,
				PSK: validV6PSK, Version: 6, HasReuse: true, Reuse: true, TFO: true,
				UDPPort: 6162, Mode: "unshaped", DNSIPPreference: "prefer-ipv4",
			},
			wantSurge: true,
			wantClash: false,
		},
		{
			name: "v6-max-255-byte-psk-allowed",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-max", Server: "198.51.100.15", Port: 6160,
				PSK: maxV6PSK, Version: 6,
			},
			wantSurge: true,
			wantClash: false,
		},
		{
			name: "v6-short-11-byte-psk-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-short", Server: "198.51.100.15", Port: 6160,
				PSK: "12345678901", Version: 6,
			},
			wantSurge: false,
			wantClash: false,
		},
		{
			name: "v6-256-byte-psk-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-long", Server: "198.51.100.15", Port: 6160,
				PSK: maxV6PSK + "x", Version: 6,
			},
			wantSurge: false,
			wantClash: false,
		},
		{
			name: "v6-with-obfs-rejected",
			spec: SnellSpec{
				Tag: "JP-Snell-v6-obfs", Server: "198.51.100.15", Port: 6160,
				PSK: validV6PSK, Version: 6, Obfs: "http",
			},
			wantSurge: false,
			wantClash: false,
		},
		{
			name: "psk-comma-injection-rejected",
			spec: SnellSpec{
				Tag: "Inject", Server: "198.51.100.16", Port: 6160,
				PSK: "abcdefghijkl, tfo=true", Version: 6,
			},
			wantSurge: false,
			wantClash: false,
		},
		{
			name: "psk-surrounding-whitespace-rejected",
			spec: SnellSpec{
				Tag: "WhitespacePSK", Server: "198.51.100.16", Port: 6160,
				PSK: " abcdefghijkl ", Version: 6,
			},
			wantSurge: false,
			wantClash: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SurgeSnellCompatible(tc.spec); got != tc.wantSurge {
				t.Fatalf("SurgeSnellCompatible(%s) = %v, want %v", tc.name, got, tc.wantSurge)
			}
			if got := ClashSnellCompatible(tc.spec); got != tc.wantClash {
				t.Fatalf("ClashSnellCompatible(%s) = %v, want %v", tc.name, got, tc.wantClash)
			}
		})
	}
}

func TestSnellThreeClientBatchRenderAndSafePruning(t *testing.T) {
	cfg := map[string]any{
		"regions": []map[string]any{
			{"id": "香港", "type": "urltest", "filter": "HK"},
		},
		"groups": []map[string]any{
			{"id": "🚀 默认代理", "type": "selector", "children": []string{"香港", "Snell专线", "🎯 全球直连"}},
			{"id": "Snell专线", "type": "selector", "children": []string{"HK-Snell-v6"}},
		},
		"rules": []map[string]any{
			{"type": "inline", "tag": "snell-only-rule", "rules": []map[string]any{{"domain_suffix": []string{"snell.example.com"}}}, "outbound": "Snell专线"},
		},
		"final": "🚀 默认代理",
	}
	proxies := []map[string]any{
		{
			"type": "snell", "tag": "HK-Snell-v3", "server": "198.51.100.21", "server_port": 6160,
			"psk": "v3secretkey", "version": 3, "reuse": true, "tfo": true,
			"obfs": "tls", "obfs_host": "cdn.example.com",
		},
		{
			"type": "snell", "tag": "HK-Snell-v6", "server": "198.51.100.22", "server_port": 6160,
			"psk": "SnellV6StrongSecretKey", "version": 6, "reuse": false, "tfo": true,
			"udp_port": 6161, "mode": "unshaped", "dns_ip_preference": "prefer-ipv4",
			"detour": "HK-Snell-v3",
		},
	}

	reqBytes, err := json.Marshal(map[string]any{
		"batch": []map[string]any{
			{"id": "singbox", "target": "singbox", "config": cfg, "proxies": proxies},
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

	// 1. sing-box 端：安全跳过全部 Snell 节点，无悬空 Snell专线 引用，且记录降级元数据。
	singboxOut := resp.Results["singbox"]
	if strings.Contains(singboxOut, `"snell"`) || strings.Contains(singboxOut, "HK-Snell-v3") || strings.Contains(singboxOut, "HK-Snell-v6") || strings.Contains(singboxOut, "Snell专线") {
		t.Fatalf("sing-box config should safely omit snell nodes and pruned snell-only group:\n%s", singboxOut)
	}
	snellDegrades := 0
	for _, d := range resp.Meta.Degradations {
		if d.CapabilityID == "snell_outbound" && d.Action == "omit_safely" {
			snellDegrades++
		}
	}
	if snellDegrades != 2 {
		t.Fatalf("expected 2 snell_outbound degradations, got %d: %+v", snellDegrades, resp.Meta.Degradations)
	}

	// 2. Clash 端：保留 v3（含 obfs-opts），跳过 v6 与仅含 v6 的 Snell专线。
	clashOut := resp.Results["clash"]
	if !strings.Contains(clashOut, "name: 'HK-Snell-v3'") || !strings.Contains(clashOut, "type: 'snell'") || !strings.Contains(clashOut, "mode: 'tls'") {
		t.Fatalf("clash config missing expected Snell v3 proxy:\n%s", clashOut)
	}
	if strings.Contains(clashOut, "HK-Snell-v6") {
		t.Fatalf("clash config must not include Snell v6 proxy:\n%s", clashOut)
	}

	// 3. Surge 端：完整输出 v3 与 v6（含 mode、dns-ip-preference、udp-port 与链式 underlying-proxy）。
	surgeOut := resp.Results["surge"]
	wantV3Line := "HK-Snell-v3 = snell, 198.51.100.21, 6160, psk=v3secretkey, version=3, reuse=true, tfo=true, obfs=tls, obfs-host=cdn.example.com"
	wantV6Line := "HK-Snell-v6 = snell, 198.51.100.22, 6160, psk=SnellV6StrongSecretKey, version=6, reuse=false, tfo=true, udp-port=6161, mode=unshaped, dns-ip-preference=prefer-ipv4, underlying-proxy=HK-Snell-v3"
	if !strings.Contains(surgeOut, wantV3Line) {
		t.Fatalf("surge output missing expected v3 line:\nwant: %s\ngot:\n%s", wantV3Line, surgeOut)
	}
	if !strings.Contains(surgeOut, wantV6Line) {
		t.Fatalf("surge output missing expected v6 line:\nwant: %s\ngot:\n%s", wantV6Line, surgeOut)
	}
	if !strings.Contains(surgeOut, "Snell专线 = select, HK-Snell-v6") {
		t.Fatalf("surge output missing Snell专线 group:\n%s", surgeOut)
	}
}
