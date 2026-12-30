package nodeparser

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func TestSnellParseSurgeLineURIAndClash(t *testing.T) {
	// 1. 原生 Surge Snell v6 配置行（含引号节点名、udp-relay=true 兼容、underlying-proxy）
	surgeLine := `"🇭🇰 HK Snell v6" = snell, 198.51.100.20, 6160, psk=MySnellV6SecretKey99, version=6, reuse=true, tfo=true, udp-port=6161, mode=unshaped, dns-ip-preference=prefer-ipv4, udp-relay=true, underlying-proxy=香港`
	n1 := Parse(surgeLine)
	if n1 == nil {
		t.Fatal("failed to parse valid Surge Snell v6 line")
	}
	if n1["tag"] != "🇭🇰 HK Snell v6" || n1["type"] != "snell" || n1["version"] != 6 ||
		n1["reuse"] != true || n1["tfo"] != true || n1["udp_port"] != 6161 ||
		n1["mode"] != "unshaped" || n1["dns_ip_preference"] != "prefer-ipv4" || n1["detour"] != "香港" {
		t.Fatalf("unexpected parsed Surge Snell v6 node: %+v", n1)
	}
	if n1["tls"] != nil {
		t.Fatalf("snell node must not carry tls object: %+v", n1)
	}
	if c := Compat(n1); c["singbox"] != false || c["clash"] != false || c["surge"] != true {
		t.Fatalf("unexpected compat for Snell v6: %+v", c)
	}

	// 2. 畸形 Surge 行必须精准拒绝
	badLines := []string{
		`BadShortV6 = snell, 198.51.100.20, 6160, psk=tooShort11B, version=6`,
		`BadV4TLS = snell, 198.51.100.20, 6160, psk=validpsk1234, version=4, obfs=tls`,
		`BadV6Obfs = snell, 198.51.100.20, 6160, psk=MySnellV6SecretKey99, version=6, obfs=http`,
		`BadVer7 = snell, 198.51.100.20, 6160, psk=MySnellV6SecretKey99, version=7`,
		`BadTypoKey = snell, 198.51.100.20, 6160, psk=MySnellV6SecretKey99, ver=6`,
		`BadDupKey = snell, 198.51.100.20, 6160, psk=MySnellV6SecretKey99, psk=AnotherSecretKey99, version=6`,
	}
	for _, line := range badLines {
		if got := Parse(line); got != nil {
			t.Fatalf("expected invalid line %q to be rejected, got: %+v", line, got)
		}
	}

	// 3. snell:// URI 解析（v5 HTTP 混淆 + v6 query psk）
	uriV5 := "snell://v5SecretToken@198.51.100.30:6160?version=5&reuse=false&obfs=http&obfs-host=example.com&obfs-uri=%2Fapi#SG-Snell-v5"
	n2 := Parse(uriV5)
	if n2 == nil || n2["version"] != 5 || n2["reuse"] != false || n2["obfs"] != "http" || n2["obfs_host"] != "example.com" || n2["obfs_uri"] != "/api" {
		t.Fatalf("unexpected parsed snell:// v5 URI: %+v", n2)
	}
	uriV6 := "snell://198.51.100.31:6160?psk=QueryV6SecretKey123&version=6&mode=default&dns-ip-preference=ipv4-only#US-Snell-v6"
	n3 := Parse(uriV6)
	if n3 == nil || n3["version"] != 6 || n3["mode"] != "default" || n3["dns_ip_preference"] != "ipv4-only" {
		t.Fatalf("unexpected parsed snell:// v6 URI: %+v", n3)
	}

	// 4. Clash YAML 解析（v3 + 数字型 psk + obfs-opts）
	clashNode := Clash(api.M{
		"name":         "JP-Snell-v3",
		"type":         "snell",
		"server":       "198.51.100.40",
		"port":         6160,
		"psk":          12345678,
		"version":      3,
		"reuse":        true,
		"obfs-opts":    api.M{"mode": "tls", "host": "cdn.example.com"},
		"dialer-proxy": "HK-Relay",
	})
	if clashNode == nil || clashNode["psk"] != "12345678" || clashNode["version"] != 3 || clashNode["obfs"] != "tls" || clashNode["obfs_host"] != "cdn.example.com" || clashNode["detour"] != "HK-Relay" {
		t.Fatalf("unexpected Clash snell node: %+v", clashNode)
	}
	if c := Compat(clashNode); c["singbox"] != false || c["clash"] != true || c["surge"] != true {
		t.Fatalf("expected Snell v3 to be Clash & Surge compatible, got: %+v", c)
	}
}

func TestSnellEditKeepSecretVersionUpgradeMaskAndRegions(t *testing.T) {
	// 初始创建 v5 带 HTTP 混淆节点（粘贴 PSK 带首尾空格自动 trim）
	old := Build(api.M{
		"type":          "snell",
		"tag":           "🇭🇰 香港-Snell",
		"server":        "198.51.100.50",
		"server_port":   6160,
		"psk":           "  HiddenSnellSecret999  ",
		"snell_version": 5,
		"reuse":         true,
		"snell_obfs":    "http",
		"obfs_host":     "example.com",
		"obfs_uri":      "/v1",
	}, nil)
	if old == nil || old["psk"] != "HiddenSnellSecret999" {
		t.Fatalf("expected trimmed PSK in initial Snell v5 build, got: %+v", old)
	}

	// 编辑升级为 v6，留空 psk 保留原密钥，且不传 snell_obfs 时必须自动剥离旧 v5 的 obfs 字段
	upgraded := Build(api.M{
		"type":              "snell",
		"tag":               "🇭🇰 香港-Snell",
		"server":            "198.51.100.51",
		"server_port":       6160,
		"psk":               "",
		"snell_version":     6,
		"snell_mode":        "default",
		"dns_ip_preference": "prefer-ipv4",
	}, old)
	if upgraded == nil {
		t.Fatal("failed to upgrade Snell v5 node to v6 while keeping 20-byte secret")
	}
	if upgraded["psk"] != "HiddenSnellSecret999" || upgraded["obfs"] != nil || upgraded["obfs_host"] != nil || upgraded["obfs_uri"] != nil {
		t.Fatalf("expected secret kept and legacy obfs stripped on v6 upgrade, got: %+v", upgraded)
	}

	// Regions 归类与 Mask 脱敏回填检查
	policy := api.M{
		"regions": api.M{
			"list": []any{
				api.M{"name": "香港", "filter": "香港|HK"},
			},
		},
	}
	_, by := Regions(policy, []api.M{upgraded})
	if !slices.Equal(by["🇭🇰 香港-Snell"], []string{"香港"}) {
		t.Fatalf("expected Surge-only Snell node to match region 香港 in preview map, got: %+v", by)
	}
	masked := Mask(upgraded, by["🇭🇰 香港-Snell"])
	rawJSON, _ := json.Marshal(masked)
	if strings.Contains(string(rawJSON), "HiddenSnellSecret999") {
		t.Fatalf("Snell PSK leaked in Mask output: %s", string(rawJSON))
	}
	if masked["has_secret"] != true || masked["proto_label"] != "snell-v6" || masked["snell_version"] != 6 || masked["snell_mode"] != "default" {
		t.Fatalf("unexpected Mask metadata for Snell v6: %+v", masked)
	}
}

func TestSnellImportURIPlainSurgeAndBase64AndRedaction(t *testing.T) {
	dataDir, secretsDir := t.TempDir(), t.TempDir()
	st, err := store.New(dataDir, secretsDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(secretsDir, "nodes.json"), api.M{"nodes": []any{}}); err != nil {
		t.Fatal(err)
	}
	state := &api.State{
		PolicyStore: st,
		Config:      config.Settings{DataDir: dataDir, SecretsDir: secretsDir},
	}
	mux := http.NewServeMux()
	Register(mux, state, func(p api.M, nodes []api.M) render.DetourReport {
		return render.AnalyzeDetours(api.M{}, nodes)
	})

	// 1. 直接粘贴带 [Proxy] 与注释的多行明文 Surge Snell 配置行（不被 Base64 误吞）
	plainBody, _ := json.Marshal(api.M{
		"uris": "[Proxy]\n# Surge Snell nodes\n; comment\nHK-Snell-Plain = snell, 198.51.100.60, 6160, psk=SuperSecretPlainKey123, version=6, reuse=true",
	})
	req1 := httptest.NewRequest("POST", "/api/nodes/import-uri", bytes.NewReader(plainBody))
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != 200 {
		t.Fatalf("plain Surge Snell import failed (%d): %s", rec1.Code, rec1.Body.String())
	}

	// 2. 粘贴 Base64 编码的 Surge Snell 行也能自动解码导入
	b64Line := base64.StdEncoding.EncodeToString([]byte("JP-Snell-B64 = snell, 198.51.100.61, 6160, psk=SuperSecretBase64Key456, version=5, obfs=http"))
	b64Body, _ := json.Marshal(api.M{"uris": b64Line})
	req2 := httptest.NewRequest("POST", "/api/nodes/import-uri", bytes.NewReader(b64Body))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("base64 Surge Snell import failed (%d): %s", rec2.Code, rec2.Body.String())
	}

	// 3. 验证 CollectSecrets 与 RedactText 对 nodes.json 中 psk 和行内 psk=... 的脱敏保护
	redact := state.Config.CollectSecrets()
	sampleLog := "connecting node with SuperSecretPlainKey123 and inline psk=InlineEphemeralKey789, version=6"
	redacted := redact(sampleLog)
	if strings.Contains(redacted, "SuperSecretPlainKey123") || strings.Contains(redacted, "InlineEphemeralKey789") {
		t.Fatalf("Snell PSK was not redacted: %s", redacted)
	}
}
