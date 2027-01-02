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
	// 1. 原生 Surge Snell v6 配置行（含独立 udp-port=6161，此时仅 Surge 兼容）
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
	if c := Compat(n1, "1.14.13"); c["singbox"] != false || c["clash"] != false || c["surge"] != true {
		t.Fatalf("unexpected compat for Snell v6 with udp-port: %+v", c)
	}

	// 2. 标准 Snell v5 / v6（无独立 udp-port）在 1.14+ 网关三端全绿，在 1.12/1.13 网关自动仅 Clash+Surge 兼容
	stdV5 := Parse(`UK-Snell = snell, 198.51.100.25, 47781, psk=MySnellV5SecretKey99, version=5, reuse=true`)
	if stdV5 == nil {
		t.Fatal("failed to parse standard Snell v5 line")
	}
	if c114 := Compat(stdV5, "1.14.13"); c114["singbox"] != true || c114["clash"] != true || c114["surge"] != true {
		t.Fatalf("expected Snell v5 to be compatible with all 3 clients on sing-box 1.14+, got: %+v", c114)
	}
	// 验证直接传入具名类型 api.M（如 kernelcaps.CachedCompat 返回值）也能正确解析 features.snell_outbound。
	compatMap114 := api.M{
		"semver":   "1.14.13",
		"major":    1,
		"minor":    14,
		"patch":    13,
		"source":   "native_agent_live",
		"features": api.M{"snell_outbound": true},
	}
	if cMap := Compat(stdV5, compatMap114); cMap["singbox"] != true {
		t.Fatalf("expected Compat with api.M(1.14.13) to report singbox=true, got: %+v", cMap)
	}
	compatMapLocked := api.M{
		"semver":   "1.14.0",
		"major":    1,
		"minor":    14,
		"patch":    0,
		"source":   "manual_override",
		"features": api.M{"snell_outbound": false},
	}
	if cLocked := Compat(stdV5, compatMapLocked); cLocked["singbox"] != false {
		t.Fatalf("expected Compat with unprobed manual override (snell_outbound=false) to report singbox=false, got: %+v", cLocked)
	}
	if c112 := Compat(stdV5, "1.12.25"); c112["singbox"] != false || c112["clash"] != true || c112["surge"] != true {
		t.Fatalf("expected Snell v5 singbox compat=false on sing-box 1.12, got: %+v", c112)
	}

	// 3. 畸形 Surge 行必须精准拒绝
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

	// 4. snell:// URI 解析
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

	// 5. Clash YAML 解析（v3 + v6 userkey & ip-version + NormalizeSingboxSnellOutbound）
	clashV3 := Clash(api.M{
		"name":         "JP-Snell-v3",
		"type":         "snell",
		"server":       "198.51.100.40",
		"port":         6160,
		"psk":          12345678,
		"version":      3,
		"reuse":        true,
		"obfs-opts":    api.M{"mode": "tls", "host": "cdn.example.com"},
		"ip-version":   "ipv4-prefer",
		"dialer-proxy": "HK-Relay",
	})
	if clashV3 == nil || clashV3["psk"] != "12345678" || clashV3["version"] != 3 || clashV3["obfs"] != "tls" || clashV3["obfs_host"] != "cdn.example.com" || clashV3["detour"] != "HK-Relay" || clashV3["dns_ip_preference"] != nil {
		t.Fatalf("unexpected Clash snell v3 node: %+v", clashV3)
	}
	if c := Compat(clashV3, "1.14.13"); c["singbox"] != false || c["clash"] != true || c["surge"] != true {
		t.Fatalf("expected Snell v3 to be Clash & Surge only even on sing-box 1.14+, got: %+v", c)
	}

	clashV6 := Clash(api.M{
		"name":       "JP-Snell-v6-User",
		"type":       "snell",
		"server":     "198.51.100.41",
		"port":       6160,
		"psk":        "V6StrongSharedKey123",
		"userkey":    "user-alpha",
		"version":    6,
		"mode":       "unshaped",
		"ip-version": "ipv4-prefer",
	})
	if clashV6 == nil || clashV6["userkey"] != "user-alpha" || clashV6["dns_ip_preference"] != "prefer-ipv4" {
		t.Fatalf("unexpected Clash snell v6 userkey/ip-version node: %+v", clashV6)
	}
	if c := Compat(clashV6, "1.14.13"); c["singbox"] != true || c["clash"] != true || c["surge"] != false {
		t.Fatalf("expected Snell v6 with userkey to be singbox+clash only, got: %+v", c)
	}

	normed := NormalizeSingboxSnellOutbound(api.M{
		"type": "Snell", "tag": "Feed-Snell-v6", "server": "198.51.100.42", "server_port": 6160,
		"psk": "FeedSecretKey123", "version": 6, "tcp_fast_open": true, "domain_strategy": "prefer_ipv4",
	})
	if normed["tfo"] != true || normed["tcp_fast_open"] != nil || normed["dns_ip_preference"] != "prefer-ipv4" {
		t.Fatalf("unexpected NormalizeSingboxSnellOutbound output: %+v", normed)
	}
	// 混杂 tls 层或非法别名字段类型必须全部拒绝
	if Compat(api.M{"type": "snell", "server": "198.51.100.42", "server_port": 6160, "psk": "FeedSecretKey123", "version": 5, "tls": api.M{"enabled": true}}, "1.14.13")["singbox"] == true {
		t.Fatal("expected snell outbound carrying unexpected tls block to be rejected")
	}
	if Compat(api.M{"type": "snell", "server": "198.51.100.42", "server_port": 6160, "psk": "FeedSecretKey123", "version": 5, "obfs": "http", "obfs_mode": 123}, "1.14.13")["singbox"] == true {
		t.Fatal("expected snell outbound with non-string obfs_mode alias to be rejected")
	}
}

func TestSnellEditKeepSecretVersionUpgradeMaskAndRegions(t *testing.T) {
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

	policy := api.M{
		"regions": api.M{
			"list": []any{
				api.M{"name": "香港", "filter": "香港|HK"},
			},
		},
	}
	// 在 1.14+ 目标内核下，matched_all 与 matched_surge 均包含标准 Snell v6 节点；在 1.12 下仅 matched_surge 包含，但 by[tag] 始终归类为香港。
	preview114, by114 := Regions(policy, []api.M{upgraded}, "1.14.13")
	if !slices.Equal(api.Strings(preview114[0]["matched_all"]), []string{"🇭🇰 香港-Snell"}) || !slices.Equal(by114["🇭🇰 香港-Snell"], []string{"香港"}) {
		t.Fatalf("expected Snell v6 in matched_all on sing-box 1.14+, got preview=%+v by=%+v", preview114, by114)
	}
	preview112, by112 := Regions(policy, []api.M{upgraded}, "1.12.0")
	if len(api.Strings(preview112[0]["matched_all"])) != 0 || !slices.Equal(api.Strings(preview112[0]["matched_surge"]), []string{"🇭🇰 香港-Snell"}) || !slices.Equal(by112["🇭🇰 香港-Snell"], []string{"香港"}) {
		t.Fatalf("expected Snell v6 omitted from matched_all on sing-box 1.12, got preview=%+v by=%+v", preview112, by112)
	}

	masked := Mask(upgraded, by114["🇭🇰 香港-Snell"], "1.14.13")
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
		return render.AnalyzeDetours(api.M{}, nodes, "1.14.13")
	}, func() any { return "1.14.13" })

	plainBody, _ := json.Marshal(api.M{
		"uris": "[Proxy]\n# Surge Snell nodes\n; comment\nHK-Snell-Plain = snell, 198.51.100.60, 6160, psk=SuperSecretPlainKey123, version=6, reuse=true",
	})
	req1 := httptest.NewRequest("POST", "/api/nodes/import-uri", bytes.NewReader(plainBody))
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != 200 {
		t.Fatalf("plain Surge Snell import failed (%d): %s", rec1.Code, rec1.Body.String())
	}

	b64Line := base64.StdEncoding.EncodeToString([]byte("JP-Snell-B64 = snell, 198.51.100.61, 6160, psk=SuperSecretBase64Key456, version=5, obfs=http"))
	b64Body, _ := json.Marshal(api.M{"uris": b64Line})
	req2 := httptest.NewRequest("POST", "/api/nodes/import-uri", bytes.NewReader(b64Body))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("base64 Surge Snell import failed (%d): %s", rec2.Code, rec2.Body.String())
	}

	redact := state.Config.CollectSecrets()
	sampleLog := "connecting node with SuperSecretPlainKey123 and inline psk=InlineEphemeralKey789, version=6"
	redacted := redact(sampleLog)
	if strings.Contains(redacted, "SuperSecretPlainKey123") || strings.Contains(redacted, "InlineEphemeralKey789") {
		t.Fatalf("Snell PSK was not redacted: %s", redacted)
	}
}
