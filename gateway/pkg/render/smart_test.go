package render

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"
)

func TestSmartRegionAndAutoRendering(t *testing.T) {
	cfg := map[string]any{
		"regions": []map[string]any{
			{"id": "🇭🇰 香港", "type": "smart", "filter": "HK", "interval": "45s", "url": "https://probe.example.test/generate_204", "icon": "preset:hk"},
			{"id": "🐸 手动选择", "type": "selector", "filter": ".*"},
			{"id": "♻️ 自动选择", "type": "smart", "filter": ".*", "interval": "10m", "tolerance": 100},
		},
		"groups": []map[string]any{
			{"id": "🚀 默认代理", "type": "selector", "children": []string{"🇭🇰 香港", "♻️ 自动选择", "🎯 全球直连"}},
		},
		"rules": []map[string]any{},
		"final": "🚀 默认代理",
	}
	proxies := []map[string]any{
		{"tag": "HK-1", "type": "trojan", "server": "192.0.2.10", "server_port": 443, "password": "pw"},
		{"tag": "HK-2", "type": "trojan", "server": "192.0.2.11", "server_port": 443, "password": "pw"},
		{"tag": "US-1", "type": "trojan", "server": "192.0.2.12", "server_port": 443, "password": "pw"},
	}

	req := map[string]any{
		"batch": []map[string]any{
			{"id": "singbox", "target": "singbox", "config": cfg, "proxies": proxies},
			{"id": "clash", "target": "clash", "config": cfg, "proxies": proxies},
			{"id": "surge", "target": "surge", "config": cfg, "proxies": proxies},
		},
	}
	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rawResp, err := Render(rawReq)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var resp struct {
		Results map[string]string `json:"results"`
		Meta    struct {
			Degradations []any `json:"degradations"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		t.Fatal(err)
	}

	// Author constraint #1: smart mapping must not emit meta.degradations warnings.
	if len(resp.Meta.Degradations) != 0 {
		t.Fatalf("expected empty meta.degradations, got %+v", resp.Meta.Degradations)
	}

	// 1. sing-box renders both smart region and smart auto group as urltest.
	sbRaw := []byte(resp.Results["singbox"])
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRaw, &sbDoc); err != nil {
		t.Fatal(err)
	}
	sbByTag := map[string]map[string]any{}
	for _, ob := range sbDoc.Outbounds {
		if tag, ok := ob["tag"].(string); ok {
			sbByTag[tag] = ob
		}
	}
	hkSB := sbByTag["🇭🇰 香港"]
	if hkSB == nil || hkSB["type"] != "urltest" || hkSB["url"] != "https://probe.example.test/generate_204" || hkSB["interval"] != "45s" {
		t.Fatalf("unexpected sing-box smart region: %+v", hkSB)
	}
	autoSB := sbByTag["♻️ 自动选择"]
	if autoSB == nil || autoSB["type"] != "urltest" || autoSB["interval"] != "10m" {
		t.Fatalf("unexpected sing-box smart auto: %+v", autoSB)
	}

	// Fallback controller must never pick up smart groups.
	fbSpec, err := ExtractFallbackSpec(cfg, sbRaw, "https://probe.example.test/generate_204")
	if err != nil {
		t.Fatalf("ExtractFallbackSpec failed: %v", err)
	}
	if fbSpec != nil {
		t.Fatalf("expected nil fallback spec for smart-only config, got %+v", fbSpec)
	}

	// 2. Clash renders both smart region and smart auto group as url-test.
	var clashDoc struct {
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
	}
	if err := yamlv3.Unmarshal([]byte(resp.Results["clash"]), &clashDoc); err != nil {
		t.Fatal(err)
	}
	clashByName := map[string]map[string]any{}
	for _, g := range clashDoc.ProxyGroups {
		if name, ok := g["name"].(string); ok {
			clashByName[name] = g
		}
	}
	hkClash := clashByName["🇭🇰 香港"]
	if hkClash == nil || hkClash["type"] != "url-test" || hkClash["url"] != "https://probe.example.test/generate_204" || hkClash["interval"] != 45 || hkClash["tolerance"] != 100 {
		t.Fatalf("unexpected clash smart region: %+v", hkClash)
	}
	autoClash := clashByName["♻️ 自动选择"]
	if autoClash == nil || autoClash["type"] != "url-test" || autoClash["interval"] != 600 || autoClash["tolerance"] != 100 {
		t.Fatalf("unexpected clash smart auto: %+v", autoClash)
	}

	// 3. Surge renders native smart groups without url/interval/tolerance, keeping icons.
	surgeGroups := map[string]string{}
	inProxyGroup := false
	for _, line := range strings.Split(resp.Results["surge"], "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inProxyGroup = trimmed == "[Proxy Group]"
			continue
		}
		if !inProxyGroup || trimmed == "" {
			continue
		}
		if name, _, ok := strings.Cut(trimmed, " = "); ok {
			surgeGroups[name] = trimmed
		}
	}
	hkSurge := surgeGroups["🇭🇰 香港"]
	if !strings.HasPrefix(hkSurge, "🇭🇰 香港 = smart, HK-1, HK-2, icon-url=") {
		t.Fatalf("unexpected surge smart region: %q", hkSurge)
	}
	for _, forbidden := range []string{"url =", "interval =", "tolerance ="} {
		if strings.Contains(hkSurge, forbidden) {
			t.Fatalf("surge smart region must not contain %q: %q", forbidden, hkSurge)
		}
	}
	autoSurge := surgeGroups["♻️ 自动选择"]
	if autoSurge != "♻️ 自动选择 = smart, HK-1, HK-2, US-1" {
		t.Fatalf("unexpected surge smart auto: %q", autoSurge)
	}
}

func TestSmartAutoZeroNodesSurgeFallback(t *testing.T) {
	req := map[string]any{
		"target": "surge",
		"config": map[string]any{
			"regions": []map[string]any{
				{"id": "🇭🇰 香港", "type": "smart", "filter": "HK"},
				{"id": "🐸 手动选择", "type": "selector", "filter": ".*"},
				{"id": "♻️ 自动选择", "type": "smart", "filter": ".*", "interval": "10m", "tolerance": 100},
			},
			"groups": []map[string]any{},
			"rules":  []map[string]any{},
			"final":  "DIRECT",
		},
		"proxies": []map[string]any{},
	}
	rawReq, _ := json.Marshal(req)
	rawResp, err := Render(rawReq)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var out struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil {
		t.Fatal(err)
	}
	wantAuto := "♻️ 自动选择 = url-test, COMPATIBLE, url = http://cp.cloudflare.com/generate_204, interval = 600, tolerance = 100"
	if !strings.Contains(out.Content, wantAuto) {
		t.Fatalf("expected zero-node Surge smart auto fallback %q, got:\n%s", wantAuto, out.Content)
	}
	if strings.Contains(out.Content, "= smart, COMPATIBLE") {
		t.Fatalf("Surge config must never emit smart group with COMPATIBLE:\n%s", out.Content)
	}
}

func TestCleanSurgeDowngradesSmartWithoutUsableMembers(t *testing.T) {
	lines := []string{
		"[Proxy]",
		"COMPATIBLE = direct",
		"[Proxy Group]",
		"AutoSmart = smart, COMPATIBLE",
		"MissingOnly = smart, RemovedNode, COMPATIBLE",
		"DirectSmart = smart, DIRECT",
		"[Rule]",
		"FINAL,DIRECT",
	}
	cleanSurge(lines)
	want := []string{
		"[Proxy]",
		"COMPATIBLE = direct",
		"[Proxy Group]",
		"AutoSmart = select, COMPATIBLE",
		"MissingOnly = select, COMPATIBLE",
		"DirectSmart = smart, DIRECT",
		"[Rule]",
		"FINAL,DIRECT",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("unexpected cleanSurge output:\ngot:  %q\nwant: %q", lines, want)
	}
}

func TestSurgeCLICheckSmartRenderedConfigs(t *testing.T) {
	const surgeCLI = "/Applications/Surge.app/Contents/Applications/surge-cli"
	if _, err := os.Stat(surgeCLI); err != nil {
		t.Skipf("surge-cli not available at %s: %v", surgeCLI, err)
	}
	renderSurge := func(t *testing.T, cfg map[string]any, proxies []map[string]any) string {
		t.Helper()
		rawReq, err := json.Marshal(map[string]any{
			"target":  "surge",
			"config":  cfg,
			"proxies": proxies,
		})
		if err != nil {
			t.Fatal(err)
		}
		rawResp, err := Render(rawReq)
		if err != nil {
			t.Fatalf("Render failed: %v", err)
		}
		var out struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(rawResp, &out); err != nil {
			t.Fatal(err)
		}
		return out.Content
	}
	checkSurge := func(t *testing.T, name, content string) {
		t.Helper()
		confPath := filepath.Join(t.TempDir(), name+".conf")
		if err := os.WriteFile(confPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(surgeCLI, "--check", confPath).CombinedOutput()
		if err != nil {
			t.Fatalf("surge-cli --check failed for %s: %v\noutput: %s\nconfig:\n%s", name, err, string(out), content)
		}
		if !strings.Contains(string(out), "OK") {
			t.Fatalf("surge-cli --check did not report OK for %s: %s", name, string(out))
		}
	}

	t.Run("multi_node_smart_region_and_auto", func(t *testing.T) {
		cfg := map[string]any{
			"regions": []map[string]any{
				{"id": "🇭🇰 香港", "type": "smart", "filter": "HK", "icon": "preset:hk"},
				{"id": "🐸 手动选择", "type": "selector", "filter": ".*"},
				{"id": "♻️ 自动选择", "type": "smart", "filter": ".*", "interval": "10m", "tolerance": 100},
			},
			"groups": []map[string]any{
				{"id": "🚀 默认代理", "type": "selector", "children": []string{"🇭🇰 香港", "♻️ 自动选择", "🎯 全球直连"}},
			},
			"rules": []map[string]any{},
			"final": "🚀 默认代理",
		}
		proxies := []map[string]any{
			{"tag": "HK-1", "type": "trojan", "server": "192.0.2.10", "server_port": 443, "password": "pw"},
			{"tag": "HK-2", "type": "trojan", "server": "192.0.2.11", "server_port": 443, "password": "pw"},
			{"tag": "US-1", "type": "trojan", "server": "192.0.2.12", "server_port": 443, "password": "pw"},
		}
		checkSurge(t, "smart_multi", renderSurge(t, cfg, proxies))
	})

	t.Run("zero_node_smart_auto_fallback", func(t *testing.T) {
		cfg := map[string]any{
			"regions": []map[string]any{
				{"id": "🇭🇰 香港", "type": "smart", "filter": "HK"},
				{"id": "🐸 手动选择", "type": "selector", "filter": ".*"},
				{"id": "♻️ 自动选择", "type": "smart", "filter": ".*", "interval": "10m", "tolerance": 100},
			},
			"groups": []map[string]any{},
			"rules":  []map[string]any{},
			"final":  "DIRECT",
		}
		checkSurge(t, "smart_empty", renderSurge(t, cfg, []map[string]any{}))
	})
}
