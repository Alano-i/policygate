package render

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"policygate/gateway/internal/fallbackspec"
)

func TestSingboxSceneAndRegionFallbackDefaultsAndSpec(t *testing.T) {
	req := map[string]any{
		"options": map[string]any{"delayTestUrl": "https://probe.example.test/generate_204"},
		"batch": []map[string]any{
			{
				"id":     "singbox",
				"target": "singbox",
				"config": map[string]any{
					"fallback": map[string]any{
						"max_failed_times":      4,
						"recover_success_times": 3,
						"switch_cooldown":       "45s",
						"auto_failback":         false,
					},
					"regions": []map[string]any{
						{"id": "🇺🇸 美国", "type": "fallback", "filter": "US", "prefer": "Primary", "interval": "30s"},
						{"id": "🇯🇵 日本", "type": "urltest", "filter": "JP", "interval": "5m"},
					},
					"groups": []map[string]any{
						{"id": "🚀 默认代理", "type": "fallback", "children": []string{"🇺🇸 美国", "🇯🇵 日本", "🎯 全球直连"}, "interval": "90s"},
						{"id": "📺 流媒体", "type": "selector", "children": []string{"🇺🇸 美国", "🎯 全球直连"}},
					},
					"rules": []map[string]any{},
					"final": "🚀 默认代理",
				},
				"proxies": []map[string]any{
					{"tag": "Alpha|US >> Backup", "type": "trojan", "server": "192.0.2.11", "server_port": 443, "password": "pw"},
					{"tag": "Alpha|US >> Primary", "type": "trojan", "server": "192.0.2.10", "server_port": 443, "password": "pw"},
					{"tag": "JP-1", "type": "trojan", "server": "192.0.2.12", "server_port": 443, "password": "pw"},
				},
			},
			{
				"id":     "clash",
				"target": "clash",
				"config": map[string]any{
					"regions": []map[string]any{
						{"id": "🇺🇸 美国", "type": "fallback", "filter": "US", "prefer": "Primary", "interval": "30s"},
						{"id": "🇯🇵 日本", "type": "urltest", "filter": "JP", "interval": "5m"},
					},
					"groups": []map[string]any{
						{"id": "🚀 默认代理", "type": "fallback", "children": []string{"🇺🇸 美国", "🇯🇵 日本", "🎯 全球直连"}, "interval": "90s"},
					},
					"rules": []map[string]any{},
					"final": "🚀 默认代理",
				},
				"proxies": []map[string]any{
					{"tag": "Alpha|US >> Backup", "type": "trojan", "server": "192.0.2.11", "server_port": 443, "password": "pw"},
					{"tag": "Alpha|US >> Primary", "type": "trojan", "server": "192.0.2.10", "server_port": 443, "password": "pw"},
					{"tag": "JP-1", "type": "trojan", "server": "192.0.2.12", "server_port": 443, "password": "pw"},
				},
			},
		},
	}
	rawReq, _ := json.Marshal(req)
	rawResp, err := Render(rawReq)
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	var out struct {
		Results map[string]string `json:"results"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	sbRaw := []byte(out.Results["singbox"])
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRaw, &sbDoc); err != nil {
		t.Fatalf("unmarshal sing-box config: %v", err)
	}
	byTag := map[string]map[string]any{}
	for _, ob := range sbDoc.Outbounds {
		if tag, ok := ob["tag"].(string); ok {
			byTag[tag] = ob
		}
	}
	// Both region and scene fallback groups must render as standard selector with default = first child.
	for tag, wantDefault := range map[string]string{
		"🇺🇸 美国": "Alpha|US >> Primary",
		"🚀 默认代理": "🇺🇸 美国",
	} {
		ob := byTag[tag]
		if ob == nil {
			t.Fatalf("missing outbound %q", tag)
		}
		if ob["type"] != "selector" {
			t.Fatalf("%q type = %v, want selector", tag, ob["type"])
		}
		if ob["default"] != wantDefault {
			t.Fatalf("%q default = %v, want %q", tag, ob["default"], wantDefault)
		}
		// Ensure no private extension keys leak into sing-box JSON.
		for k := range ob {
			if k != "type" && k != "tag" && k != "outbounds" && k != "default" {
				t.Fatalf("unexpected non-standard key %q in sing-box outbound %q", k, tag)
			}
		}
	}
	// Clash output still uses native fallback with interval.
	if !strings.Contains(out.Results["clash"], "type: 'fallback'") || !strings.Contains(out.Results["clash"], "interval: 90") {
		t.Fatalf("clash fallback output regression:\n%s", out.Results["clash"])
	}

	// ExtractFallbackSpec matches actual sing-box selector ordering and binds SHA256.
	rules := req["batch"].([]map[string]any)[0]["config"].(map[string]any)
	spec, err := ExtractFallbackSpec(rules, sbRaw, "https://probe.example.test/generate_204")
	if err != nil {
		t.Fatalf("ExtractFallbackSpec failed: %v", err)
	}
	if spec == nil || len(spec.Groups) != 2 {
		t.Fatalf("expected 2 fallback groups, got %+v", spec)
	}
	if spec.ConfigSHA256 != fallbackspec.ConfigDigest(sbRaw) {
		t.Fatalf("config sha256 mismatch")
	}
	us := spec.Groups[0]
	if us.Tag != "🇺🇸 美国" || us.Kind != "region" || !slices.Equal(us.Members, []string{"Alpha|US >> Primary", "Alpha|US >> Backup"}) {
		t.Fatalf("unexpected region group spec: %+v", us)
	}
	if us.IntervalSec != 30 || us.MaxFailedTimes != 4 || us.RecoverSuccessTimes != 3 || us.SwitchCooldownSec != 45 || us.AutoFailback {
		t.Fatalf("unexpected region fallback params: %+v", us)
	}
	scene := spec.Groups[1]
	if scene.Tag != "🚀 默认代理" || scene.Kind != "scene" || scene.IntervalSec != 90 {
		t.Fatalf("unexpected scene group spec: %+v", scene)
	}
}

func TestFallbackDurationParsingCompound(t *testing.T) {
	cases := []struct {
		raw      any
		fallback int
		want     int
	}{
		{raw: "1m30s", fallback: 60, want: 90},
		{raw: "2m15s", fallback: 60, want: 135},
		{raw: "1h30m", fallback: 60, want: 5400},
		{raw: "1d", fallback: 60, want: 86400},
		{raw: "45s", fallback: 60, want: 45},
		{raw: 45, fallback: 60, want: 45},
		{raw: "500ms", fallback: 60, want: 1},
		{raw: "", fallback: 60, want: 60},
		{raw: "invalid", fallback: 60, want: 60},
	}
	for _, tc := range cases {
		if got := seconds(tc.raw, tc.fallback); got != tc.want {
			t.Errorf("seconds(%v, %d) = %d, want %d", tc.raw, tc.fallback, got, tc.want)
		}
	}

	// Verify ExtractFallbackSpec preserves compound durations (e.g. 1m30s -> 90s).
	sbRaw := []byte(`{"outbounds":[{"type":"selector","tag":"us-group","outbounds":["n1","n2"],"default":"n1"}]}`)
	rules := map[string]any{
		"fallback": map[string]any{
			"switch_cooldown": "1m30s",
		},
		"regions": []any{
			map[string]any{
				"id":       "us-group",
				"type":     "fallback",
				"interval": "1m30s",
			},
		},
	}
	spec, err := ExtractFallbackSpec(rules, sbRaw, "https://probe.example.test/generate_204")
	if err != nil {
		t.Fatalf("ExtractFallbackSpec failed: %v", err)
	}
	if spec == nil || len(spec.Groups) != 1 {
		t.Fatalf("expected 1 group, got %+v", spec)
	}
	if spec.Groups[0].IntervalSec != 90 {
		t.Fatalf("IntervalSec = %d, want 90", spec.Groups[0].IntervalSec)
	}
	if spec.Groups[0].SwitchCooldownSec != 90 {
		t.Fatalf("SwitchCooldownSec = %d, want 90", spec.Groups[0].SwitchCooldownSec)
	}
}

func TestExtractFallbackSpecUpgradesDefaultHTTPProbeToHTTPS(t *testing.T) {
	sbRaw := []byte(`{"outbounds":[{"type":"selector","tag":"us-group","outbounds":["n1","n2"],"default":"n1"}]}`)
	rules := map[string]any{
		"regions": []any{
			map[string]any{"id": "us-group", "type": "fallback", "interval": "30s"},
		},
	}
	for _, defaultURLInput := range []string{"", "http://cp.cloudflare.com/generate_204"} {
		spec, err := ExtractFallbackSpec(rules, sbRaw, defaultURLInput)
		if err != nil || spec == nil || len(spec.Groups) != 1 {
			t.Fatalf("ExtractFallbackSpec(%q) failed: spec=%+v err=%v", defaultURLInput, spec, err)
		}
		if spec.Groups[0].URL != "https://cp.cloudflare.com/generate_204" {
			t.Fatalf("ExtractFallbackSpec(%q) URL = %q, want %q", defaultURLInput, spec.Groups[0].URL, fallbackspec.DefaultProbeURL)
		}
	}
	// Custom HTTPS URL must be preserved verbatim.
	customSpec, err := ExtractFallbackSpec(rules, sbRaw, "https://probe.example.test/204")
	if err != nil || customSpec == nil || len(customSpec.Groups) != 1 {
		t.Fatalf("ExtractFallbackSpec(custom) failed: %v", err)
	}
	if customSpec.Groups[0].URL != "https://probe.example.test/204" {
		t.Fatalf("expected custom HTTPS probe URL preserved, got %q", customSpec.Groups[0].URL)
	}
}
