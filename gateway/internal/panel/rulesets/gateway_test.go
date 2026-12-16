package rulesets

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestIgnoreRuleSetWarnings(t *testing.T) {
	const live = "WARN[0000] legacy `download_detour` remote rule-set option is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0."
	messages := []string{
		live, "\x1b[33m" + live + "\x1b[0m",
		"legacy `download_detour` remote rule-set option for update rule-set[geoip-cn]",
		"update rule-set[geoip-cn] is deprecated in sing-box 1.14.0",
		"download rule-set[geoip-cn] will be removed in sing-box 1.16.0",
		"deprecated configuration option for loading rule-set[geoip-cn]",
		"cached rule-set was downloaded from another URL, will refetch",
		"save rule-set updated time: permission denied",
		"matched rule-set[ignore]: connection refused",
		"rule-set[geoip-cn] matched a download URL",
	}
	for _, word := range []string{"option", "is", "was", "for", "in", "with"} {
		messages = append(messages, "failed to update rule-set "+word+" timeout")
	}
	for _, msg := range messages {
		out := api.M{"recent_updates": []api.M{}, "recent_errors": []api.M{}, "last_activity_at": ""}
		parseLogs(out, []any{api.M{"message": msg, "level": "warn", "timestamp": "2026-05-01T11:00:00Z"}}, func(s string) string { return s })
		if len(out["recent_updates"].([]api.M)) != 0 || len(out["recent_errors"].([]api.M)) != 0 || out["last_activity_at"] != "" {
			t.Errorf("unexpected rule-set activity for %q", msg)
		}
	}
}

func TestRuleSetLogFormats(t *testing.T) {
	for _, tc := range []struct{ msg, field, tag string }{
		{"INFO[0000] router: updated rule-set geosite-category-ai-!cn", "recent_updates", "geosite-category-ai-!cn"},
		{"router: update rule-set geoip-cn: not modified", "recent_updates", "geoip-cn"},
		{"rule-set[ads]: loaded", "recent_updates", "ads"},
		{"ERROR[0000] router: fetch rule-set geosite-google: unexpected status: 404", "recent_errors", "geosite-google"},
		{"rule-set[geoip-cn] download failed: timeout", "recent_errors", "geoip-cn"},
		{"FATAL[0000] start router: initialize rule-set[0]: initial rule-set: ads: connection refused", "recent_errors", "ads"},
	} {
		out := api.M{}
		parseLogs(out, []any{api.M{"message": tc.msg}}, func(s string) string { return s })
		list, _ := out[tc.field].([]api.M)
		if len(list) != 1 || list[0]["tag"] != tc.tag {
			t.Errorf("expected %s for %s, got %v", tc.field, tc.msg, out)
		}
	}
}

func TestLiveRuleSetDetours(t *testing.T) {
	s := fixture(t, config.Settings{})
	root := filepath.Join(s.s.DataDir, "live")
	if err := os.MkdirAll(filepath.Join(root, "rendered"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(root, "rules.json"), api.M{"settings": api.M{"ruleset_download_detour": "fallback"}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ field, want string }{
		{`,"http_client":"via"`, "proxy"},
		{`,"http_client":"plain"`, direct},
		{`,"download_detour":"legacy"`, "legacy"},
		{"", "default-proxy"},
	} {
		raw := []byte(`{"http_clients":[{"tag":"default","detour":"default-proxy"},{"tag":"via","detour":"proxy"},{"tag":"plain"}],
 "route":{"default_http_client":"default","rule_set":[{"type":"inline"},{"type":"remote"` + tc.field + `},{"type":"remote"}]}}`)
		if err := store.AtomicWrite(filepath.Join(root, "rendered/singbox.json"), raw); err != nil {
			t.Fatal(err)
		}
		manifest := api.M{"digests": api.M{"singbox": fmt.Sprintf("%x", sha256.Sum256(raw))}}
		if err := store.WriteJSON(filepath.Join(root, "manifest.json"), manifest); err != nil {
			t.Fatal(err)
		}
		if count, got := s.liveRulesets(); count != 2 || got != tc.want {
			t.Errorf("expected 2 remote sets via %q, got %d via %q", tc.want, count, got)
		}
	}
}
