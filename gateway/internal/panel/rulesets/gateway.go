package rulesets

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
)

const direct = "🎯 全球直连"

// Only retain the count and outbound name from the published generation.
// Private generations have a separate digest index and no public artifact.
func (s *Service) liveRulesets() (int, string) {
	st := s.s
	st.Live.RLock()
	manifest := st.Manifest()
	raw := subdelivery.Verified(st, manifest, "singbox")
	if gen := api.S(manifest, "private_generation"); manifest["artifact_storage"] == "private" && api.Device(gen) {
		st.Remote.RLock()
		root := "remote-access/generations/" + gen + "/"
		var idx api.M
		if store.ReadJSON(st.SecretsDir, root+"index.json", &idx) == nil && idx["generation"] == gen {
			if b, e := store.ReadFile(st.SecretsDir, root+"singbox.json"); e == nil && api.Obj(idx["digests"])["singbox"] == fmt.Sprintf("%x", sha256.Sum256(b)) {
				raw = b
			}
		}
		st.Remote.RUnlock()
	}
	var live struct {
		Settings struct {
			Detour string `json:"ruleset_download_detour"`
		}
	}
	store.ReadJSON(st.DataDir, "live/rules.json", &live)
	st.Live.RUnlock()

	var doc struct {
		Route struct {
			Sets []struct {
				Type   string
				Detour string `json:"download_detour"`
			} `json:"rule_set"`
		}
	}
	count, d := 0, live.Settings.Detour
	if json.Unmarshal(raw, &doc) == nil {
		for _, set := range doc.Route.Sets {
			if set.Type != "remote" {
				continue
			}
			if count == 0 && set.Detour != "" {
				d = set.Detour
			}
			count++
		}
	}
	if d == "" || d == "DIRECT" {
		d = direct
	}
	return count, d
}

var (
	ruleTag   = regexp.MustCompile(`(?i)\brule[-_ ]set(?:\s*\[([^\]\r\n]+)\]|\s+["']?([^\s:"'\[\],]+))`)
	activity  = regexp.MustCompile(`(?i)\b(?:init(?:ializ(?:e[ds]?|ing|ation))?|updat(?:e[ds]?|ing)|download(?:ed|ing)?|fetch(?:ed|ing)?)\b`)
	failure   = regexp.MustCompile(`(?i)\b(?:warn(?:ing)?|error|fatal|fail(?:ed|ure)?|timeout|timed out|denied|refused|unreachable|deadline exceeded|no such host|connection reset|unexpected EOF|unexpected status|bad status|[45][0-9]{2}\s+(?:not found|forbidden|bad gateway))\b`)
	ansi      = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")
	basicAuth = regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/=]+`)
	logURL    = regexp.MustCompile(`(?i)\b(?:https?|socks5h?)://[^\s"']+`)
)

func (s *Service) gatewayStatus(ctx context.Context, rt config.Runtime) api.M {
	count, d := s.liveRulesets()
	secrets := []string{rt.GatewayCtlToken, rt.GatewayAPISecret, rt.SubFetchProxy, s.s.Config.AdminToken}
	if u, err := url.Parse(rt.SubFetchProxy); err == nil && u.User != nil {
		password, _ := u.User.Password()
		secrets = append(secrets, u.User.Username(), password)
	}
	// Short userinfo is scrubbed by the URL and auth patterns. Replacing
	// it globally would also mask unrelated letters in tags and messages.
	secrets = slices.DeleteFunc(secrets, func(v string) bool { return utf8.RuneCountInString(v) < 4 })
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	clean := func(v string) string {
		v = logURL.ReplaceAllString(v, "[url]")
		v = basicAuth.ReplaceAllString(v, "[redacted]")
		return config.RedactText(api.Redact(v, secrets...).(string))
	}
	out := api.M{"available": false, "source": "unavailable", "total_remote_rulesets": count, "download_detour": clean(d),
		"recent_updates": []api.M{}, "recent_errors": []api.M{}, "last_activity_at": ""}
	if rt.GatewayDriver == "legacy_ssh" {
		out["source"] = "legacy_ssh"
		return out
	}
	if s.drivers == nil {
		return out
	}
	driver := s.drivers.ForCurrent(rt)
	if driver.Metadata()["control_available"] != true {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	logs, err := driver.Call(ctx, http.MethodGet, "/v1/logs?source=singbox&tail=500", nil)
	entries := api.Arr(logs["entries"])
	if err != nil || entries == nil {
		return out
	}
	out["available"], out["source"] = true, "native_agent"
	parseLogs(out, entries, clean)
	return out
}

// The gateway ring is chronological. Return the newest 20 per category.
func parseLogs(out api.M, entries []any, clean func(string) string) {
	var latest time.Time
	for i := len(entries) - 1; i >= 0; i-- {
		entry := api.Obj(entries[i])
		msg := ansi.ReplaceAllString(api.S(entry, "message"), "")
		match := ruleTag.FindStringSubmatch(msg)
		if match == nil {
			continue
		}
		failed := failure.MatchString(api.S(entry, "level")) || failure.MatchString(msg)
		if !failed && !activity.MatchString(msg) {
			continue
		}
		field, status := "recent_updates", "success"
		if failed {
			field, status = "recent_errors", "error"
		}
		stamp := api.S(entry, "timestamp")
		if ts, err := time.Parse(time.RFC3339Nano, stamp); err != nil {
			stamp = ""
		} else if ts.After(latest) {
			latest = ts
			out["last_activity_at"] = stamp
		}
		list, _ := out[field].([]api.M)
		if len(list) >= 20 {
			continue
		}
		tag := []rune(clean(api.Or(match[1], match[2])))
		text := []rune(clean(msg))
		out[field] = append(list, api.M{"tag": string(tag[:min(len(tag), 128)]), "status": status, "timestamp": stamp, "message": string(text[:min(len(text), 512)])})
	}
}
