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
	"strings"
	"time"
	"unicode/utf8"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
)

const direct = "全球直连"

// The caller holds Live.RLock. Verify the artifact before reading its settings.
// Private generations have a separate digest index and no public artifact.
func publishedSingbox(st *api.State) []byte {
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
	return raw
}

func (s *Service) liveRulesets() (int, string) {
	st := s.s
	st.Live.RLock()
	raw := publishedSingbox(st)
	var live struct {
		Settings struct {
			Detour string `json:"ruleset_download_detour"`
		}
	}
	store.ReadJSON(st.DataDir, "live/rules.json", &live)
	st.Live.RUnlock()

	var doc struct {
		Clients []struct {
			Tag, Detour string
		} `json:"http_clients"`
		Route struct {
			DefaultClient string `json:"default_http_client"`
			Sets          []struct {
				Type   string
				Detour string `json:"download_detour"`
				Client string `json:"http_client"`
			} `json:"rule_set"`
		}
	}
	count, d := 0, live.Settings.Detour
	if json.Unmarshal(raw, &doc) == nil {
		clients := make(map[string]string, len(doc.Clients))
		for _, client := range doc.Clients {
			if client.Tag != "" {
				clients[client.Tag] = api.Or(client.Detour, direct)
			}
		}
		for _, set := range doc.Route.Sets {
			if set.Type != "remote" {
				continue
			}
			if count == 0 {
				client := api.Or(set.Client, doc.Route.DefaultClient)
				d = api.Or(set.Detour, clients[client], d)
			}
			count++
		}
	}
	if d == "" || d == "DIRECT" || d == "🎯 全球直连" {
		d = direct
	}
	return count, d
}

const (
	ruleActivity = `\b(?:init(?:ializ(?:e[ds]?|ing|ation))?|updat(?:e[ds]?|ing)|(?:down)?load(?:ed|ing)?|fetch(?:ed|ing)?)\b`
	ruleTag      = `\brule[-_ ]set(?:\s*\[([^\]\r\n]+)\]|\s+["']?([a-z0-9_!@.+-]{1,128})["']?)`
)

var (
	deprecation    = regexp.MustCompile(`(?i)\b(?:deprecat(?:ed|ion)|will be removed in sing-box|legacy .*rule[-_ ]set option)\b`)
	initialFailure = regexp.MustCompile(`(?i)\binitialize rule-set\[\d+\]: initial rule-set: ([^:\r\n]+):`)
	verbFirst      = regexp.MustCompile(`(?i)` + ruleActivity + `\s+(?:remote\s+)?` + ruleTag + `(?:$|[\s:,])`)
	tagFirst       = regexp.MustCompile(`(?i)` + ruleTag + `[\s:]+(?:(?:was|is|failed to)\s+)?` + ruleActivity)
	prose          = regexp.MustCompile(`(?i)^(?:option|is|was|for|in|with|from|to|at|on|has|failed|failure|error|cache|format|updated|update|download|load)$`)
	failure        = regexp.MustCompile(`(?i)\b(?:warn(?:ing)?|error|fatal|fail(?:ed|ure)?|timeout|timed out|denied|refused|unreachable|deadline exceeded|no such host|connection reset|unexpected EOF|unexpected status|bad status|[45][0-9]{2}\s+(?:not found|forbidden|bad gateway))\b`)
	ansi           = regexp.MustCompile("\x1b\\[[0-9;]*[a-zA-Z]")
	basicAuth      = regexp.MustCompile(`(?i)\bbasic\s+[A-Za-z0-9+/=]+`)
	logURL         = regexp.MustCompile(`(?i)\b(?:https?|socks5h?)://[^\s"']+`)
)

func activityTag(msg string) string {
	if deprecation.MatchString(msg) {
		return ""
	}
	// Startup errors include a numeric array index before the actual tag.
	if match := initialFailure.FindStringSubmatch(msg); match != nil {
		return strings.TrimSpace(match[1])
	}
	match := verbFirst.FindStringSubmatch(msg)
	if match == nil {
		match = tagFirst.FindStringSubmatch(msg)
	}
	if match == nil || prose.MatchString(match[2]) {
		return ""
	}
	return strings.TrimSpace(api.Or(match[1], match[2]))
}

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
		name := activityTag(msg)
		if name == "" {
			continue
		}
		failed := failure.MatchString(api.S(entry, "level")) || failure.MatchString(msg)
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
		tag := []rune(clean(name))
		text := []rune(clean(msg))
		out[field] = append(list, api.M{"tag": string(tag[:min(len(tag), 128)]), "status": status, "timestamp": stamp, "message": string(text[:min(len(text), 512)])})
	}
}
