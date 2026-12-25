package contract

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRulesetPublishAndGatewayStatus(t *testing.T) {
	var offline atomic.Bool
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logs" || r.Header.Get("Authorization") != "Bearer ctl-fixture" || offline.Load() {
			w.WriteHeader(503)
			return
		}
		fmt.Fprint(w, `{"ok":true,"entries":[
   {"level":"info","timestamp":"2026-05-01T11:00:00Z","message":"router: updated rule-set[geosite-cn]"},
   {"level":"warn","timestamp":"2026-05-01T11:01:00Z","message":"update rule-set[geosite-google]: ctl-fixture account-fixture password-fixture token=hidden-value https://user:private@example.test/data"},
   {"level":"info","timestamp":"2026-05-01T11:02:00Z","message":"connected"}]}`)
	}))
	defer agent.Close()
	v := seed(t)
	s := start(t, v, "GATEWAY_DRIVER=native_agent", "GATEWAY_CTL_URL="+agent.URL, "GATEWAY_CTL_TOKEN=ctl-fixture", "SUB_FETCH_PROXY=http://account-fixture:password-fixture@proxy.example", "SINGBOX_BIN=missing-singbox", "MIHOMO_BIN=missing-mihomo")
	p := call(t, s, "GET", "policy", nil)["policy"].(object)
	settings := p["settings"].(object)
	settings["gh_proxy"] = "https://mirror.example/"
	const key = "ruleset_download_detour"
	update := func(tag string) object {
		settings[key] = tag
		return call(t, s, "PUT", "policy", object{"policy": p})["compile"].(object)
	}
	check(t, update("REJECT"), "ok", false)
	check(t, update("unknown"), "ok", false)
	id := call(t, s, "POST", "nodes", object{"tag": "edge-test", "type": "trojan", "server": "edge.example", "server_port": 443, "password": "fixture-node-secret"})["created_id"].(string)
	nodeResult := update("edge-test")
	check(t, nodeResult, "ok", true)
	if !strings.Contains(body(nodeResult["warnings"]), "冷启动") {
		t.Fatal("missing raw node warning")
	}
	call(t, s, "PATCH", "nodes/"+id+"/toggle", object{"enabled": false})
	check(t, update("edge-test"), "ok", false)
	const group = "🚀 默认代理"
	check(t, update(group), "ok", true)
	check(t, call(t, s, "GET", "policy", nil)["policy"].(object)["settings"].(object), key, group)
	check(t, stream(t, s, "apply"), "applied", true)
	wantOptions := body(call(t, s, "GET", "policy", nil)["download_detour_options"].(object))
	quick := call(t, s, "POST", "policy/quick-add", object{"mode": "new_inline", "domain": "sample.example", "to": "DIRECT"})
	reset := call(t, s, "POST", "policy/reset-draft", object{})
	for _, response := range []object{quick, reset} {
		if body(response["download_detour_options"]) != wantOptions {
			t.Fatal("policy mutation missing selectable options")
		}
	}
	artifact := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(v.data, "live", "rendered", name))
		must(t, err)
		return string(raw)
	}
	sing, clash, surge := artifact("singbox.json"), artifact("clash.yaml"), artifact("surge.conf")
	total := strings.Count(sing, `"type": "remote"`)
	if total == 0 || strings.Count(sing, `"download_detour": "`+group+`"`) != total || strings.Count(clash, "proxy: '"+group+"'") != total || strings.Contains(sing+clash, "mirror.example") || !strings.Contains(surge, "https://mirror.example/https://") {
		t.Fatal("incorrect download configuration")
	}
	check(t, update("DIRECT"), "ok", true)
	for _, down := range []bool{false, true} {
		offline.Store(down)
		status := call(t, s, "GET", "rulesets/status", nil)
		for _, secret := range []string{"ctl-fixture", "account-fixture", "password-fixture", "hidden-value", "user:private"} {
			if strings.Contains(body(status), secret) {
				t.Fatal("status exposed a credential")
			}
		}
		check(t, status, "fetch_proxy_configured", true)
		check(t, status, "last_refresh_via_proxy", false)
		g := status["gateway_rulesets"].(object)
		check(t, g, "total_remote_rulesets", total)
		check(t, g, "download_detour", group)
		check(t, g, "available", !down)
		if down {
			check(t, g, "source", "unavailable")
			check(t, g, "last_activity_at", "")
			if body(g["recent_errors"]) != "[]" || body(g["recent_updates"]) != "[]" {
				t.Fatal("stale log entries")
			}
		} else {
			check(t, g, "source", "native_agent")
			check(t, g, "last_activity_at", "2026-05-01T11:01:00Z")
			check(t, g["recent_updates"].([]any)[0].(object), "tag", "geosite-cn")
			check(t, g["recent_errors"].([]any)[0].(object), "tag", "geosite-google")
		}
	}
}

func TestRulesetProxyFallback(t *testing.T) {
	var attempts, mirrored atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || (r.Host != "raw.githubusercontent.com:443" && r.Host != "github.com:443" && r.Host != "api.github.com:443") || r.Header.Get("Proxy-Authorization") == "" {
			t.Error("unexpected proxy request")
		}
		attempts.Add(1)
		http.Error(w, "proxy-fixture:private-value", 502)
	}))
	defer proxy.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Load() == 0 || !strings.HasPrefix(r.URL.Path, "/https://") || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected mirror request")
		}
		mirrored.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/geosite.dat"):
			fmt.Fprint(w, wire(10, wire(10, "SAMPLE")))
		case strings.HasSuffix(r.URL.Path, "/contents/rule/Surge"):
			fmt.Fprint(w, `[{"type":"dir","name":"Sample"}]`)
		default:
			fmt.Fprintln(w, "DOMAIN-SUFFIX,fixture.example")
		}
	}))
	defer mirror.Close()
	s := start(t, seed(t), "GATEWAY_DRIVER=legacy_ssh", "GITHUB_PROXY_PREFIX="+mirror.URL+"/", "SUB_FETCH_PROXY="+strings.Replace(proxy.URL, "://", "://proxy-fixture:private-value@", 1))
	g := call(t, s, "GET", "rulesets/status", nil)["gateway_rulesets"].(object)
	check(t, g, "source", "legacy_ssh")
	check(t, g, "available", false)
	check(t, g, "download_detour", "🎯 全球直连")
	refresh := call(t, s, "POST", "rulesets/refresh", object{})
	check(t, refresh, "geosite_ready", true)
	check(t, refresh, "surge_ready", true)
	check(t, refresh, "last_refresh_via_proxy", false)
	check(t, refresh, "last_error", nil)
	verify := call(t, s, "POST", "rulesets/verify-surge", object{"surge_list": "Sample", "domain": "fixture.example"})
	check(t, verify, "domain_matched", true)
	probe := call(t, s, "POST", "policy/probe-ruleset", object{"category": "sample"})
	for _, name := range []string{"singbox", "clash", "surge"} {
		check(t, probe["results"].(object)[name].(object), "ok", true)
	}
	s.expect(t, 400, "POST", "/api/policy/probe-ruleset", `{"category":"../denied"}`)
	s.expect(t, 400, "POST", "/api/rulesets/verify-surge", `{"surge_list":"https://other.example/"}`)
	if attempts.Load() != 6 || mirrored.Load() != 6 || strings.Contains(body(verify)+body(probe)+body(refresh), "private-value") {
		t.Fatalf("proxy attempts %d, mirror requests %d", attempts.Load(), mirrored.Load())
	}
}

func TestDownloadDetourOptions(t *testing.T) {
	v := seed(t)
	write(t, filepath.Join(v.secrets, "subscriptions.json"), `{"subscriptions":[{"id":"feed","url":"https://feed.example/private-value","enabled":true}]}`)
	write(t, filepath.Join(v.secrets, "subscriptions_cache/feed.json"), `{"outbounds":[
 {"type":"trojan","tag":"edge","server":"edge.example","password":"private-value","server_port":443},
 {"type":"socks","tag":"feed-only","server":"example.org","server_port":1080},
 {"type":"trojan","tag":"broken","detour":"absent","password":"private-value"}]}`)
	s := start(t, v, "GATEWAY_DRIVER=legacy_ssh", "SINGBOX_BIN=missing-singbox", "MIHOMO_BIN=missing-mihomo")
	get := func() object { return call(t, s, "GET", "policy", nil) }
	first := get()
	onlyFeed := first["download_detour_options"].(object)
	if body(onlyFeed["nodes"]) != body([]string{"edge", "feed-only"}) || strings.Contains(body(first), "private-value") {
		t.Fatal("incorrect subscription-only options or exposed credentials")
	}
	call(t, s, "POST", "nodes", object{"tag": "edge", "type": "trojan", "server": "manual.example", "server_port": 443, "password": "private-value"})
	const primary = "🚀 默认代理"
	const manual = "🐸 手动选择"
	settings := object{}
	p := object{"version": 1, "settings": settings, "final": primary, "routes": []any{},
		"regions": object{"list": []object{
			{"name": "west", "filter": "^edge"},
			{"name": "empty", "filter": "^absent"},
			{"name": "pruned", "filter": "^broken"},
		}},
		"scenes": []object{
			{"name": "media", "options": []string{"west"}},
			{"name": "dead", "options": []string{"empty", "pruned"}},
			{"name": primary, "options": []string{manual, "media", "dead"}},
		}}
	groups := []string{"♻️ 自动选择", primary, manual, "west", "media", "GLOBAL", "🍃 延迟辅助"}
	nodes := []string{"edge", "edge #2", "feed-only"}
	want := body(object{"groups": groups, "nodes": nodes})
	assertOptions := func(r object) {
		t.Helper()
		if body(r["download_detour_options"]) != want || strings.Contains(body(r), "private-value") {
			t.Fatal("detour options missing, incorrect or unsafe")
		}
	}
	put := func(tag string) object {
		t.Helper()
		settings["ruleset_download_detour"] = tag
		r := call(t, s, "PUT", "policy", object{"policy": p})
		assertOptions(r)
		return r["compile"].(object)
	}
	for _, tag := range []string{"empty", "pruned", "broken", "dead"} {
		check(t, put(tag), "ok", false)
	}
	for _, list := range [][]string{groups, nodes} {
		for _, tag := range list {
			c := put(tag)
			check(t, c, "ok", true)
			if strings.Contains(body(c["warnings"]), "冷启动") != slices.Contains(nodes, tag) {
				t.Fatalf("wrong warning for %q", tag)
			}
		}
	}
	assertOptions(get())
}
