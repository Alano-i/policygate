package publish

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
	"policygate/gateway/pkg/render"
)

func TestUnified(t *testing.T) {
	for _, tc := range []struct{ a, b, out string }{
		{"a", "b", "@@ -1 +1 @@\n-a\n+b\n"},
		{"", "one\n", "@@ -0,0 +1 @@\n+one\n"},
		{"a\nb\n", "a\nc\n", "@@ -1,2 +1,2 @@\n a\n-b\n+c\n"},
		{"a\nb\n", "", "@@ -1,2 +0,0 @@\n-a\n-b\n"},
		{"0\n1\n2\n3\n4\n5\n6\n7\n8\n", "A\n1\n2\n3\n4\n5\n6\n7\nB\n", "@@ -1,4 +1,4 @@\n-0\n+A\n 1\n 2\n 3\n@@ -6,4 +6,4 @@\n 5\n 6\n 7\n-8\n+B\n"},
	} {
		if got := Unified(tc.a, tc.b); got != "--- live/policy.yaml\n+++ draft/policy.yaml\n"+tc.out {
			t.Errorf("bad hunk %q", got)
		}
	}
}

func fixture(t *testing.T) *Service {
	t.Helper()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{
		Runtime:    config.Runtime{DNSProvider: "auto"},
		SecretsDir: st.SecretsDir,
		DataDir:    st.DataDir,
		SingBoxBin: "absent-singbox",
		MihomoBin:  "absent-cl",
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	return &Service{State: state, Kernel: kernelcaps.Register(http.NewServeMux(), state)}
}

func TestStatic(t *testing.T) {
	valid := "proxies: []\nproxy-groups: [{name: g, type: select, proxies: [DIRECT]}]\nrules: ['MATCH,g']\n"
	if !clash(valid, "") || clash(valid, "192.0.2.1") || clash(valid+"---\nx: y", "") || clash(valid+"rules: []", "") || clash(strings.Replace(valid, "DIRECT", "g", 1), "") || clash(strings.Replace(valid, "DIRECT", "missing", 1), "") {
		t.Fatal("Clash validator")
	}
	if surge("[General]\n[Proxy]\n[Proxy Group]\n[Rule]\n", "") {
		t.Fatal("missing FINAL")
	}

	s := fixture(t)
	const icon = "https://cdn.example.test/icons/a.png?v=1"
	p, raw, err := s.Policy()
	if err != nil {
		t.Fatal(err)
	}
	p["group_icons"] = api.M{"auto_match": true, "base_url": "https://cdn.example.test/icons", "system_overrides": api.M{"GLOBAL": icon}}
	j := s.compilePolicy(p, raw, nil)
	if !j.result.OK || s.render(j) != nil {
		t.Fatal("compile/render icons", j.result.Errors)
	}
	c, g := j.rendered["clash"], j.rendered["surge"]
	if !strings.Contains(c, "icon: '"+icon+"'") || !clash(c, "") || !strings.Contains(g, ", icon-url="+icon+"\n") || !surge(g, "") {
		t.Fatal("static icon validation")
	}
}

func TestValidationStep(t *testing.T) {
	for _, tc := range []struct {
		name, bin, status, detail, log string
	}{
		{"missing", "absent-cl", "ok", "静态校验全部通过（未启用可选 mihomo 内核复验）", "clash ok（静态校验）"},
		{"complete", "true", "ok", "校验通过", "clash ok"},
		{"warning", "absent-cl", "warn", "静态校验通过，存在兼容性警告（未启用可选 mihomo 内核复验）", "clash ok（静态校验）"},
		{"invalid", "absent-cl", "error", "校验未通过", "clash error"},
		{"rejected", "false", "error", "校验未通过", "clash error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t)
			j := s.compile()
			j.policy["devices"] = api.M{"mbp": api.M{"clients": []any{"clash"}}}
			s.Config.SingBoxBin, s.Config.MihomoBin = "true", tc.bin
			logs := map[string]any{}
			send := func(event string, v api.M) {
				if v["step"] != 3 {
					return
				}
				if event == "step" && v["status"] == "running" {
					switch tc.name {
					case "invalid":
						j.rendered["clash"] = "rules: []"
					case "warning":
						j.meta["degradations"] = []any{api.M{"action": "fallback", "message": "fallback"}}
					}
				}
				if event == "log" {
					logs[api.S(v, "message")] = v["level"]
				}
			}
			r := s.runWith(context.Background(), api.M{"check_remote": false}, true, true, send, func() *batch { return j })
			step := r["steps"].([]api.M)[2]
			passed := tc.status != "error"
			if step["status"] != tc.status || step["detail"] != tc.detail || logs[tc.log] != map[bool]string{true: "ok", false: "error"}[passed] {
				t.Fatalf("step=%v logs=%v", step, logs)
			}
			if tc.name == "missing" && logs["device:mbp:clash ok（静态校验）"] != "ok" {
				t.Fatalf("device log: %v", logs)
			}
			if r["passed"] != passed || r["applied"] != passed || (s.Manifest() != nil) != passed {
				t.Fatalf("passed=%v applied=%v", r["passed"], r["applied"])
			}
		})
	}
}

func TestIsolatedValidation(t *testing.T) {
	s := fixture(t)
	bin := filepath.Join(t.TempDir(), "validator")
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
set -eu
test "$HOME" = "$TMPDIR"
test -s "$3"
test -s ephemeral.key
test -s ephemeral.crt
`), 0700); err != nil {
		t.Fatal(err)
	}
	s.Config.SingBoxBin = bin
	raw := `{"inbounds":[{"tls":{"enabled":true,"certificate_path":"absent.crt","key_path":"absent.key"}}],"outbounds":[{"tag":"d","type":"direct"}],"route":{}}`
	if got := s.validate(context.Background(), "singbox", raw, "", nil, true); got != "ok" {
		t.Fatal(got)
	}
	if a, e := os.ReadDir(filepath.Join(s.SecretsDir, "tmp")); e != nil || len(a) != 0 {
		t.Fatal("validation temp files survived")
	}
}

func TestLiveAndRetention(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	j := s.compile()
	if !j.result.OK || s.render(j) != nil {
		t.Fatal("compile/render")
	}
	for range 23 {
		if _, e := s.install(j, "test"); e != nil {
			t.Fatal(e)
		}
	}
	dirs, e := store.ReadDir(s.DataDir, "backups")
	if e != nil || len(dirs) != 20 {
		t.Fatalf("%d backups: %v", len(dirs), e)
	}
	before := s.Manifest()["commit_sha"]
	if e := store.AtomicWrite(filepath.Join(s.SecretsDir, "nodes.json"), []byte("[")); e != nil {
		t.Fatal(e)
	}
	if r := s.Auto(ctx, "invalid"); r["passed"] != false || before != s.Manifest()["commit_sha"] {
		t.Fatal("bad nodes replaced live")
	}
}

func TestStrictDegradation(t *testing.T) {
	s := fixture(t)
	raw, e := s.ReadPolicy()
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, []byte("\nclient_routes:\n  - {tag: laptop, to: DIRECT, strict: true, match: {source_hostname: [laptop]}}\n")...)
	if err := s.WritePolicy(raw); err != nil {
		t.Fatal(err)
	}
	if r := s.Auto(context.Background(), "strict"); r["passed"] != false || s.Manifest() != nil {
		t.Fatal("strict unsupported source was published")
	}
}

type controllerFunc func(context.Context, string, []byte) error

func (f controllerFunc) Apply(ctx context.Context, sha string, data []byte) error {
	return f(ctx, sha, data)
}

func TestReadersDuringApply(t *testing.T) {
	s := fixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	s.Controller = controllerFunc(func(context.Context, string, []byte) error {
		close(started)
		<-release
		return nil
	})
	mux := http.NewServeMux()
	s.Register(mux)
	subdelivery.Register(mux, s.State, http.NotFoundHandler())
	data, err := s.LoadTokens()
	if err != nil {
		t.Fatal(err)
	}
	token := api.S(api.Obj(api.Arr(data["tokens"])[0]), "token")
	done := make(chan api.M, 1)
	go func() { done <- s.Auto(context.Background(), "test") }()
	select {
	case <-started:
	case res := <-done:
		t.Fatalf("missing controller invocation: %v", res["errors"])
	case <-time.After(5 * time.Second):
		t.Fatal("controller timeout")
	}
	for _, path := range []string{"/api/status", "/api/features", "/api/history", "/api/publish/diff", "/sub?target=singbox&token=" + token} {
		status := make(chan int, 1)
		go func() {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			status <- w.Code
		}()
		select {
		case code := <-status:
			if code != 200 {
				t.Fatalf("reader %s returned %d", strings.Split(path, "?")[0], code)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s blocked on Apply", strings.Split(path, "?")[0])
		}
	}
	// Simulate replacement by another generation while Apply is pending.
	s.Live.Lock()
	m := s.Manifest()
	m["commit_sha"] = "new-generation"
	err = store.WriteJSON(filepath.Join(s.DataDir, "live/manifest.json"), m)
	s.Live.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	unblock()
	if res := <-done; res["gateway_synced"] != false || s.Manifest()["gateway_sync"] != nil || s.Manifest()["commit_sha"] != "new-generation" {
		t.Fatal("stale sync overwrote live")
	}
}

func TestAutomaticPublishRequiresAdmin(t *testing.T) {
	s := fixture(t)
	if err := os.MkdirAll(filepath.Join(s.SecretsDir, "remote-access"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.SecretsDir, "remote-access/draft.json")
	if err := store.WriteJSON(path, api.M{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	res := s.Auto(context.Background(), "test")
	if res["passed"] != false || !slices.Contains(api.Strings(res["errors"]), "RA_ADMIN_AUTH_MISSING") || s.Manifest() != nil {
		t.Fatalf("unauthenticated publish: %v", res["errors"])
	}
}

func TestIsolationMarkers(t *testing.T) {
	s := fixture(t)
	if err := os.MkdirAll(filepath.Join(s.SecretsDir, "remote-access"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, raw        string
		private, enabled bool
	}{
		{"active", `{"enabled":true}`, true, true},
		{"active", `{"config":{"enabled":true}}`, true, true},
		{"active", `{"emergency_disabled":true}`, true, false},
		{"active", `{"ever_enabled":true}`, true, false},
		{"active", `{"migrated":true}`, true, false},
		{"active", `{"enabled":false}`, false, false},
		{"intent", `{"status":"pending"}`, true, false},
		{"intent", `{"status":"gateway_applied"}`, true, false},
		{"intent", `{"status":"uncertain"}`, true, false},
		{"intent", `{"status":"completed"}`, false, false},
		{"manifest", `{"artifact_storage":"private"}`, true, false},
		{"manifest", `{"private_generation":"gen"}`, true, false},
		{"manifest", `{"remote_access":{"enabled":true}}`, true, false},
		{"manifest", `{"remote_access":{"enabled":false}}`, false, false},
		{"manifest", `null`, true, false},
		{"intent", `[`, true, false},
		{"active", `[`, true, true},
	} {
		path := filepath.Join(s.SecretsDir, "remote-access", tc.file+".json")
		if tc.file == "manifest" {
			path = filepath.Join(s.DataDir, "live/manifest.json")
		}
		if err := store.AtomicWrite(path, []byte(tc.raw)); err != nil {
			t.Fatal(err)
		}
		if s.PrivateIsolation() != tc.private || s.RemoteAccessEnabled() != tc.enabled {
			t.Errorf("wrong markers %s %s", tc.file, tc.raw)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSurgeReferences(t *testing.T) {
	const base = `[General]
[Proxy]
A = http, a.example, 443, label="with, commas", underlying-proxy = B
B = http, b.example, 443
🏠 WG = wireguard, section-name=HomeWG
[Proxy Group]
office = subnet, network, option=ABC
group = select, A, B, COMPATIBLE, REJECT-TINYGIF, REJECT-NO-DROP, policy-regex-filter="US, HK"
[WireGuard HomeWG]
self-ip  =  192.0.2.1
[Rule]
FINAL,group
`
	const ip = "192.0.2.1"
	if !surge(base, ip) {
		t.Fatal("quoted option, subnet or builtins rejected")
	}
	for _, change := range [][2]string{
		{"b.example, 443", "b.example, 443, Underlying-Proxy = A"},
		{"underlying-proxy = B", "underlying-proxy = missing"},
		{"192.0.2.1", "192.0.2.10"},
		{"self-ip", "[WireGuard Different]\nself-ip"},
		{"self-ip", "# self-ip"},
	} {
		if surge(strings.Replace(base, change[0], change[1], 1), ip) {
			t.Errorf("accepted %s", change[1])
		}
	}
}

func TestClashOverlayAndRuleFlags(t *testing.T) {
	const raw = `proxies: []
proxy-groups:
  - {name: local, type: select, proxies: [REJECT-TINYGIF, REJECT-NO-DROP]}
  - {name: provider, type: select, use: [feed], proxies: []}
  - {name: all, type: select, include-all: true}
rules:
  - IP-CIDR, 192.0.2.0/24, provider, no-resolve
  - GEOIP, CN, local, src , no-resolve
  - MATCH, all
`
	if !clash(raw, "") || clash(strings.Replace(raw, "include-all: true", "include-all: false", 1), "") || clash(strings.Replace(raw, ", local, src", ", missing, src", 1), "") {
		t.Fatal("dynamic groups or flags")
	}
}

func TestSurgeRenderedHomeWGPassesPublishValidation(t *testing.T) {
	req, err := json.Marshal(map[string]any{
		"target": "surge",
		"device": "tablet",
		"home_wg": map[string]any{
			"endpoint":   "wg.example.test",
			"port":       51820,
			"public_key": "fixture-public",
			"devices": map[string]any{
				"tablet": map[string]any{
					"ip":          "192.0.2.42",
					"private_key": "fixture-private",
					"dns":         "192.0.2.53",
					"test_url":    "https://example.test/",
				},
			},
		},
		"remote_access": map[string]any{
			"device": "tablet",
			"fqdn":   "home.example.test",
			"endpoints": []map[string]any{
				{
					"id":        "trojan",
					"protocol":  "trojan",
					"secret":    "fixture",
					"port":      4443,
					"lan_cidrs": []string{"192.0.2.0/24", "2001:db8::/48"},
				},
			},
		},
		"proxies": []map[string]any{
			{"tag": "HK-01", "type": "trojan", "server": "198.51.100.10", "server_port": 443, "password": "secret"},
		},
		"config": map[string]any{
			"groups": []any{},
			"rules":  []any{},
			"final":  "DIRECT",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := render.Render(req)
	if err != nil {
		t.Fatalf("render surge home_wg failed: %v", err)
	}
	var out struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Content, "\n[WireGuard HomeWG]\n") || strings.Contains(out.Content, "[skipped:") {
		t.Fatalf("expected clean [WireGuard HomeWG] section in rendered Surge output:\n%s", out.Content)
	}
	if !surge(out.Content, "192.0.2.42") {
		t.Fatalf("rendered Surge home_wg config failed publish validation:\n%s", out.Content)
	}
	if surge(out.Content, "192.0.2.99") {
		t.Fatal("publish validation unexpectedly accepted mismatched self-ip")
	}
}
