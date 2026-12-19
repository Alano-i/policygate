package subscriptions

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
)

func fixture(t *testing.T) *api.State {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{SecretsDir: st.SecretsDir, DataDir: st.DataDir, Runtime: config.Runtime{DNSProvider: "auto"}, SubscriptionAllowPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	return &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
}

func TestMetadataShape(t *testing.T) {
	s := &service{State: fixture(t)}
	path := filepath.Join(s.DataDir, metaFile)
	for _, doc := range []string{`{"items":{"demo":{"total_parsed":7}},"ignored":{}}`, `{"demo":{"total_parsed":7}}`} {
		if err := store.AtomicWrite(path, []byte(doc)); err != nil {
			t.Fatal(err)
		}
		meta, err := s.loadMeta()
		if err != nil || len(meta) != 1 || api.Int(api.Obj(meta["demo"])["total_parsed"]) != 7 {
			t.Fatal("unreadable metadata", err)
		}
		if err := s.saveMeta(meta); err != nil {
			t.Fatal(err)
		}
		var saved api.M
		if store.ReadJSON(s.DataDir, metaFile, &saved) != nil || len(saved) != 1 || api.Obj(saved["items"])["demo"] == nil {
			t.Fatal("missing items wrapper")
		}
	}
	if err := store.AtomicWrite(path, []byte(`{"items":null,"demo":{}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadMeta(); err == nil {
		t.Fatal("corrupt wrapper reinterpreted as flat map")
	}
}

func TestSubscriptionDetourImport(t *testing.T) {
	for _, via := range []string{"DIRECT", "direct", "🎯 全球直连", "REJECT", "BLOCK", "🚫 拦截", "GLOBAL", "a,b", "x=y", "第三方分组", "self"} {
		for _, key := range []string{"dialer-proxy", "dialer_proxy", "detour"} {
			n := api.M{"type": "trojan", "server": "192.0.2.1", "password": "fixture", key: via}
			root := "proxies"
			if key == "detour" {
				root = "outbounds"
				n["tag"], n["server_port"] = "self", 443
			} else {
				n["name"], n["port"] = "self", 443
			}
			body, _ := json.Marshal(api.M{root: []api.M{n}})
			nodes, _, err := parse(string(body), nil)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("%s=%s lost node: %v", key, via, err)
			}
			d, exists := nodes[0]["detour"]
			if via == "第三方分组" || via == "self" {
				if d != via {
					t.Fatalf("%s=%s lost dependency before preflight", key, via)
				}
			} else if exists {
				t.Fatalf("reserved %s=%s survived import", key, via)
			}
		}
	}
}

func TestSyncAutoPublishDetourError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "trojan://fixture@192.0.2.1:443#hk")
	}))
	defer server.Close()
	const first = "节点「US」的前置中转「HK」不存在"
	s := &service{State: fixture(t), publish: func(context.Context, string) api.M {
		return api.M{"passed": false, "errors": []string{first, "another error"}}
	}}
	var notified bool
	s.NotifyFailure = func(id string, publish bool) { notified = id == "feed" && publish }
	sub := api.M{"id": "feed", "url": server.URL, "auto_publish": true}
	if err := store.WriteJSON(filepath.Join(s.SecretsDir, "subscriptions.json"), []api.M{sub}); err != nil {
		t.Fatal(err)
	}
	result := s.sync(context.Background(), sub)
	if !notified || result["ok"] != true || result["auto_published"] != false || result["auto_publish_error"] != first {
		t.Fatal("sync must expose the first validation error", result)
	}
}

func TestConcurrentSync(t *testing.T) {
	s := fixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(started)
			<-release
		}
		io.WriteString(w, "trojan://fixture@a.example:443#hk")
	}))
	defer server.Close()
	defer unblock()
	subs := []api.M{{"id": "slow", "name": "slow", "url": server.URL + "/slow"}, {"id": "fast", "name": "fast", "url": server.URL + "/fast", "auto_publish": true}}
	if err := store.WriteJSON(filepath.Join(s.SecretsDir, "subscriptions.json"), api.M{"subscriptions": subs}); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(s.DataDir, metaFile), []byte(`{"items":{"slow":{"total_parsed":5,"userinfo":{"expire":123}}}}`)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	Register(mux, s, func(context.Context, string) api.M {
		if !s.Subs.TryLock() {
			t.Error("subscription lock held across publish")
		} else {
			s.Subs.Unlock()
		}
		return api.M{"applied": true, "passed": true}
	})
	call := func(method, path string) <-chan api.M {
		done := make(chan api.M, 1)
		go func() {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(method, "/api/subscriptions"+path, nil))
			var m api.M
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil {
				t.Errorf("%s status %d", path, w.Code)
			}
			done <- m
		}()
		return done
	}
	await := func(ch <-chan api.M) api.M {
		t.Helper()
		select {
		case m := <-ch:
			return m
		case <-time.After(3 * time.Second):
			t.Fatal("request blocked by another subscription")
		}
		return nil
	}
	slow := call("POST", "/slow/sync")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no fetch")
	}
	list := api.Arr(await(call("GET", ""))["subscriptions"])
	if len(list) != 2 || api.Int(api.Obj(list[0])["total_parsed"]) != 5 {
		t.Fatal("Python metadata not shown")
	}
	if m := await(call("POST", "/fast/sync")); m["ok"] != true || m["auto_published"] != true {
		t.Fatal("independent sync failed", m["error"])
	}
	unblock()
	if m := await(slow); m["ok"] != true {
		t.Fatal("sync failed", m["error"])
	}
	var saved api.M
	read := func() api.M {
		t.Helper()
		if err := store.ReadJSON(s.DataDir, metaFile, &saved); err != nil {
			t.Fatal(err)
		}
		return api.Obj(saved["items"])
	}
	items := read()
	if len(items) != 2 || api.Obj(items["fast"])["last_status"] != "ok" || api.Int(api.Obj(api.Obj(items["slow"])["userinfo"])["expire"]) != 123 {
		t.Fatal("lost concurrent metadata")
	}
	await(call("DELETE", "/slow"))
	if items = read(); len(items) != 1 || items["fast"] == nil {
		t.Fatal("delete corrupted metadata")
	}
}

func TestModifiedDuringFetch(t *testing.T) {
	s := &service{State: fixture(t)}
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := store.WriteJSON(filepath.Join(s.SecretsDir, "subscriptions.json"), api.M{"subscriptions": []api.M{}}); err != nil {
			t.Error(err)
		}
		io.WriteString(w, "trojan://fixture@a.example:443#hk")
	}))
	defer src.Close()
	sub := api.M{"id": "removed", "url": src.URL}
	if err := store.WriteJSON(filepath.Join(s.SecretsDir, "subscriptions.json"), api.M{"subscriptions": []api.M{sub}}); err != nil {
		t.Fatal(err)
	}
	if res := s.sync(context.Background(), sub); res["ok"] != false || !strings.Contains(api.S(res, "error"), "删除") {
		t.Fatal("stale result accepted")
	}
	if _, err := os.Stat(filepath.Join(s.SecretsDir, nodeparser.Cache("removed"))); !os.IsNotExist(err) {
		t.Fatal("deleted cache resurrected")
	}
}

func TestScheduledFailuresRespectRefreshInterval(t *testing.T) {
	s := &service{State: fixture(t)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) }))
	defer server.Close()
	rows := []api.M{
		{"id": "due", "url": server.URL, "refresh_interval_hours": 1},
		{"id": "manual", "url": server.URL, "refresh_interval_hours": 0},
		{"id": "disabled", "url": server.URL, "enabled": false, "refresh_interval_hours": 2},
	}
	if err := store.WriteJSON(filepath.Join(s.SecretsDir, "subscriptions.json"), rows); err != nil {
		t.Fatal(err)
	}
	var failures []string
	s.NotifyFailure = func(id string, publish bool) { failures = append(failures, id) }
	s.RefreshDue(context.Background())
	s.RefreshDue(context.Background())
	if len(failures) != 1 || failures[0] != "due" {
		t.Fatal(failures)
	}
}
