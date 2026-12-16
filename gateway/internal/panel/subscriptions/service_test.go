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
