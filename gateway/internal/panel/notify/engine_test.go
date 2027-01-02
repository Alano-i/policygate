package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subscriptions"
)

func fixture(t *testing.T) *Engine {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, SubscriptionAllowPrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	return New(&api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)})
}

func call(t *testing.T, m http.Handler, method, path, raw string, code int) M {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(method, "/api/notifications/"+path, strings.NewReader(raw)))
	var v M
	if w.Code != code || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &v) != nil || strings.Contains(w.Body.String(), "private-value") {
		t.Fatalf("unexpected or unsafe %s response, status %d", path, w.Code)
	}
	return v
}

func TestDeliveryAndStorage(t *testing.T) {
	e := fixture(t)
	m := http.NewServeMux()
	e.Register(m)
	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b M
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&b) != nil {
			t.Error("invalid request")
		}
		switch r.URL.Path {
		case "/botprivate-value/sendMessage":
			if b["chat_id"] != "42" || !strings.Contains(api.S(b, "text"), "测试通知") {
				t.Error("telegram payload")
			}
			io.WriteString(w, `{"ok":true}`)
		case "/feishu/private-value":
			sig := hmac.New(sha256.New, []byte(api.S(b, "timestamp")+"\nprivate-value"))
			if api.S(b, "timestamp") == "" || b["sign"] != base64.StdEncoding.EncodeToString(sig.Sum(nil)) || b["msg_type"] != "text" || api.S(api.Obj(b["content"]), "text") == "" {
				t.Error("feishu payload")
			}
			io.WriteString(w, `{"code":0}`)
		case "/push":
			if b["device_key"] != "private-value" || b["group"] != "PolicyGate" || b["title"] == nil || b["body"] == nil {
				t.Error("bark payload")
			}
			io.WriteString(w, `{"code":200}`)
		case "/hook/private-value":
			if r.Header.Get("Authorization") != "Bearer private-value" || b["event"] != "test" || b["severity"] != "info" || b["title"] == nil || b["message"] == nil || b["timestamp"] == nil || b["details"] == nil || len(b) != 6 {
				t.Error("webhook payload")
			}
			w.WriteHeader(204)
		default:
			t.Error("unexpected path")
		}
		seen.Add(1)
	}))
	defer server.Close()
	e.testClient = server.Client()
	body := fmt.Sprintf(`{
 "telegram":{"enabled":true,"bot_token":"private-value","chat_id":"42","api_base":"%[1]s"},
 "feishu":{"enabled":true,"webhook_url":"%[1]s/feishu/private-value","secret":"private-value"},
 "bark":{"enabled":true,"server_url":"%[1]s","device_key":"private-value"},
 "webhook":{"enabled":true,"url":"%[1]s/hook/private-value","auth_header":"Bearer private-value"}
 }`, server.URL)
	call(t, m, "PUT", "config", body, 200)
	call(t, m, "PUT", "config", `{"telegram":{"bot_token":""},"feishu":{"secret":""},"webhook":{"url":""}}`, 200)
	cfg := call(t, m, "GET", "config", "", 200)
	for ch, keys := range secrets {
		for _, key := range keys {
			if api.Obj(cfg[ch])[key+"_set"] != true {
				t.Fatal("replaced stored value")
			}
		}
	}
	path := filepath.Join(e.state.SecretsDir, configFile)
	for name, mode := range map[string]os.FileMode{path: 0600, e.state.SecretsDir: 0700} {
		if st, err := os.Stat(name); err != nil || st.Mode().Perm() != mode {
			t.Fatal("permissions", err)
		}
	}
	if c, err := e.load(); err != nil || api.Obj(c["bark"])["device_key"] != "private-value" {
		t.Fatal("reload")
	}
	items := api.Arr(call(t, m, "POST", "test", `{"channel":"all"}`, 200)["results"])
	if len(items) != 4 || seen.Load() != 4 {
		t.Fatal("missing delivery")
	}
	for _, v := range items {
		if api.Obj(v)["ok"] != true || api.Obj(v)["duration_ms"] == nil {
			t.Fatal(v)
		}
	}
	if len(api.Arr(call(t, m, "GET", "history?limit=2", "", 200)["history"])) != 2 {
		t.Fatal("limit")
	}
	call(t, m, "PUT", "config", `{"feishu":{"clear_secret":true},"telegram":{"clear_bot_token":true}}`, 200)
	if api.Obj(e.snapshot()["feishu"])["secret"] != "" || api.Obj(e.snapshot()["telegram"])["bot_token"] != "" || api.Obj(e.snapshot()["telegram"])["enabled"] != false {
		t.Fatal("clear failed")
	}
}

func TestOutboundPolicy(t *testing.T) {
	e := fixture(t)
	m := http.NewServeMux()
	e.Register(m)
	for _, addr := range []string{"https://127.0.0.1", "http://192.0.2.1", "file:///private-value", "gopher://192.0.2.1", "https://user@192.0.2.1"} {
		call(t, m, "PUT", "config", fmt.Sprintf(`{"webhook":{"url":%q}}`, addr), 422)
	}
	for _, v := range []string{"0", "1441", "1.5", "null"} {
		call(t, m, "PUT", "config", `{"cooldown_minutes":`+v+"}", 422)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/follow" {
			t.Error("followed redirect")
		}
		w.Header().Set("Location", "/follow")
		http.Error(w, "private-value", 307)
	}))
	defer server.Close()
	e.testClient = server.Client()
	call(t, m, "PUT", "config", fmt.Sprintf(`{"webhook":{"enabled":true,"url":"%s/private-value"}}`, server.URL), 200)
	call(t, m, "POST", "test", `{"channel":"webhook"}`, 200)
	if e.recent(1)[0].OK {
		t.Fatal("unexpected success")
	}
	call(t, m, "GET", "history", "", 200)
}

func TestTelegramProxyResolution(t *testing.T) {
	e := fixture(t)
	connects := make(chan string, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connects <- r.Method + " " + r.RequestURI
		// Stop before TLS without opening an upstream connection.
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	if err := e.state.Settings.SavePanelData(M{"dns_provider": "auto", "sub_fetch_proxy": proxy.URL}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ch := api.Obj(defaults()["telegram"])
	ch["use_proxy"], ch["bot_token"], ch["chat_id"] = true, "fixture", "42"
	e.send(ctx, "telegram", ch, Event{Event: "test"})
	select {
	case got := <-connects:
		if got != "CONNECT api.telegram.org:443" {
			t.Fatalf("unexpected proxy target %q", got)
		}
	default:
		t.Fatal("missing Telegram CONNECT")
	}

	// Exercise the transport beneath URL validation: local DNS resolves this
	// custom host to loopback, which must be rejected before reaching the proxy.
	for _, name := range []string{"telegram", "webhook"} {
		tr := client(ctx, name, proxy.URL, nil).Transport.(*http.Transport)
		conn, err := tr.DialContext(ctx, "tcp", "localhost:443")
		if conn != nil {
			conn.Close()
		}
		if err == nil || err.Error() != "非公网地址" {
			t.Fatalf("%s: local address policy not applied: %v", name, err)
		}
	}
	select {
	case got := <-connects:
		t.Fatalf("custom host reached proxy: %q", got)
	default:
	}
}

func TestCooldownHistory(t *testing.T) {
	e := fixture(t)
	if _, fail := e.save(M{"telegram": M{"enabled": true, "chat_id": "42", "bot_token": "fixture"}}); fail != nil {
		t.Fatal(fail)
	}
	emit := func(id, name string) bool { return e.Emit(id, Event{Event: name}, false) }
	const warn = "vps_quota_warn"
	if !emit("a", warn) || emit("a", warn) || !emit("b", warn) || !emit("a", "vps_quota_offload") || !emit("a", "vps_quota_restore") || !emit("a", warn) {
		t.Fatal("cooldown or recovery")
	}
	e.cooldown[key{warn, "a"}] = time.Now().Add(-31 * time.Minute)
	if !emit("a", warn) {
		t.Fatal("cooldown expiry")
	}
	if _, f := e.save(M{"events": M{warn: false}}); f != nil || emit("c", warn) {
		t.Fatal("event toggle")
	}
	for i := range 105 {
		e.record(entry{Event: fmt.Sprint(i)})
	}
	rows := e.recent(500)
	if len(rows) != 100 || rows[0].Event != "104" || rows[99].Event != "5" {
		t.Fatal("ring order")
	}
}

func TestSubscriptionFailureDoesNotWaitForDelivery(t *testing.T) {
	e := fixture(t)
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feed" {
			http.Error(w, "failed", 502)
			return
		}
		close(started)
		<-release
	}))
	defer server.Close()
	defer close(release)
	e.testClient = server.Client()
	if _, f := e.save(M{"webhook": M{"enabled": true, "url": server.URL}}); f != nil {
		t.Fatal(f)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)
	mux := http.NewServeMux()
	s := subscriptions.Register(mux, e.state, nil)
	s.NotifyFailure = func(id string, publish bool) { e.Emit(id, Event{Event: "sub_sync_failed"}, false) }
	if err := store.WriteJSON(filepath.Join(e.state.SecretsDir, "subscriptions.json"), []M{{"id": "demo", "url": server.URL + "/feed", "refresh_interval_hours": 1}}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/subscriptions/demo/sync", nil))
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no delivery")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sync blocked")
	}
}

func TestHAEventCooldown(t *testing.T) {
	e := fixture(t)
	if _, fail := e.save(M{"telegram": M{"enabled": true, "chat_id": "42", "bot_token": "fixture"}}); fail != nil {
		t.Fatal(fail)
	}
	for _, event := range []string{"ha_flapping", "ha_failover", "ha_standby_offline"} {
		e.HA("cluster", event, "切换")
		e.HA("cluster", event, "切换")
	}
	if len(e.queue) != 3 {
		t.Fatal("HA cooldown", len(e.queue))
	}
}

func TestSysupdateEventsWhitelistAndDelivery(t *testing.T) {
	e := fixture(t)
	m := http.NewServeMux()
	e.Register(m)

	// 1. Default event whitelist must register and enable both sysupdate events.
	defEvents := api.Obj(defaults()["events"])
	for _, ev := range []string{"sysupdate_succeeded", "sysupdate_rolled_back"} {
		if defEvents[ev] != true {
			t.Fatalf("default events missing or disabled %q: %v", ev, defEvents)
		}
	}

	// 2. Legacy persisted config without the new keys must inherit true on disk reload and fresh Engine startup.
	if err := store.WriteJSON(filepath.Join(e.state.SecretsDir, configFile), M{
		"events": M{"gateway_health": false},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.Reload(); err != nil {
		t.Fatalf("reload legacy config: %v", err)
	}
	gotCfg := call(t, m, "GET", "config", "", 200)
	gotEvents := api.Obj(gotCfg["events"])
	if gotEvents["gateway_health"] != false || gotEvents["sysupdate_succeeded"] != true || gotEvents["sysupdate_rolled_back"] != true {
		t.Fatalf("reloaded legacy config did not merge persisted and new sysupdate events: %v", gotEvents)
	}
	fresh := New(e.state)
	freshMux := http.NewServeMux()
	fresh.Register(freshMux)
	freshEvents := api.Obj(call(t, freshMux, "GET", "config", "", 200)["events"])
	if freshEvents["gateway_health"] != false || freshEvents["sysupdate_succeeded"] != true || freshEvents["sysupdate_rolled_back"] != true {
		t.Fatalf("new Engine did not merge persisted and new sysupdate events: %v", freshEvents)
	}

	// 3. Emit + Run must deliver both sysupdate events to configured webhook.
	delivered := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b M
		if err := json.NewDecoder(r.Body).Decode(&b); err == nil {
			delivered <- api.S(b, "event")
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	e.testClient = server.Client()
	call(t, m, "PUT", "config", fmt.Sprintf(`{"webhook":{"enabled":true,"url":"%s/hook"}}`, server.URL), 200)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)

	if !e.Emit("sysupdate-done", Event{Event: "sysupdate_succeeded", Severity: "info", Title: "ok", Message: "ok"}, false) {
		t.Fatal("sysupdate_succeeded was dropped by notify engine")
	}
	if !e.Emit("sysupdate-rollback", Event{Event: "sysupdate_rolled_back", Severity: "warning", Title: "rb", Message: "rb"}, false) {
		t.Fatal("sysupdate_rolled_back was dropped by notify engine")
	}

	seen := map[string]bool{}
	for range 2 {
		select {
		case ev := <-delivered:
			seen[ev] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for sysupdate notifications, got %v", seen)
		}
	}
	if !seen["sysupdate_succeeded"] || !seen["sysupdate_rolled_back"] {
		t.Fatalf("missing delivered sysupdate events: %v", seen)
	}

	// 4. Toggling one event off via PUT must persist and suppress only that event.
	call(t, m, "PUT", "config", `{"events":{"sysupdate_succeeded":false,"sysupdate_rolled_back":true}}`, 200)
	afterCfg := api.Obj(call(t, m, "GET", "config", "", 200)["events"])
	if afterCfg["sysupdate_succeeded"] != false || afterCfg["sysupdate_rolled_back"] != true {
		t.Fatalf("toggled sysupdate events did not persist: %v", afterCfg)
	}
	if e.Emit("sysupdate-done-2", Event{Event: "sysupdate_succeeded"}, false) {
		t.Fatal("disabled sysupdate_succeeded should not emit")
	}
	if !e.Emit("sysupdate-rollback-2", Event{Event: "sysupdate_rolled_back"}, false) {
		t.Fatal("enabled sysupdate_rolled_back should still emit")
	}
}
