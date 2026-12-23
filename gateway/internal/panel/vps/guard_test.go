package vps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/store"
)

func TestQuotaGuardLifecycle(t *testing.T) {
	var mu sync.Mutex
	now := map[string]string{"video/media": "original", "downloads": "original", "already": "fallback"}
	offline, failSecond := false, false
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if offline {
			w.WriteHeader(503)
			return
		}
		if r.Method == "GET" && r.URL.Path == "/proxies" {
			proxies := M{}
			for k, v := range now {
				proxies[k] = M{"type": "Selector", "now": v, "all": []string{"original", "fallback", "fixed"}}
			}
			json.NewEncoder(w).Encode(M{"proxies": proxies})
			return
		}
		k := strings.TrimPrefix(r.URL.Path, "/proxies/")
		var b M
		if r.Method != "PUT" || json.NewDecoder(r.Body).Decode(&b) != nil || now[k] == "" {
			t.Error("unexpected operation")
			w.WriteHeader(400)
			return
		}
		if k == "downloads" && failSecond {
			w.WriteHeader(500)
			return
		}
		writes++
		now[k] = api.S(b, "name")
		w.WriteHeader(204)
	}))
	defer server.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(dir, file string, v any) {
		t.Helper()
		if err := store.WriteJSON(filepath.Join(dir, file), v); err != nil {
			t.Fatal(err)
		}
	}
	write(st.SecretsDir, monitorsFile, []M{{"id": "demo", "enabled": true, "name": "demo"}})
	write(st.SecretsDir, "notifications.json", M{"telegram": M{"enabled": true, "bot_token": "fixture", "chat_id": "42"}})
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayAPIURL: server.URL, DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	monitors := &Service{State: state}
	usageAt := func(pct float64, problem string) {
		write(st.DataDir, cacheFile, M{"demo": M{"fetched_at_ts": time.Now().Unix(), "usage": M{"used_pct": pct, "plan_bytes": 100}, "error": problem}})
	}
	var mux *http.ServeMux
	reload := func() {
		mux = http.NewServeMux()
		NewGuard(monitors, notify.New(state)).Register(mux)
	}
	reload()
	request := func(method, path, body string, code int) M {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/api/quota-guard/rules"+path, strings.NewReader(body)))
		var out M
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
		return out
	}
	const rule = `{"name":"guard","vps_id":"demo","enabled":true,"actions":[{"group":"video/media","offload_to":"fallback"},{"group":"downloads","offload_to":"fallback","restore_to":"fixed"},{"group":"already","offload_to":"fallback"}]}`
	for _, value := range []string{`"warn_percent":90`, `"offload_percent":0`, `"restore_percent":90`, `"warn_percent":1.1`} {
		request("POST", "", strings.Replace(rule, `"name"`, value+`,"name"`, 1), 422)
	}
	request("POST", "", strings.Replace(rule, "demo", "missing", 1), 422)
	id := "/" + api.S(api.Obj(request("POST", "", rule, 200)["rule"]), "id")
	first := func() M { return api.Obj(api.Arr(request("GET", "", "", 200)["rules"])[0]) }
	eval := func(preview bool) M {
		v := "{}"
		if preview {
			v = `{"dry_run":true}`
		}
		return request("POST", id+"/evaluate", v, 200)
	}
	check := func(n int, one, two string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if writes != n || now["video/media"] != one || now["downloads"] != two || now["already"] != "fallback" {
			t.Fatal("unexpected switches", writes, now)
		}
	}
	usageAt(20, "")
	if eval(false)["state"] != "normal" || first()["warn_percent"] != float64(80) {
		t.Fatal("initial")
	}
	usageAt(80, "")
	if v := eval(false); v["event"] != "vps_quota_warn" || v["notification"] != true || eval(false)["notification"] != false {
		t.Fatal("warn", v)
	}
	usageAt(90, "failed")
	if eval(false)["ok"] != false {
		t.Fatal("used failed cache")
	}
	usageAt(90, "")
	mu.Lock()
	offline = true
	mu.Unlock()
	if eval(false)["ok"] != false {
		t.Fatal("offline")
	}
	mu.Lock()
	offline = false
	mu.Unlock()
	read := func() []byte {
		b, err := os.ReadFile(filepath.Join(st.DataDir, guardStateFile))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := read()
	if v := eval(true); v["event"] != "vps_quota_offload" || len(api.Arr(v["steps"])) != 3 || v["notification"] != true || !bytes.Equal(before, read()) {
		t.Fatal("preview", v)
	}
	check(0, "original", "original")
	if v := eval(false); v["state"] != "offloaded" || v["notification"] != true {
		t.Fatal("offload", v)
	}
	reload()
	if prev := api.Obj(first()["previous_selections"]); len(prev) != 2 || prev["video/media"] != "original" {
		t.Fatal("missing originals", prev)
	}
	eval(false)
	check(2, "fallback", "fallback")
	usageAt(20, "")
	if v := eval(false); v["event"] != "vps_quota_restore" || v["state"] != "normal" || v["notification"] != true {
		t.Fatal("restore", v)
	}
	check(4, "original", "fixed")
	usageAt(95, "")
	request("PUT", id, strings.Replace(rule, `"offload_to":"fallback","restore_to"`, `"offload_to":"absent","restore_to"`, 1), 200)
	if eval(false)["ok"] != false {
		t.Fatal("invalid candidate")
	}
	check(4, "original", "fixed")
	request("PUT", id, rule, 200)
	mu.Lock()
	failSecond = true
	mu.Unlock()
	if eval(false)["ok"] != false {
		t.Fatal("partial failure")
	}
	check(5, "fallback", "fixed")
	mu.Lock()
	failSecond = false
	mu.Unlock()
	reload()
	if eval(false)["state"] != "offloaded" || api.Obj(first()["previous_selections"])["video/media"] != "original" {
		t.Fatal("retry lost original")
	}
	check(6, "fallback", "fallback")
	write(st.SecretsDir, monitorsFile, []M{})
	if first()["warning"] != "关联 VPS 已移除" || eval(false)["ok"] != false {
		t.Fatal("deleted monitor")
	}
	if request("POST", id+"/restore", "{}", 200)["state"] != "normal" {
		t.Fatal("manual restore")
	}
	check(8, "original", "fixed")
	request("DELETE", id, "", 200)
	request("POST", id+"/evaluate", "{}", 404)
}

func TestGuardDoesNotInheritUsage(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{State: &api.State{PolicyStore: st}}
	monitor := M{"id": "example", "provider": "kiwivm", "veid": "a", "api_key": "fixture", "api_hash": ""}
	if err = store.WriteJSON(filepath.Join(st.SecretsDir, monitorsFile), []M{monitor}); err != nil {
		t.Fatal(err)
	}
	if err = store.WriteJSON(filepath.Join(st.DataDir, cacheFile), M{"example": M{"fetched_at_ts": time.Now().Unix(), "usage": M{"used_pct": 95}}}); err != nil {
		t.Fatal(err)
	}
	if _, f := s.edit(context.Background(), "example", M{"veid": "b"}, false, false, false); f != nil {
		t.Fatal(f)
	}
	if m := s.List()[0]; m["usage"] != nil || m["stale"] != true {
		t.Fatal("previous account usage retained")
	}
	if _, e := kiwi([]byte(`{"error":0,"plan_monthly_data":100}`), nil); e == nil {
		t.Fatal("missing counter treated as reset")
	}
}
