package gwdriver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func poolFixture(t *testing.T) (*Manager, http.Handler) {
	t.Helper()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{AdminToken: "admin-test", DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "builtin", GatewayDriver: "native_agent", GatewayCtlURL: "http://10.0.0.1:9096", GatewayCtlToken: "primary-secret"}}
	m := &Manager{State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}}
	mux := http.NewServeMux()
	m.Register(mux)
	return m, (&auth.Auth{Config: cfg}).Middleware(mux)
}

func poolCall(t *testing.T, h http.Handler, method, path string, body api.M, want int) api.M {
	t.Helper()
	if body == nil {
		body = api.M{}
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/api/gateways"+path, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:1000"
	if path != "/enroll" {
		req.Header.Set("Authorization", "Bearer admin-test")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, want, w.Body.String())
	}
	if path == "/join-token" && want == 200 && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable token")
	}
	var out api.M
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("invalid response")
	}
	return out
}

func TestVirtualPrimaryAndManualPool(t *testing.T) {
	m, h := poolFixture(t)
	path := filepath.Join(m.SecretsDir, poolFile)
	if m.Pool()[0].ID != PrimaryID {
		t.Fatal("virtual primary")
	}
	if e := m.Settings.SavePanelData(api.M{"gateway_ctl_token": "updated-secret"}); e != nil || m.Pool()[0].CtlToken != "updated-secret" {
		t.Fatal(e)
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("premature migration")
	}
	var hits atomic.Int32
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"ok":true,"singbox":{"version":"1.14.0","running":true}}`)
	}))
	defer agent.Close()
	b := api.M{"name": "备用", "ctl_url": agent.URL, "ctl_token": "standby-secret", "api_url": agent.URL, "api_secret": "api-pass"}
	id := api.S(poolCall(t, h, "POST", "", b, 200), "gateway_id")
	if stat, e := os.Stat(path); e != nil || stat.Mode().Perm() != 0600 {
		t.Fatal("pool mode")
	}
	poolCall(t, h, "POST", "", b, 400)
	poolCall(t, h, "PUT", "/"+id, api.M{"name": "备用二", "maintenance": true}, 200)
	list := poolCall(t, h, "GET", "", nil, 200)
	if hits.Load() != 0 || len(api.Arr(list["gateways"])) != 2 {
		t.Fatal("hot read probed network")
	}
	raw, _ := json.Marshal(list)
	for _, v := range []string{"standby-secret", "api-pass", "updated-secret"} {
		if bytes.Contains(raw, []byte(v)) || strings.Contains(m.Config.CollectSecrets()(v), v) {
			t.Fatal("secret exposure")
		}
	}
	g := m.Pool()[1]
	if g.CtlToken != "standby-secret" || g.APISecret != "api-pass" || !g.Maintenance {
		t.Fatal("edit cleared credentials")
	}
	poolCall(t, h, "PUT", "/"+PrimaryID, api.M{"ctl_token": "rotated"}, 200)
	if m.Runtime().GatewayCtlToken != "rotated" {
		t.Fatal("runtime mirror")
	}
	if e := m.Settings.SavePanelData(api.M{"gateway_ctl_token": "new-primary"}); e != nil {
		t.Fatal(e)
	}
	var disk PoolStore
	if store.ReadJSON(m.SecretsDir, poolFile, &disk) != nil || disk.Gateways[0].CtlToken != "new-primary" || disk.Revision != 4 {
		t.Fatal("disk mirror")
	}
	poolCall(t, h, "PUT", "/"+id, api.M{"maintenance": false}, 200)
	poolCall(t, h, "POST", "/"+id+"/test", nil, 200)
	if hits.Load() != 4 || m.Status.Get(g)["sync_state"] != "maintenance" {
		t.Fatal("probe")
	}
	m.Holder = func() string { return id }
	if m.ActiveID() != id {
		t.Fatal("holder")
	}
	poolCall(t, h, "DELETE", "/"+PrimaryID, nil, 400)
	poolCall(t, h, "DELETE", "/"+id, nil, 200)
	if m.ActiveID() != PrimaryID {
		t.Fatal("primary fallback")
	}
}

func TestPoolProtectsHAMembers(t *testing.T) {
	m, h := poolFixture(t)
	add := func(url string) string {
		return api.S(poolCall(t, h, "POST", "", api.M{"ctl_url": url, "ctl_token": "standby-token"}, 200), "gateway_id")
	}
	id := add("http://10.0.0.2:9096")
	m.HAMember = func(gateway string) bool { return gateway == PrimaryID || gateway == id }
	other := add("http://10.0.0.3:9096")
	before, _ := m.Inventory()
	for _, member := range []string{PrimaryID, id} {
		for _, edit := range []api.M{{"enabled": false}, {"maintenance": true}, {"ctl_url": "http://10.0.0.4:9096"}} {
			r := poolCall(t, h, "PUT", "/"+member, edit, 409)
			if !strings.Contains(api.S(r, "detail"), "维护排空") || !strings.Contains(api.S(r, "detail"), "停用高可用") {
				t.Fatal(r)
			}
		}
	}
	r := poolCall(t, h, "DELETE", "/"+id, nil, 409)
	if api.S(r, "detail") != "该备用网关正处于双机高可用模式，请先停用高可用后再移除" {
		t.Fatal(r)
	}
	if after, err := m.Inventory(); err != nil || before.Revision != after.Revision || m.Runtime().GatewayCtlURL != before.Gateways[0].CtlURL {
		t.Fatal("blocked edits changed the pool", err)
	}
	poolCall(t, h, "PUT", "/"+id, api.M{"name": "新名称", "ctl_url": "http://10.0.0.2:9096/"}, 200)
	poolCall(t, h, "PUT", "/"+other, api.M{"maintenance": true}, 200)
	poolCall(t, h, "DELETE", "/"+other, nil, 200)
	m.HAMember = nil
	poolCall(t, h, "DELETE", "/"+id, nil, 200)
}

func TestJoinTokenLimitsAndEnrollment(t *testing.T) {
	m, h := poolFixture(t)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/api/gateways/join-token", nil))
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	req := httptest.NewRequest("POST", "/api/gateways/join-token", nil)
	req.Header.Set("Authorization", "Bearer admin-test")
	req.Header.Set("Origin", "https://other.example")
	cross := httptest.NewRecorder()
	h.ServeHTTP(cross, req)
	if cross.Code != 403 {
		t.Fatal("cross-origin write", cross.Code)
	}
	var calls atomic.Int32
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/info" || r.Header.Get("Authorization") != "Bearer standby-key" {
			t.Error("bad probe")
		}
		calls.Add(1)
		fmt.Fprint(w, `{"singbox":{"version":"1.14.0"}}`)
	}))
	defer agent.Close()
	m.Reapply = func(context.Context, GatewayEntry) error { return nil }
	m.SyncDNS = m.Reapply
	issue := func() string {
		return api.S(poolCall(t, h, "POST", "/join-token", api.M{"name": "备用", "ttl_seconds": 60}, 200), "join_token")
	}
	token := issue()
	if !strings.HasPrefix(token, "pgj_") || strings.Contains(m.Config.CollectSecrets()(token), token) {
		t.Fatal("redaction")
	}
	b := api.M{"join_token": token, "ctl_url": agent.URL, "ctl_token": "standby-key"}
	result := poolCall(t, h, "POST", "/enroll", b, 200)
	if result["initial_config_synced"] != true || result["initial_dns_synced"] != true || result["name"] != "备用" {
		t.Fatal(result)
	}
	poolCall(t, h, "POST", "/enroll", b, 401)
	poolCall(t, h, "POST", "/"+api.S(result, "gateway_id")+"/reapply", nil, 200)
	b["join_token"] = issue()
	b["ctl_url"] = "http://203.0.113.8:9096"
	poolCall(t, h, "POST", "/enroll", b, 400)
	poolCall(t, h, "POST", "/enroll", b, 401)
	b["join_token"] = issue()
	for key, v := range m.tokens.active {
		v.expires = time.Now().Add(-time.Second)
		m.tokens.active[key] = v
	}
	poolCall(t, h, "POST", "/enroll", b, 401)
	poolCall(t, h, "POST", "/enroll", b, 429)
	if calls.Load() != 1 {
		t.Fatal("unexpected dial")
	}
	for range 5 {
		issue()
	}
	poolCall(t, h, "POST", "/join-token", nil, 429)
	disk, _ := os.ReadFile(filepath.Join(m.SecretsDir, poolFile))
	if bytes.Contains(disk, []byte("pgj_")) {
		t.Fatal("persisted invite")
	}
}

func TestAtomicJoinConsume(t *testing.T) {
	m, h := poolFixture(t)
	token := api.S(poolCall(t, h, "POST", "/join-token", nil, 200), "join_token")
	var wg sync.WaitGroup
	var count atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := m.tokens.consume(token); ok {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal(count.Load())
	}
}

func TestPrimaryMetadataKeepsRuntimeFallbacks(t *testing.T) {
	m, h := poolFixture(t)
	poolCall(t, h, "POST", "", api.M{"ctl_url": "http://10.0.0.2:9096", "ctl_token": "standby-token"}, 200)
	poolCall(t, h, "PUT", "/"+PrimaryID, api.M{"name": "Renamed", "ha_priority": 150}, 200)
	if g := m.Pool()[0]; g.Name != "Renamed" || g.Priority != 150 {
		t.Fatal("metadata not saved")
	}
	data := m.Settings.LoadPanelData()
	if len(data) != 0 {
		t.Fatal("metadata pinned runtime overrides")
	}
	if err := m.SaveOverlay(api.M{"experimental": api.M{"clash_api": api.M{"secret": "rotated"}}}); err != nil {
		t.Fatal(err)
	}
	cfg := m.Config
	cfg.Runtime.GatewayCtlToken = "new-env-token"
	rt, err := config.NewRuntimeSettingsStore(cfg, m.PolicyStore).Preview(data)
	if err != nil || rt.GatewayCtlToken != "new-env-token" || rt.GatewayAPISecret != "rotated" {
		t.Fatal("lost dynamic settings", err)
	}
	poolCall(t, h, "PUT", "/"+PrimaryID, api.M{"ctl_token": "explicit"}, 200)
	if data = m.Settings.LoadPanelData(); len(data) != 1 || data["gateway_ctl_token"] != "explicit" {
		t.Fatal("unrelated overrides")
	}
}
