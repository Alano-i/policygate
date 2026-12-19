package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestDeviceCenterAuthAndOffline(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "test-admin", Runtime: config.Runtime{DNSProvider: "auto", DeploymentMode: "client_only"}}
	p := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	for method, path := range map[string]string{"GET": "/api/devices/overview", "POST": "/api/devices/boosts", "PATCH": "/api/devices/boosts/id", "DELETE": "/api/devices/boosts/id"} {
		req := httptest.NewRequest(method, path, nil)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if w.Code != 401 {
			t.Fatal(method, w.Code)
		}
		req.Header.Set("X-Admin-Token", cfg.AdminToken)
		w = httptest.NewRecorder()
		p.ServeHTTP(w, req)
		if method == "GET" {
			var out api.M
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["boost_supported"] != false || out["connections_available"] != false || api.Arr(out["devices"]) == nil {
				t.Fatal(w.Body)
			}
		} else if method == "DELETE" {
			if w.Code != 404 {
				t.Fatal("unknown boost", w.Code)
			}
		} else if w.Code != 400 || !strings.Contains(w.Body.String(), "仅客户端模式") {
			t.Fatal(w.Body)
		}
	}
	if _, err := os.Stat(filepath.Join(st.SecretsDir, "device_boosts.json")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestBootRevertsExpiredDeviceBoost(t *testing.T) {
	applied := make(chan string, 2)
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/apply" {
			var data api.M
			json.NewDecoder(r.Body).Decode(&data)
			applied <- api.S(data, "config_json")
		}
		fmt.Fprint(w, `{"ok":true,"applied":true}`)
	}))
	defer controller.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "test-admin", Runtime: config.Runtime{DNSProvider: "auto", DeploymentMode: "pbr_router", GatewayDriver: "native_agent", GatewayCtlURL: controller.URL, GatewayCtlToken: "local-control"}}
	rt := config.NewRuntimeSettingsStore(cfg, st)
	p, err := Open(cfg, st, rt)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/publish/apply", strings.NewReader(`{"check_remote":false}`))
	req.Header.Set("X-Admin-Token", cfg.AdminToken)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 {
		t.Fatal(w.Body)
	}
	baseline := <-applied
	path := filepath.Join(st.SecretsDir, "device_boosts.json")
	if err := store.WriteJSON(path, []api.M{{"id": "boost_expired", "source_ip": "192.168.1.50/32", "expires_at": time.Now().Add(-time.Hour), "target_outbound": "🎯 全球直连"}}); err != nil {
		t.Fatal(err)
	}
	testPanel(t, cfg, st, rt)
	select {
	case raw := <-applied:
		if raw != baseline || raw == "" {
			t.Fatal("boot did not restore baseline")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing boot expiry")
	}
	for i := 0; i < 100; i++ {
		if body, _ := os.ReadFile(path); strings.TrimSpace(string(body)) == "[]" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expired state survived")
}
