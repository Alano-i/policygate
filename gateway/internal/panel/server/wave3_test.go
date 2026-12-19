package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestDriverLockAndSecretIsolation(t *testing.T) {
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "unit-admin", Runtime: config.Runtime{GatewayDriver: "native_agent", DNSProvider: "auto", DeploymentMode: "pbr_router", DelayTestURL: "https://probe.example/test"}}
	rt := config.NewRuntimeSettingsStore(cfg, st)
	h := testPanel(t, cfg, st, rt)
	send := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Admin-Token", cfg.AdminToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := "/api/settings"
	if w := send("PUT", path, `{"gateway_api_url":"https://a.example","gateway_api_secret":"unit-password","gateway_ctl_token":"unit-token"}`); w.Code != 200 || strings.Contains(w.Body.String(), "unit-") {
		t.Fatal("settings exposed credential")
	}
	if w := send("PUT", path, `{"gateway_api_url":"https://b.example","gateway_ctl_url":"https://b.example"}`); w.Code != 200 {
		t.Fatal("endpoint change")
	}
	v, e := rt.Snapshot()
	if e != nil || rt.Generation() != 2 || v.GatewayAPISecret != "" || v.GatewayCtlToken != "" {
		t.Fatal("stale credentials")
	}
	if w := send("PUT", path, `{"delay_test_url":""}`); w.Code != 200 || rt.LoadPanelData()["delay_test_url"] != "" {
		t.Fatal("explicit delay URL reset lost")
	}
	if v, err := rt.Snapshot(); err != nil || v.DelayTestURL != config.DefaultDelayURL {
		t.Fatal("delay URL fell back to environment")
	}
	root := filepath.Join(st.SecretsDir, "remote-access")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []string{"{", `{"enabled":"invalid"}`} {
		if err := os.WriteFile(filepath.Join(root, "draft.json"), []byte(corrupt), 0600); err != nil {
			t.Fatal(err)
		}
		if w := send("PUT", path, `{"gateway_driver":"legacy_ssh"}`); w.Code != 409 || !strings.Contains(w.Body.String(), "RA_DRIVER_SWITCH_BLOCKED") {
			t.Fatal("unreadable remote access draft allowed driver change")
		}
	}
	if err := store.WriteJSON(filepath.Join(root, "draft.json"), api.M{"enabled": true, "endpoints": []api.M{{"listen_port": 7895}}}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/setup/complete", path + "/runtime"} {
		method := "PUT"
		if p == "/api/setup/complete" {
			method = "POST"
		}
		w := send(method, p, `{"gateway_driver":"legacy_ssh"}`)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "RA_DRIVER_SWITCH_BLOCKED") {
			t.Fatal("driver lock")
		}
	}
	w := send("PUT", path+"/gateway/overlay", "{}")
	if w.Code != 422 || !strings.Contains(w.Body.String(), "RA_OVERLAY_CONFLICT") {
		t.Fatal("overlay lock")
	}
}

func TestStatusNeverDialsRemoteGateway(t *testing.T) {
	// The listener deliberately leaves connections unanswered. A successful
	// request must not depend on a dial failure or a gateway timeout.
	for _, driver := range []string{"native_agent", "legacy_ssh"} {
		t.Run(driver, func(t *testing.T) {
			st, err := store.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			addr := ln.Addr().String()
			cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{
				GatewayDriver: driver, DNSProvider: "auto", DeploymentMode: "pbr_router",
				GatewayCtlURL: "http://" + addr, GatewayCtlToken: "unit-control", GatewayAPIURL: "http://" + addr, RouterSSH: "root@" + addr,
			}}
			if driver == "legacy_ssh" {
				d := gwdriver.LegacySSHDriver{Root: st.SecretsDir}
				if err := d.Generate(false); err != nil {
					t.Fatal(err)
				}
			}
			h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
			for _, path := range []string{"/api/status", "/api/features", "/api/publish/diff"} {
				w := httptest.NewRecorder()
				start := time.Now()
				h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				if time.Since(start) > 2*time.Second {
					t.Fatalf("%s waited on remote gateway", path)
				}
				if w.Code != 200 || path != "/api/publish/diff" && !strings.Contains(w.Body.String(), "safe_baseline_112") {
					t.Fatalf("%s missing fallback, HTTP %d", path, w.Code)
				}
			}
			// A connection queued on the listener exposes even a background probe.
			ln.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Millisecond))
			if c, err := ln.Accept(); err == nil {
				c.Close()
				t.Fatal("polled remote gateway")
			}
		})
	}
}

func TestExplicitCapabilityRefresh(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(api.M{"singbox": api.M{"version": "1.14.2"}})
	}))
	defer srv.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayDriver: "native_agent", GatewayCtlURL: srv.URL, GatewayCtlToken: "unit-control", DNSProvider: "auto", DeploymentMode: "pbr_router"}}
	h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	for i, q := range []string{"", "1", "TrUe", "YeS", "ON", "0", "false", "no", "off"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/gateway/capabilities?refresh="+q, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "1.14.2") || int(calls.Load()) != min(i+1, 5) {
			t.Fatalf("refresh=%s, calls=%d", q, calls.Load())
		}
	}
}

func TestDiffRefreshesExpiredNativeProbe(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(api.M{"singbox": api.M{"version": "1.14.9", "tags": []string{"with_tailscale"}}})
	}))
	defer srv.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{
		GatewayDriver: "native_agent", GatewayCtlURL: srv.URL, GatewayCtlToken: "unit-control", DNSProvider: "auto", DeploymentMode: "pbr_router",
	}}
	h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	get := func(path string, want int32) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || calls.Load() != want {
			t.Fatalf("%s returned %d, probes %d, want %d", path, w.Code, calls.Load(), want)
		}
	}
	get("/api/gateway/capabilities", 1)
	const file = "cache/gateway_kernel.json"
	var cached api.M
	if err := store.ReadJSON(st.DataDir, file, &cached); err != nil {
		t.Fatal(err)
	}
	cached["probed_epoch"] = time.Now().Unix() - 60
	if err := store.WriteJSON(filepath.Join(st.DataDir, file), cached); err != nil {
		t.Fatal(err)
	}
	get("/api/status", 1)
	get("/api/publish/diff", 2)
	get("/api/publish/diff", 2)
}

func TestProbeDoesNotLockSettings(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-finish
		json.NewEncoder(w).Encode(api.M{"version": "sing-box 1.13.1"})
	}))
	defer srv.Close()
	defer func() {
		select {
		case <-finish:
		default:
			close(finish)
		}
	}()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayDriver: "legacy_ssh", GatewayAPIURL: srv.URL, DNSProvider: "auto"}}
	rt := config.NewRuntimeSettingsStore(cfg, st)
	h := testPanel(t, cfg, st, rt)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/settings/gateway/test", strings.NewReader("{}")))
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("PUT", "/api/settings", strings.NewReader(`{"gateway_api_url":""}`)))
		done <- w.Code
	}()
	select {
	case code := <-done:
		if code != 200 {
			t.Fatal(code)
		}
	case <-time.After(time.Second):
		t.Fatal("probe blocked settings")
	}
	close(finish)
	<-returned
	if _, e := os.Stat(filepath.Join(st.DataDir, "cache/gateway_kernel.json")); !os.IsNotExist(e) {
		t.Fatal("stale probe entered cache")
	}
}

func testPanel(t *testing.T, cfg config.Settings, st *store.PolicyStore, rt *config.RuntimeSettingsStore) *Panel {
	t.Helper()
	p, err := Open(cfg, st, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := p.Close(); e != nil {
			t.Error(e)
		}
	})
	return p
}
