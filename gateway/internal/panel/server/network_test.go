package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestNetworkStatusIsolation(t *testing.T) {
	t.Setenv("GATEWAY_LAN_IP", "192.168.1.37")
	for _, mode := range []string{"aio", "split", "split-save", "split-restart", "legacy_ssh", "unreachable"} {
		t.Run(mode, func(t *testing.T) {
			st, err := store.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "unit-admin", Embedded: mode == "aio", Runtime: config.Runtime{GatewayDriver: "native_agent", DeploymentMode: "pbr_router", DNSProvider: "auto", GatewayCtlToken: "unit-control"}}
			var core *gateway.Server
			var calls atomic.Int32
			switch mode {
			case "aio":
				g := gateway.Config{LANIface: "eth1", NetworkMode: "pbr_return"}
				core = gateway.NewServer(g, gateway.NewSupervisor(g, nil, nil), nil, nil, "unit")
			case "legacy_ssh":
				cfg.Runtime.GatewayDriver = mode
			default:
				dir, err := os.MkdirTemp("/tmp", "pg-net-")
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(dir)
				cfg.Runtime.GatewayCtlSocket = dir + "/ctl.sock"
				ln, err := net.Listen("unix", cfg.Runtime.GatewayCtlSocket)
				if err != nil {
					t.Fatal(err)
				}
				srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/v1/info" {
						http.NotFound(w, r)
						return
					}
					calls.Add(1)
					if mode == "unreachable" {
						w.WriteHeader(503)
						return
					}
					json.NewEncoder(w).Encode(api.M{"singbox": api.M{"version": "1.14.2"}, "network_topology": api.M{"lan_ip": "192.168.1.37", "lan_iface": "eth1"}})
				})}
				go srv.Serve(ln)
				defer srv.Close()
			}
			settings := config.NewRuntimeSettingsStore(cfg, st)
			h, err := Open(cfg, st, settings, core)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if h != nil {
					h.Close()
				}
			}()
			get := func(path string, admin bool) string {
				w := httptest.NewRecorder()
				r := httptest.NewRequest("GET", path, nil)
				if admin {
					r.Header.Set("X-Admin-Token", cfg.AdminToken)
				}
				h.ServeHTTP(w, r)
				want := 200
				if !admin && (path == "/api/status" || path == "/api/setup/status") {
					want = 401
				}
				if w.Code != want {
					t.Fatalf("%s returned %d", path, w.Code)
				}
				return w.Body.String()
			}
			body := get("/api/status", true)
			var data api.M
			if json.Unmarshal([]byte(body), &data) != nil {
				t.Fatal("invalid status")
			}
			n := api.Obj(data["gateway_network"])
			if mode == "aio" || strings.HasPrefix(mode, "split") {
				if n["lan_ip"] != "192.168.1.37" || n["lan_iface"] != "eth1" {
					t.Fatalf("network %v", n)
				}
			} else if _, ok := data["gateway_network"]; ok {
				t.Fatal("unexpected network")
			}
			for _, path := range []string{"/health", "/api/setup/status", "/api/auth/status", "/api/status", "/api/features"} {
				b := get(path, path == "/api/features")
				if strings.Contains(b, "gateway_network") || strings.Contains(b, "192.168.1.37") {
					t.Fatal(path)
				}
			}
			if mode == "split-save" || mode == "split-restart" {
				var cache api.M
				if err := store.ReadJSON(st.DataDir, "cache/gateway_kernel.json", &cache); err != nil || calls.Load() != 1 {
					t.Fatalf("expected warm cache: %v, calls=%d", err, calls.Load())
				}
				if mode == "split-save" {
					if err := settings.SavePanelData(api.M{"delay_test_url": "https://example.org"}); err != nil {
						t.Fatal(err)
					}
				} else {
					h.Close()
					h, err = Open(cfg, st, config.NewRuntimeSettingsStore(cfg, st), core)
					if err != nil {
						t.Fatal(err)
					}
				}
				var status api.M
				if json.Unmarshal([]byte(get("/api/status", true)), &status) != nil || api.Obj(status["gateway_network"])["lan_ip"] != "192.168.1.37" || calls.Load() != 2 {
					t.Fatalf("network %v, calls=%d", status["gateway_network"], calls.Load())
				}
			}
			if mode == "split" {
				if err := os.Remove(cfg.Runtime.GatewayCtlSocket); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(get("/api/status", true), "gateway_network") {
					t.Fatal("stale network after socket removal")
				}
			}
			if mode == "split" && calls.Load() != 1 {
				t.Fatal(calls.Load())
			}
		})
	}
}
