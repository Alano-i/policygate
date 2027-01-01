package publish

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
)

func TestStandbyFirst(t *testing.T) {
	for _, scenario := range []string{"validate422", "apply500", "applyFalse", "maintenance", "offline", "success", "boost"} {
		t.Run(scenario, func(t *testing.T) {
			var hash atomic.Value
			hash.Store("")
			var primary, standby, selected atomic.Int32
			agent := func(isPrimary bool) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/v1/info":
						fmt.Fprintf(w, `{"singbox":{"version":"1.14.1","tags":[]},"active_config":{"sha256":"%s"}}`, hash.Load())
						return
					case "/v1/healthz", "/v1/dns/status", "/version", "/connections":
						fmt.Fprint(w, `{"ok":true}`)
						return
					case "/v1/validate":
						if !isPrimary && scenario == "validate422" {
							w.WriteHeader(422)
							return
						}
					case "/v1/apply":
						if isPrimary {
							if scenario == "success" && standby.Load() != 1 {
								t.Error("primary applied first")
							}
							n := primary.Add(1)
							if scenario == "boost" {
								if standby.Load() != n {
									t.Error("boost applied out of order")
								}
								if n == 3 {
									w.WriteHeader(500)
									return
								}
								var body api.M
								if json.NewDecoder(r.Body).Decode(&body) != nil {
									t.Error("missing apply body")
								}
								hash.Store(digest([]byte(api.S(body, "config_json"))))
							}
						} else {
							standby.Add(1)
							if scenario == "apply500" {
								w.WriteHeader(500)
								return
							}
							if scenario == "applyFalse" {
								fmt.Fprint(w, `{"ok":true,"applied":false}`)
								return
							}
						}
					case "/proxies/Test":
						selected.Add(1)
					default:
						t.Errorf("unexpected request %s", r.URL.Path)
					}
					fmt.Fprint(w, `{"ok":true,"applied":true}`)
				}))
			}
			p, q := agent(true), agent(false)
			defer p.Close()
			defer q.Close()
			if scenario == "offline" {
				q.Close()
			}
			s := fixture(t)
			if err := s.Settings.SavePanelData(api.M{"gateway_driver": "native_agent", "gateway_ctl_url": p.URL, "gateway_ctl_token": "ctl-key", "gateway_api_url": p.URL}); err != nil {
				t.Fatal(err)
			}
			s.Drivers = &gwdriver.Manager{State: s.State}
			s.Kernel.Drivers = s.Drivers
			mux := http.NewServeMux()
			s.Drivers.Register(mux)
			s.Register(mux)
			w := httptest.NewRecorder()
			payload, _ := json.Marshal(api.M{"name": "备用", "ctl_url": q.URL, "api_url": q.URL, "ctl_token": "ctl-key", "maintenance": scenario == "maintenance"})
			mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/gateways", strings.NewReader(string(payload))))
			if w.Code != 200 {
				t.Fatal(w.Body)
			}
			g := s.Drivers.Pool()[1]
			result := s.Auto(context.Background(), "pool")
			rec := api.Obj(api.Obj(result["gateway_syncs"])[g.ID])
			switch scenario {
			case "validate422", "apply500", "applyFalse":
				if primary.Load() != 0 || result["passed"] != false || rec["status"] != "out_of_sync" {
					t.Fatalf("primary touched or no rejection: %v %v", result["errors"], rec)
				}
				if scenario == "validate422" && s.Manifest() != nil {
					t.Fatal("live installed before validation")
				}
			case "maintenance", "offline":
				if primary.Load() != 1 || standby.Load() != 0 || rec["status"] != "pending_sync" || rec["error"] == nil {
					t.Fatalf("pending sync failed: %v %v", result["errors"], rec)
				}
			case "boost":
				s.DeviceCenter(devices.New(s.State)).Register(mux)
				before := hash.Load()
				boost := func(ip string, want int) {
					w := httptest.NewRecorder()
					mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/devices/boosts", strings.NewReader(`{"source_ip":"`+ip+`","duration_minutes":60,"target_outbound":"🎯 全球直连"}`)))
					if w.Code != want {
						t.Fatal(w.Code, w.Body)
					}
				}
				boost("192.168.1.50", 200)
				live := s.Manifest()
				if before == hash.Load() || api.Obj(live["gateway_sync"])["config_sha256"] != hash.Load() || api.Obj(api.Obj(live["gateway_syncs"])[gwdriver.PrimaryID])["config_sha256"] != hash.Load() || s.Drivers.Probe(context.Background(), s.Drivers.Pool()[0])["sync_state"] != "synced" {
					t.Fatal("boost lost primary synchronization")
				}
				manifest := func() string {
					raw, err := os.ReadFile(filepath.Join(s.DataDir, "live/manifest.json"))
					if err != nil {
						t.Fatal(err)
					}
					return string(raw)
				}
				saved := manifest()
				boost("192.168.1.51", 502)
				if primary.Load() != 3 || standby.Load() != 3 || manifest() != saved {
					t.Fatal("failed primary apply changed manifest")
				}
			case "success":
				if primary.Load() != 1 || standby.Load() != 1 || api.Obj(s.Manifest()["gateway_sync"])["ok"] != true || rec["ok"] != true {
					t.Fatalf("not synchronized: %v %v", result["errors"], rec)
				}
				if err := s.ReapplyStandby(context.Background(), g); err != nil || standby.Load() != 2 || primary.Load() != 1 {
					t.Fatal("reapply", err)
				}
				job := s.bound()
				job.appliedPeers = job.peers
				job.syncSelectorDefaults(context.Background(), []selectorDefaultChange{{Group: "Test", After: "DIRECT"}}, nil)
				if selected.Load() != 2 {
					t.Fatal("selector fan-out")
				}
			}
		})
	}
}

func TestStandbyOmitPrivate(t *testing.T) {
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "ra-") || strings.Contains(string(b), "private-key") || !strings.Contains(string(b), "direct") {
			t.Error("unsafe config")
		}
		fmt.Fprint(w, `{"ok":true,"applied":true}`)
	}))
	defer agent.Close()
	s := fixture(t)
	s.Drivers = &gwdriver.Manager{State: s.State}
	s.peers = []gwdriver.GatewayEntry{{ID: "gw-test", Driver: "native_agent", CtlURL: agent.URL, CtlToken: "control-key", Enabled: true}}
	raw := []byte(`{"inbounds":[{"tag":"ra-one","key":"private-key"}],"endpoints":[{"tag":"ra-tailscale","auth_key":"private-key"}],"outbounds":[{"tag":"ra-exit"},{"tag":"direct"}],"route":{"rules":[{"inbound":["ra-one"]},{"outbound":"ra-exit"}]}}`)
	for _, check := range []bool{true, false} {
		res, why := s.standbys(context.Background(), "test", raw, nil, check, true)
		if why != "" || api.Obj(res["gw-test"])["remote_access_omitted_non_uds"] != true {
			t.Fatal(why)
		}
	}
}
