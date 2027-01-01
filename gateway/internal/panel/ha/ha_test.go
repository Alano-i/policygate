package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

type pairFixture struct {
	mu                                                sync.Mutex
	manager                                           *gwdriver.Manager
	svc                                               *Service
	handler                                           http.Handler
	states                                            [2]string
	agents                                            [2]gateway.HAConfig
	failActivate, failCheck, drift, offline, flapping bool
	calls                                             int
	events                                            map[string]int
	duringActivate                                    func()
	promoteDelay, commitDelay                         time.Duration
	promoteAfter                                      time.Time
	promoteConflicts                                  int
}

func (f *pairFixture) agent(i int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		if f.offline && i == 1 {
			w.WriteHeader(503)
			return
		}
		var body api.M
		_ = json.NewDecoder(r.Body).Decode(&body)
		var out any = api.M{"ok": true}
		switch r.URL.Path {
		case "/v1/healthz":
			out = api.M{"ok": true, "status": "ready"}
		case "/v1/info":
			sha := "same"
			if i == 1 && f.drift {
				sha = "changed"
			}
			out = api.M{"network_mode": "side_router", "proxy_engine": "tproxy", "network_topology": api.M{"lan_ip": []string{"192.0.2.1", "192.0.2.2"}[i]}, "active_config": api.M{"sha256": sha}, "singbox": api.M{"version": "1.14.0"}}
		case "/v1/dns/status":
			out = api.M{"enabled": true, "rewrites_sha256": "same", "upstreams_sha256": "same"}
		case "/v1/ha/config":
			if body["stage_only"] != true {
				raw, _ := json.Marshal(body)
				_ = json.Unmarshal(raw, &f.agents[i])
				f.states[i] = f.agents[i].Mode
			}
		case "/v1/ha/status":
			state := f.states[i]
			a := f.agents[i]
			n := gateway.HAStatus{State: state, LocalHealthy: true, WitnessOK: true, ConfigGen: a.ConfigGen, NodeID: a.NodeID, FlapDamped: f.flapping}
			for _, v := range a.VIPBindings {
				n.VIPBindings = append(n.VIPBindings, gateway.BoundVIP{VIPBinding: v, Bound: state == "active"})
			}
			out = n
		case "/v1/ha/preflight":
			status := "pass"
			if i == 1 && f.failCheck {
				status = "fail"
			}
			out = gateway.HAPreflight{OK: status == "pass", Checks: []gateway.HACheck{{Code: "HA_PEER_HEARTBEAT_UDP", Status: status, Summary: "心跳", Remediation: "请检查心跳端口"}}}
		case "/v1/ha/action":
			switch body["action"] {
			case "activate":
				if i == 1 && f.duringActivate != nil {
					f.duringActivate()
				}
				if i == 0 && f.failActivate {
					w.WriteHeader(409)
					return
				}
				f.states[i] = "standby"
			case "promote":
				if time.Now().Before(f.promoteAfter) {
					f.promoteConflicts++
					w.WriteHeader(409)
					return
				}
				f.states[i] = "active"
			case "deactivate":
				f.states[i] = "shadow_standby"
			case "drill_yield":
				f.states[i] = "failover_test"
				f.states[1-i] = "active"
			case "yield":
				f.promoteAfter = time.Now().Add(f.promoteDelay)
				f.states[i] = "standby"
			case "drill_commit", "resume":
				if body["action"] == "drill_commit" {
					time.Sleep(f.commitDelay)
				}
				f.states[i] = "standby"
			case "drain":
				f.states[i] = "maintenance_drain"
			default:
				w.WriteHeader(400)
				return
			}
		case "/version":
			out = api.M{"version": "1.14.0"}
		default:
			w.WriteHeader(404)
			return
		}
		auth.WriteJSON(w, 200, out)
	})
}
func fixture(t *testing.T) *pairFixture {
	t.Helper()
	f := &pairFixture{events: map[string]int{}}
	a, b := httptest.NewServer(f.agent(0)), httptest.NewServer(f.agent(1))
	t.Cleanup(a.Close)
	t.Cleanup(b.Close)
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{AdminToken: "admin-test", DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "builtin", GatewayDriver: "native_agent", GatewayCtlURL: a.URL, GatewayCtlToken: "agent-test-key"}}
	f.manager = &gwdriver.Manager{State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}}
	p := gwdriver.PoolStore{Schema: 1, Gateways: f.manager.Pool()}
	p.Gateways = append(p.Gateways, gwdriver.GatewayEntry{ID: "gw-second", Name: "备用", Enabled: true, Role: "standby", Driver: "native_agent", Priority: 90, Transport: "http", CtlToken: "second-test-key", CtlURL: b.URL, APIURL: b.URL})
	if e = store.WriteJSON(filepath.Join(st.SecretsDir, "gateways.json"), p); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // deterministic refresh
	f.svc = New(ctx, f.manager, func(_, event, _ string) { f.events[event]++ })
	f.svc.ProbeDNS = func(context.Context, string) error { return nil }
	m := http.NewServeMux()
	f.manager.HAMember = f.svc.ProtectsGateway
	f.manager.Register(m)
	f.svc.Register(m)
	f.handler = (&auth.Auth{Config: cfg}).Middleware(m)
	return f
}
func (f *pairFixture) request(name, body string) *httptest.ResponseRecorder {
	method := "POST"
	if name == "status" {
		method = "GET"
	}
	if name == "config" {
		method = "PUT"
	}
	r := httptest.NewRequest(method, "/api/ha/"+name, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer admin-test")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *pairFixture) call(t *testing.T, name, body string, want int) api.M {
	t.Helper()
	w := f.request(name, body)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "cluster_psk") {
		t.Fatalf("%s got %d: %s", name, w.Code, w.Body.String())
	}
	var out api.M
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("invalid JSON")
	}
	return out
}

const testConfig = `{"enabled":true,"vip_bindings":[{"iface":"eth0","vip_cidr":"192.0.2.250/24","role":"lan"},{"iface":"eth1","vip_cidr":"198.51.100.250/24","role":"transit"}],"witness_ips":["192.0.2.254"]}`

func TestHAConfigAndPreflight(t *testing.T) {
	f := fixture(t)
	f.call(t, "config", strings.Replace(testConfig, "eth0", "../bad", 1), 400)
	f.call(t, "config", strings.Replace(testConfig, "198.51.100.250", "192.0.2.250", 1), 400)
	f.call(t, "config", testConfig, 200)
	path := filepath.Join(f.manager.SecretsDir, fileName)
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(path)
	if !Validate(raw) || Validate([]byte(`{"schema_version":2}`)) {
		t.Fatal("schema")
	}
	c := *f.svc.config.Load()
	if len(c.ClusterPSK) != 64 || c.Enabled || c.Preempt || c.PreemptDelaySec != 300 || f.states != [2]string{"shadow_standby", "shadow_standby"} {
		t.Fatal("unsafe defaults")
	}
	redact := f.manager.Config.CollectSecrets()
	if strings.Contains(redact(c.ClusterPSK), c.ClusterPSK) {
		t.Fatal("psk")
	}
	calls := f.calls
	f.call(t, "status", "", 200)
	if f.calls != calls {
		t.Fatal("network on cached read")
	}
	f.failCheck = true
	failed := api.Obj(f.call(t, "activate", "{}", 409)["preflight"])
	if api.Int(api.Obj(failed["summary"])["fail"]) != 1 {
		t.Fatal("duplicate heartbeat failure", failed)
	}
	f.failCheck = false
	f.drift = true
	r := f.call(t, "preflight", "", 200)
	if r["ready_to_activate"] != false || api.Int(api.Obj(r["summary"])["fail"]) == 0 {
		t.Fatal(r)
	}
	f.drift = false
	f.failActivate = true
	f.call(t, "activate", "", 409)
	if f.states != [2]string{"shadow_standby", "shadow_standby"} || f.svc.config.Load().Enabled {
		t.Fatal("activation leaked")
	}
}
func TestHAShadowHostIPCorrectableOverUDS(t *testing.T) {
	f := fixture(t)
	const lan = "192.168.1.2"
	t.Setenv("GATEWAY_LAN_IP", lan)
	cfg := gateway.Config{ConfigPath: filepath.Join(t.TempDir(), "config.json"), LANIface: "ha-test-missing", Token: "agent-test-key"}
	primary := gateway.NewServer(cfg, gateway.NewSupervisor(cfg, nil, nil), nil, nil, "test")
	defer primary.StopEmbedded()
	// Use real primary config, status and topology. Stub hardware and remote probes.
	mux := http.NewServeMux()
	for _, path := range []string{"/v1/info", "/v1/ha/config", "/v1/ha/status"} {
		mux.Handle(path, primary.Handler("uds"))
	}
	mux.Handle("/", f.agent(0))
	sock := filepath.Join(os.TempDir(), "ha-"+api.ID()+".sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux}
	go server.Serve(ln)
	defer server.Close()
	if err := f.manager.Settings.SavePanelData(api.M{"gateway_ctl_url": "", "gateway_ctl_socket": sock}); err != nil {
		t.Fatal(err)
	}
	addr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"heartbeat_port":%d,"vip_bindings":[{"iface":"ha-test-missing","vip_cidr":"192.168.1.250/24","role":"lan"}]}`, addr.LocalAddr().(*net.UDPAddr).Port)
	addr.Close()
	g := f.manager.Pool()[0]
	if w := f.request("config", strings.Replace(body, "192.168.1.250", lan, 1)); w.Code != 200 {
		// The panel deliberately hides agent errors. Check for Linux SO_MARK
		// denial before treating a failed initial setup as a regression.
		c := nodeConfig(*f.svc.config.Load(), g, "192.0.2.2")
		raw, _ := json.Marshal(c)
		agent := httptest.NewRecorder()
		primary.DispatchLocal(agent, httptest.NewRequest("PUT", "/v1/ha/config", strings.NewReader(string(raw))))
		if strings.Contains(agent.Body.String(), "operation not permitted") {
			t.Skip("heartbeat socket requires SO_MARK permission")
		}
		t.Fatal(w.Code, w.Body.String(), agent.Body.String())
	}
	var info api.M
	if err := f.svc.call(context.Background(), g, "GET", "info", nil, &info); err != nil || g.CtlURL != "" || address(info, g) != lan {
		t.Fatal("lost primary LAN IP over UDS", err, info)
	}
	topology := api.Obj(info["network_topology"])
	for _, ips := range [][]any{api.Arr(info["ha_vips"]), api.Arr(topology["ha_vips"])} {
		if len(ips) != 1 || ips[0] != lan {
			t.Fatal("lost configured shadow VIPs", ips)
		}
	}
	r := f.call(t, "preflight", "", 200)
	conflict := false
	for _, raw := range api.Arr(r["checks"]) {
		check := api.Obj(raw)
		if check["gateway_id"] == gwdriver.PrimaryID && check["code"] == "HA_VIP_EQUALS_HOST_IP" && check["status"] == "fail" {
			conflict = true
		}
	}
	if !conflict {
		t.Fatal("preflight missed the host IP", r)
	}
	f.call(t, "config", body, 200)
	if n := f.svc.node(context.Background(), g); n.ConfigGen != 2 || len(n.VIPBindings) != 1 || n.VIPBindings[0].VIPCIDR != "192.168.1.250/24" {
		t.Fatal("correction did not reach primary", n)
	}
}

func TestHAPoolGuardDuringActivationAndAfter(t *testing.T) {
	f := fixture(t)
	remove := func() int {
		req := httptest.NewRequest("DELETE", "/api/gateways/gw-second", nil)
		req.Header.Set("Authorization", "Bearer admin-test")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		return w.Code
	}
	f.call(t, "config", testConfig, 200)
	var during int
	f.duringActivate = func() { during = remove() }
	f.call(t, "activate", "", 200)
	if during != 409 || remove() != 409 || !f.manager.HAMember(gwdriver.PrimaryID) || f.manager.HAMember("gw-unrelated") {
		t.Fatal("HA member protection", during)
	}
	f.call(t, "deactivate", "", 200)
	if remove() != 200 {
		t.Fatal("deactivated standby still protected")
	}
}

func TestHAConfiguredMemberPoolDrift(t *testing.T) {
	for _, maintenance := range []bool{false, true} {
		f := fixture(t)
		f.call(t, "config", testConfig, 200)
		f.call(t, "activate", "", 200)
		p, err := f.manager.Inventory()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(f.manager.SecretsDir, "gateways.json")
		p.Gateways[1].Enabled, p.Gateways[1].Maintenance = maintenance, maintenance
		if err := store.WriteJSON(path, p); err != nil {
			t.Fatal(err)
		}
		f.svc.refresh(context.Background())
		if st := f.svc.cache.Load(); len(st.Gateways) != 2 || !st.Gateways[1].Online || st.ActiveID != gwdriver.PrimaryID {
			t.Fatal("lost configured member", st)
		}
		f.call(t, "drain", `{"gateway_id":"gw-second"}`, 200)
		f.call(t, "resume", `{"gateway_id":"gw-second"}`, 200)
		f.states = [2]string{"standby", "active"}
		f.call(t, "switchback", "", 200)
		p.Gateways[1].ID = "gw-unrelated"
		if err := store.WriteJSON(path, p); err != nil {
			t.Fatal(err)
		}
		f.svc.refresh(context.Background())
		if st := f.svc.cache.Load(); len(st.Gateways) != 1 || !st.Degraded || st.ActiveID != gwdriver.PrimaryID {
			t.Fatal("missing standby hid the primary", st)
		}
		p.Gateways[1].ID = "gw-second"
		if err := store.WriteJSON(path, p); err != nil {
			t.Fatal(err)
		}
		f.call(t, "deactivate", "", 200)
		f.call(t, "config", testConfig, 400)
		f.call(t, "activate", "", 409)
	}
}

func TestHADrillMillis(t *testing.T) {
	for elapsed, want := range map[time.Duration]int64{
		0: 0, time.Nanosecond: 1, 950 * time.Microsecond: 1,
		time.Millisecond: 1, time.Millisecond + time.Nanosecond: 2,
	} {
		if got := drillMillis(elapsed); got != want {
			t.Errorf("drillMillis(%v) = %d, want %d", elapsed, got, want)
		}
	}
}

func TestHADrillRecoveryAfterLostRelease(t *testing.T) {
	f := fixture(t)
	f.call(t, "config", testConfig, 200)
	f.call(t, "activate", "", 200)
	f.promoteDelay = 550 * time.Millisecond
	r := f.call(t, "failover-test", "", 200)
	if f.promoteConflicts == 0 || r["reverted"] != true || r["drill_passed"] != true || f.states[0] != "active" || api.Int(r["switchback_ms"]) < 500 {
		t.Fatal("recovery did not outlast the lost release", r)
	}
}

func TestHADrillCommitHasIndependentTimeout(t *testing.T) {
	f := fixture(t)
	f.call(t, "config", testConfig, 200)
	f.call(t, "activate", "", 200)
	f.svc.ProbeDNS = func(context.Context, string) error { time.Sleep(400 * time.Millisecond); return nil }
	f.commitDelay = 750 * time.Millisecond
	r := f.call(t, "failover-test", `{"verify_timeout_sec":1,"revert_after_verify":false}`, 200)
	if r["drill_passed"] != true || r["reverted"] != false || f.states[1] != "active" || api.Int(r["switchback_ms"]) != 0 {
		t.Fatal("commit shared the verification deadline", r)
	}
}

func TestHADrillSwitchbackAndResolver(t *testing.T) {
	f := fixture(t)
	f.call(t, "config", testConfig, 200)
	f.call(t, "activate", "{}", 200)
	if f.manager.ActiveID() != gwdriver.PrimaryID {
		t.Fatal("primary")
	}
	f.call(t, "drain", `{"gateway_id":"gw-second"}`, 200)
	f.call(t, "failover-test", "", 409)
	f.call(t, "resume", `{"gateway_id":"gw-second"}`, 200)
	f.drift = true
	f.call(t, "failover-test", "", 409)
	f.drift = false
	r := f.call(t, "failover-test", "{}", 200)
	if r["drill_passed"] != true || r["reverted"] != true || f.states[0] != "active" ||
		api.Int(r["failover_ms"]) <= 0 || api.Int(r["switchback_ms"]) <= 0 {
		t.Fatal(r)
	}
	n := 0
	f.svc.ProbeDNS = func(context.Context, string) error {
		n++
		if n == 1 {
			return errors.New("test")
		}
		return nil
	}
	r = f.call(t, "failover-test", "", 200)
	if r["drill_passed"] != false || r["reverted"] != true || f.states[0] != "active" || n != 2 {
		t.Fatal(r)
	}
	f.call(t, "failover-test", `{"revert_after_verify":false}`, 200)
	if f.manager.ActiveID() != "gw-second" || f.manager.Active().Metadata()["control_endpoint"] != f.manager.Pool()[1].CtlURL || f.events["ha_failover"] == 0 {
		t.Fatal(f.events)
	}
	f.offline = true
	f.flapping = true
	f.svc.refresh(context.Background())
	if f.events["ha_standby_offline"] == 0 || f.events["ha_flapping"] == 0 || f.manager.ActiveID() != gwdriver.PrimaryID {
		t.Fatal(f.events)
	}
	f.offline = false
	f.flapping = false
	f.states[0] = "shadow_standby"
	f.call(t, "switchback", "", 409)
	if f.states[1] != "active" {
		t.Fatal("released to shadow primary")
	}
	f.states[0] = "standby"
	f.drift = true
	f.call(t, "switchback", "", 409)
	f.drift = false
	f.call(t, "switchback", "", 200)
	if f.states[0] != "active" || f.manager.ActiveID() != gwdriver.PrimaryID {
		t.Fatal("switchback")
	}
	f.call(t, "deactivate", "", 200)
	if f.states != [2]string{"shadow_standby", "shadow_standby"} {
		t.Fatal("deactivation")
	}
}
