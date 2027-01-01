package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestBuiltinQuerylogFilterForwarding(t *testing.T) {
	var seenStatuses []string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/dns/status":
			_ = json.NewEncoder(w).Encode(api.M{"enabled": true, "running": true, "listen": ":53", "upstream": "127.0.0.1:1053"})
		case "/v1/dns/querylog":
			st := r.URL.Query().Get("status")
			seenStatuses = append(seenStatuses, st)
			items := []api.M{}
			switch st {
			case "fallback":
				items = append(items, api.M{
					"time": "2026-12-20T00:00:01Z", "client": "192.168.1.20",
					"question": api.M{"name": "fb.example", "type": "A"},
					"status":   "forwarded", "rcode": "NOERROR", "reason": "Fallback",
					"upstream": "223.5.5.5:53", "cached": false, "answer": []any{},
				})
			case "rewrite", "rewritten":
				items = append(items, api.M{
					"time": "2026-12-20T00:00:02Z", "client": "192.168.1.21",
					"question": api.M{"name": "nas.home.test", "type": "A"},
					"status":   "rewritten", "rcode": "NOERROR", "reason": "Rewrite",
					"upstream": "rewrite", "cached": false, "answer": []any{},
				})
			case "error":
				items = append(items, api.M{
					"time": "2026-12-20T00:00:03Z", "client": "192.168.1.22",
					"question": api.M{"name": "fail.example", "type": "A"},
					"status":   "servfail", "rcode": "SERVFAIL", "reason": "UpstreamError",
					"upstream": "127.0.0.1:1053", "cached": false, "answer": []any{},
				})
			}
			_ = json.NewEncoder(w).Encode(api.M{"items": items, "total": len(items)})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gw.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir: st.DataDir, SecretsDir: st.SecretsDir,
		Runtime: config.Runtime{
			DNSProvider:     "builtin",
			GatewayDriver:   "native_agent",
			GatewayCtlURL:   gw.URL,
			GatewayCtlToken: "test-token",
		},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mgr := &Manager{Manager: &gwdriver.Manager{State: state}}
	mux := http.NewServeMux()
	mgr.Register(mux)

	for _, tc := range []struct {
		query      string
		wantDomain string
	}{
		{"fallback", "fb.example"},
		{"rewritten", "nas.home.test"},
		{"rewrite", "nas.home.test"},
		{"error", "fail.example"},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/dns/querylog?response_status="+tc.query, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status=%s: got HTTP %d (%s)", tc.query, w.Code, w.Body.String())
		}
		var out api.M
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		items := api.Arr(out["items"])
		if len(items) != 1 || api.S(api.Obj(items[0]), "domain") != tc.wantDomain {
			t.Fatalf("status=%s: unexpected items %v", tc.query, items)
		}
	}
	wantSeen := []string{"fallback", "rewritten", "rewrite", "error"}
	if strings.Join(seenStatuses, ",") != strings.Join(wantSeen, ",") {
		t.Fatalf("forwarded statuses = %v, want %v", seenStatuses, wantSeen)
	}
}

func TestFormatUpstreamInvalidError(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "内置 DNS 上游参数无效"},
		{"too_many", "too many fallback upstreams: maximum is 5", "备用上游数量超出上限"},
		{"empty_upstream", "DNS upstream cannot be empty", "主上游 DNS 不能为空"},
		{"self_loop", `invalid DNS upstream "127.0.0.1:53": points to built-in DNS listen address (self-loop)`, "上游地址不能指向内置 DNS 自身监听端口，请避免形成解析环路"},
		{"unspecified", `invalid DNS upstream "0.0.0.0:53": unspecified IP address is not allowed`, "上游地址不能使用未指定 IP 地址"},
		{"multicast", `invalid DNS upstream "224.0.0.1:53": multicast IP address is not allowed`, "上游地址不能使用组播 IP 地址"},
		{"broadcast", `invalid DNS upstream "255.255.255.255:53": broadcast IP address is not allowed`, "上游地址不能使用广播 IP 地址"},
		{"zone", `invalid DNS upstream "fe80::1%eth0": IP zone is not allowed`, "上游地址不能包含 IPv6 作用域标识"},
		{"scheme", `invalid DNS upstream "http://1.1.1.1": scheme or path is not allowed`, "上游地址不能包含协议前缀或路径"},
		{"whitespace", `invalid DNS upstream "1.1.1.1 2.2.2.2": whitespace or control character is not allowed`, "上游地址不能包含空白或控制字符"},
		{"brackets", `invalid DNS upstream "[127.0.0.1]:53": brackets require an IPv6 address`, "上游地址方括号格式仅支持 IPv6 地址"},
		{"port", `invalid DNS upstream port in "1.1.1.1:99999"`, "上游地址端口无效（端口范围需为 1-65535）"},
		{"host", `invalid DNS upstream host in "-bad.example:53"`, "上游地址主机名或 IP 无效"},
		{"fallback_unknown", "unexpected raw english gateway failure details", "内置 DNS 上游地址无效"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatUpstreamInvalidError(tc.in)
			if got != tc.want {
				t.Fatalf("formatUpstreamInvalidError(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if tc.name == "too_many" && strings.Contains(got, "5") {
				t.Fatalf("too_many error must not hardcode 5: %q", got)
			}
			if tc.name == "fallback_unknown" && strings.Contains(got, "unexpected") {
				t.Fatalf("fallback error must not append raw English msg: %q", got)
			}
		})
	}
}

func TestAutoDNSProviderSummary(t *testing.T) {
	t.Setenv("AGH_URL", "")
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(api.M{"enabled": true})
	}))
	defer gw.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{
		DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlURL: gw.URL, GatewayCtlToken: "test-token",
	}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mgr := &Manager{Manager: &gwdriver.Manager{State: state}}
	ctx := context.Background()
	if got := mgr.EffectiveProvider(ctx); got != "" {
		t.Fatalf("unprobed remote gateway reported %q", got)
	}
	if got := mgr.choose(ctx, true).effective; got != "builtin" {
		t.Fatalf("auto resolved to %q", got)
	}
	if got := mgr.EffectiveProvider(ctx); got != "builtin" {
		t.Fatalf("summary resolved to %q", got)
	}
	gw.Close()
	mgr.choose(ctx, true)
	if got := mgr.EffectiveProvider(ctx); got != "builtin" {
		t.Fatalf("failed probe replaced last successful observation with %q", got)
	}
}

func TestDNSQuerylogAndTopClientsIncludeDeviceIconURL(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/dns/status":
			_ = json.NewEncoder(w).Encode(api.M{"enabled": true, "running": true})
		case "/v1/dns/querylog":
			_ = json.NewEncoder(w).Encode(api.M{
				"total": 1,
				"items": []api.M{{
					"time":     "2026-12-27T01:00:00Z",
					"client":   "10.0.0.81",
					"question": api.M{"name": "sonos.com", "type": "A"},
					"status":   "forwarded",
					"reason":   "Processed",
					"cached":   false,
					"answer":   []any{},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer gw.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir: st.DataDir, SecretsDir: st.SecretsDir,
		Runtime: config.Runtime{
			DNSProvider:     "builtin",
			GatewayDriver:   "native_agent",
			GatewayCtlURL:   gw.URL,
			GatewayCtlToken: "test-token",
		},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mgr := &Manager{
		Manager: &gwdriver.Manager{State: state},
		DeviceLookup: func() (func(string) (string, string), func(string) string) {
			return func(ip string) (string, string) {
					if ip == "10.0.0.81" {
						return "Sonos Arc Ultra", "manual"
					}
					return ip, "ip"
				}, func(ip string) string {
					if ip == "10.0.0.81" {
						return "/api/devices/icon/4456"
					}
					return ""
				}
		},
	}
	mux := http.NewServeMux()
	mgr.Register(mux)

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/dns/querylog?limit=10", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("querylog status = %d body = %s", w.Code, w.Body.String())
	}
	var out api.M
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	items := api.Arr(out["items"])
	if len(items) != 1 {
		t.Fatalf("items = %v", items)
	}
	row := api.Obj(items[0])
	if api.S(row, "device_name") != "Sonos Arc Ultra" || api.S(row, "device_source") != "manual" || api.S(row, "device_icon_url") != "/api/devices/icon/4456" {
		t.Fatalf("unexpected row: %v", row)
	}

	// top_clients comes from the AdGuard Home statistics behind /api/dns/status.
	agh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/status":
			_ = json.NewEncoder(w).Encode(api.M{"running": true, "protection_enabled": true, "version": "v0"})
		case "/control/stats":
			_ = json.NewEncoder(w).Encode(api.M{"num_dns_queries": 9, "top_clients": []api.M{{"10.0.0.81": 7}, {"10.0.0.82": 2}}})
		default:
			_ = json.NewEncoder(w).Encode(api.M{})
		}
	}))
	defer agh.Close()
	aghCfg := config.Settings{
		DataDir: st.DataDir, SecretsDir: st.SecretsDir, AGHEnvPath: filepath.Join(st.SecretsDir, "adguard.env"),
		Runtime: config.Runtime{DNSProvider: "adguard"},
	}
	aghState := &api.State{PolicyStore: st, Config: aghCfg, Settings: config.NewRuntimeSettingsStore(aghCfg, st)}
	if err := config.WriteEnv(aghCfg.AGHEnvPath, "AGH_URL="+agh.URL); err != nil {
		t.Fatal(err)
	}
	aghMux := http.NewServeMux()
	(&Manager{Manager: &gwdriver.Manager{State: aghState}, DeviceLookup: mgr.DeviceLookup}).Register(aghMux)
	w = httptest.NewRecorder()
	aghMux.ServeHTTP(w, httptest.NewRequest("GET", "/api/dns/status", nil))
	out = nil
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		t.Fatalf("status = %d %v %s", w.Code, err, w.Body)
	}
	clients := api.Arr(out["top_clients"])
	if len(clients) != 2 {
		t.Fatalf("top_clients = %v", out)
	}
	for i, want := range []api.M{
		{"client": "10.0.0.81", "device_name": "Sonos Arc Ultra", "device_source": "manual", "device_icon_url": "/api/devices/icon/4456"},
		{"client": "10.0.0.82", "device_name": "10.0.0.82", "device_source": "ip", "device_icon_url": ""},
	} {
		got := api.Obj(clients[i])
		for key, value := range want {
			if got[key] != value {
				t.Errorf("top_clients[%d].%s = %v, want %v", i, key, got[key], value)
			}
		}
	}
}

func TestStandbyDNSIsolation(t *testing.T) {
	agent := func(enabled bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/dns/status" {
				t.Error(r.URL.Path)
			}
			_ = json.NewEncoder(w).Encode(api.M{"enabled": enabled})
		}))
	}
	primary, peer := agent(true), agent(false)
	defer primary.Close()
	defer peer.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlURL: primary.URL, GatewayCtlToken: "test-token"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	m := &Manager{Manager: &gwdriver.Manager{State: state}}
	g := gwdriver.GatewayEntry{ID: "gw-peer", Driver: "native_agent", Enabled: true, CtlURL: peer.URL, CtlToken: "test-token"}
	ctx := context.Background()
	m.choose(ctx, false)
	m.resolveRuntime(ctx, false, false, g.Runtime(m.Runtime()))
	if m.EffectiveProvider(ctx) != "builtin" {
		t.Fatal("standby displaced primary DNS status")
	}
	if m.SyncGateway(ctx, g) != errDisabled {
		t.Fatal("missed disabled standby with built-in primary")
	}
	for _, provider := range []string{"disabled", "adguard"} {
		if err := state.Settings.SavePanelData(api.M{"dns_provider": provider}); err != nil {
			t.Fatal(err)
		}
		if err := m.SyncGateway(ctx, g); err != nil {
			t.Fatal(provider, err)
		}
	}
	mux := http.NewServeMux()
	m.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/dns/querylog?gateway_id=gw-primary", nil))
	var out api.M
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["configured"] != false || len(api.Arr(out["items"])) != 0 {
		t.Fatal(w.Body)
	}
}
