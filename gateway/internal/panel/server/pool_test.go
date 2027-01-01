package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

type testMember struct {
	mu          sync.Mutex
	calls       map[string]int
	mode, stamp string
	offline     bool
}

func (g *testMember) count(key string) int { g.mu.Lock(); defer g.mu.Unlock(); return g.calls[key] }
func (g *testMember) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.calls == nil {
		g.calls = map[string]int{}
	}
	g.calls[r.Method+" "+r.URL.Path]++
	if g.offline {
		w.WriteHeader(503)
		return
	}
	switch r.URL.Path {
	case "/v1/info":
		fmt.Fprint(w, `{"singbox":{"version":"1.14.0","tags":[]},"active_config":{}}`)
	case "/v1/healthz":
		fmt.Fprint(w, `{"singbox":{"running":true}}`)
	case "/v1/dns/status":
		fmt.Fprint(w, `{"enabled":true,"running":true,"upstream":"192.0.2.1:53","fallback_upstreams":[]}`)
	case "/v1/dns/rewrites":
		fmt.Fprint(w, `{"ok":true,"items":[]}`)
	case "/v1/dns/upstreams":
		fmt.Fprint(w, `{"ok":true,"upstream":"192.0.2.2:53","fallback_upstreams":[]}`)
	case "/v1/dns/querylog":
		fmt.Fprintf(w, `{"items":[{"time":"%s","question":{"name":"test.example."}}]}`, g.stamp)
	case "/version":
		fmt.Fprint(w, `{"version":"sing-box 1.14.0"}`)
	case "/proxies":
		fmt.Fprint(w, `{"proxies":{}}`)
	case "/configs":
		if r.Method == "PATCH" {
			g.mode = "global"
		}
		fmt.Fprintf(w, `{"mode":"%s"}`, g.mode)
	default:
		fmt.Fprint(w, `{"ok":true}`)
	}
}

func TestPanelPoolIntegration(t *testing.T) {
	a, b := &testMember{stamp: "2027-01-01T01:00:00Z"}, &testMember{stamp: "2027-01-01T02:00:00Z"}
	primary := httptest.NewServer(http.HandlerFunc(a.serve))
	defer primary.Close()
	standby := httptest.NewServer(http.HandlerFunc(b.serve))
	defer standby.Close()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{AdminToken: "admin-test", DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayDriver: "native_agent", DeploymentMode: "pbr_router", DNSProvider: "builtin", GatewayCtlURL: primary.URL, GatewayCtlToken: "primary-key", GatewayAPIURL: primary.URL, DiagDomesticDomain: "192.0.2.1", DiagOverseasDomain: "192.0.2.2"}}
	p, e := Open(cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	call := func(method, path string, body api.M, want int) api.M {
		t.Helper()
		if body == nil {
			body = api.M{}
		}
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/api/"+path, bytes.NewReader(raw))
		r.Header.Set("Authorization", "Bearer admin-test")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		var out api.M
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	id := api.S(call("POST", "gateways", api.M{"ctl_url": standby.URL, "ctl_token": "standby-key", "api_url": standby.URL}, 200), "gateway_id")
	if id == "" {
		t.Fatal("add")
	}
	call("POST", "dns/rewrites", api.M{"domain": "test.example", "answer": "192.0.2.4"}, 200)
	call("PUT", "dns/upstreams", api.M{"upstream": "192.0.2.2:53"}, 200)
	for _, f := range []string{"dns_rewrites.json", "dns_upstreams.json"} {
		if _, e := os.Stat(filepath.Join(st.DataDir, f)); e != nil {
			t.Fatal(e)
		}
	}
	if a.count("PUT /v1/dns/rewrites/sync") != 1 {
		t.Fatal("primary did not receive validated full snapshot")
	}
	items := api.Arr(call("GET", "dns/querylog?gateway_id=all", nil, 200)["items"])
	if len(items) != 2 || api.Obj(items[0])["gateway_id"] != id || api.Obj(items[1])["gateway_id"] != "gw-primary" {
		t.Fatal("query order", items)
	}
	if len(api.Obj(call("GET", "dns/status?gateway_id=all", nil, 200)["gateways"])) != 2 {
		t.Fatal("status")
	}
	call("PATCH", "runtime/mode", api.M{"mode": "global"}, 200)
	call("PUT", "clash/proxies/Test", api.M{"name": "DIRECT"}, 200)
	call("POST", "runtime/fallback/resume", api.M{}, 200)
	for _, k := range []string{"PATCH /configs", "PUT /proxies/Test", "POST /v1/fallback/resume"} {
		if a.count(k) != 1 || b.count(k) != 1 {
			t.Fatalf("%s not replicated", k)
		}
	}
	result := call("POST", "diagnostics/run", api.M{"gateway_id": id}, 200)
	if len(api.Arr(result["checks"])) != 5 || b.count("GET /v1/diagnostics") != 1 || a.count("GET /v1/diagnostics") != 0 {
		t.Fatal("diagnostic routing")
	}
	call("POST", "diagnostics/domain?gateway_id="+id, api.M{"domain": "203.0.113.10"}, 200)
	call("GET", "runtime/overview?gateway_id=gw-invalid", nil, 400)
	b.mu.Lock()
	b.offline = true
	b.mu.Unlock()
	result = call("POST", "dns/cache/clear", nil, 200)
	if result["partial_sync"] != true || api.Obj(api.Obj(result["dns_sync_status"])[id])["status"] != "pending_sync" {
		t.Fatal(result)
	}
	b.mu.Lock()
	b.offline = false
	b.mu.Unlock()
	if call("POST", "dns/sync", api.M{"gateway_id": id}, 200)["partial_sync"] != false || b.count("PUT /v1/dns/rewrites/sync") != 2 || b.count("PUT /v1/dns/upstreams") != 2 {
		t.Fatal("reconciliation")
	}
	a.mu.Lock()
	a.offline = true
	a.mu.Unlock()
	call("POST", "dns/cache/clear", nil, 502)
}
