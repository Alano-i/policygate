package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func runtimePanel(t *testing.T, upstream http.HandlerFunc) func(int, string, string, string) api.M {
	t.Helper()
	mock := httptest.NewServer(upstream)
	t.Cleanup(mock.Close)
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "test-admin", Runtime: config.Runtime{
		GatewayAPIURL: mock.URL, DNSProvider: "auto", DeploymentMode: "pbr_router", DelayTestURL: "https://proxy.example.test/check",
		DirectDelayTestURL: config.DefaultDirectDelayTestURL,
	}}
	panel := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	return func(code int, method, path, body string) api.M {
		t.Helper()
		r := httptest.NewRequest(method, "/api/"+path, strings.NewReader(body))
		if code != 401 {
			r.Header.Set("X-Admin-Token", cfg.AdminToken)
		}
		w := httptest.NewRecorder()
		panel.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s got %d: %s", path, w.Code, w.Body)
		}
		var result api.M
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
}

func TestDomainDiagnosticBoundary(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "test-admin", Runtime: config.Runtime{DNSProvider: "auto", DeploymentMode: "client_only"}}
	panel := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	const valid = `{"domain":"https://www.example.test/path"}`
	for _, tc := range []struct {
		body, origin string
		code         int
	}{
		{valid, "", 401},
		{valid, "https://other.example.test", 403},
		{`{"domain":"127.0.0.1"}`, "", 400},
		{`{"domain":"www.example.test","port":81}`, "", 400},
		{valid, "", 200},
	} {
		r := httptest.NewRequest("POST", "/api/diagnostics/domain", strings.NewReader(tc.body))
		if tc.code != 401 {
			r.Header.Set("X-Admin-Token", cfg.AdminToken)
		}
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		panel.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("expected %d, got %d: %s", tc.code, w.Code, w.Body)
		}
		if tc.code == 200 {
			var result api.M
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || result["domain"] != "www.example.test" || api.Int(result["port"]) != 443 ||
				api.Obj(result["probe"])["available"] != false || api.Obj(result["dns"])["available"] != false || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Body)
			}
		}
	}
}

func TestRuntimeMode(t *testing.T) {
	var current atomic.Value
	current.Store("Rule")
	var offline atomic.Bool
	send := runtimePanel(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/configs" {
			fmt.Fprint(w, `{"proxies":{},"version":"test"}`)
			return
		}
		if offline.Load() {
			w.WriteHeader(503)
			return
		}
		if r.Method == "PATCH" {
			var b api.M
			if json.NewDecoder(r.Body).Decode(&b) != nil || b["mode"] != "direct" && b["mode"] != "global" || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("invalid patch %v", b)
			}
			if b["mode"] == "direct" {
				current.Store("DIRECT")
			}
			w.WriteHeader(204)
			return
		}
		fmt.Fprintf(w, `{"mode":%q,"mode-list":["Rule","DIRECT","global"]}`, current.Load())
	})
	const path = "runtime/mode"
	for _, url := range []string{path, "runtime/connections/closed"} {
		send(401, "GET", url, "")
	}
	if got := send(200, "GET", path, ""); got["mode"] != "rule" || got["supported"] != true {
		t.Fatal(got)
	}
	for _, body := range []string{`{}`, `{"mode":"other"}`, `{"mode":4}`, `{"mode":" rule "}`, `{"mode":"direct","other":true}`} {
		send(400, "PATCH", path, body)
	}
	if got := send(200, "PATCH", path, `{"mode":"Direct"}`); got["mode"] != "direct" || got["supported"] != true {
		t.Fatal(got)
	}
	send(502, "PATCH", path, `{"mode":"global"}`)
	if got := send(200, "GET", "runtime/overview", ""); got["clash_mode"] != "direct" || got["clash_mode_supported"] != true {
		t.Fatal(got)
	}
	current.Store("unknown")
	if got := send(200, "GET", path, ""); got["mode"] != "" || got["supported"] != false {
		t.Fatal(got)
	}
	offline.Store(true)
	send(502, "GET", path, "")
	send(502, "PATCH", path, `{"mode":"rule"}`)
	if got := send(200, "GET", "runtime/overview", ""); got["clash_mode"] != "" || got["clash_mode_supported"] != false || got["online"] != true {
		t.Fatal(got)
	}
}

func TestDirectDelay(t *testing.T) {
	t.Setenv("DIRECT_DELAY_TEST_URL", "")
	var useCustom, groupTested atomic.Bool
	const custom = "https://direct.example.test/check"
	send := runtimePanel(t, func(w http.ResponseWriter, r *http.Request) {
		want := "https://proxy.example.test/check"
		ms := 101
		switch r.URL.Path {
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{"edge":{"type":"Socks"},"local":{"type":"dIrEcT"},"nested":{"type":"Selector","now":"local"},"choice":{"now":"nested"},"mixed":{"all":["edge","local","choice"]},"only":{"all":["edge"]},"loop":{"now":"loop"}}}`)
			return
		case "/proxies/local/delay", "/proxies/choice/delay":
			if useCustom.Load() && !groupTested.Load() {
				t.Error("direct retest ran too early")
			}
			want = config.DefaultDirectDelayTestURL
			if useCustom.Load() {
				want = custom
			}
			ms = 23
		case "/group/only/delay":
			want = ""
		case "/proxies/loop/delay", "/proxies/edge/delay", "/group/mixed/delay":
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if got := r.URL.Query().Get("url"); got != want || r.URL.Query().Has("token") {
			t.Errorf("%s: probe %s want %s", r.URL.Path, got, want)
		}
		switch r.URL.Path {
		case "/group/mixed/delay":
			groupTested.Store(true)
			fmt.Fprint(w, `{"edge":101,"local":250,"choice":257}`)
		case "/group/only/delay":
			fmt.Fprint(w, `{"edge":101}`)
		default:
			fmt.Fprintf(w, `{"delay":%d}`, ms)
		}
	})
	for _, invalid := range []string{"http://direct.example.test/", "https://", "https://bad host", "https://example.test:99999"} {
		send(422, "PUT", "settings/runtime", fmt.Sprintf(`{"direct_delay_test_url":%q}`, invalid))
	}
	results := api.Obj(send(200, "POST", "runtime/delay-test", `{"names":["local","edge","choice","loop"]}`)["results"])
	for name, ms := range map[string]int{"local": 23, "edge": 101, "choice": 23, "loop": 101} {
		if api.Int(api.Obj(results[name])["delay_ms"]) != ms {
			t.Fatal(results)
		}
	}
	send(200, "GET", "clash/proxies/local/delay?url=http%3A%2F%2Fexample.test", "")
	send(200, "GET", "clash/proxies/edge/delay", "")
	if got := send(200, "GET", "clash/group/only/delay", ""); len(got) != 1 || got["edge"] != 101.0 {
		t.Fatal(got)
	}
	if got := send(200, "PUT", "settings/runtime", fmt.Sprintf(`{"direct_delay_test_url":%q}`, custom)); got["direct_delay_test_url"] != custom || api.Obj(got["sources"])["direct_delay_test_url"] != "panel" {
		t.Fatal("custom probe")
	}
	useCustom.Store(true)
	if got := send(200, "GET", "clash/group/mixed/delay?timeout=3000", ""); got["edge"] != 101.0 || got["choice"] != 23.0 || got["local"] != 23.0 {
		t.Fatal(got)
	}
	reset := send(200, "PUT", "settings/runtime", `{"direct_delay_test_url":""}`)
	if reset["direct_delay_test_url"] != config.DefaultDirectDelayTestURL || api.Obj(reset["sources"])["direct_delay_test_url"] != "default" {
		t.Fatal("cleared direct probe still overrides the default")
	}
}

func TestGroupDelayFallback(t *testing.T) {
	var retests atomic.Int32
	send := runtimePanel(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxies" {
			fmt.Fprint(w, `{"proxies":{
				"edge":{"type":"Socks"}, "local":{"type":"Direct"}, "choice":{"type":"Selector","now":"local"}, "failed":{"type":"direct"},
				"pure":{"all":["local","choice"]}, "mixed":{"all":["edge","choice","failed"]},
				"none":{"all":["edge","failed"]}, "partial":{"all":["edge","failed"]}
			}}`)
			return
		}
		want := config.DefaultDirectDelayTestURL
		if strings.HasPrefix(r.URL.Path, "/group/") && r.URL.Path != "/group/pure/delay" {
			want = "https://proxy.example.test/check"
		}
		if got := r.URL.Query().Get("url"); got != want {
			t.Errorf("%s: probe %s want %s", r.URL.Path, got, want)
		}
		switch r.URL.Path {
		case "/group/pure/delay":
			fmt.Fprint(w, `{"local":18,"choice":19}`)
		case "/group/partial/delay":
			fmt.Fprint(w, `{"edge":120,"failed":330}`)
		case "/group/mixed/delay", "/group/none/delay":
			w.WriteHeader(http.StatusGatewayTimeout)
			fmt.Fprint(w, `{"message":"timeout"}`)
		case "/proxies/choice/delay":
			retests.Add(1)
			fmt.Fprint(w, `{"delay":24}`)
		case "/proxies/failed/delay":
			retests.Add(1)
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	if got := send(200, "GET", "clash/group/pure/delay?url=https%3A%2F%2Fexample.test", ""); got["local"] != 18.0 || got["choice"] != 19.0 || retests.Load() != 0 {
		t.Fatal(got)
	}
	if got := send(200, "GET", "clash/group/mixed/delay", ""); len(got) != 1 || got["choice"] != 24.0 || retests.Load() != 2 {
		t.Fatal(got)
	}
	if got := send(504, "GET", "clash/group/none/delay", ""); got["message"] != "timeout" || retests.Load() != 3 {
		t.Fatal(got)
	}
	if got := send(200, "GET", "clash/group/partial/delay", ""); len(got) != 1 || got["edge"] != 120.0 || retests.Load() != 4 {
		t.Fatal(got)
	}
}

func TestEmbeddedGatewayExposedInStatusAndSettings(t *testing.T) {
	for _, embedded := range []bool{false, true} {
		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Settings{
			Embedded:   embedded,
			DataDir:    st.DataDir,
			SecretsDir: st.SecretsDir,
			AdminToken: "test-admin",
			Runtime:    config.Runtime{DNSProvider: "auto", DeploymentMode: "pbr_router"},
		}
		panel := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
		get := func(path string) api.M {
			t.Helper()
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("X-Admin-Token", cfg.AdminToken)
			w := httptest.NewRecorder()
			panel.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("GET %s = %d: %s", path, w.Code, w.Body.String())
			}
			var out api.M
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		status := get("/api/status")
		if status["embedded_gateway"] != embedded || api.Obj(status["features"])["embedded_gateway"] != embedded {
			t.Fatalf("embedded=%v /api/status mismatch: %v", embedded, status)
		}
		features := get("/api/features")
		if features["embedded_gateway"] != embedded || features["dns_provider"] != "auto" {
			t.Fatalf("embedded=%v /api/features mismatch: %v", embedded, features)
		}
		rtSettings := get("/api/settings/runtime")
		if rtSettings["embedded_gateway"] != embedded {
			t.Fatalf("embedded=%v /api/settings/runtime mismatch: %v", embedded, rtSettings)
		}
	}
}
