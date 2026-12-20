package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
					"status": "forwarded", "rcode": "NOERROR", "reason": "Fallback",
					"upstream": "223.5.5.5:53", "cached": false, "answer": []any{},
				})
			case "rewrite", "rewritten":
				items = append(items, api.M{
					"time": "2026-12-20T00:00:02Z", "client": "192.168.1.21",
					"question": api.M{"name": "nas.home.test", "type": "A"},
					"status": "rewritten", "rcode": "NOERROR", "reason": "Rewrite",
					"upstream": "rewrite", "cached": false, "answer": []any{},
				})
			case "error":
				items = append(items, api.M{
					"time": "2026-12-20T00:00:03Z", "client": "192.168.1.22",
					"question": api.M{"name": "fail.example", "type": "A"},
					"status": "servfail", "rcode": "SERVFAIL", "reason": "UpstreamError",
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
