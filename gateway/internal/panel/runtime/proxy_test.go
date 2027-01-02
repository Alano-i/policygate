package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

func TestProxyGatewayAuthenticationFailure(t *testing.T) {
	for _, status := range []int{401, 403} {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-PolicyGate-Auth", "required")
			http.Error(w, "private upstream response", status)
		}))
		cfg := config.Settings{SecretsDir: t.TempDir(), Runtime: config.Runtime{GatewayAPIURL: upstream.URL}}
		state := &api.State{Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, nil)}
		service := Service{Manager: &gwdriver.Manager{State: state}}
		w := httptest.NewRecorder()
		service.proxy(w, httptest.NewRequest("GET", "/api/clash/connections", nil))
		upstream.Close()
		var body map[string]string
		if w.Code != 502 || w.Header().Get("X-PolicyGate-Auth") != "" || json.Unmarshal(w.Body.Bytes(), &body) != nil ||
			len(body) != 2 || body["code"] != "GATEWAY_AUTH_FAILED" || body["detail"] != "上游网关控制接口认证失败，请检查网关 API 密钥配置" {
			t.Errorf("wrong response for upstream %d", status)
		}
	}
}

func TestFrameRedaction(t *testing.T) {
	clean := []byte("{ \"stream\": 42, \"download\": 100 }\n")
	if !bytes.Equal(clean, sanitize(clean, "unit-password")) {
		t.Fatal("changed a clean frame")
	}
	for _, data := range []string{`{"error":"invalid unit-\u0070assword"}`, `{"password":"unit-password"}`, "Bearer unit-password"} {
		if bytes.Contains(sanitize([]byte(data), "unit-password"), []byte("unit-password")) {
			t.Fatal("leak")
		}
	}
	for _, data := range []string{
		"Cookie: pg_session=unit-session; other=ok",
		`{"payload":"Cookie: pg_session=unit-session; other=ok"}`,
		`{"pg_session":"unit-session","other":"ok"}`,
	} {
		got := sanitize([]byte(data))
		if bytes.Contains(got, []byte("unit-session")) || !bytes.Contains(got, []byte("ok")) {
			t.Errorf("incorrect session redaction: %s", got)
		}
	}
	if bytes.Contains(sanitize([]byte(`{"payload":"invalid pw"}`), "pw"), []byte("pw")) {
		t.Fatal("short credential disclosed")
	}
}

func TestTopologyPolicyTypes(t *testing.T) {
	proxies := api.M{
		"节点选择": api.M{"type": "Selector", "now": "香港", "all": []any{"香港", "DIRECT"}},
		"金融服务": api.M{"type": "Selector", "now": "新加坡", "all": []any{"新加坡", "DIRECT"}},
		"香港":   api.M{"type": "Selector", "now": "hk-1", "all": []any{"hk-1"}},
		"英国":   api.M{"type": "URLTest", "now": "uk-1", "all": []any{"uk-1"}},
		"hk-1": api.M{"type": "AnyTLS"},
		"uk-1": api.M{"type": "AnyTLS"},
	}
	policy := api.M{
		"scenes": []any{
			api.M{"name": "节点选择", "options": []any{"香港", "DIRECT"}},
			api.M{"name": "金融服务", "type": "fallback", "options": []any{"新加坡", "DIRECT"}},
		},
		"regions": api.M{
			"list": []any{
				api.M{"name": "香港", "filter": "hk"},
				api.M{"name": "英国", "filter": "uk", "type": "urltest"},
			},
		},
	}
	groups, _ := Topology(proxies, policy)
	want := map[string]string{
		"节点选择": "selector",
		"金融服务": "fallback",
		"香港":   "fallback",
		"英国":   "urltest",
	}
	if len(groups) != len(want) {
		t.Fatalf("expected %d groups, got %d: %+v", len(want), len(groups), groups)
	}
	for _, g := range groups {
		name := api.S(g, "name")
		if got := api.S(g, "policy_type"); got != want[name] {
			t.Errorf("group %s policy_type = %q, want %q", name, got, want[name])
		}
	}

	// 验证外部 Clash/Mihomo 网关在开启 strip_emoji 后，已剥离前缀 Emoji 的运行时组名仍可反向还原原策略元数据与分类。
	clashStrippedProxies := api.M{
		"默认代理": api.M{"type": "Fallback", "now": "香港", "all": []any{"香港", "手动选择"}},
		"香港":   api.M{"type": "Fallback", "now": "hk-1", "all": []any{"hk-1"}},
		"手动选择": api.M{"type": "Selector", "now": "hk-1", "all": []any{"hk-1"}},
		"延迟辅助": api.M{"type": "URLTest", "now": "默认代理", "all": []any{"默认代理", "DIRECT"}},
		"hk-1": api.M{"type": "AnyTLS"},
	}
	strippedPolicy := api.M{
		"group_icons": api.M{"auto_match": true, "strip_emoji": true},
		"scenes": []any{
			api.M{"name": "🚀 默认代理", "type": "fallback", "icon": "preset:proxy", "options": []any{"🇭🇰 香港", "🐸 手动选择"}},
		},
		"regions": api.M{
			"list": []any{
				api.M{"name": "🇭🇰 香港", "filter": "hk", "icon": "preset:hk"},
			},
		},
	}
	strippedGroups, _ := Topology(clashStrippedProxies, strippedPolicy)
	byRuntime := map[string]api.M{}
	for _, g := range strippedGroups {
		byRuntime[api.S(g, "name")] = g
	}
	if g := byRuntime["默认代理"]; api.S(g, "category") != "scene" || api.S(g, "policy_name") != "🚀 默认代理" || api.S(g, "policy_type") != "fallback" || api.S(g, "icon") != "preset:proxy" {
		t.Fatalf("unexpected stripped scene metadata: %+v", g)
	}
	if g := byRuntime["香港"]; api.S(g, "category") != "region" || api.S(g, "policy_name") != "🇭🇰 香港" || api.S(g, "icon") != "preset:hk" {
		t.Fatalf("unexpected stripped region metadata: %+v", g)
	}
	if g := byRuntime["手动选择"]; api.S(g, "category") != "utility" || api.S(g, "policy_name") != "🐸 手动选择" {
		t.Fatalf("unexpected stripped system utility metadata: %+v", g)
	}
	if g := byRuntime["延迟辅助"]; api.S(g, "category") != "system" || api.S(g, "policy_name") != "🍃 延迟辅助" {
		t.Fatalf("unexpected stripped helper system metadata: %+v", g)
	}
}

func TestSmartGroupOverviewMetadataAndSampleable(t *testing.T) {
	if Sampleable("sg-smart", api.M{"type": "smart"}) {
		t.Fatal("smart group must not be sampleable")
	}
	if Sampleable("sg-smart-upper", api.M{"type": "Smart"}) {
		t.Fatal("Smart group must not be sampleable")
	}
	if !Sampleable("hk-node-1", api.M{"type": "AnyTLS"}) {
		t.Fatal("leaf proxy node must remain sampleable")
	}

	proxies := api.M{
		"香港":      api.M{"type": "URLTest", "now": "hk-1", "all": []any{"hk-1"}},
		"♻️ 自动选择": api.M{"type": "URLTest", "now": "hk-1", "all": []any{"hk-1"}},
		"hk-1":    api.M{"type": "AnyTLS"},
	}
	policy := api.M{
		"regions": api.M{
			"auto_type": "smart",
			"list": []any{
				api.M{"name": "香港", "filter": "hk", "type": "smart"},
			},
		},
		"scenes": []any{},
	}
	groups, _ := Topology(proxies, policy)
	byName := map[string]api.M{}
	for _, g := range groups {
		byName[api.S(g, "name")] = g
	}
	if got := api.S(byName["香港"], "policy_type"); got != "smart" {
		t.Fatalf("region 香港 policy_type = %q, want smart", got)
	}
	if got := api.S(byName["♻️ 自动选择"], "policy_type"); got != "smart" {
		t.Fatalf("auto group policy_type = %q, want smart", got)
	}

	// Verify strip_emoji mapping still resolves policy_type: smart for both region and auto group.
	strippedProxies := api.M{
		"香港":   api.M{"type": "URLTest", "now": "hk-1", "all": []any{"hk-1"}},
		"自动选择": api.M{"type": "URLTest", "now": "hk-1", "all": []any{"hk-1"}},
		"hk-1": api.M{"type": "AnyTLS"},
	}
	strippedPolicy := api.M{
		"group_icons": api.M{"auto_match": true, "strip_emoji": true},
		"regions": api.M{
			"auto_type": "smart",
			"list": []any{
				api.M{"name": "🇭🇰 香港", "filter": "hk", "type": "smart"},
			},
		},
		"scenes": []any{},
	}
	strippedGroups, _ := Topology(strippedProxies, strippedPolicy)
	byStripped := map[string]api.M{}
	for _, g := range strippedGroups {
		byStripped[api.S(g, "name")] = g
	}
	if g := byStripped["香港"]; api.S(g, "policy_type") != "smart" || api.S(g, "policy_name") != "🇭🇰 香港" {
		t.Fatalf("unexpected stripped smart region: %+v", g)
	}
	if g := byStripped["自动选择"]; api.S(g, "policy_type") != "smart" || api.S(g, "policy_name") != "♻️ 自动选择" {
		t.Fatalf("unexpected stripped smart auto group: %+v", g)
	}
}

func TestClashProxyAllowlistTraversalDelaySSRFAndBodyLimit(t *testing.T) {
	var upstreamHits atomic.Int32
	var lastURI atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		lastURI.Store(r.Method + " " + r.RequestURI)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/proxies" {
			fmt.Fprint(w, `{"proxies":{"🚀 测试/team":{"type":"Selector","now":"AI/GPT","all":["AI/GPT"]},"AI/GPT":{"type":"AnyTLS"}}}`)
			return
		}
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	cfg := config.Settings{
		SecretsDir: t.TempDir(),
		Runtime: config.Runtime{
			GatewayAPIURL:      upstream.URL,
			DelayTestURL:       "https://proxy.example.test/check",
			DirectDelayTestURL: config.DefaultDirectDelayTestURL,
		},
	}
	state := &api.State{Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, nil)}
	service := Service{Manager: &gwdriver.Manager{State: state}}

	call := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		w := httptest.NewRecorder()
		service.proxy(w, req)
		return w
	}

	const group = "%F0%9F%9A%80%20%E6%B5%8B%E8%AF%95%2Fteam"
	const slashNode = "AI%2FGPT"

	// 1. All allowlisted routes succeed and preserve UTF-8/space/safe percent-encoded slash (%2F) names.
	allowedCases := []struct {
		method, path, body, wantURI string
	}{
		{"GET", "/api/clash/version", "", "GET /version"},
		{"GET", "/api/clash/proxies", "", "GET /proxies"},
		{"GET", "/api/clash/proxies/" + group, "", "GET /proxies/" + group},
		{"PUT", "/api/clash/proxies/" + group, `{"name":"AI/GPT"}`, "PUT /proxies/" + group},
		{"GET", "/api/clash/proxies/" + slashNode, "", "GET /proxies/" + slashNode},
		{"PUT", "/api/clash/proxies/" + slashNode, `{"name":"AI/GPT"}`, "PUT /proxies/" + slashNode},
		{"GET", "/api/clash/proxies/" + slashNode + "/delay?url=https%3A%2F%2Fexample.test%2Fgen_204&timeout=100", "", "GET /proxies/" + slashNode + "/delay?timeout=500&url=https%3A%2F%2Fexample.test%2Fgen_204"},
		{"GET", "/api/clash/proxies/" + group + "/delay?url=https%3A%2F%2Fexample.test%2Fgen_204&timeout=100", "", "GET /proxies/" + group + "/delay?timeout=500&url=https%3A%2F%2Fexample.test%2Fgen_204"},
		{"GET", "/api/clash/group/" + group + "/delay?url=https%3A%2F%2Fexample.test%2Fgen_204&timeout=99999", "", "GET /group/" + group + "/delay?timeout=30000&url=https%3A%2F%2Fexample.test%2Fgen_204"},
		{"GET", "/api/clash/connections", "", "GET /connections"},
		{"DELETE", "/api/clash/connections", "", "DELETE /connections"},
		{"DELETE", "/api/clash/connections/conn-42", "", "DELETE /connections/conn-42"},
	}
	for _, tc := range allowedCases {
		w := call(tc.method, tc.path, tc.body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: got %d (%s), want 200", tc.method, tc.path, w.Code, w.Body.String())
		}
		if got, _ := lastURI.Load().(string); got != tc.wantURI {
			t.Fatalf("%s %s: forwarded %q, want %q", tc.method, tc.path, got, tc.wantURI)
		}
	}

	upstreamHits.Store(0)

	// 2. Non-allowlisted admin/management paths (and unencoded multi-segment proxy paths) are blocked with 403 and never touch upstream.
	for _, tc := range []struct{ method, path string }{
		{"PUT", "/api/clash/configs"},
		{"PATCH", "/api/clash/configs"},
		{"GET", "/api/clash/configs"},
		{"POST", "/api/clash/restart"},
		{"POST", "/api/clash/upgrade"},
		{"POST", "/api/clash/upgrade/ui"},
		{"DELETE", "/api/clash/cache/fakeip/flush"},
		{"PUT", "/api/clash/providers/proxies/sub1"},
		{"GET", "/api/clash/proxies/AI/GPT"},
	} {
		w := call(tc.method, tc.path, `{}`)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s: got %d, want 403", tc.method, tc.path, w.Code)
		}
	}

	// 3. Disallowed methods on allowlisted paths return 405 with Allow header.
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/clash/proxies/" + group},
		{"DELETE", "/api/clash/proxies/" + group},
		{"PATCH", "/api/clash/proxies/" + group},
		{"POST", "/api/clash/connections"},
		{"PUT", "/api/clash/version"},
		{"POST", "/api/clash/proxies/" + group + "/delay"},
	} {
		w := call(tc.method, tc.path, `{}`)
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") == "" {
			t.Errorf("%s %s: got %d Allow=%q, want 405", tc.method, tc.path, w.Code, w.Header().Get("Allow"))
		}
	}

	// 4. Encoded path traversal, malformed slash segments, slash in connections/{id}, and illegal chars are blocked with 400.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/clash/proxies/..%2fconfigs"},
		{"GET", "/api/clash/proxies/%2e%2e%2fconfigs"},
		{"GET", "/api/clash/proxies/a%2f..%2fb"},
		{"GET", "/api/clash/proxies/a%2f.%2fb"},
		{"GET", "/api/clash/proxies/%2fleading"},
		{"GET", "/api/clash/proxies/trailing%2f"},
		{"GET", "/api/clash/proxies/a%2f%2fb"},
		{"GET", "/api/clash/proxies/%2f"},
		{"GET", "/api/clash/proxies/..%2fconfigs/delay"},
		{"GET", "/api/clash/group/a%2f..%2fb/delay"},
		{"GET", "/api/clash/group/%2fleading/delay"},
		{"GET", "/api/clash/group/a%2f%2fb/delay"},
		{"DELETE", "/api/clash/connections/a%2fb"},
		{"GET", "/api/clash/proxies/%2e%2e"},
		{"GET", "/api/clash/proxies/%2e"},
		{"GET", "/api/clash/proxies/a%5cb"},
		{"GET", "/api/clash/proxies/a%00b"},
		{"GET", "/api/clash/proxies/a%0ab"},
		{"GET", "/api/clash/proxies//demo"},
		{"GET", "/api/clash/proxies/demo/"},
	} {
		w := call(tc.method, tc.path, "")
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s %s: got %d, want 400", tc.method, tc.path, w.Code)
		}
	}

	// 5. Invalid delay?url= (private/loopback/link-local/CGNAT/non-http(s)) and invalid timeout are blocked with 400.
	for _, badQuery := range []string{
		"url=http%3A%2F%2F127.0.0.1%3A9090%2Fconfigs",
		"url=http%3A%2F%2F%5B%3A%3A1%5D%2F",
		"url=http%3A%2F%2Flocalhost%3A8080%2F",
		"url=http%3A%2F%2F10.0.0.1%2F",
		"url=http%3A%2F%2F192.168.1.1%2F",
		"url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
		"url=http%3A%2F%2F100.64.0.1%2F",
		"url=file%3A%2F%2F%2Fetc%2Fpasswd",
		"url=ftp%3A%2F%2Fexample.test%2F",
		"timeout=abc",
		"timeout=0",
		"timeout=-10",
	} {
		for _, base := range []string{"/api/clash/proxies/" + group + "/delay?", "/api/clash/group/" + group + "/delay?"} {
			w := call("GET", base+badQuery, "")
			if w.Code != http.StatusBadRequest {
				t.Errorf("GET %s%s: got %d (%s), want 400", base, badQuery, w.Code, w.Body.String())
			}
		}
	}

	// 6. Oversize request body (> 1 MiB) is rejected with 413 and never reaches upstream.
	oversize := strings.Repeat("a", maxClashProxyBodyBytes+1)
	w := call("PUT", "/api/clash/proxies/"+group, oversize)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize PUT got %d (%s), want 413", w.Code, w.Body.String())
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("blocked requests must never reach upstream, got %d hits", hits)
	}
}
