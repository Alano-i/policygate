package runtime

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
		"节点选择":             api.M{"type": "Selector", "now": "香港", "all": []any{"香港", "DIRECT"}},
		"Talkatone&PalPal": api.M{"type": "Selector", "now": "新加坡", "all": []any{"新加坡", "DIRECT"}},
		"香港":               api.M{"type": "Selector", "now": "hk-1", "all": []any{"hk-1"}},
		"英国":               api.M{"type": "URLTest", "now": "uk-1", "all": []any{"uk-1"}},
		"hk-1":             api.M{"type": "AnyTLS"},
		"uk-1":             api.M{"type": "AnyTLS"},
	}
	policy := api.M{
		"scenes": []any{
			api.M{"name": "节点选择", "options": []any{"香港", "DIRECT"}},
			api.M{"name": "Talkatone&PalPal", "type": "fallback", "options": []any{"新加坡", "DIRECT"}},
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
		"节点选择":             "selector",
		"Talkatone&PalPal": "fallback",
		"香港":               "fallback",
		"英国":               "urltest",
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
