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
		"香港":     api.M{"type": "URLTest", "now": "hk-1", "all": []any{"hk-1"}},
		"♻️ 自动选择": api.M{"type": "URLTest", "now": "hk-1", "all": []any{"hk-1"}},
		"hk-1":   api.M{"type": "AnyTLS"},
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
