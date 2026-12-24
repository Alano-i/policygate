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
