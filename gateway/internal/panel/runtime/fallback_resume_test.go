package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

func TestResumeFallbackValidationAndUnknownGroup422(t *testing.T) {
	var gatewayCalls int
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gatewayCalls++
		if r.URL.Path != "/v1/fallback/resume" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if g, _ := body["group"].(string); g == "NO-SUCH-GROUP" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": `fallback group "NO-SUCH-GROUP" not found`})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "resumed": 1})
	}))
	defer gw.Close()

	cfg := config.Settings{
		SecretsDir: t.TempDir(),
		Runtime: config.Runtime{
			DeploymentMode:   "pbr_return",
			GatewayDriver:    "native_agent",
			GatewayCtlURL:    gw.URL,
			GatewayCtlToken:  "test-token",
			GatewayAPIURL:    gw.URL,
		},
	}
	state := &api.State{Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, nil)}
	svc := &Service{Manager: &gwdriver.Manager{State: state}}

	// Invalid payloads must fail with 422 before calling gateway (never silently resume all).
	invalidBodies := []api.M{
		{"group": 42},
		{"group": nil},
		{"group": "   "},
		{"gruop": "US"},
		{"group": "US", "extra": true},
	}
	for _, b := range invalidBodies {
		req := httptest.NewRequest(http.MethodPost, "/api/runtime/fallback/resume", nil)
		_, fail := svc.resumeFallback(req, b)
		if fail == nil || fail.Status != 422 {
			t.Fatalf("body %v: expected 422 failure, got %+v", b, fail)
		}
	}
	if gatewayCalls != 0 {
		t.Fatalf("invalid bodies should not reach gateway, got %d calls", gatewayCalls)
	}

	// Unknown group from gateway 404 maps to 422 on resume path only.
	req404 := httptest.NewRequest(http.MethodPost, "/api/runtime/fallback/resume", nil)
	_, fail404 := svc.resumeFallback(req404, api.M{"group": "NO-SUCH-GROUP"})
	if fail404 == nil || fail404.Status != 422 {
		t.Fatalf("expected 422 for unknown group 404, got %+v", fail404)
	}

	// Valid empty body resumes all.
	reqAll := httptest.NewRequest(http.MethodPost, "/api/runtime/fallback/resume", nil)
	out, fail := svc.resumeFallback(reqAll, api.M{})
	if fail != nil || out["ok"] != true {
		t.Fatalf("expected empty body resume to succeed, got out=%+v fail=%+v", out, fail)
	}
}
