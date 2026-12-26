package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestStatusAppVersion(t *testing.T) {
	prevVersion := gateway.Version
	t.Cleanup(func() { gateway.Version = prevVersion })

	cases := []struct {
		name    string
		version string
		want    string
	}{
		{name: "release version", version: "v2.1.0", want: "v2.1.0"},
		{name: "empty falls back to dev", version: "", want: "dev"},
		{name: "whitespace falls back to dev", version: "   ", want: "dev"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gateway.Version = tc.version

			st, err := store.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Settings{
				DataDir:    st.DataDir,
				SecretsDir: st.SecretsDir,
				AdminToken: "unit-admin",
				Runtime: config.Runtime{
					GatewayDriver:  "native_agent",
					DeploymentMode: "pbr_router",
					DNSProvider:    "auto",
				},
			}
			rt := config.NewRuntimeSettingsStore(cfg, st)
			h, err := Open(cfg, st, rt)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()

			// Authenticated /api/status returns app_version
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			req.Header.Set("X-Admin-Token", cfg.AdminToken)
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("GET /api/status returned %d: %s", w.Code, w.Body.String())
			}
			var payload api.M
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			if got := payload["app_version"]; got != tc.want {
				t.Fatalf("app_version = %v, want %q", got, tc.want)
			}

			// Unauthenticated /api/status remains rejected
			unauth := httptest.NewRecorder()
			h.ServeHTTP(unauth, httptest.NewRequest(http.MethodGet, "/api/status", nil))
			if unauth.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated /api/status returned %d, want 401", unauth.Code)
			}

			// Unauthenticated public endpoints do not leak app_version
			for _, pubPath := range []string{"/health", "/api/auth/status"} {
				pw := httptest.NewRecorder()
				h.ServeHTTP(pw, httptest.NewRequest(http.MethodGet, pubPath, nil))
				if pw.Code != http.StatusOK {
					t.Fatalf("%s returned %d", pubPath, pw.Code)
				}
				if strings.Contains(pw.Body.String(), "app_version") {
					t.Fatalf("%s unexpectedly exposed app_version: %s", pubPath, pw.Body.String())
				}
			}
		})
	}
}
