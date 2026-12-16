package auth

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestAPIErrorRedaction(t *testing.T) {
	a := Auth{Config: config.Settings{SecretsDir: t.TempDir(), AdminToken: "configured-value"}}
	r := httptest.NewRecorder()
	detail := map[string]string{"detail": "configured-value input-value ?token=query-value"}
	a.WriteAPIError(r, 422, "REQUEST_VALIDATION_FAILED", detail, map[string]any{"token": "input-value"})
	if strings.Contains(r.Body.String(), "-value") || !strings.Contains(r.Body.String(), "REQUEST_VALIDATION_FAILED") || !strings.Contains(detail["detail"], "configured-value") {
		t.Fatal("unsafe error serialization")
	}
}

func TestWebSocketCrossOriginRequiresExplicitAuth(t *testing.T) {
	a := Auth{Config: config.Settings{SecretsDir: t.TempDir()}}
	r := httptest.NewRequest("GET", "/ws/connections", nil)
	r.Header.Set("Origin", "https://other.invalid")
	r.Header.Set("Authorization", "Bearer incorrect")
	if a.WebSocketDenial(r) == "" {
		t.Fatal("anonymous browser allowed cross-origin")
	}
	a.Config.AdminToken = "unit-admin"
	if a.WebSocketDenial(r) == "" {
		t.Fatal("invalid explicit credentials accepted")
	}
	r.Header.Set("Authorization", "Bearer unit-admin")
	if a.WebSocketDenial(r) != "" {
		t.Fatal("explicit credentials rejected")
	}
}

func TestGateRejectsUnreadableState(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "remote-access")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(dir, "active.json"), []byte("{")); err != nil {
		t.Fatal(err)
	}
	a := Auth{Config: config.Settings{SecretsDir: root}}
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/api/auth/status", 403}, {"GET", emergency, 403}, {"POST", emergency, 204}, {"POST", emergency + "/", 403}, {"GET", "/health", 204},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(test.method, test.path, nil))
		if w.Code != test.status {
			t.Errorf("%s %s: %d", test.method, test.path, w.Code)
		}
	}
}

func TestLockRejectsACMEDirectoryLink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "remote-access")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "acme")); err != nil {
		t.Fatal(err)
	}
	if !Locked(root) {
		t.Fatal("linked ACME directory must lock the panel")
	}
}
