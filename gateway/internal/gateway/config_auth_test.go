package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigValidateFailClosedNonLoopbackWithoutToken(t *testing.T) {
	cases := []struct {
		name    string
		listen  string
		token   string
		wantErr bool
	}{
		{"wildcard without token", "0.0.0.0:9099", "", true},
		{"empty host without token", ":9099", "", true},
		{"ipv6 wildcard without token", "[::]:9099", "", true},
		{"lan ip without token", "192.0.2.10:9099", "", true},
		{"lan ip with token", "192.0.2.10:9099", "strong-secret-token", false},
		{"loopback ipv4 without token", "127.0.0.1:9099", "", false},
		{"loopback ipv6 without token", "[::1]:9099", "", false},
		{"localhost without token", "localhost:9099", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				HTTPListen: tc.listen,
				Token:      tc.token,
				ConfigPath: "/tmp/config.json",
				SingBoxBin: "/usr/local/bin/sing-box",
			}
			err := cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("expected fail-closed error for listen=%q without token, got nil", tc.listen)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected no error for listen=%q, got: %v", tc.listen, err)
			}
		})
	}
}

func TestLoadConfigFromTokenFile(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokPath, []byte("file-token-abc123\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	t.Setenv("GATEWAY_CTL_TOKEN", "")
	t.Setenv("GATEWAY_CTL_TOKEN_FILE", tokPath)
	t.Setenv("GATEWAY_CTL_TOKEN_PREV", "prev-token-xyz")
	t.Setenv("GATEWAY_CTL_LISTEN", "192.0.2.10:9099")

	cfg := LoadConfig()
	if cfg.Token != "file-token-abc123" {
		t.Fatalf("expected token from file, got %q", cfg.Token)
	}
	if cfg.PrevToken != "prev-token-xyz" {
		t.Fatalf("expected prev token, got %q", cfg.PrevToken)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config with token file, got: %v", err)
	}
}

func TestAuthMiddlewareBearerAndRotation(t *testing.T) {
	auth := NewAuthMiddleware([]string{"primary-token-123", "previous-token-456"})
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	udsHandler := auth.Wrap(transportUDS, okHandler)
	httpHandler := auth.Wrap(transportHTTP, okHandler)

	// 1. UDS /v1/healthz allowed without token
	req := httptest.NewRequest(http.MethodGet, "/v1/healthz", nil)
	rec := httptest.NewRecorder()
	udsHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("UDS /v1/healthz expected 200, got %d", rec.Code)
	}

	// 2. Loopback HTTP /v1/healthz allowed without token
	req = httptest.NewRequest(http.MethodGet, "/v1/healthz", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback HTTP /v1/healthz expected 200, got %d", rec.Code)
	}

	// 3. Non-loopback HTTP /v1/healthz requires token
	req = httptest.NewRequest(http.MethodGet, "/v1/healthz", nil)
	req.RemoteAddr = "192.0.2.50:54321"
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback HTTP /v1/healthz without token expected 401, got %d", rec.Code)
	}

	// 4. UDS /v1/info requires Bearer token (Defense-in-Depth)
	req = httptest.NewRequest(http.MethodGet, "/v1/info", nil)
	rec = httptest.NewRecorder()
	udsHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("UDS /v1/info without token expected 401, got %d", rec.Code)
	}

	// 5. Wrong token rejected
	req = httptest.NewRequest(http.MethodGet, "/v1/info", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	udsHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token expected 401, got %d", rec.Code)
	}

	// 6. Primary token accepted
	req = httptest.NewRequest(http.MethodGet, "/v1/info", nil)
	req.Header.Set("Authorization", "Bearer primary-token-123")
	rec = httptest.NewRecorder()
	udsHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("primary token expected 200, got %d", rec.Code)
	}

	// 7. Previous token accepted for seamless rotation
	req = httptest.NewRequest(http.MethodGet, "/v1/info", nil)
	req.Header.Set("Authorization", "Bearer previous-token-456")
	rec = httptest.NewRecorder()
	httpHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("previous token expected 200, got %d", rec.Code)
	}
}
