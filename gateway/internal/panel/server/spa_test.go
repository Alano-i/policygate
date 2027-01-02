package server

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

func TestPWAAssets(t *testing.T) {
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "icons"), 0755); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"index.html", "theme-init.js", "manifest.webmanifest", "sw.js", "icons/icon-192.png"} {
		if e := os.WriteFile(filepath.Join(root, name), []byte(name), 0644); e != nil {
			t.Fatal(e)
		}
	}
	h := spa(root)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/dashboard", nil))
	if w.Code != 200 || w.Body.String() != "index.html" {
		t.Fatalf("dashboard fallback: %d %q", w.Code, w.Body.String())
	}
	for name, mime := range map[string]string{"theme-init.js": "text/javascript", "manifest.webmanifest": "application/manifest+json", "sw.js": "text/javascript", "icons/icon-192.png": "image/png", "icons/absent": ""} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/"+name, nil))
		if mime == "" {
			if w.Code != 404 {
				t.Error("missing icon served SPA")
			}
			continue
		}
		if w.Code != 200 || w.Body.String() != name || !strings.HasPrefix(w.Header().Get("Content-Type"), mime) {
			t.Error(name, w.Code, w.Header())
		}
		if name == "sw.js" && w.Header().Get("Cache-Control") != "no-cache, no-store, must-revalidate" {
			t.Fatal("worker can go stale")
		}
		if name == "theme-init.js" && w.Header().Get("Cache-Control") != "no-cache" {
			t.Fatal("theme-init.js should revalidate")
		}
	}
}

func TestPanelBaselineSecurityHeaders(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dist := t.TempDir()
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("<!doctype html><title>test</title>"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:         st.DataDir,
		SecretsDir:      st.SecretsDir,
		AdminToken:      "unit-admin",
		FrontendDistDir: dist,
		Runtime: config.Runtime{
			GatewayDriver:  "native_agent",
			DNSProvider:    "auto",
			DeploymentMode: "pbr_router",
		},
	}
	rt := config.NewRuntimeSettingsStore(cfg, st)
	p, err := Open(cfg, st, rt)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	want := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "same-origin",
	}

	cases := []struct {
		name     string
		method   string
		path     string
		headers  map[string]string
		wantCode []int
	}{
		{name: "spa dashboard", method: http.MethodGet, path: "/dashboard", wantCode: []int{http.StatusOK}},
		{name: "health", method: http.MethodGet, path: "/health", wantCode: []int{http.StatusOK}},
		{name: "unauthenticated api", method: http.MethodGet, path: "/api/status", wantCode: []int{http.StatusUnauthorized}},
		{name: "sub without token", method: http.MethodGet, path: "/sub", wantCode: []int{http.StatusUnauthorized, http.StatusForbidden}},
		{name: "dot segment rejected", method: http.MethodGet, path: "//bad", wantCode: []int{http.StatusNotFound}},
		{
			name:   "cors preflight",
			method: http.MethodOptions,
			path:   "/health",
			headers: map[string]string{
				"Origin":                        "https://panel.example.test",
				"Access-Control-Request-Method": "GET",
			},
			wantCode: []int{http.StatusForbidden},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			p.ServeHTTP(w, req)

			codeOK := false
			for _, code := range tc.wantCode {
				if w.Code == code {
					codeOK = true
					break
				}
			}
			if !codeOK {
				t.Fatalf("%s %s: got status %d, want one of %v (body=%q)", tc.method, tc.path, w.Code, tc.wantCode, w.Body.String())
			}
			for k, v := range want {
				if got := w.Header().Get(k); got != v {
					t.Errorf("%s %s: header %s = %q, want %q", tc.method, tc.path, k, got, v)
				}
			}
			for _, forbidden := range []string{
				"Strict-Transport-Security",
				"Content-Security-Policy",
				"Access-Control-Allow-Origin",
				"Access-Control-Allow-Methods",
				"Access-Control-Allow-Headers",
				"Access-Control-Allow-Credentials",
			} {
				if got := w.Header().Get(forbidden); got != "" {
					t.Errorf("%s %s: unexpected header %s = %q", tc.method, tc.path, forbidden, got)
				}
			}
		})
	}
}

func TestNoWildcardCORSAndNoTokenCrossOriginDefense(t *testing.T) {
	for _, adminToken := range []string{"", "unit-admin"} {
		t.Run("adminToken="+adminToken, func(t *testing.T) {
			st, err := store.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dist := t.TempDir()
			if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte("<!doctype html><title>test</title>"), 0644); err != nil {
				t.Fatal(err)
			}
			cfg := config.Settings{
				DataDir:         st.DataDir,
				SecretsDir:      st.SecretsDir,
				AdminToken:      adminToken,
				FrontendDistDir: dist,
				Runtime: config.Runtime{
					GatewayDriver:  "native_agent",
					DNSProvider:    "auto",
					DeploymentMode: "pbr_router",
				},
			}
			rt := config.NewRuntimeSettingsStore(cfg, st)
			p, err := Open(cfg, st, rt)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()

			assertNoCORS := func(t *testing.T, w *httptest.ResponseRecorder) {
				t.Helper()
				for _, h := range []string{
					"Access-Control-Allow-Origin",
					"Access-Control-Allow-Methods",
					"Access-Control-Allow-Headers",
					"Access-Control-Allow-Credentials",
				} {
					if got := w.Header().Get(h); got != "" {
						t.Errorf("unexpected CORS header %s = %q", h, got)
					}
				}
			}

			// Cross-origin preflight rejected without wildcard CORS headers.
			req := httptest.NewRequest(http.MethodOptions, "/api/status", nil)
			req.Host = "panel.example.test"
			req.Header.Set("Origin", "https://evil.example")
			req.Header.Set("Access-Control-Request-Method", "POST")
			req.Header.Set("Access-Control-Request-Headers", "X-Custom-Header")
			w := httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("preflight got %d, want 403", w.Code)
			}
			assertNoCORS(t, w)

			// Public /health still works without exposing Access-Control-Allow-Origin: *.
			req = httptest.NewRequest(http.MethodGet, "/health", nil)
			req.Host = "panel.example.test"
			req.Header.Set("Origin", "https://evil.example")
			w = httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("/health got %d, want 200", w.Code)
			}
			assertNoCORS(t, w)

			// Same-origin SPA serves normally.
			req = httptest.NewRequest(http.MethodGet, "/dashboard", nil)
			req.Host = "panel.example.test"
			w = httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("/dashboard got %d, want 200", w.Code)
			}

			// Cross-origin /api/status read & /api/settings write are blocked.
			wantRead := http.StatusForbidden
			wantWrite := http.StatusForbidden
			if adminToken != "" {
				wantRead = http.StatusUnauthorized
				wantWrite = http.StatusUnauthorized
			}
			req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
			req.Host = "panel.example.test"
			req.Header.Set("Origin", "https://evil.example")
			w = httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != wantRead {
				t.Fatalf("cross-origin GET /api/status got %d, want %d", w.Code, wantRead)
			}
			assertNoCORS(t, w)

			req = httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{}`))
			req.Host = "panel.example.test"
			req.Header.Set("Origin", "https://evil.example")
			w = httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != wantWrite {
				t.Fatalf("cross-origin PUT /api/settings got %d, want %d", w.Code, wantWrite)
			}
			assertNoCORS(t, w)

			// Encoded traversal on /api/clash/ is rejected at edge.
			req = httptest.NewRequest(http.MethodPut, "/api/clash/proxies/..%2fconfigs", strings.NewReader(`{}`))
			req.Host = "panel.example.test"
			if adminToken != "" {
				req.Header.Set("X-Admin-Token", adminToken)
			}
			w = httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound && w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
				t.Fatalf("encoded traversal got %d, want 404/400/403", w.Code)
			}

			if adminToken == "" {
				// Same-origin SPA API read and non-browser CLI (no Origin) succeed when no token configured.
				for _, origin := range []string{"http://panel.example.test", ""} {
					req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
					req.Host = "panel.example.test"
					if origin != "" {
						req.Header.Set("Origin", origin)
					}
					w = httptest.NewRecorder()
					p.ServeHTTP(w, req)
					if w.Code != http.StatusOK {
						t.Fatalf("origin=%q GET /api/status got %d, want 200", origin, w.Code)
					}
				}
			}
		})
	}
}
