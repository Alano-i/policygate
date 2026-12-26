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
			wantCode: []int{http.StatusOK},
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
			for _, forbidden := range []string{"Strict-Transport-Security", "Content-Security-Policy"} {
				if got := w.Header().Get(forbidden); got != "" {
					t.Errorf("%s %s: unexpected header %s = %q", tc.method, tc.path, forbidden, got)
				}
			}
		})
	}
}
