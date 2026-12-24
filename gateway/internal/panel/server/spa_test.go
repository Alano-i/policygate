package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPWAAssets(t *testing.T) {
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "icons"), 0755); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"index.html", "manifest.webmanifest", "sw.js", "icons/icon-192.png"} {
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
	for name, mime := range map[string]string{"manifest.webmanifest": "application/manifest+json", "sw.js": "text/javascript", "icons/icon-192.png": "image/png", "icons/absent": ""} {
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
	}
}
