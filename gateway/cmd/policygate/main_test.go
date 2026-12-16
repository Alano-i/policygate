package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeURL(t *testing.T) {
	for _, tc := range []struct{ addr, want string }{
		{":8080", "127.0.0.1:8080"},
		{"0.0.0.0:8080", "127.0.0.1:8080"},
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"[::]:8080", "[::1]:8080"},
		{"[::0]:8080", "[::1]:8080"},
		{"[::1]:8080", "[::1]:8080"},
		{"[2001:db8::1]:8080", "[2001:db8::1]:8080"},
		{"localhost:8080", "localhost:8080"},
		{"invalid", ""},
		{"localhost:", ""},
	} {
		got, ok := probeURL(tc.addr)
		if ok != (tc.want != "") || ok && got != "http://"+tc.want+"/health?ready=1" {
			t.Errorf("probeURL(%q) = %q, %t", tc.addr, got, ok)
		}
	}
}

func TestPanelHealthy(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
		want bool
	}{
		{200, `{"status":"ok"}`, true},
		{503, `{"status":"ok"}`, false},
		{200, `{"status":"degraded"}`, false},
		{200, "<html>fallback</html>", false},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RequestURI() != "/health?ready=1" {
				t.Errorf("unexpected probe path %q", r.URL.RequestURI())
			}
			w.WriteHeader(tc.code)
			io.WriteString(w, tc.body)
		}))
		got := panelHealthy(strings.TrimPrefix(s.URL, "http://"))
		s.Close()
		if got != tc.want {
			t.Errorf("probe %d %q = %t", tc.code, tc.body, got)
		}
	}
}
