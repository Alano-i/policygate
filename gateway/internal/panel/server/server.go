package server

import (
	"fmt"
	"net/http"
	"path"
	"strings"

	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
)

func Handler(cfg config.Settings) http.Handler {
	m := http.NewServeMux()
	a := auth.Auth{Config: cfg}
	a.Register(m)
	m.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		auth.WriteJSON(w, 200, map[string]string{"status": "ok"})
	})
	// Keep the v1 discovery URLs live during the staged route migration.
	m.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, r *http.Request) {
		auth.WriteJSON(w, 200, map[string]any{"openapi": "3.1.0", "info": map[string]string{"title": "PolicyGate", "version": "2.0"}, "paths": map[string]any{}})
	})
	for _, p := range []string{"/docs", "/redoc"} {
		m.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><title>PolicyGate API</title><a href="/openapi.json">OpenAPI</a>`)
		})
	}
	// Subscription delivery belongs to Wave 2. Never fall through to HTML.
	m.HandleFunc("GET /sub", func(w http.ResponseWriter, r *http.Request) {
		auth.WriteJSON(w, 401, map[string]string{"detail": "Missing subscription token"})
	})
	m.Handle("GET /", spa(cfg.FrontendDistDir))
	handler := a.Middleware(cors(m))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject dot segments before ServeMux can redirect them onto another route.
		if strings.Contains(r.URL.Path, "//") || (r.URL.Path != "/" && path.Clean(r.URL.Path) != strings.TrimSuffix(r.URL.Path, "/")) {
			notFound(w)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func cors(next http.Handler) http.Handler {
	const methods = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", "*")
			if method := r.Header.Get("Access-Control-Request-Method"); r.Method == "OPTIONS" && method != "" {
				h.Set("Access-Control-Allow-Methods", methods)
				h.Set("Access-Control-Max-Age", "600")
				if headers := r.Header.Get("Access-Control-Request-Headers"); headers != "" {
					h.Set("Access-Control-Allow-Headers", headers)
				}
				h.Set("Content-Type", "text/plain; charset=utf-8")
				switch method {
				case "GET", "POST", "HEAD", "OPTIONS", "DELETE", "PATCH", "PUT":
					fmt.Fprint(w, "OK")
				default:
					w.WriteHeader(400)
					fmt.Fprint(w, "Disallowed CORS method")
				}
				return
			}
			if r.Header.Get("Cookie") != "" {
				h.Set("Access-Control-Allow-Origin", origin)
				h.Add("Vary", "Origin")
			}
		}
		next.ServeHTTP(w, r)
	})
}
