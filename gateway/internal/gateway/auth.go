package gateway

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

type transportKind string

const (
	transportUDS  transportKind = "uds"
	transportHTTP transportKind = "http"
)

// AuthMiddleware enforces constant-time Bearer token authentication on control API endpoints.
// Only GET /v1/healthz (and /v1/health, /v1/readyz) over UDS or loopback TCP may bypass authentication.
type AuthMiddleware struct {
	tokens []string
}

func NewAuthMiddleware(tokens []string) *AuthMiddleware {
	clean := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok != "" {
			clean = append(clean, tok)
		}
	}
	return &AuthMiddleware{tokens: clean}
}

func (a *AuthMiddleware) Wrap(kind transportKind, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isPublicHealthRequest(kind, r) {
			next.ServeHTTP(w, r)
			return
		}
		if !a.authorize(r) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", `Bearer realm="policygate-gateway-ctl"`)
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":    false,
				"error": "unauthorized: valid Bearer token required",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *AuthMiddleware) authorize(r *http.Request) bool {
	if len(a.tokens) == 0 {
		return false
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) < 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return false
	}
	provided := strings.TrimSpace(authHeader[7:])
	if provided == "" {
		return false
	}
	providedBytes := []byte(provided)
	matched := false
	for _, expected := range a.tokens {
		expectedBytes := []byte(expected)
		if subtle.ConstantTimeCompare(providedBytes, expectedBytes) == 1 {
			matched = true
		}
	}
	return matched
}

func isPublicHealthRequest(kind transportKind, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if r.URL.Path != "/v1/healthz" && r.URL.Path != "/v1/health" && r.URL.Path != "/v1/readyz" {
		return false
	}
	if kind == transportUDS {
		return true
	}
	return isLoopbackRemoteAddr(r.RemoteAddr)
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	if remoteAddr == "" || remoteAddr == "@" {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}
