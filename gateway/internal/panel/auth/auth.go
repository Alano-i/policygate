// Package auth implements the stateless v1 panel session protocol.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/config"
)

const (
	cookieName = "pg_session"
	ttl        = 43200
	emergency  = "/api/remote-access/emergency-disable"
)

type Auth struct{ Config config.Settings }

func secure(r *http.Request) bool {
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	return r.TLS != nil || strings.EqualFold(strings.TrimSpace(proto), "https")
}

func SameOrigin(r *http.Request) bool { return sameOrigin(r) }
func sameOrigin(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	if raw == "" {
		raw = r.Referer()
	}
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	scheme := "http"
	if secure(r) {
		scheme = "https"
	}
	return err == nil && u.User == nil && u.Scheme == scheme && strings.EqualFold(u.Host, r.Host)
}

func signed(token, expiry string) string {
	mac := hmac.New(sha256.New, []byte(token))
	io.WriteString(mac, cookieName+":"+expiry)
	return expiry + "." + hex.EncodeToString(mac.Sum(nil))
}

func header(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Admin-Token")); v != "" {
		return v
	}
	kind, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(kind, "bearer") {
		return strings.TrimSpace(value)
	}
	return ""
}

func (a Auth) authenticated(r *http.Request) bool {
	token := a.Config.AdminToken
	if token == "" || hmac.Equal([]byte(header(r)), []byte(token)) {
		return true
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	expiry, _, _ := strings.Cut(c.Value, ".")
	if len(expiry) == 0 || len(expiry) > 12 {
		return false
	}
	seconds, err := strconv.ParseUint(expiry, 10, 64)
	return err == nil && int64(seconds) > time.Now().Unix() && sameOrigin(r) && hmac.Equal([]byte(c.Value), []byte(signed(token, expiry)))
}

func tracePath(path string) bool {
	return path == "/api/nodes/trace" || path == "/api/diagnostics/trace"
}

func allowWrite(r *http.Request) bool {
	switch r.Method {
	case "POST", "PUT", "PATCH", "DELETE":
	default:
		return true
	}
	if r.Header.Get("Origin") != "" || r.Referer() != "" {
		return sameOrigin(r)
	}
	return (!tracePath(r.URL.Path) && !strings.HasPrefix(r.URL.Path, "/api/remote-access") && !strings.HasPrefix(r.URL.Path, "/api/backup/")) || header(r) != "" ||
		strings.TrimSpace(r.Header.Get("X-PolicyGate-CSRF")) != "" || strings.TrimSpace(r.Header.Get("X-Requested-With")) != ""
}

func (a Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/") {
			if a.Config.AdminToken == "" && tracePath(path) {
				a.WriteAPIError(w, 401, "", "Admin authentication required")
				return
			}
			if a.Config.AdminToken == "" && Locked(a.Config.SecretsDir) {
				if path == emergency && r.Method == "POST" {
					next.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				const code = "RA_ADMIN_AUTH_MISSING"
				a.WriteAPIError(w, 403, code, map[string]any{"code": code, "detail": "管理员认证未配置，远程接入已 Fail-Closed 锁定", "emergency_disable_path": emergency})
				return
			}
			if !strings.HasPrefix(path, "/api/auth/") {
				adminOnly := strings.HasPrefix(path, "/api/devices/") || strings.HasPrefix(path, "/api/backup/") || path == "/api/remote-access/tailscale"
				if !a.authenticated(r) || adminOnly && a.Config.AdminToken == "" {
					a.WriteAPIError(w, 401, "", "Admin authentication required")
					return
				}
				if a.Config.AdminToken != "" && !allowWrite(r) {
					a.WriteAPIError(w, 403, "RA_CSRF_REJECTED", "跨源写操作被拒绝，请从同源面板或携带认证凭据发起请求")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

// WriteAPIError redacts values before encoding, so JSON escapes cannot hide
// a known secret and replacement cannot damage the response syntax.
func (a Auth) WriteAPIError(w http.ResponseWriter, status int, code string, detail any, extra ...any) {
	redact := a.Config.CollectSecrets(extra...)
	var clean func(any) any
	clean = func(v any) any {
		switch x := v.(type) {
		case string:
			return redact(x)
		case []any:
			for i, y := range x {
				x[i] = clean(y)
			}
		case map[string]any:
			for k, y := range x {
				if k != "code" && k != "type" && k != "loc" && k != "emergency_disable_path" {
					x[k] = clean(y)
				}
			}
		}
		return v
	}
	// Normalize typed maps and slices without mutating the caller's objects.
	raw, err := json.Marshal(detail)
	var value any
	if err != nil || json.Unmarshal(raw, &value) != nil {
		value = "Request failed"
	}
	body := map[string]any{"detail": clean(value)}
	if code != "" {
		body["code"] = code
	}
	WriteJSON(w, status, body)
}

func (a Auth) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/auth/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		WriteJSON(w, 200, map[string]bool{"auth_required": a.Config.AdminToken != "", "authenticated": a.authenticated(r)})
	})
	m.HandleFunc("POST /api/auth/login", a.login)
	m.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			a.WriteAPIError(w, 403, "", "请从面板同源退出")
			return
		}
		session(w, r, "", -1)
		WriteJSON(w, 200, map[string]bool{"ok": true})
	})
}

func session(w http.ResponseWriter, r *http.Request, value string, age int) {
	c := &http.Cookie{Name: cookieName, Value: value, Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteLaxMode, MaxAge: age}
	if age < 0 {
		c.Expires = time.Unix(1, 0)
	}
	http.SetCookie(w, c)
}

func (a Auth) login(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var body any
	validation := func(loc []string, kind, msg string) {
		w.Header().Set("Cache-Control", "no-store")
		a.WriteAPIError(w, 422, "REQUEST_VALIDATION_FAILED", []any{map[string]any{"loc": loc, "type": kind, "msg": msg}}, body)
	}
	if err != nil || len(raw) > 0 && json.Unmarshal(raw, &body) != nil {
		validation([]string{"body"}, "json_invalid", "JSON decode error")
		return
	}
	if body == nil {
		validation([]string{"body"}, "missing", "Field required")
		return
	}
	obj, ok := body.(map[string]any)
	if !ok {
		validation([]string{"body"}, "model_attributes_type", "Input should be a valid dictionary or object to extract fields from")
		return
	}
	val, present := obj["token"]
	if !present {
		validation([]string{"body", "token"}, "missing", "Field required")
		return
	}
	supplied, ok := val.(string)
	if !ok {
		validation([]string{"body", "token"}, "string_type", "Input should be a valid string")
		return
	}
	if !sameOrigin(r) {
		a.WriteAPIError(w, 403, "", "请从面板同源登录")
		return
	}
	if token := a.Config.AdminToken; token != "" {
		if !hmac.Equal([]byte(supplied), []byte(token)) {
			a.WriteAPIError(w, 401, "", "管理令牌不正确")
			return
		}
		session(w, r, signed(token, strconv.FormatInt(time.Now().Unix()+ttl, 10)), ttl)
	}
	WriteJSON(w, 200, map[string]bool{"ok": true})
}

// WebSocketDenial runs before dialing an upstream or reading a client frame.
func (a Auth) WebSocketDenial(r *http.Request) string {
	if a.Config.AdminToken == "" && Locked(a.Config.SecretsDir) {
		return "RA_ADMIN_AUTH_MISSING"
	}
	// authenticated checks the origin for cookies. With no configured
	// token, also restrict anonymous browsers to the panel origin.
	if !a.authenticated(r) || a.Config.AdminToken == "" && !sameOrigin(r) {
		return "Admin authentication required"
	}
	return ""
}
