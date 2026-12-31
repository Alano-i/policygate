// Package auth implements signed panel sessions and administrator access checks.
package auth

import (
	"crypto/hmac"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/config"
)

const (
	cookieName    = "pg_session"
	loggedOutName = "pg_logged_out"
	emergency     = "/api/remote-access/emergency-disable"
)

type Auth struct {
	Config config.Settings

	once    sync.Once
	ttl     int64
	mu      sync.RWMutex
	state   sessionState
	invalid bool
}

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
	port := ":80"
	if secure(r) {
		scheme = "https"
		port = ":443"
	}
	normalize := func(host string) string {
		if strings.HasSuffix(host, port) {
			if _, _, err := net.SplitHostPort(host); err == nil {
				return strings.TrimSuffix(host, port)
			}
		}
		return host
	}
	return err == nil && u.User == nil && u.Scheme == scheme && u.Hostname() != "" &&
		strings.EqualFold(normalize(u.Host), normalize(r.Host))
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

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("X-PolicyGate-Auth", "required")
	WriteJSON(w, http.StatusUnauthorized, map[string]string{"detail": "Admin authentication required"})
}

func tracePath(path string) bool {
	return path == "/api/nodes/trace" || path == "/api/diagnostics/trace"
}

func systemAdminPath(path string) bool {
	return path == "/api/system/update" || strings.HasPrefix(path, "/api/system/update/") ||
		path == "/api/system/kernel" || strings.HasPrefix(path, "/api/system/kernel/")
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
	return (!tracePath(r.URL.Path) && !strings.HasPrefix(r.URL.Path, "/api/remote-access") && !strings.HasPrefix(r.URL.Path, "/api/backup/") && !systemAdminPath(r.URL.Path)) || header(r) != "" ||
		strings.TrimSpace(r.Header.Get("X-PolicyGate-CSRF")) != "" || strings.TrimSpace(r.Header.Get("X-Requested-With")) != ""
}

func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/") {
			if a.Config.AdminToken == "" && tracePath(path) {
				unauthorized(w)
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
				adminOnly := strings.HasPrefix(path, "/api/devices/") || strings.HasPrefix(path, "/api/backup/") || systemAdminPath(path) || path == "/api/remote-access/tailscale"
				if !a.authenticated(w, r) || adminOnly && a.Config.AdminToken == "" {
					unauthorized(w)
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
func (a *Auth) WriteAPIError(w http.ResponseWriter, status int, code string, detail any, extra ...any) {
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

func (a *Auth) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/auth/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		WriteJSON(w, 200, map[string]bool{"auth_required": a.Config.AdminToken != "", "authenticated": a.authenticated(w, r)})
	})
	m.HandleFunc("POST /api/auth/login", a.login)
	m.HandleFunc("POST /api/auth/logout", a.logout)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		a.WriteAPIError(w, 403, "", "请从面板同源退出")
		return
	}
	var body struct {
		All bool `json:"all"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || len(raw) > 0 && json.Unmarshal(raw, &body) != nil {
		a.WriteAPIError(w, 422, "REQUEST_VALIDATION_FAILED", "退出请求格式有误")
		return
	}
	result := map[string]bool{"ok": true}
	if body.All || r.URL.Query().Get("all") == "1" {
		if a.Config.AdminToken == "" || !a.authenticated(nil, r) {
			unauthorized(w)
			return
		}
		if _, ok := a.changeSession(true); !ok {
			a.WriteAPIError(w, 500, "", "无法撤销管理员会话，请检查会话状态文件")
			return
		}
		result["revoked_all"] = true
	}
	a.loadSession()
	setCookie(w, r, cookieName, "", -1)
	setCookie(w, r, loggedOutName, "1", int(a.ttl))
	WriteJSON(w, 200, result)
}

func setCookie(w http.ResponseWriter, r *http.Request, name, value string, age int) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteLaxMode, MaxAge: age}
	if age < 0 {
		c.Expires = time.Unix(1, 0)
	}
	http.SetCookie(w, c)
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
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
		a.WriteAPIError(w, 403, "", "请从面板同源登录，并检查反向代理的 Host 和 X-Forwarded-Proto")
		return
	}
	if token := a.Config.AdminToken; token != "" {
		if !hmac.Equal([]byte(supplied), []byte(token)) {
			a.WriteAPIError(w, 401, "", "管理令牌不正确")
			return
		}
		state, ok := a.currentSession(true)
		if !ok {
			a.WriteAPIError(w, 500, "", "无法创建管理员会话，请检查会话状态文件")
			return
		}
		a.issue(w, r, state, time.Now().Unix())
	}
	setCookie(w, r, loggedOutName, "", -1)
	WriteJSON(w, 200, map[string]bool{"ok": true})
}

// WebSocketAccess also watches the verified cookie's epoch for global logout.
func (a *Auth) WebSocketAccess(w http.ResponseWriter, r *http.Request) (string, <-chan struct{}) {
	if a.Config.AdminToken == "" && Locked(a.Config.SecretsDir) {
		return "RA_ADMIN_AUTH_MISSING", nil
	}
	// authenticate checks the origin for cookies. With no configured
	// token, also restrict anonymous browsers to the panel origin.
	revoked, ok := a.authenticate(w, r)
	if !ok || a.Config.AdminToken == "" && !sameOrigin(r) {
		return "Admin authentication required", nil
	}
	return "", revoked
}
