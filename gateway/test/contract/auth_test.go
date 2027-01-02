package contract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const admin = "contract-only-value"

func TestCT01Sessions(t *testing.T) {
	s := start(t, seed(t), "ADMIN_AUTH_TOKEN="+admin)
	const login = "/api/auth/login"
	const status = "/api/auth/status"
	const logout = "/api/auth/logout"
	body := `{"token":"` + admin + `"}`
	s.expect(t, 200, "GET", "/health", "").check(t, "status", "ok")
	r := s.expect(t, 200, "GET", status, "")
	r.check(t, "auth_required", true)
	r.check(t, "authenticated", false)
	if r.header.Get("Cache-Control") != "no-store" {
		t.Fatal("status cached")
	}
	s.expect(t, 401, "POST", login, `{"token":"wrong"}`).check(t, "detail", "管理令牌不正确")
	s.expect(t, 403, "POST", login, body, "Origin", "https://foreign.invalid")
	s.expect(t, 403, "POST", logout, "", "Referer", "https://foreign.invalid/")
	missing := s.expect(t, 422, "POST", login, `{"secret":"e"}`)
	missing.check(t, "code", "REQUEST_VALIDATION_FAILED")
	missing.check(t, "detail", []any{map[string]any{"loc": []any{"body", "token"}, "type": "missing", "msg": "Field required"}})
	bad := s.expect(t, 422, "POST", login, `{"password":"must-not-echo","token":{"key":"test-private"}}`)
	bad.check(t, "code", "REQUEST_VALIDATION_FAILED")
	bad.check(t, "detail", []any{map[string]any{"loc": []any{"body", "token"}, "type": "string_type", "msg": "Input should be a valid string"}})
	if bad.header.Get("Cache-Control") != "no-store" || strings.Contains(bad.body, "must-not-echo") || strings.Contains(bad.body, "test-private") {
		t.Fatal("validation redaction")
	}
	s.expect(t, 401, "GET", "/api/not-registered", "", "Authorization", "Bearer invalid")
	for _, h := range [][]string{{"Authorization", "bEaReR " + admin}, {"X-Admin-Token", admin}} {
		s.expect(t, 200, "GET", status, "", h...).check(t, "authenticated", true)
		s.expect(t, 404, "GET", "/api/not-registered", "", h...)
		s.expect(t, 403, "PUT", "/api/not-registered", "{}", append(h, "Origin", "https://foreign.invalid")...).check(t, "code", "RA_CSRF_REJECTED")
		s.expect(t, 405, "POST", "/api/remote-access/unknown", "{}", h...)
	}
	secure := s.expect(t, 200, "POST", login, body, "Origin", strings.Replace(s.url, "http:", "https:", 1), "X-Forwarded-Proto", "https, http")
	if len(secure.cookies) != 2 || secure.cookies[1].Name != "pg_logged_out" || secure.cookies[1].MaxAge != -1 || !secure.cookies[0].Secure {
		t.Fatal("missing secure cookie")
	}
	logged := s.expect(t, 200, "POST", login, body, "Origin", s.url)
	logged.check(t, "ok", true)
	if len(logged.cookies) != 2 || logged.cookies[1].Name != "pg_logged_out" || logged.cookies[1].MaxAge != -1 {
		t.Fatal("cookie missing")
	}
	c := logged.cookies[0]
	if c.Name != "pg_session" || !c.HttpOnly || c.Secure || c.MaxAge != 2592000 || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatal("cookie attributes")
	}
	cookie := c.Name + "=" + c.Value
	s.expect(t, 200, "GET", status, "", "Cookie", cookie, "Origin", s.url).check(t, "authenticated", true)
	s.expect(t, 200, "GET", status, "", "Cookie", cookie, "Origin", "https://foreign.invalid").check(t, "authenticated", false)
	s.expect(t, 200, "GET", status, "", "Cookie", cookie+"0").check(t, "authenticated", false)
	for _, expiry := range []string{"1", "1234567890123", "+99999999999"} {
		hash := hmac.New(sha256.New, []byte(admin))
		fmt.Fprint(hash, "pg_session:"+expiry)
		s.expect(t, 200, "GET", status, "", "Cookie", fmt.Sprintf("pg_session=%s.%x", expiry, hash.Sum(nil))).check(t, "authenticated", false)
	}
	const strict = "/api/remote-access/unknown"
	s.expect(t, 403, "POST", strict, "{}", "Cookie", cookie).check(t, "code", "RA_CSRF_REJECTED")
	for _, h := range []string{"X-PolicyGate-CSRF", "X-Requested-With", "Origin", "Referer"} {
		s.expect(t, 405, "POST", strict, "{}", "Cookie", cookie, h, s.url)
	}
	del := s.expect(t, 200, "POST", logout, "", "Cookie", cookie)
	if len(del.cookies) != 2 || del.cookies[1].Name != "pg_logged_out" || del.cookies[1].MaxAge != 2592000 || del.cookies[0].MaxAge >= 0 || del.cookies[0].Name != "pg_session" {
		t.Fatal("logout did not clear cookie")
	}
	cors := s.expect(t, 403, "OPTIONS", login, "", "Origin", "https://example.org", "Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "X-Requested-With")
	if cors.header.Get("Access-Control-Allow-Origin") != "" || cors.header.Get("Access-Control-Allow-Methods") != "" || cors.header.Get("Access-Control-Allow-Headers") != "" || cors.header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("preflight leaked CORS headers")
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 4 || parts[0] != "v2" || parts[1] != "1" {
		t.Fatal("invalid v2 cookie format")
	}
	if expiry, err := strconv.ParseInt(parts[2], 10, 64); err != nil || expiry < time.Now().Unix()+2591900 {
		t.Fatal("session too short")
	}
	var state struct {
		Epoch  uint64
		Secret string
	}
	raw, err := os.ReadFile(filepath.Join(s.secrets, "session_state.json"))
	must(t, err)
	if json.Unmarshal(raw, &state) != nil || state.Epoch != 1 || len(state.Secret) != 64 {
		t.Fatal("invalid session state")
	}
	key := hmac.New(sha256.New, []byte(admin))
	fmt.Fprint(key, "pg_session_v2:1:"+state.Secret)
	mac := hmac.New(sha256.New, key.Sum(nil))
	fmt.Fprint(mac, "pg_session:v2:1:"+parts[2])
	if parts[3] != fmt.Sprintf("%x", mac.Sum(nil)) {
		t.Fatal("unexpected v2 signature")
	}
	s.expect(t, 401, "POST", logout+"?all=1", "")
	legacy := v1Session(time.Now())
	upgrade := s.expect(t, 200, "GET", status, "", "Cookie", legacy)
	upgrade.check(t, "authenticated", true)
	if len(upgrade.cookies) != 1 || !strings.HasPrefix(upgrade.cookies[0].Value, "v2.1.") {
		t.Fatal("missing v1 upgrade")
	}
	all := s.expect(t, 200, "POST", logout, `{"all":true}`, "Cookie", cookie)
	all.check(t, "ok", true)
	all.check(t, "revoked_all", true)
	if len(all.cookies) != 2 || all.cookies[1].Name != "pg_logged_out" || all.cookies[1].MaxAge != 2592000 || all.cookies[0].MaxAge >= 0 {
		t.Fatal("global logout did not clear cookie")
	}
	for _, old := range []string{legacy, cookie} {
		denied := s.expect(t, 401, "GET", "/api/status", "", "Cookie", old)
		denied.check(t, "detail", "Admin authentication required")
		if denied.header.Get("X-PolicyGate-Auth") != "required" || len(denied.cookies) != 0 {
			t.Fatal("missing authentication challenge or renewed revoked cookie")
		}
	}
	again := s.expect(t, 200, "POST", login, body)
	if len(again.cookies) != 2 || again.cookies[1].Name != "pg_logged_out" || again.cookies[1].MaxAge != -1 || !strings.HasPrefix(again.cookies[0].Value, "v2.2.") {
		t.Fatal("session epoch did not advance")
	}
}

func TestCT01Lock(t *testing.T) {
	s := start(t, seed(t))
	s.expect(t, 200, "GET", "/api/auth/status", "").check(t, "authenticated", true)
	for _, item := range []struct{ name, data string }{
		{"active.json", `{"ever_enabled":true}`}, {"active.json", `{"migrated":true}`}, {"active.json", `{"emergency_disabled":true}`},
		{"draft.json", `{"enabled":true,"fqdn":"home.example.org","endpoints":[{"id":"main","bind_address":"192.0.2.1","listen_port":443,"lan_cidrs":["192.0.2.0/24"]}]}`}, {"active.json", `{"config":{"enabled":true,"fqdn":"home.example.org","endpoints":[{"id":"main","bind_address":"192.0.2.1","listen_port":443,"lan_cidrs":["192.0.2.0/24"]}]}}`},
		{"intent.json", `{"status":"uncertain"}`}, {"intent.json", `{"status":"gateway_applied"}`}, {"intent.json", `{"status":"pending"}`},
		{"dns_credentials.json", `{"provider":"cloudflare","credentials":{"api_token":"fixture"}}`}, {"acme/staging/account_key.pem", "fixture"},
	} {

		file := filepath.Join(s.secrets, "remote-access", item.name)
		write(t, file, item.data)
		for _, p := range []string{"/api/auth/status", "/api/unknown", "/api/remote-access/emergency-disable"} {
			r := s.expect(t, 403, "GET", p, "")
			r.check(t, "code", "RA_ADMIN_AUTH_MISSING")
			if r.header.Get("Cache-Control") != "no-store" || !strings.Contains(r.body, "emergency_disable_path") {
				t.Fatal("missing lock details")
			}
		}
		s.expect(t, 403, "POST", "/api/auth/login", "{}")
		escape := s.request(t, "POST", "/api/remote-access/emergency-disable", "{}")
		if strings.Contains(escape.body, "RA_ADMIN_AUTH_MISSING") || escape.status < 400 {
			t.Fatal("emergency gate")
		}
		must(t, os.Remove(file))
	}
	s.expect(t, 200, "GET", "/api/auth/status", "")
}

func TestCT01SPA(t *testing.T) {
	t.Run("paths", func(t *testing.T) {
		v := seed(t)
		outside := filepath.Join(v.data, "outside.js")
		write(t, outside, "outside-marker")
		for _, p := range []string{"assets/secret.js", "external"} {
			must(t, os.Symlink(outside, filepath.Join(v.dist, p)))
		}
		s := start(t, v)
		for _, p := range []string{"/", "/traffic", "/connections", "/dns", "/dns?tab=rewrites", "/rules", "/rules?domain=example.com", "/rules?view=yaml", "/scenes", "/nodes", "/nodes?tab=manual", "/publish", "/settings", "/unknown-frontend-route", "/apiary"} {
			r := s.expect(t, 200, "GET", p, "")
			if !strings.Contains(r.header.Get("Content-Type"), "text/html") || !strings.Contains(r.body, "contract-index") {
				t.Fatal(p)
			}
		}
		for p, want := range map[string]string{"/manifest.json": "PolicyGate", "/icon.svg": "<svg>", "/assets/app-test123.js": "console.log", "/openapi.json": "paths", "/docs": "html", "/redoc": "html"} {
			r := s.expect(t, 200, "GET", p, "")
			if !strings.Contains(strings.ToLower(r.body), strings.ToLower(want)) || strings.Contains(r.body, "contract-index") {
				t.Fatal(p)
			}
		}
		for _, p := range []string{"/api", "/api/", "/api/nonexistent", "/api/policy/nonexistent", "/sub/nonexistent", "/sub/nested/path", "/iptv", "/iptv/nested/missing", "/assets/nonexistent.js", "/assets/missing.css", "/nonexistent.js", "/dns/missing.png", "/favicon.ico", "/.env", "/health/nonexistent", "/healthz", "/docs/nonexistent", "/docs-alt", "/redoc/nonexistent", "/redoc-v2", "/ws/nonexistent", "/ws2", "/openapi.json/other", "/assets/secret.js", "/external", "/%2e%2e/outside.js", "/WS-test"} {
			r := s.expect(t, 404, "GET", p, "")
			if strings.Contains(r.body, "contract-index") || strings.Contains(r.body, "outside-marker") {
				t.Fatal(p)
			}
		}
		switch s.request(t, "GET", "/sub", "").status {
		case 400, 401, 403, 422:
		default:
			t.Fatal("subscription shadowed")
		}
		s.expect(t, 404, "GET", "//", "")
	})
	t.Run("asset-directory", func(t *testing.T) {
		v := seed(t)
		write(t, filepath.Join(v.data, "secret.js"), "outside-marker")
		must(t, os.RemoveAll(filepath.Join(v.dist, "assets")))
		must(t, os.Symlink(v.data, filepath.Join(v.dist, "assets")))
		s := start(t, v)
		s.expect(t, 200, "GET", "/", "")
		s.expect(t, 404, "GET", "/assets/secret.js", "")
	})
	t.Run("entrypoint", func(t *testing.T) {
		v := seed(t)
		write(t, filepath.Join(v.data, "secret.js"), "outside-marker")
		must(t, os.Remove(filepath.Join(v.dist, "index.html")))
		must(t, os.Symlink(filepath.Join(v.data, "secret.js"), filepath.Join(v.dist, "index.html")))
		s := start(t, v)
		for _, p := range []string{"/", "/dns", "/index.html"} {
			s.expect(t, 404, "GET", p, "")
		}
	})
}
