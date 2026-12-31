package auth

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func authHandler(cfg config.Settings) http.Handler {
	a := &Auth{Config: cfg}
	m := http.NewServeMux()
	a.Register(m)
	m.HandleFunc("GET /api/protected", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	return a.Middleware(m)
}

const (
	loginPath     = "/api/auth/login"
	logoutPath    = "/api/auth/logout"
	protectedPath = "/api/protected"
	loginBody     = `{"token":"unit-admin"}`
)

func request(t *testing.T, h http.Handler, method, path, body, cookie string, want int, headers ...string) *http.Response {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Errorf("%s %s: got %d, want %d", method, path, w.Code, want)
	}
	if want == 401 && w.Header().Get("X-PolicyGate-Auth") != "required" {
		t.Error("missing auth challenge")
	}
	return w.Result()
}

func expectCookie(t *testing.T, res *http.Response, age int) string {
	t.Helper()
	cookies := res.Cookies()
	if len(cookies) == 2 && cookies[1].Name == loggedOutName {
		cookies = cookies[:1]
	}
	if len(cookies) != 1 || cookies[0].Name != cookieName || cookies[0].MaxAge != age {
		t.Fatalf("expected one session cookie with age %d", age)
	}
	return cookies[0].Value
}

func legacyCookie(token string) string {
	expiry := strconv.FormatInt(time.Now().Unix()+3600, 10)
	return fmt.Sprintf("%s.%x", expiry, digest([]byte(token), "pg_session:"+expiry))
}

func TestSessionTTLAndRenewal(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		seconds int
	}{
		{"", 2592000}, {"720h", 2592000}, {"600", 600}, {"90m", 5400}, {"1s", 300},
		{"1", 300}, {"9000h", 365 * day}, {"999999999999", 365 * day},
		{"0", 2592000}, {"-20m", 2592000}, {"bad", 2592000},
	} {
		t.Run("ttl-"+tc.raw, func(t *testing.T) {
			t.Setenv("PANEL_SESSION_TTL", tc.raw)
			cfg := config.Settings{SecretsDir: t.TempDir(), AdminToken: "unit-admin"}
			h := authHandler(cfg)
			initial := expectCookie(t, request(t, h, "POST", loginPath, loginBody, "", 200), tc.seconds)
			state, ok := readSession(cfg.SecretsDir)
			if !ok || state.Epoch != 1 || !strings.HasPrefix(initial, "v2.1.") {
				t.Fatal("invalid initial session")
			}
			now := time.Now().Unix()
			threshold := int64(tc.seconds - min(day, tc.seconds/2))
			for _, fresh := range []string{initial, state.signed(cfg.AdminToken, now+threshold+30)} {
				if res := request(t, h, "GET", protectedPath, "", fresh, 204); res.Header.Get("Set-Cookie") != "" {
					t.Fatal("unexpected early renewal")
				}
			}
			due := state.signed(cfg.AdminToken, now+threshold)
			renewed := expectCookie(t, request(t, h, "GET", protectedPath, "", due, 204), tc.seconds)
			if renewed == due || !strings.HasPrefix(renewed, "v2.1.") {
				t.Fatal("missing renewed expiry")
			}
			request(t, h, "GET", protectedPath, "", renewed, 204)
			request(t, h, "GET", protectedPath, "", state.signed(cfg.AdminToken, now), 401)
			request(t, h, "GET", protectedPath, "", renewed+"0", 401)
		})
	}
}

func TestSessionPersistenceAndRevocation(t *testing.T) {
	t.Setenv("PANEL_SESSION_TTL", "")
	cfg := config.Settings{SecretsDir: t.TempDir(), AdminToken: "unit-admin"}
	path := filepath.Join(cfg.SecretsDir, sessionFile)
	h := authHandler(cfg)
	request(t, h, "GET", "/api/auth/status", "", "", 200)
	request(t, h, "POST", logoutPath+"?all=1", "", "", 401)
	request(t, h, "GET", protectedPath, "", "v2.1.9999999999.invalid", 401)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("anonymous request created state")
	}
	v1 := legacyCookie(cfg.AdminToken)
	v2 := expectCookie(t, request(t, h, "GET", protectedPath, "", v1, 204), 2592000)
	marked := cookieName + "=" + v1 + "; " + loggedOutName + "=1"
	if res := request(t, h, "GET", protectedPath, "", "", 401, "Cookie", marked); len(res.Cookies()) != 0 {
		t.Fatal("migrated a logged-out legacy session")
	}
	request(t, h, "GET", protectedPath, "", "", 204, "Cookie", marked, "Authorization", "Bearer "+cfg.AdminToken)
	request(t, h, "GET", protectedPath, "", "", 204, "Cookie", marked, "X-Admin-Token", cfg.AdminToken)
	before, ok := readSession(cfg.SecretsDir)
	if !ok || before.Epoch != 1 {
		t.Fatal("legacy upgrade did not initialize state")
	}
	for path, mode := range map[string]os.FileMode{cfg.SecretsDir: 0700, path: 0600} {
		if st, err := os.Lstat(path); err != nil || st.Mode().Perm() != mode {
			t.Error("unsafe session permissions")
		}
	}
	h = authHandler(cfg)
	for _, old := range []string{v1, v2} {
		request(t, h, "GET", protectedPath, "", old, 204)
		changed := cfg
		changed.AdminToken = "replacement"
		request(t, authHandler(changed), "GET", protectedPath, "", old, 401)
	}
	for _, body := range []string{"", `{"all":false}`} {
		expectCookie(t, request(t, h, "POST", logoutPath, body, v2, 200), -1)
		request(t, h, "GET", protectedPath, "", v2, 204)
	}
	request(t, h, "POST", logoutPath+"?all=1", "", "", 401)
	request(t, h, "POST", logoutPath+"?all=1", "", v2, 403, "Origin", "https://other.invalid")
	expectCookie(t, request(t, h, "POST", logoutPath, `{"all":true}`, v2, 200), -1)
	after, ok := readSession(cfg.SecretsDir)
	if !ok || after.Epoch != 2 || after.Secret == before.Secret {
		t.Fatal("global logout failed to rotate state")
	}
	for _, old := range []string{v1, v2} {
		request(t, h, "GET", protectedPath, "", old, 401)
		request(t, authHandler(cfg), "GET", protectedPath, "", old, 401)
	}
}

func TestSessionFailClosed(t *testing.T) {
	for _, bad := range []string{"link", "{", `{"epoch":1,"secret":"ab"}`} {
		cfg := config.Settings{SecretsDir: t.TempDir(), AdminToken: "unit-admin"}
		h := authHandler(cfg)
		path := filepath.Join(cfg.SecretsDir, sessionFile)
		v2 := request(t, h, "POST", loginPath, loginBody, "", 200).Cookies()[0].Value
		if bad == "link" {
			if err := os.Rename(path, path+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".old", path); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		request(t, h, "POST", logoutPath+"?all=1", "", v2, 500)
		request(t, h, "GET", protectedPath, "", v2, 401)
		restarted := authHandler(cfg)
		request(t, restarted, "GET", protectedPath, "", v2, 401)
		request(t, restarted, "GET", protectedPath, "", legacyCookie(cfg.AdminToken), 401)
		request(t, restarted, "POST", loginPath, loginBody, "", 500)
	}
}

func TestConcurrentGlobalLogout(t *testing.T) {
	cfg := config.Settings{SecretsDir: t.TempDir(), AdminToken: "unit-admin"}
	h := authHandler(cfg)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			request(t, h, "POST", logoutPath+"?all=1", "", "", 200, "X-Admin-Token", cfg.AdminToken)
		}()
	}
	wg.Wait()
	if state, ok := readSession(cfg.SecretsDir); !ok || state.Epoch != 9 {
		t.Fatal("concurrent revocation lost an epoch")
	}
	request(t, h, "GET", protectedPath, "", legacyCookie(cfg.AdminToken), 401)
	cfg.AdminToken = ""
	request(t, authHandler(cfg), "POST", logoutPath+"?all=1", "", "", 401)
}

func TestSameOriginPorts(t *testing.T) {
	for _, tc := range []struct {
		host, origin, proto string
		want                bool
	}{
		{"example.test:80", "http://example.test", "http", true},
		{"example.test:443", "https://example.test", "https", true},
		{"example.test", "https://EXAMPLE.test:443", "https", true},
		{"[::1]:80", "http://[::1]", "http", true},
		{"example.test:443", "http://example.test", "http", false},
		{"example.test:443", "https://example.test:8443", "https", false},
		{"example.test:8443", "https://example.test:8443:443", "https", false},
		{"example.test", "https://other.test", "https", false},
		{"example.test", "http://example.test", "https", false},
	} {
		for _, key := range []string{"Origin", "Referer"} {
			r := httptest.NewRequest("GET", "/", nil)
			r.Host = tc.host
			r.Header.Set(key, tc.origin)
			r.Header.Set("X-Forwarded-Proto", tc.proto)
			if sameOrigin(r) != tc.want {
				t.Errorf("%s %s vs %s", key, tc.origin, tc.host)
			}
		}
	}
}

func TestAPIErrorRedaction(t *testing.T) {
	a := Auth{Config: config.Settings{SecretsDir: t.TempDir(), AdminToken: "configured-value"}}
	r := httptest.NewRecorder()
	detail := map[string]string{"detail": "configured-value input-value ?token=query-value"}
	a.WriteAPIError(r, 422, "REQUEST_VALIDATION_FAILED", detail, map[string]any{"token": "input-value"})
	if strings.Contains(r.Body.String(), "-value") || !strings.Contains(r.Body.String(), "REQUEST_VALIDATION_FAILED") || !strings.Contains(detail["detail"], "configured-value") {
		t.Fatal("unsafe error serialization")
	}
}

func TestWebSocketCrossOriginRequiresExplicitAuth(t *testing.T) {
	a := Auth{Config: config.Settings{SecretsDir: t.TempDir()}}
	r := httptest.NewRequest("GET", "/ws/connections", nil)
	r.Header.Set("Origin", "https://other.invalid")
	r.Header.Set("Authorization", "Bearer incorrect")
	if denial, _ := a.WebSocketAccess(nil, r); denial == "" {
		t.Fatal("anonymous browser allowed cross-origin")
	}
	a.Config.AdminToken = "unit-admin"
	if denial, _ := a.WebSocketAccess(nil, r); denial == "" {
		t.Fatal("invalid explicit credentials accepted")
	}
	r.Header.Set("Authorization", "Bearer unit-admin")
	if denial, revoked := a.WebSocketAccess(nil, r); denial != "" || revoked != nil {
		t.Fatal("explicit credentials rejected")
	}
}

func TestSystemKernelAndUpdateAdminAuthAndCSRF(t *testing.T) {
	paths := []string{
		"/api/system/kernel/check",
		"/api/system/kernel/apply",
		"/api/system/kernel/rollback",
		"/api/system/update/check",
		"/api/system/update/apply",
		"/api/system/update/rollback",
	}

	buildMux := func(cfg config.Settings) http.Handler {
		a := &Auth{Config: cfg}
		m := http.NewServeMux()
		a.Register(m)
		for _, p := range paths {
			m.HandleFunc("POST "+p, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		}
		m.HandleFunc("GET /api/system/update", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		return a.Middleware(m)
	}

	// 1. 未配置管理员令牌：所有 /api/system/kernel/* 与 /api/system/update* 均返回 401
	noTokenHandler := buildMux(config.Settings{SecretsDir: t.TempDir()})
	request(t, noTokenHandler, "GET", "/api/system/update", "", "", 401)
	for _, p := range paths {
		request(t, noTokenHandler, "POST", p, "{}", "", 401)
	}

	// 2. 已配置管理员令牌：未认证 401；带会话 Cookie 缺 CSRF/Origin 403；跨源 401；合法同源/CSRF/令牌放行 204
	cfg := config.Settings{SecretsDir: t.TempDir(), AdminToken: "unit-admin"}
	h := buildMux(cfg)
	sessionCookie := expectCookie(t, request(t, h, "POST", loginPath, loginBody, "", 200), 2592000)

	for _, p := range paths {
		// 未携带任何凭据 -> 401
		request(t, h, "POST", p, "{}", "", 401)

		// 携带合法会话 Cookie 但无 Origin/Referer 且无 CSRF 头 -> 403 RA_CSRF_REJECTED
		rNoCSRF := httptest.NewRequest("POST", "http://example.test"+p, strings.NewReader("{}"))
		rNoCSRF.AddCookie(&http.Cookie{Name: cookieName, Value: sessionCookie})
		wNoCSRF := httptest.NewRecorder()
		h.ServeHTTP(wNoCSRF, rNoCSRF)
		if wNoCSRF.Code != 403 || !strings.Contains(wNoCSRF.Body.String(), "RA_CSRF_REJECTED") {
			t.Fatalf("POST %s without CSRF header: got %d %s, want 403 RA_CSRF_REJECTED", p, wNoCSRF.Code, wNoCSRF.Body.String())
		}

		// 跨源 Origin + 会话 Cookie -> 拒绝
		request(t, h, "POST", p, "{}", sessionCookie, 401, "Origin", "https://evil.invalid")

		// 合法同源 Origin + 会话 Cookie -> 放行 204
		rSameOrigin := httptest.NewRequest("POST", "http://example.test"+p, strings.NewReader("{}"))
		rSameOrigin.AddCookie(&http.Cookie{Name: cookieName, Value: sessionCookie})
		rSameOrigin.Header.Set("Origin", "http://example.test")
		wSameOrigin := httptest.NewRecorder()
		h.ServeHTTP(wSameOrigin, rSameOrigin)
		if wSameOrigin.Code != 204 {
			t.Fatalf("POST %s with same-origin cookie: got %d, want 204", p, wSameOrigin.Code)
		}

		// 会话 Cookie + X-PolicyGate-CSRF -> 放行 204
		request(t, h, "POST", p, "{}", sessionCookie, 204, "X-PolicyGate-CSRF", "1")

		// 显式管理员令牌头 -> 放行 204
		request(t, h, "POST", p, "{}", "", 204, "X-Admin-Token", cfg.AdminToken)
	}
}

func TestGateRejectsUnreadableState(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "remote-access")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(dir, "active.json"), []byte("{")); err != nil {
		t.Fatal(err)
	}
	a := Auth{Config: config.Settings{SecretsDir: root}}
	handler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/api/auth/status", 403}, {"GET", emergency, 403}, {"POST", emergency, 204}, {"POST", emergency + "/", 403}, {"GET", "/health", 204},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(test.method, test.path, nil))
		if w.Code != test.status {
			t.Errorf("%s %s: %d", test.method, test.path, w.Code)
		}
	}
}

func TestLockRejectsACMEDirectoryLink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "remote-access")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "acme")); err != nil {
		t.Fatal(err)
	}
	if !Locked(root) {
		t.Fatal("linked ACME directory must lock the panel")
	}
}

func TestLogoutSurvivesLateSessionResponse(t *testing.T) {
	t.Setenv("PANEL_SESSION_TTL", "600")
	for _, kind := range []string{"renewal", "migration"} {
		t.Run(kind, func(t *testing.T) {
			a := &Auth{Config: config.Settings{SecretsDir: t.TempDir(), AdminToken: "unit-admin"}}
			mux := http.NewServeMux()
			a.Register(mux)
			entered, release := make(chan struct{}), make(chan struct{})
			mux.HandleFunc("GET /api/slow", func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				<-release
				w.WriteHeader(200)
			})
			mux.HandleFunc("GET "+protectedPath, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
			srv := httptest.NewServer(a.Middleware(mux))
			defer srv.Close()
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			origin, _ := url.Parse(srv.URL)
			jar, _ := cookiejar.New(nil)
			otherJar, _ := cookiejar.New(nil)
			client, other := &http.Client{Jar: jar}, &http.Client{Jar: otherJar}
			check := func(c *http.Client, path, body string, want int) {
				t.Helper()
				method := "GET"
				if body != "" {
					method = "POST"
				}
				req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				res, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != want {
					t.Fatalf("%s: got %d, want %d", path, res.StatusCode, want)
				}
			}
			check(other, loginPath, loginBody, 200)
			value := legacyCookie(a.Config.AdminToken)
			if kind == "renewal" {
				state, _ := a.currentSession(false)
				value = state.signed(a.Config.AdminToken, time.Now().Unix()+120)
			}
			jar.SetCookies(origin, []*http.Cookie{{Name: cookieName, Value: value, Path: "/"}})
			done := make(chan error, 1)
			go func() {
				res, err := client.Get(srv.URL + "/api/slow")
				if err == nil {
					res.Body.Close()
					if res.StatusCode != 200 || len(res.Cookies()) != 1 || !strings.HasPrefix(res.Cookies()[0].Value, "v2.") {
						err = fmt.Errorf("expected a late v2 session cookie, status %d", res.StatusCode)
					}
				}
				done <- err
			}()
			select {
			case <-entered:
			case err := <-done:
				t.Fatalf("slow request finished early: %v", err)
			}
			check(client, logoutPath, "{}", 200)
			if cookies := jar.Cookies(origin); len(cookies) != 1 || cookies[0].Name != loggedOutName || cookies[0].Value != "1" {
				t.Fatal("logout did not replace session with marker")
			}
			unblock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if len(jar.Cookies(origin)) != 2 {
				t.Fatal("late session not stored")
			}
			check(client, protectedPath, "", 401)
			check(other, protectedPath, "", 200)
			check(client, loginPath, loginBody, 200)
			if cookies := jar.Cookies(origin); len(cookies) != 1 || cookies[0].Name != cookieName {
				t.Fatal("login did not clear marker")
			}
			check(client, protectedPath, "", 200)
		})
	}
}
