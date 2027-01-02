package contract

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const testAdmin = "admin-fixture-123"
const clashSecret = "clash-fixture-123"
const encodedGroup = "%F0%9F%9A%80%20%E6%B5%8B%E8%AF%95%2Fteam"

var streams = []string{"/api/clash/traffic", "/api/clash/memory", "/api/clash/connections", "/ws/connections", "/api/runtime/logs/ws", "/api/clash/logs"}

func wsCheck(t *testing.T, s *instance, path string, h http.Header, code websocket.StatusCode, reason string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.url, "http")+path, &websocket.DialOptions{HTTPHeader: h})
	must(t, e)
	defer c.CloseNow()
	_, msg, e := c.Read(ctx)
	if code == 0 {
		must(t, e)
		if !strings.Contains(string(msg), "stream") {
			t.Fatal("missing upstream event")
		}
		return
	}
	var closeErr websocket.CloseError
	if !errors.As(e, &closeErr) || closeErr.Code != code || closeErr.Reason != reason {
		t.Fatalf("%s unexpected close %v", path, e)
	}
}
func TestCT05Runtime(t *testing.T) {
	var count, peak atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+clashSecret || r.URL.Query().Has("token") || r.Header.Get("Cookie") != "" || r.Header.Get("X-Admin-Token") != "" {
			t.Error("wrong forwarded credentials")
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Upgrade") != "" {
			if r.URL.Query().Has("fail") {
				http.Error(w, clashSecret, 502)
				return
			}
			if r.URL.Path == "/logs" && r.URL.Query().Get("level") != "info" {
				t.Error("level")
			}
			c, e := websocket.Accept(w, r, nil)
			if e != nil {
				return
			}
			defer c.CloseNow()
			c.Write(r.Context(), websocket.MessageText, []byte(`{"stream":true}`))
			c.Read(r.Context())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/configs":
			fmt.Fprint(w, `{"mode":"Rule"}`)
		case "/version":
			fmt.Fprint(w, `{"version":"sing-box 1.13.6"}`)
		case "/connections":
			fmt.Fprint(w, `{"connections":[{}],"uploadTotal":123,"downloadTotal":321,"memory":99}`)
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{"group":{"type":"Selector","all":["unit"],"now":"unit"},"unit":{"type":"Test","history":[{"delay":13}]}}}`)
		default:
			if strings.HasSuffix(r.URL.Path, "/delay") {
				if r.URL.Query().Get("url") != "https://probe.example/test" {
					t.Error("delay URL")
				}
				n := count.Add(1)
				defer count.Add(-1)
				for old := peak.Load(); old < n; old = peak.Load() {
					if peak.CompareAndSwap(old, n) {
						break
					}
				}
				time.Sleep(60 * time.Millisecond)
				fmt.Fprint(w, `{"delay":25}`)
				return
			}
			if r.RequestURI != "/proxies/"+encodedGroup+"?x=1" {
				t.Errorf("raw path changed %s", r.RequestURI)
			}
			w.WriteHeader(204)
		}
	}))
	defer mock.Close()
	v := seed(t)
	write(t, filepath.Join(v.secrets, "runtime_settings.json"), body(object{"gateway_api_url": mock.URL, "gateway_api_secret": clashSecret, "gateway_driver": "legacy_ssh", "delay_test_url": "https://probe.example/test"}))
	s := start(t, v, "ADMIN_TOKEN="+testAdmin, "DELAY_TEST_URL=https://probe.example/test")
	request := func(code int, method, path, b string) result {
		t.Helper()
		res := s.expect(t, code, method, "/api/"+path, b, "Authorization", "Bearer "+testAdmin)
		if strings.Contains(res.body, clashSecret) {
			t.Fatal("secret disclosed")
		}
		return res
	}
	overview := request(200, "GET", "runtime/overview", "").json(t)
	check(t, overview, "online", true)
	check(t, overview, "clash_mode", "rule")
	check(t, overview, "clash_mode_supported", true)
	check(t, overview, "connections_count", 1)
	check(t, overview, "upload_total", 123)
	check(t, overview["groups"].([]any)[0].(object), "resolved_node", "unit")
	for _, method := range []string{"GET", "PUT"} {
		request(204, method, "clash/proxies/"+encodedGroup+"?x=1", "{}")
	}
	for _, method := range []string{"DELETE", "POST", "PATCH"} {
		request(405, method, "clash/proxies/"+encodedGroup+"?x=1", "{}")
	}
	request(403, "PUT", "clash/configs", "{}")
	request(403, "POST", "clash/restart", "{}")
	request(404, "PUT", "clash/proxies/..%2fconfigs", "{}")
	request(422, "POST", "runtime/delay-test", `{"names":["x"],"url":"file:///invalid"}`)
	tests := request(200, "POST", "runtime/delay-test", `{"names":["a","b","c","d","e","f","g","h"]}`).json(t)
	check(t, tests["results"].(object)["a"].(object), "delay_ms", 25)
	if peak.Load() > 6 || peak.Load() < 2 {
		t.Fatal("delay concurrency", peak.Load())
	}
	cookie := s.expect(t, 200, "POST", "/api/auth/login", body(object{"token": testAdmin})).cookies[0]
	bearer := http.Header{"Authorization": {"Bearer " + testAdmin}}
	session := http.Header{"Cookie": {cookie.Name + "=" + cookie.Value}, "Origin": {s.url}}
	for _, h := range []http.Header{bearer.Clone(), {"X-Admin-Token": {testAdmin}}} {
		h.Set("Origin", "https://other.invalid")
		wsCheck(t, s, streams[0], h, 0, "")
	}
	for i, p := range streams {
		wsCheck(t, s, p+"?token="+testAdmin, nil, 1008, "Admin authentication required")
		wsCheck(t, s, p, http.Header{"Cookie": session["Cookie"], "Origin": {"https://other.invalid"}}, 1008, "Admin authentication required")
		h := []http.Header{session, bearer, {"X-Admin-Token": {testAdmin}}}[i%3]
		wsCheck(t, s, p+"?token=remove", h, 0, "")
		if strings.Contains(p, "logs") {
			wsCheck(t, s, p+"?level=trace", bearer, 1008, "Invalid log level")
		}
	}
	wsCheck(t, s, streams[0]+"?fail=1", bearer, 1011, "Upstream gateway Clash WS unavailable")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.url, "http")+streams[0], &websocket.DialOptions{HTTPHeader: session})
	must(t, err)
	defer c.CloseNow()
	_, _, err = c.Read(ctx)
	must(t, err)
	request(200, "POST", "auth/logout", `{"all":true}`)
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatal("revoked WebSocket remained connected")
	}
	wsCheck(t, s, streams[0], session, 1008, "Admin authentication required")
	mock.Close()
	request(502, "GET", "clash/version", "")
	request(200, "PUT", "settings", `{"gateway_api_url":""}`)
	request(503, "GET", "clash/version", "")
	locked := seed(t)
	write(t, filepath.Join(locked.secrets, "remote-access/active.json"), `{"ever_enabled":true}`)
	l := start(t, locked)
	for _, p := range streams {
		wsCheck(t, l, p, nil, 1008, "RA_ADMIN_AUTH_MISSING")
	}
}
