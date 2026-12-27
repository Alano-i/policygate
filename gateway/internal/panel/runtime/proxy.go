// Package runtime serves the same-origin Clash API and live overview.
package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/kernelcaps"
)

type Service struct {
	*gwdriver.Manager
	Kernel            *kernelcaps.Resolver
	ConnectionsClosed func(string)
	OnDelaySample     func(map[string]*int)
}

func (s *Service) Register(m *http.ServeMux) {
	for _, method := range []string{"GET", "PUT", "POST", "DELETE", "PATCH"} {
		m.HandleFunc(method+" /api/clash/{path...}", s.proxy)
	}
	api.Bind(m, "GET /api/runtime/overview", s.overview)
	api.Bind(m, "GET /api/runtime/mode", s.mode)
	api.Bind(m, "PATCH /api/runtime/mode", s.mode)
	api.Bind(m, "POST /api/runtime/delay-test", s.delay)
	api.Bind(m, "POST /api/runtime/fallback/resume", s.resumeFallback)
}

func sanitize(data []byte, secrets ...string) []byte {
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&v) == nil && dec.Decode(new(any)) == io.EOF {
		v, changed := api.RedactChanged(v, secrets...)
		if !changed {
			return data
		}
		out, e := json.Marshal(v)
		if e == nil {
			return out
		}
	}
	return []byte(api.Redact(string(data), secrets...).(string))
}

func (s *Service) proxy(w http.ResponseWriter, r *http.Request) {
	rt := s.Runtime()
	if rt.DeploymentMode == "client_only" || !gwdriver.ValidURL(rt.GatewayAPIURL) {
		auth.WriteJSON(w, 503, api.M{"detail": "尚未配置代理网关 Clash API 地址（或当前为纯客户端模式）"})
		return
	}
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/clash/")
	var directMembers []string
	if r.Method == http.MethodGet && strings.HasSuffix(path, "/delay") {
		directMembers = prepareDelay(r, rt, path)
	}
	target := rt.GatewayAPIURL + "/" + path
	if r.URL.RawQuery != "" {
		if q := r.URL.Query(); q.Has("token") {
			q.Del("token")
			if len(q) > 0 {
				target += "?" + q.Encode()
			}
		} else {
			target += "?" + r.URL.RawQuery
		}
	}
	req, e := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	fail := func() {
		auth.WriteJSON(w, 502, api.M{"detail": "无法连接到网关 Clash API", "error": "Upstream gateway unavailable"})
	}
	if e != nil {
		fail()
		return
	}
	req.Header = gwdriver.Bearer(rt.GatewayAPISecret)
	if t := r.Header.Get("Content-Type"); t != "" {
		req.Header.Set("Content-Type", t)
	}
	res, e := gwdriver.Client(15 * time.Second).Do(req)
	if e != nil {
		fail()
		return
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		auth.WriteJSON(w, http.StatusBadGateway, api.M{"code": "GATEWAY_AUTH_FAILED", "detail": "上游网关控制接口认证失败，请检查网关 API 密钥配置"})
		return
	}
	if r.Method == http.MethodDelete && res.StatusCode >= 200 && res.StatusCode < 300 && s.ConnectionsClosed != nil {
		if id, ok := strings.CutPrefix(r.PathValue("path"), "connections/"); ok || path == "connections" {
			s.ConnectionsClosed(id)
		}
	}
	if res.StatusCode == 204 {
		w.WriteHeader(204)
		return
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 32<<20+1))
	if e != nil || len(data) > 32<<20 {
		fail()
		return
	}
	status := res.StatusCode
	contentType := api.Or(res.Header.Get("Content-Type"), "application/json")
	if len(directMembers) > 0 && (status == http.StatusOK || status == http.StatusGatewayTimeout) {
		status, data = correctGroupDelay(r, rt, directMembers, status, data)
		if status == http.StatusOK {
			contentType = "application/json"
		}
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	w.Write(sanitize(data, rt.GatewayAPISecret, s.Config.AdminToken))
}

var streams = map[string]string{"/api/clash/traffic": "traffic", "/api/clash/memory": "memory", "/api/clash/connections": "connections", "/ws/connections": "connections", "/api/runtime/logs/ws": "logs", "/api/clash/logs": "logs"}

// Upgrade handles only exact WS routes. HTTP middleware would otherwise turn
// policy closures into HTTP errors before the WebSocket handshake.
func (s *Service) Upgrade(w http.ResponseWriter, r *http.Request, a *auth.Auth) bool {
	path, ok := streams[r.URL.Path]
	if !ok || r.Method != "GET" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	denial, revoked := a.WebSocketAccess(w, r)
	client, e := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // origin checked above
	if e != nil {
		return true
	}
	defer client.CloseNow()
	reject := func(reason string) bool { client.Close(websocket.StatusPolicyViolation, reason); return true }
	if denial != "" {
		return reject(denial)
	}
	q := r.URL.Query()
	q.Del("token")
	if path == "logs" {
		level := strings.ToLower(strings.TrimSpace(api.Or(q.Get("level"), "info")))
		switch level {
		case "debug", "info", "warning", "error", "silent":
			q.Set("level", level)
		default:
			return reject("Invalid log level")
		}
	}
	rt := s.Runtime()
	if rt.DeploymentMode == "client_only" || !gwdriver.ValidURL(rt.GatewayAPIURL) {
		return reject("Gateway not configured")
	}
	target := gwdriver.WebSocketURL(rt.GatewayAPIURL) + "/" + path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	dial, stop := context.WithTimeout(ctx, 6*time.Second)
	upstream, _, e := websocket.Dial(dial, target, &websocket.DialOptions{HTTPClient: gwdriver.Client(0), HTTPHeader: gwdriver.Bearer(rt.GatewayAPISecret)})
	stop()
	unavailable := func() { client.Close(websocket.StatusInternalError, "Upstream gateway Clash WS unavailable") }
	if e != nil {
		unavailable()
		return true
	}
	defer upstream.CloseNow()
	select {
	case <-revoked:
		upstream.CloseNow()
		return reject("Admin authentication required")
	default:
	}
	done := make(chan error, 2)
	pipe := func(from, to *websocket.Conn) {
		from.SetReadLimit(16 << 20)
		for {
			kind, b, e := from.Read(ctx)
			if e != nil {
				done <- e
				return
			}
			if from == upstream && (kind == websocket.MessageText || json.Valid(b)) {
				b = sanitize(b, rt.GatewayAPISecret, s.Config.AdminToken)
			}
			if e = to.Write(ctx, kind, b); e != nil {
				done <- e
				return
			}
		}
	}
	go pipe(client, upstream)
	go pipe(upstream, client)
	select {
	case <-revoked:
		upstream.CloseNow()
		return reject("Admin authentication required")
	case e := <-done:
		if websocket.CloseStatus(e) == websocket.StatusNormalClosure {
			client.Close(websocket.StatusNormalClosure, "")
		} else {
			unavailable()
		}
	case <-ctx.Done():
	}
	return true
}
