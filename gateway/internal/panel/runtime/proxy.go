// Package runtime serves the same-origin Clash API and live overview.
package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/kernelcaps"
)

const maxClashProxyBodyBytes = 1 << 20 // 1 MiB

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

func validateClashProxyPath(rawPath string) ([]string, bool) {
	if rawPath == "" || strings.HasPrefix(rawPath, "/") || strings.HasSuffix(rawPath, "/") {
		return nil, false
	}
	rawSegments := strings.Split(rawPath, "/")
	allowEncodedSlash := func(idx int) bool {
		if idx != 1 {
			return false
		}
		if len(rawSegments) == 2 && rawSegments[0] == "proxies" {
			return true
		}
		return len(rawSegments) == 3 && (rawSegments[0] == "proxies" || rawSegments[0] == "group") && rawSegments[2] == "delay"
	}
	decodedSegments := make([]string, len(rawSegments))
	for i, seg := range rawSegments {
		if seg == "" {
			return nil, false
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == "" || decoded == "." || decoded == ".." {
			return nil, false
		}
		if strings.ContainsAny(decoded, "\\\x00") {
			return nil, false
		}
		for _, c := range decoded {
			if unicode.IsControl(c) {
				return nil, false
			}
		}
		if strings.Contains(decoded, "/") {
			if !allowEncodedSlash(i) {
				return nil, false
			}
			for _, part := range strings.Split(decoded, "/") {
				if part == "" || part == "." || part == ".." {
					return nil, false
				}
			}
		}
		decodedSegments[i] = decoded
	}
	return decodedSegments, true
}

func allowedClashProxyMethods(segments []string) []string {
	switch len(segments) {
	case 1:
		switch segments[0] {
		case "version":
			return []string{http.MethodGet}
		case "proxies":
			return []string{http.MethodGet}
		case "connections":
			return []string{http.MethodGet, http.MethodDelete}
		}
	case 2:
		switch segments[0] {
		case "proxies":
			return []string{http.MethodGet, http.MethodPut}
		case "connections":
			return []string{http.MethodDelete}
		}
	case 3:
		if (segments[0] == "proxies" || segments[0] == "group") && segments[2] == "delay" {
			return []string{http.MethodGet}
		}
	}
	return nil
}

func (s *Service) proxy(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/clash/")
	if !ok {
		auth.WriteJSON(w, http.StatusBadRequest, api.M{"detail": "无效的 Clash API 路径"})
		return
	}
	segments, valid := validateClashProxyPath(path)
	if !valid {
		auth.WriteJSON(w, http.StatusBadRequest, api.M{"detail": "无效的 Clash API 路径"})
		return
	}
	allowedMethods := allowedClashProxyMethods(segments)
	if len(allowedMethods) == 0 {
		auth.WriteJSON(w, http.StatusForbidden, api.M{"detail": "该 Clash API 路径未在代理白名单中"})
		return
	}
	methodAllowed := false
	for _, m := range allowedMethods {
		if r.Method == m {
			methodAllowed = true
			break
		}
	}
	if !methodAllowed {
		w.Header().Set("Allow", strings.Join(allowedMethods, ", "))
		auth.WriteJSON(w, http.StatusMethodNotAllowed, api.M{"detail": "该 Clash API 路径不支持当前请求方法"})
		return
	}
	id := api.Or(r.URL.Query().Get("gateway_id"), s.ActiveID())
	rt, found := s.Select(id)
	if !found {
		auth.WriteJSON(w, 400, api.M{"detail": "未找到指定网关，请刷新列表"})
		return
	}
	if rt.DeploymentMode == "client_only" || !gwdriver.ValidURL(rt.GatewayAPIURL) {
		auth.WriteJSON(w, 503, api.M{"detail": "尚未配置代理网关 Clash API 地址（或当前为纯客户端模式）"})
		return
	}
	var directMembers []string
	if r.Method == http.MethodGet && strings.HasSuffix(path, "/delay") {
		var failure *api.Failure
		directMembers, failure = prepareDelay(r, rt, path)
		if failure != nil {
			auth.WriteJSON(w, failure.Status, api.M{"detail": failure.Detail})
			return
		}
	}
	var bodyBytes []byte
	var bodyReader io.Reader
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, maxClashProxyBodyBytes)
		var err error
		bodyBytes, err = io.ReadAll(limited)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				auth.WriteJSON(w, http.StatusRequestEntityTooLarge, api.M{"detail": "请求体超过大小限制"})
				return
			}
			auth.WriteJSON(w, http.StatusBadRequest, api.M{"detail": "无法读取请求体"})
			return
		}
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
	}
	target := rt.GatewayAPIURL + "/" + path
	if r.URL.RawQuery != "" {
		if q := r.URL.Query(); q.Has("token") || q.Has("gateway_id") {
			q.Del("gateway_id")
			q.Del("token")
			if len(q) > 0 {
				target += "?" + q.Encode()
			}
		} else {
			target += "?" + r.URL.RawQuery
		}
	}
	replicate := r.Method == http.MethodPut && strings.HasPrefix(path, "proxies/") && len(s.Pool()) > 1
	req, e := http.NewRequestWithContext(r.Context(), r.Method, target, bodyReader)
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
		if conn, ok := strings.CutPrefix(r.PathValue("path"), "connections/"); ok || path == "connections" {
			if len(s.Targets(false)) > 1 {
				conn = id + ":" + conn
			}
			s.ConnectionsClosed(conn)
		}
	}
	if replicate && res.StatusCode >= 200 && res.StatusCode < 300 {
		err := s.Replicate(r.Context(), id, func(ctx context.Context, v config.Runtime) error {
			if v.GatewayAPIURL == "" {
				return nil
			}

			req, e := http.NewRequestWithContext(ctx, "PUT", v.GatewayAPIURL+"/"+path, bytes.NewReader(bodyBytes))
			if e != nil {
				return e
			}
			req.Header = gwdriver.Bearer(v.GatewayAPISecret)
			req.Header.Set("Content-Type", "application/json")
			return gwdriver.JSON(gwdriver.Client(3*time.Second), req, nil)
		})
		if err != nil {
			fail()
			return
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
	rt, found := s.Select(q.Get("gateway_id"))
	q.Del("gateway_id")
	if !found {
		return reject("未找到指定网关")
	}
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
