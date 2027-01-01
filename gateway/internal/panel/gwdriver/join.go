package gwdriver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
)

type invitation struct {
	name    string
	expires time.Time
}
type joinTokens struct {
	mu       sync.Mutex
	active   map[[32]byte]invitation
	attempts map[string][]time.Time
}

func (t *joinTokens) allow(ip string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.attempts == nil {
		t.attempts = map[string][]time.Time{}
	}
	for key, list := range t.attempts {
		for len(list) > 0 && now.Sub(list[0]) >= time.Minute {
			list = list[1:]
		}
		if len(list) == 0 {
			delete(t.attempts, key)
		} else {
			t.attempts[key] = list
		}
	}
	if len(t.attempts[ip]) >= 5 || len(t.attempts) >= 4096 && t.attempts[ip] == nil {
		return false
	}
	t.attempts[ip] = append(t.attempts[ip], now)
	return true
}

func (t *joinTokens) consume(raw string) (invitation, bool) {
	h := sha256.Sum256([]byte(raw))
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.active[h]
	delete(t.active, h)
	return v, ok && time.Now().Before(v.expires)
}

func (m *Manager) issue(r *http.Request, b api.M) (api.M, *api.Failure) {
	if rt := m.Runtime(); rt.GatewayDriver != "native_agent" || rt.DeploymentMode == "client_only" {
		return api.Bad("请先配置原生主网关")
	}
	if len(api.S(b, "name")) > 160 {
		return api.Bad("网关名称过长，请缩短后重试")
	}
	if b["role"] != nil && b["role"] != "standby" {
		return api.Bad("仅可邀请备用网关")
	}
	ttl := 600
	if v, ok := b["ttl_seconds"]; ok {
		ttl = api.Int(v)
		if ttl < 60 || ttl > 1800 || v != float64(ttl) && v != ttl {
			return api.Bad("令牌有效期需为 60 至 1800 秒")
		}
	}
	panel := strings.TrimRight(api.S(b, "panel_advertised_url"), "/")
	if panel == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		panel = scheme + "://" + r.Host
	}
	u, err := url.Parse(panel)
	if err != nil || !ValidURL(panel) || u.Path != "" || strings.ContainsAny(panel, "$;|&<>\\\"(){}") {
		return api.Bad("请填写备用网关可访问的面板地址")
	}
	t := &m.tokens
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if t.active == nil {
		t.active = map[[32]byte]invitation{}
	}
	for k, v := range t.active {
		if !now.Before(v.expires) {
			delete(t.active, k)
		}
	}
	if len(t.active) >= 5 {
		return api.Fail(429, "已有 5 个有效接入令牌，请等待使用或过期后再生成")
	}
	var raw [32]byte
	rand.Read(raw[:])
	token := "pgj_" + base64.RawURLEncoding.EncodeToString(raw[:])
	expires := now.Add(time.Second * time.Duration(ttl))
	t.active[sha256.Sum256([]byte(token))] = invitation{api.S(b, "name"), expires}
	return api.M{"ok": true, "token_id": "jt_" + api.ID(), "join_token": token, "expires_at": expires.UTC(), "panel_url": panel, "join_command": "policygate gateway join --panel '" + panel + "' --token " + token}, nil
}

func (m *Manager) enroll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) { auth.WriteJSON(w, code, api.M{"detail": msg}) }
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if !m.tokens.allow(ip, time.Now()) {
		fail(429, "请求过多，请一分钟后重试")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	b, ok := api.Body(w, r)
	if !ok {
		return
	}
	invite, ok := m.tokens.consume(api.S(b, "join_token"))
	if !ok {
		fail(401, "接入令牌无效或已过期，请重新生成")
		return
	}
	if rt := m.Runtime(); rt.GatewayDriver != "native_agent" || rt.DeploymentMode == "client_only" {
		fail(409, "请先配置原生主网关再重新生成接入令牌")
		return
	}
	fields := api.Copy(b, "name", "ctl_url", "ctl_token", "api_url", "api_secret")
	fields["name"] = api.Or(api.S(b, "name"), invite.name, "备用网关")
	g := newStandby()
	local := net.ParseIP(ip).IsLoopback()
	if edit(&g, fields) != nil || !validLAN(g.CtlURL, local) || g.CtlToken == "" || g.APIURL != "" && !validLAN(g.APIURL, local) {
		fail(400, "请使用内网 IP、端口并提供控制令牌，修正后重新生成接入令牌")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	info, err := m.For(g.Runtime(m.Runtime())).Call(ctx, "GET", "/v1/info", nil)
	if err != nil || api.Obj(info["singbox"]) == nil {
		fail(502, "控制端校验失败，检查网络和令牌后重新生成接入令牌")
		return
	}
	g, err = m.change("POST", "", fields)
	if err != nil {
		fail(400, err.Error())
		return
	}
	if m.OnInfo != nil {
		m.OnInfo(g, info)
	}
	result := m.reconcile(r.Context(), g)
	result["ok"], result["role"], result["name"], result["ha_mode"] = true, g.Role, g.Name, "shadow_standby"
	auth.WriteJSON(w, 200, result)
}
