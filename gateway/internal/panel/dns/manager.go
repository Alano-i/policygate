// Package dns adapts gateway DNS and AdGuard Home to one panel API.
package dns

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

type remoteDNSStatus struct {
	endpoint string
	enabled  bool
}

type Manager struct {
	*gwdriver.Manager
	writes         sync.Mutex
	remoteDNS      atomic.Pointer[remoteDNSStatus]
	ResolveDevice  func(string) (string, string)
	DeviceSnapshot func() func(string) (string, string)
	DeviceLookup   func() (func(string) (string, string), func(string) string)
}

func (m *Manager) devices() func(string) (string, string) {
	if m.DeviceSnapshot != nil {
		return m.DeviceSnapshot()
	}
	if m.ResolveDevice != nil {
		return m.ResolveDevice
	}
	return func(ip string) (string, string) { return ip, "ip" }
}

func (m *Manager) deviceResolvers() (func(string) (string, string), func(string) string) {
	if m.DeviceLookup != nil {
		resolve, icon := m.DeviceLookup()
		if resolve == nil {
			resolve = m.devices()
		}
		if icon == nil {
			icon = func(string) string { return "" }
		}
		return resolve, icon
	}
	return m.devices(), func(string) string { return "" }
}

func (m *Manager) Register(mux *http.ServeMux) {
	api.Bind(mux, "POST /api/dns/sync", m.syncRoute)
	for _, p := range []string{"GET /api/dns/config", "PUT /api/dns/config", "DELETE /api/dns/config", "POST /api/dns/config/test"} {
		api.Bind(mux, p, m.configuration)
	}
	for _, p := range []string{"GET /api/dns/status", "GET /api/dns/querylog", "GET /api/dns/rewrites", "POST /api/dns/rewrites", "PUT /api/dns/rewrites", "DELETE /api/dns/rewrites", "POST /api/dns/cache/clear", "POST /api/dns/protection", "PUT /api/dns/upstreams", "DELETE /api/dns/upstreams"} {
		api.Bind(mux, p, m.handle)
	}
}

type agh struct {
	base, user, password, source string
	timeout                      float64
}

func (m *Manager) load() agh {
	env := config.ReadEnv(m.Config.AGHEnvPath)
	source := "file"
	if env["AGH_URL"] == "" {
		source = "env"
		for _, k := range []string{"AGH_URL", "AGH_USERNAME", "AGH_PASSWORD", "AGH_TIMEOUT_SECONDS"} {
			if env[k] == "" {
				env[k] = os.Getenv(k)
			}
		}
		if env["AGH_URL"] == "" {
			source = "none"
		}
	}
	// Do not pair credentials inherited from the environment with another server.
	if source == "file" && strings.TrimRight(env["AGH_URL"], "/") == strings.TrimRight(os.Getenv("AGH_URL"), "/") {
		for _, key := range []string{"AGH_USERNAME", "AGH_PASSWORD", "AGH_TIMEOUT_SECONDS"} {
			if _, set := env[key]; !set {
				env[key] = os.Getenv(key)
			}
		}
	}
	base := strings.TrimRight(env["AGH_URL"], "/")
	if base != "" && !strings.Contains(base, "://") {
		base = "http://" + base
	}
	if !gwdriver.ValidURL(base) {
		base = ""
	}
	timeout, e := strconv.ParseFloat(env["AGH_TIMEOUT_SECONDS"], 64)
	if e != nil || !(timeout > 0 && timeout <= 60) {
		timeout = 5
	}
	return agh{base, env["AGH_USERNAME"], env["AGH_PASSWORD"], source, timeout}
}

func (m *Manager) URL() string { return m.load().base }
func (a agh) view() api.M {
	return api.M{
		"configured":      a.base != "",
		"url":             a.base,
		"username":        a.user,
		"source":          a.source,
		"password_set":    a.password != "",
		"timeout_seconds": a.timeout,
	}
}

func (a agh) call(ctx context.Context, method, path string, b api.M) (any, int, error) {
	if a.base == "" {
		return nil, 0, gwdriver.ErrUnavailable
	}
	req, e := gwdriver.Request(ctx, method, a.base+"/control/"+path, b)
	if e != nil {
		return nil, 0, e
	}
	if a.user != "" || a.password != "" {
		req.SetBasicAuth(a.user, a.password)
	}
	resp, e := gwdriver.Client(time.Duration(a.timeout * float64(time.Second))).Do(req)
	if e != nil {
		return nil, 0, gwdriver.ErrUnavailable
	}
	var result any
	var dst any
	if method == "GET" {
		dst = &result
	}
	e = gwdriver.Read(resp, nil, dst)
	return api.Redact(result, a.password), resp.StatusCode, e
}

type provider struct {
	driver                gwdriver.GatewayController
	configured, effective string
	status                api.M
	agh                   agh
}

func (m *Manager) choose(ctx context.Context, all bool) provider {
	return m.resolve(ctx, all, false)
}

func (m *Manager) resolve(ctx context.Context, all, summary bool) provider {
	rt, _ := m.Select("")
	return m.resolveRuntime(ctx, all, summary, rt)
}
func (m *Manager) resolveRuntime(ctx context.Context, all, summary bool, rt config.Runtime) provider {
	p := provider{driver: m.ForCurrent(rt), configured: rt.DNSProvider, agh: m.load()}
	if summary && p.configured != "auto" {
		p.effective = p.configured
		return p
	}
	meta := p.driver.Metadata()
	if (all || p.configured == "builtin" || p.configured == "auto" && p.agh.base == "") && meta["driver_name"] == "native_agent" {
		// Status and features must never initiate a remote connection.
		remote := meta["is_uds_transport"] != true && rt.GatewayCtlURL != ""
		if summary && remote {
			last := m.remoteDNS.Load()
			if last == nil || last.endpoint != rt.GatewayCtlURL {
				return p // No observation yet. Leave the effective provider unknown.
			}
			p.status = api.M{"enabled": last.enabled}
		} else {
			probe, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if data, e := p.driver.Call(probe, "GET", "/v1/dns/status", nil); e == nil {
				p.status = api.Copy(data, "enabled", "running", "rewrites_sha256", "upstreams_sha256", "listen", "upstream", "fallback_upstreams", "upstreams_source", "max_fallback_upstreams", "primary_degraded", "rewrites_count", "log_size", "log_capacity", "cache_entries", "num_dns_queries", "num_rewritten", "num_errors", "avg_processing_time_ms")
				if remote && rt.GatewayCtlURL == m.Runtime().GatewayCtlURL {
					m.remoteDNS.Store(&remoteDNSStatus{rt.GatewayCtlURL, p.status["enabled"] == true})
				}
			}
		}
	}
	p.effective = p.configured
	if p.configured == "auto" {
		switch {
		case p.agh.base != "":
			p.effective = "adguard"
		case p.status["enabled"] == true:
			p.effective = "builtin"
		default:
			p.effective = "disabled"
		}
	}
	return p
}

func (m *Manager) EffectiveProvider(ctx context.Context) string {
	return m.resolve(ctx, false, true).effective
}

func (m *Manager) configuration(r *http.Request, b api.M) (api.M, *api.Failure) {
	path := m.Config.AGHEnvPath
	if r.Method == "DELETE" {
		m.ConfigWrite.Lock()
		defer m.ConfigWrite.Unlock()
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return api.Fail(500, "删除失败")
		}
		a := m.load()
		return api.M{"ok": true, "configured": a.base != "", "source": a.source}, nil
	}
	if r.Method == "PUT" || r.Method == "POST" {
		test := r.Method == "POST"
		if !test {
			m.ConfigWrite.Lock()
		}
		result, fail := m.save(r.Context(), b, test)
		if !test {
			m.ConfigWrite.Unlock()
		}
		if result != nil || fail != nil {
			return result, fail
		}
	}
	p := m.choose(r.Context(), true)
	out := p.agh.view()
	out["dns_provider"] = p.configured
	out["effective_provider"] = p.effective
	out["builtin_status"] = p.status
	out["builtin_available"] = p.status["enabled"] == true
	out["supports_protection"] = p.effective == "adguard"
	return out, nil
}

func (m *Manager) save(ctx context.Context, b api.M, test bool) (api.M, *api.Failure) {
	if config.Unsafe(b) {
		return api.Bad("配置包含非法控制字符")
	}
	provider := api.S(b, "dns_provider")
	if b["dns_provider"] != nil && !slices.Contains([]string{"builtin", "adguard", "disabled", "auto"}, provider) {
		return api.Fail(422, "DNS 服务无效")
	}
	base := strings.TrimRight(api.S(b, "url"), "/")
	if test && base == "" {
		return api.Fail(422, "请填写 AdGuard Home URL")
	}
	if base != "" || provider == "" {
		if !gwdriver.ValidURL(base) {
			return api.Bad("请填写 AdGuard Home URL 或指定 DNS 服务")
		}
		timeout, ok := api.Default(b["timeout_seconds"], 5.0).(float64)
		if !ok {
			return api.Fail(422, "超时时间无效")
		}
		if timeout < 1 || timeout > 60 {
			return api.Bad("超时时间必须在 1 到 60 秒之间")
		}
		user := api.S(b, "username")
		pass, _ := b["password"].(string)
		old := m.load()
		if b["clear_password"] == true {
			pass = ""
		} else if pass == "" && (!test || b["use_saved_password"] == true) && old.password != "" {
			if base != old.base {
				return api.Bad("探测新 AdGuard Home 地址需显式输入密码")
			}
			pass = old.password
		}
		if test {
			start := time.Now()
			a := agh{base, user, pass, "", timeout}
			data, status, e := a.call(ctx, "GET", "status", nil)
			d := api.Obj(data)
			out := api.M{
				"ok":                 false,
				"latency_ms":         time.Since(start).Milliseconds(),
				"running":            false,
				"protection_enabled": false,
				"version":            nil,
				"error":              "无法连接到 AdGuard Home",
			}
			if status == 401 || status == 403 {
				out["error"] = "认证失败，请检查用户名与密码"
			}
			if e == nil && (d["version"] != nil || d["running"] != nil) {
				out["ok"] = true
				out["running"] = d["running"] == true
				out["protection_enabled"] = d["protection_enabled"] == true
				out["version"] = api.S(d, "version")
				out["error"] = nil
			}
			return out, nil
		}
		if config.WriteEnv(m.Config.AGHEnvPath, "AGH_URL="+base, "AGH_USERNAME="+user, "AGH_PASSWORD="+pass, "AGH_TIMEOUT_SECONDS="+strconv.FormatFloat(timeout, 'f', -1, 64)) != nil {
			return api.Fail(500, "保存失败")
		}
		if provider == "" {
			return m.load().view(), nil
		}
	}
	p := m.Settings.LoadPanelData()
	p["dns_provider"] = provider
	if m.Settings.SavePanelData(p) != nil {
		return api.Fail(500, "保存失败")
	}
	return nil, nil
}

func empty() api.M {
	return api.M{
		"configured":             false,
		"reachable":              false,
		"version":                nil,
		"running":                false,
		"protection_enabled":     false,
		"filtering_enabled":      false,
		"upstream_dns":           []string{},
		"fallback_dns":           []string{},
		"cache_enabled":          false,
		"cache_optimistic":       false,
		"aaaa_disabled":          false,
		"num_dns_queries":        0,
		"num_blocked_filtering":  0,
		"avg_processing_time_ms": 0,
		"cache_hit_ratio":        nil,
		"cache_hit_sample_size":  0,
		"cache_hit_source":       nil,
		"top_queried_domains":    []any{},
		"top_clients":            []any{},
		"error":                  nil,
	}
}

func (m *Manager) Status(ctx context.Context) api.M {
	return m.status(ctx, m.choose(ctx, false))
}
func (m *Manager) status(ctx context.Context, p provider) api.M {
	out := empty()
	switch p.effective {
	case "builtin":
		maps.Copy(out, p.status)
		out["configured"] = true
		if p.status["enabled"] == true {
			out["reachable"] = true
			out["cache_enabled"] = true
		} else {
			out["error"] = "内置 DNS 未启用或无法连接"
		}
		if upstream := api.S(p.status, "upstream"); upstream != "" {
			out["upstream_dns"] = []string{upstream}
		}
		out["fallback_dns"] = api.Strings(p.status["fallback_upstreams"])
	case "adguard":
		if p.agh.base != "" {
			m.stats(ctx, p.agh, out)
		}
	}
	return out
}

func (m *Manager) handle(r *http.Request, b api.M) (api.M, *api.Failure) {
	path := strings.TrimPrefix(r.URL.Path, "/api/dns/")
	ctx := r.Context()
	if id := r.URL.Query().Get("gateway_id"); id != "" && (path == "status" || path == "querylog") {
		return m.readPool(r, path, id)
	}
	if path == "status" {
		return m.Status(ctx), nil
	}
	var p provider
	if r.Method != "GET" {
		m.writes.Lock()
		defer m.writes.Unlock()
		p = m.resolveRuntime(ctx, false, false, m.Runtime())
		if p.status == nil && (p.effective == "builtin" || p.configured == "auto" && p.agh.base == "" && len(m.Pool()) > 1) {
			return api.Fail(502, "主网关内置 DNS 不可达，请检查连接后重试同步")
		}
	} else {
		p = m.choose(ctx, false)
	}
	disabled := p.effective == "disabled" || p.effective == "adguard" && p.agh.base == ""
	builtin := p.effective == "builtin"
	if path == "querylog" {
		return m.query(r, p, disabled)
	}
	if disabled {
		if r.Method == "GET" {
			return api.M{"configured": false, "items": []any{}}, nil
		}
		return api.Fail(503, "DNS 管理已关闭或未配置 AdGuard Home 与内置 DNS")
	}
	if path == "protection" && builtin {
		return api.Bad("内置 DNS 不含广告拦截保护开关")
	}
	if path == "upstreams" && !builtin {
		return api.Bad("仅内置 DNS 模式支持在线修改上游地址")
	}
	if builtin && p.status["enabled"] != true {
		return api.Fail(503, "内置 DNS 未启用或无法连接，请检查原生网关设置")
	}
	result := api.M{"ok": true}
	method := r.Method
	var body, item api.M
	aghPath := ""
	switch path {
	case "protection":
		flag, ok := b["enabled"].(bool)
		if !ok {
			return api.Fail(422, "参数无效")
		}
		body = api.M{"enabled": flag}
		aghPath = path
		result["enabled"] = flag
		result["message"] = "已关闭 AdGuard Home 过滤保护"
		if flag {
			result["message"] = "已开启 AdGuard Home 过滤保护"
		}
	case "cache/clear":
		aghPath = "cache_clear"
		result["message"] = "已清空 AdGuard Home DNS 缓存"
		if builtin {
			result["message"] = "已清空内置 DNS 缓存"
		}
	case "upstreams":
		if method == "PUT" {
			if config.Unsafe(b) {
				return api.Bad("上游地址包含非法控制字符")
			}
			upstream := strings.TrimSpace(api.S(b, "upstream"))
			if upstream == "" {
				return api.Bad("主上游 DNS 不能为空")
			}
			fallbacks := []string{}
			if raw, exists := b["fallback_upstreams"]; exists && raw != nil {
				arr, ok := raw.([]any)
				if !ok {
					return api.Fail(422, "备用上游参数无效")
				}
				for _, v := range arr {
					s, ok := v.(string)
					if !ok {
						return api.Fail(422, "备用上游参数无效")
					}
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						fallbacks = append(fallbacks, trimmed)
					}
				}
			}
			body = api.M{"upstream": upstream, "fallback_upstreams": fallbacks}
			result["message"] = "已保存内置 DNS 上游配置并即时生效"
		} else {
			result["message"] = "已恢复内置 DNS 环境变量默认上游"
		}
	case "rewrites":
		aghPath = "rewrite/" + map[string]string{"GET": "list", "POST": "add", "PUT": "update", "DELETE": "delete"}[method]
		if method != "GET" {
			item = api.Copy(b, "domain", "answer", "enabled")
			if method == "PUT" {
				item = api.Copy(api.Obj(b["update"]), "domain", "answer", "enabled")
			}
			if item["domain"] == nil || item["answer"] == nil {
				return api.Fail(422, "重写参数无效")
			}
			if api.S(item, "domain") == "" || api.S(item, "answer") == "" {
				return api.Bad("域名与目标地址均不能为空")
			}
			if builtin && item["enabled"] == false && method != "DELETE" {
				return api.Bad("内置 DNS 仅支持启用的重写规则")
			}
			item["enabled"] = item["enabled"] != false
			body = maps.Clone(item)
			if builtin || method == "DELETE" {
				delete(body, "enabled")
			}
			if method == "PUT" {
				target := api.Copy(api.Obj(b["target"]), "domain", "answer", "enabled")
				if api.S(target, "domain") == "" || api.S(target, "answer") == "" {
					return api.Fail(422, "原记录无效")
				}
				if builtin {
					delete(target, "enabled")
				}
				body = api.M{"target": target, "update": body}
				result["fallback_used"] = false
			}
			if method != "DELETE" {
				result["item"] = item
			}
		}
	}
	var rows []any
	if builtin {
		if method != "GET" && (path == "rewrites" || path == "upstreams" && method == "PUT") && len(m.Pool()) > 1 {
			return m.mutatePool(ctx, p, path, method, body, result)
		}
		data, e := p.driver.Call(ctx, method, "/v1/dns/"+path, body)
		if errors.Is(e, gwdriver.ErrInvalid) {
			if path == "upstreams" {
				return api.Bad(formatUpstreamInvalidError(api.S(data, "error")))
			}
			return api.Bad("内置 DNS 参数无效")
		}
		if e != nil {
			return api.Fail(502, "内置 DNS 接口不可用")
		}
		if method != "GET" {
			mirror := data
			if path == "rewrites" {
				mirror, e = p.driver.Call(ctx, "GET", "/v1/dns/rewrites", nil)
			}
			if path != "cache/clear" && (e != nil || m.saveMirror(path, mirror) != nil) {
				return api.Fail(502, "主网关已修改，但面板保存 DNS 快照失败，请检查存储后重试")
			}
		}
		rows = api.Arr(data["items"])
		if it := api.Obj(data["item"]); it != nil {
			it["enabled"] = true
			result["item"] = it
		}
		if path == "upstreams" {
			result["upstream"] = api.S(data, "upstream")
			result["fallback_upstreams"] = api.Strings(data["fallback_upstreams"])
			result["upstreams_source"] = api.Or(api.S(data, "upstreams_source"), "env")
		}
	} else {
		if method == "DELETE" {
			method = "POST"
		}
		data, code, e := p.agh.call(ctx, method, aghPath, body)
		if method == "PUT" && (code == 404 || code == 405) {
			_, _, e = p.agh.call(ctx, "POST", "rewrite/delete", api.Copy(api.Obj(body["target"]), "domain", "answer"))
			if e == nil {
				_, _, e = p.agh.call(ctx, "POST", "rewrite/add", item)
				result["fallback_used"] = true
			}
		}
		if e != nil {
			return api.Fail(502, "AdGuard Home 接口调用失败")
		}
		rows = api.Arr(data)
	}
	if method == "GET" {
		items := []api.M{}
		for _, row := range rows {
			d := api.Obj(row)
			if api.S(d, "domain") != "" {
				items = append(items, api.M{"domain": api.S(d, "domain"), "answer": api.S(d, "answer"), "enabled": builtin || d["enabled"] != false})
			}
		}
		return api.M{"configured": true, "items": items}, nil
	}
	if builtin {
		return m.fan(ctx, result, "", path)
	}
	return result, nil
}

func formatUpstreamInvalidError(msg string) string {
	lower := strings.ToLower(strings.TrimSpace(msg))
	switch {
	case lower == "":
		return "内置 DNS 上游参数无效"
	case strings.Contains(lower, "too many fallback upstreams"):
		return "备用上游数量超出上限"
	case strings.Contains(lower, "cannot be empty"):
		return "主上游 DNS 不能为空"
	case strings.Contains(lower, "self-loop"):
		return "上游地址不能指向内置 DNS 自身监听端口，请避免形成解析环路"
	case strings.Contains(lower, "unspecified ip"):
		return "上游地址不能使用未指定 IP 地址"
	case strings.Contains(lower, "multicast ip"):
		return "上游地址不能使用组播 IP 地址"
	case strings.Contains(lower, "broadcast ip"):
		return "上游地址不能使用广播 IP 地址"
	case strings.Contains(lower, "ip zone"):
		return "上游地址不能包含 IPv6 作用域标识"
	case strings.Contains(lower, "scheme or path"):
		return "上游地址不能包含协议前缀或路径"
	case strings.Contains(lower, "whitespace or control character"):
		return "上游地址不能包含空白或控制字符"
	case strings.Contains(lower, "brackets require an ipv6"):
		return "上游地址方括号格式仅支持 IPv6 地址"
	case strings.Contains(lower, "invalid dns upstream port"):
		return "上游地址端口无效（端口范围需为 1-65535）"
	case strings.Contains(lower, "invalid dns upstream host"):
		return "上游地址主机名或 IP 无效"
	default:
		return "内置 DNS 上游地址无效"
	}
}
