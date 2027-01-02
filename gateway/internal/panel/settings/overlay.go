package settings

import (
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
)

const defaultCache = "/var/lib/policygate-gateway/cache.db"
const defaultListen = "127.0.0.1:9095"

var presets = map[string]string{defaultCache: "native_gateway", "/etc/momo/run/cache.db": "openwrt_momo", "/var/lib/sing-box/cache.db": "linux_singbox"}

func loopback(host string) bool {
	return host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
}

func unsafeMixed(in api.M) bool {
	if !strings.EqualFold(api.S(in, "type"), "mixed") || loopback(api.S(in, "listen")) {
		return false
	}
	users := api.Arr(in["users"])
	for _, u := range users {
		if api.S(api.Obj(u), "username") == "" || api.S(api.Obj(u), "password") == "" {
			return true
		}
	}
	return len(users) == 0
}

func (s *Service) inspect(o api.M) api.M {
	file, _ := s.OverlayPath()
	var client api.M
	store.ReadJSON(s.SecretsDir, "client-overlay.json", &client)
	exp := api.Obj(o["experimental"])
	clash := api.Obj(exp["clash_api"])
	listen := api.Or(api.S(clash, "external_controller"), defaultListen)
	cache := api.Or(api.S(api.Obj(exp["cache_file"]), "path"), defaultCache)
	mark := api.Default(o["default_mark"], api.Obj(o["route"])["default_mark"])
	if mark == nil && (len(o) == 0 || o["native_gateway"] == true) {
		mark = 512
	}
	out := api.M{
		"exists":                len(o) > 0,
		"filename":              filepath.Base(file),
		"preset":                "custom",
		"tproxy_port":           7895,
		"dns_port":              1053,
		"mixed_port":            7890,
		"mixed_needs_loopback":  false,
		"clash_api_listen":      listen,
		"clash_api_secret_set":  api.S(clash, "secret") != "",
		"cache_file_path":       cache,
		"default_mark":          mark,
		"client_overlay_exists": len(client) > 0,
	}
	for _, v := range api.Arr(o["inbounds"]) {
		in := api.Obj(v)
		tag := api.S(in, "tag")
		if unsafeMixed(in) {
			out["mixed_needs_loopback"] = true
		}
		if slices.Contains([]string{"tproxy-in", "dns-in", "mixed-in"}, tag) && api.Int(in["listen_port"]) > 0 {
			out[strings.TrimSuffix(tag, "-in")+"_port"] = api.Int(in["listen_port"])
		}
	}
	if out["tproxy_port"] == 7895 && out["dns_port"] == 1053 && out["mixed_port"] == 7890 && (listen == defaultListen || listen == "0.0.0.0:9095") && presets[cache] != "" {
		out["preset"] = presets[cache]
	}
	return out
}

func (s *Service) conflict(o api.M, port int) bool {
	ports := map[int][]api.M{}
	for _, v := range api.Arr(o["inbounds"]) {
		in := api.Obj(v)
		if strings.HasPrefix(api.S(in, "tag"), "ra-") {
			return true
		}
		p := api.Int(in["listen_port"])
		ports[p] = append(ports[p], in)
	}
	reserved := func(tag string) bool { return tag == "ra-lan" || tag == "ra-exit" }
	for _, v := range api.Arr(o["outbounds"]) {
		if reserved(api.S(api.Obj(v), "tag")) {
			return true
		}
	}
	for _, rules := range []any{o["route_prepend_rules"], api.Obj(o["route"])["rules"]} {
		for _, v := range api.Arr(rules) {
			rule := api.Obj(v)
			if reserved(api.S(rule, "outbound")) {
				return true
			}
			for _, tag := range api.Strings(rule["inbound"]) {
				if strings.HasPrefix(tag, "ra-") {
					return true
				}
			}
		}
	}
	s.Remote.RLock()
	defer s.Remote.RUnlock()
	for _, file := range []string{"draft", "active"} {
		var rec api.M
		store.ReadJSON(s.SecretsDir, "remote-access/"+file+".json", &rec)
		if cfg := api.Obj(rec["config"]); cfg != nil {
			rec = cfg
		}
		for _, ep := range api.Arr(rec["endpoints"]) {
			epObj := api.Obj(ep)
			p := api.Int(epObj["listen_port"])
			if p > 0 {
				if p == port || len(ports[p]) > 1 || len(ports[p]) == 1 && !remoteaccess.SuppressesLegacy(api.Obj(rec["legacy_takeover"]), ports[p][0]) {
					return true
				}
			}
			for _, raw := range api.Arr(epObj["allowed_gateway_ports"]) {
				gp := api.Int(raw)
				if gp <= 0 {
					continue
				}
				if gp == port {
					return true
				}
				for _, in := range ports[gp] {
					if !remoteaccess.SuppressesLegacy(api.Obj(rec["legacy_takeover"]), in) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *Service) overlay(r *http.Request, b api.M) (api.M, *api.Failure) {
	reconnect := false
	defer func() {
		if reconnect && s.Reconnect != nil {
			s.Reconnect()
		}
	}()
	s.ConfigWrite.Lock()
	defer s.ConfigWrite.Unlock()
	o, e := s.LoadOverlay()
	if e != nil || o == nil {
		return api.Bad("无法读取网关配置")
	}
	if r.Method == "GET" {
		return s.inspect(o), nil
	}
	if config.Unsafe(b) {
		return api.Bad("配置包含非法控制字符")
	}
	listen := api.Str(api.Default(b["clash_api_listen"], defaultListen))
	cache := api.Str(api.Default(b["cache_file_path"], defaultCache))
	host, port, e := net.SplitHostPort(listen)
	if e != nil || host == "" || !validDNS(listen) || api.Int(port) < 1 || !filepath.IsAbs(cache) || strings.Contains(cache, " ") {
		return api.Bad("监听地址或缓存路径无效")
	}
	mixed := api.S(b, "mixed_listen")
	preset := api.Str(api.Default(b["preset"], "native_gateway"))
	mark := api.Int(api.Default(b["default_mark"], 512))
	if mark < 0 || mark > 2147483647 || !slices.Contains([]string{"", "::1", "127.0.0.1"}, mixed) || !slices.Contains([]string{"native_gateway", "linux_singbox", "openwrt_momo", "custom"}, preset) {
		return api.Fail(422, "配置参数无效")
	}
	if api.Obj(o["log"]) == nil {
		o["log"] = api.M{"level": "info", "timestamp": true}
	}
	canonical := map[string]string{"tproxy-in": "tproxy", "dns-in": "direct", "mixed-in": "mixed", "tun-in": "tun"}
	inbounds := api.Arr(o["inbounds"])
	byTag := map[string]api.M{}
	for _, v := range inbounds {
		in := api.Obj(v)
		tag := api.S(in, "tag")
		if t := canonical[tag]; t != "" {
			if in["type"] != t || byTag[tag] != nil {
				return api.Fail(422, "入站标签重复或类型冲突")
			}
			byTag[tag] = in
		}
		if unsafeMixed(in) {
			if tag != "mixed-in" || mixed == "" {
				return api.Fail(422, "非回环 Mixed 代理必须配置认证")
			}
			in["listen"] = mixed
		}
	}
	for _, spec := range []struct {
		name, host string
		port       int
	}{{"tproxy", "::", 7895}, {"dns", "::", 1053}, {"mixed", api.Or(mixed, "127.0.0.1"), 7890}} {
		tag := spec.name + "-in"
		p := api.Int(api.Default(b[spec.name+"_port"], spec.port))
		if p < 1 || p > 65535 {
			return api.Fail(422, "端口无效")
		}
		in := byTag[tag]
		if in == nil {
			in = api.M{"type": canonical[tag], "tag": tag, "listen": spec.host}
			inbounds = append(inbounds, in)
		}
		in["listen_port"] = p
	}
	o["inbounds"] = inbounds
	if len(api.Arr(o["route_prepend_rules"])) == 0 {
		o["route_prepend_rules"] = []any{api.M{
			"inbound": "dns-in",
			"action":  "hijack-dns",
		}, api.M{"protocol": "dns", "action": "hijack-dns"}, api.M{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}, "timeout": "300ms"}}
	}
	if preset == "native_gateway" {
		o["native_gateway"] = true
		o["default_mark"] = mark
	} else if b["default_mark"] != nil && mark > 0 {
		o["default_mark"] = mark
	} else if preset != "custom" || mark == 0 {
		delete(o, "native_gateway")
		delete(o, "default_mark")
	}
	ensure := func(parent api.M, key string) api.M {
		if api.Obj(parent[key]) == nil {
			parent[key] = api.M{}
		}
		return api.Obj(parent[key])
	}
	exp := ensure(o, "experimental")
	file := ensure(exp, "cache_file")
	file["enabled"] = true
	file["path"] = cache
	clash := ensure(exp, "clash_api")
	clash["external_controller"] = listen
	secret, _ := clash["secret"].(string)
	changed := false
	if b["clear_clash_api_secret"] == true {
		secret = ""
		changed = true
	} else if val, _ := b["clash_api_secret"].(string); val != "" {
		secret = val
		changed = true
	}
	if !loopback(host) && strings.TrimSpace(secret) == "" {
		return api.Fail(422, "Clash API 监听非回环地址时必须设置非空密钥")
	}
	clash["secret"] = secret
	if s.conflict(o, api.Int(port)) {
		return api.Fail(422, api.M{"code": "RA_OVERLAY_CONFLICT", "detail": "网关配置与远程接入冲突"})
	}
	if s.SaveOverlay(o) != nil {
		return api.Fail(500, "配置写入失败")
	}
	var client api.M
	store.ReadJSON(s.SecretsDir, "client-overlay.json", &client)
	if len(client) == 0 {
		client = api.M{
			"groups":        []any{},
			"rules_prepend": []any{},
			"nodes":         api.M{"clash": []any{}, "surge": []any{}},
			"surge":         api.M{"general_extra": api.M{"loglevel": "notify", "skip-proxy": "127.0.0.1, localhost", "ipv6": "false", "dns-server": "system"}, "extra_groups": []any{}},
		}
		if store.WriteJSON(filepath.Join(s.SecretsDir, "client-overlay.json"), client) != nil {
			return api.Fail(500, "客户端配置写入失败")
		}
	}
	if changed && b["sync_gateway_secret"] != false {
		p := s.Settings.LoadPanelData()
		p["gateway_api_secret"] = secret
		if s.Settings.SavePanelData(p) != nil {
			return api.Fail(500, "设置写入失败")
		}
		reconnect = true
	}
	return s.inspect(o), nil
}
