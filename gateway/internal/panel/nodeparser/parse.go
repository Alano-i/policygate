// Package nodeparser normalizes node sources into sing-box outbounds.
package nodeparser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"policygate/gateway/internal/panel/api"
)

func Decode(s string) string {
	s = strings.NewReplacer("-", "+", "_", "/", " ", "", "\n", "", "\r", "").Replace(s)
	b, e := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	if e != nil {
		return ""
	}
	return string(b)
}

func yes(v any) bool {
	return v == true || slices.Contains([]string{"true", "1", "yes", "tls"}, strings.ToLower(api.Str(v)))
}

func put(m api.M, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case int, int64, uint64:
		return fmt.Sprint(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return ""
	}
}

func proto(t string) string {
	t = strings.ToLower(t)
	switch t {
	case "ss":
		return "shadowsocks"
	case "hy2":
		return "hysteria2"
	case "socks5":
		return "socks"
	}
	return t
}

func Parse(line string) api.M {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(line), "://")
	if !ok {
		return nil
	}
	t := proto(scheme)
	if t == "vmess" {
		var v api.M
		data, _, _ := strings.Cut(rest, "#")
		if json.Unmarshal([]byte(Decode(data)), &v) != nil {
			return nil
		}
		return Build(api.M{
			"type":              t,
			"tag":               api.Or(api.S(v, "ps"), "vmess-"+api.S(v, "add")),
			"server":            v["add"],
			"server_port":       v["port"],
			"uuid":              v["id"],
			"alter_id":          v["aid"],
			"security":          v["scy"],
			"tls_enabled":       yes(v["tls"]),
			"sni":               api.Or(api.S(v, "sni"), api.S(v, "host")),
			"fingerprint":       v["fp"],
			"alpn":              v["alpn"],
			"transport_type":    v["net"],
			"ws_host":           v["host"],
			"ws_path":           v["path"],
			"grpc_service_name": v["path"],
			"insecure":          yes(v["allowInsecure"]),
		}, nil)
	}
	if t == "shadowsocks" {
		base, frag, _ := strings.Cut(rest, "#")
		base, q, _ := strings.Cut(base, "?")
		legacy := !strings.Contains(base, "@")
		if legacy {
			decoded := Decode(base)
			if decoded == "" {
				decoded = Decode(strings.TrimSuffix(base, "/"))
			}
			var embedded string
			base, embedded, _ = strings.Cut(decoded, "?")
			q = api.Or(q, embedded)
		}
		i := strings.LastIndex(base, "@")
		if i < 0 {
			return nil
		}
		creds, host := base[:i], strings.TrimRight(base[i+1:], "/")
		if !legacy && !strings.Contains(creds, ":") {
			creds = Decode(creds)
		} else if !legacy {
			var err error
			creds, err = url.PathUnescape(creds)
			if err != nil {
				return nil
			}
		}
		method, pwd, ok := strings.Cut(creds, ":")
		if !ok {
			return nil
		}
		line = "ss://" + url.UserPassword(method, pwd).String() + "@" + host + "?" + q + "#" + frag
	}
	u, e := url.Parse(line)
	if e != nil {
		return nil
	}
	q := u.Query()
	get := func(keys ...string) string {
		for _, k := range keys {
			if x := q.Get(k); x != "" {
				return x
			}
		}
		return ""
	}
	port := api.Int(u.Port())
	if u.Port() == "" && t == "hysteria2" {
		port = 443
	}
	user := u.User.Username()
	pass, has := u.User.Password()
	m := api.M{
		"type":               t,
		"tag":                api.Or(u.Fragment, fmt.Sprintf("%s-%s:%d", t, u.Hostname(), port)),
		"server":             u.Hostname(),
		"server_port":        port,
		"flow":               get("flow"),
		"tls_enabled":        strings.EqualFold(get("security"), "tls"),
		"reality_enabled":    strings.EqualFold(get("security"), "reality"),
		"reality_public_key": get("pbk", "public_key", "publicKey"),
		"reality_short_id":   get("sid", "short_id", "shortId"),
		"sni":                get("sni", "servername", "peer"),
		"insecure":           yes(get("allowInsecure", "insecure", "skip-cert-verify", "allow_insecure")),
		"alpn":               get("alpn"),
		"fingerprint":        get("fp", "client-fingerprint"),
		"transport_type":     get("type", "network", "net"),
		"ws_host":            get("host"),
		"ws_path":            get("path"),
		"grpc_service_name":  get("serviceName", "service_name", "path"),
		"disable_sni":        yes(get("disable_sni", "disable-sni")),
	}
	switch t {
	case "vless", "tuic":
		m["uuid"] = user
		m["password"] = pass
	case "socks", "http":
		m["username"] = user
		m["password"] = pass
	case "shadowsocks":
		m["method"] = user
		m["password"] = pass
		m["plugin"], m["plugin_opts"], _ = strings.Cut(get("plugin"), ";")
	default:
		if has {
			user += ":" + pass
		}
		m["password"] = api.Or(user, get("auth", "password"))
	}
	for _, k := range []string{
		"up",
		"down",
		"idle_session_check_interval",
		"idle_session_timeout",
		"min_idle_session",
		"obfs",
		"obfs-password",
		"pinSHA256",
		"ports",
		"congestion_control",
		"udp_relay_mode",
	} {
		m[k] = get(k, strings.ReplaceAll(k, "_", "-"))
	}
	m["pinSHA256"] = get("pinSHA256", "pinsha256")
	m["up"] = get("up", "upmbps", "up_mbps")
	m["down"] = get("down", "downmbps", "down_mbps")
	m["obfs-password"] = get("obfs-password", "obfs_password")
	m["ports"] = get("mport", "ports")
	m["congestion_control"] = get("congestion_control", "congestion-controller", "congestion_controller")
	return Build(m, nil)
}

func pluginName(name string) string {
	name = strings.ToLower(name)
	if name == "obfs" || name == "simple-obfs" {
		return "obfs-local"
	}
	return name
}

func pluginOptions(name string, raw any) string {
	if text, ok := raw.(string); ok {
		return strings.TrimSpace(text)
	}
	opts := api.Obj(raw)
	if opts == nil {
		return ""
	}
	parts := []string{}
	add := func(key, value string) {
		if value != "" {
			parts = append(parts, key+"="+value)
		}
	}
	switch name {
	case "obfs-local":
		add("obfs", api.Or(api.S(opts, "mode"), api.S(opts, "obfs")))
		add("obfs-host", api.Or(api.S(opts, "host"), api.S(opts, "obfs-host")))
	case "v2ray-plugin":
		add("mode", api.Or(api.S(opts, "mode"), "websocket"))
		if yes(opts["tls"]) {
			parts = append(parts, "tls")
		}
		add("host", api.S(opts, "host"))
		add("path", api.S(opts, "path"))
		if v, ok := opts["mux"]; ok && !yes(v) {
			add("mux", "0")
		}
		if yes(opts["skip-cert-verify"]) {
			add("skip-cert-verify", "true")
		}
	default:
		for _, key := range slices.Sorted(maps.Keys(opts)) {
			v := opts[key]
			if v == true {
				parts = append(parts, key)
			} else if v != nil && v != false {
				add(key, fmt.Sprint(v))
			}
		}
	}
	return strings.Join(parts, ";")
}

func Clash(p api.M) api.M {
	ws, real := api.Obj(api.Default(p["ws-opts"], p["ws_opts"])), api.Obj(api.Default(p["reality-opts"], p["reality_opts"]))
	m := api.Copy(p, "type", "server", "uuid", "password", "username", "flow", "alpn", "plugin", "obfs", "obfs-password", "ports", "up", "down", "min-idle-session", "idle-session-timeout", "idle-session-check-interval")
	m["tag"] = p["name"]
	m["server_port"] = p["port"]
	m["method"] = api.Or(api.S(p, "cipher"), api.S(p, "method"))
	if proto(api.S(p, "type")) == "shadowsocks" && m["method"] == "" {
		return nil
	}
	m["security"] = api.Default(p["cipher"], p["security"])
	if p["password"] == nil {
		m["password"] = p["auth"]
	}
	for _, k := range []string{"password", "username"} {
		if v := m[k]; v != nil {
			switch v.(type) {
			case int, float64:
				m[k] = fmt.Sprint(v)
			}
		}
	}
	m["ports"] = api.Default(p["ports"], p["mport"])
	m["up"] = api.Default(p["up"], p["up_mbps"])
	m["down"] = api.Default(p["down"], p["down_mbps"])
	m["obfs-password"] = api.Default(p["obfs-password"], p["obfs_password"])
	m["alter_id"] = api.Default(p["alterId"], p["alter-id"])
	m["tls_enabled"] = yes(p["tls"])
	m["sni"] = api.Or(api.S(p, "servername"), api.S(p, "sni"))
	m["insecure"] = yes(p["skip-cert-verify"])
	if proto(api.S(p, "type")) == "hysteria2" {
		m["pinSHA256"] = p["fingerprint"]
	} else {
		m["fingerprint"] = api.Or(api.S(p, "client-fingerprint"), api.S(p, "client_fingerprint"), api.S(p, "fingerprint"))
	}
	m["reality_public_key"] = api.Or(api.S(real, "public-key"), api.S(real, "public_key"))
	m["reality_enabled"] = m["reality_public_key"] != ""
	m["reality_short_id"] = api.Or(scalarString(real["short-id"]), scalarString(real["short_id"]))
	m["transport_type"] = p["network"]
	m["ws_host"] = api.Or(api.S(api.Obj(ws["headers"]), "Host"), api.S(api.Obj(ws["headers"]), "host"))
	m["ws_path"] = api.Or(api.S(ws, "path"), api.S(p, "ws-path"))
	grpc := api.Obj(api.Default(p["grpc-opts"], p["grpc_opts"]))
	m["grpc_service_name"] = api.Or(api.S(grpc, "grpc-service-name"), api.S(grpc, "service-name"), api.S(grpc, "grpc_service_name"), api.S(grpc, "service_name"))
	m["udp_relay_mode"] = api.Default(p["udp-relay-mode"], p["udp_relay_mode"])
	m["congestion_control"] = api.Default(p["congestion-controller"], p["congestion_control"])
	m["disable_sni"] = yes(api.Default(p["disable-sni"], p["disable_sni"]))
	if plugin := pluginName(api.S(p, "plugin")); plugin != "" {
		m["plugin"] = plugin
		m["plugin_opts"] = pluginOptions(plugin, api.Default(p["plugin-opts"], p["plugin_opts"]))
	}
	if proto(api.S(p, "type")) == "socks" {
		if v, exists := p["udp"]; exists && !yes(v) {
			m["socks_tcp_only"] = true
		}
	}
	o := Build(m, nil)
	if o == nil {
		return nil
	}
	o["detour"] = api.Default(p["dialer-proxy"], p["dialer_proxy"])
	NormalizeSubscriptionDetour(o)
	if tr := api.Obj(o["transport"]); tr["type"] == "ws" {
		if h := api.Obj(ws["headers"]); len(h) > 0 {
			tr["headers"] = h
		}
		if n := api.Int(ws["max-early-data"]); n > 0 {
			tr["max_early_data"] = n
		}
		put(tr, "early_data_header_name", api.S(ws, "early-data-header-name"))
	}
	return o
}

var speed = regexp.MustCompile(`(?i)^([0-9]+(?:[.][0-9]+)?)\s*([gkm]?)`)

func mbps(v any) int {
	a := speed.FindStringSubmatch(fmt.Sprint(v))
	if a == nil {
		return 0
	}
	n, _ := strconv.ParseFloat(a[1], 64)
	switch strings.ToLower(a[2]) {
	case "g":
		n *= 1000
	case "k":
		n = max(1, n/1000)
	}
	return int(math.Round(n))
}

func ports(v any) []string {
	out := []string{}
	values := api.Arr(v)
	if values == nil {
		values = []any{v}
	}
	for _, x := range values {
		for _, part := range strings.Fields(strings.NewReplacer(",", " ", "/", " ", "-", ":").Replace(fmt.Sprint(x))) {
			l, h, ok := strings.Cut(part, ":")
			if !ok {
				h = l
			}
			a, b := api.Int(l), api.Int(h)
			if min(a, b) > 0 && max(a, b) <= 65535 {
				out = append(out, fmt.Sprintf("%d:%d", min(a, b), max(a, b)))
			}
		}
	}
	return out
}

func Build(m, old api.M) api.M {
	t := proto(api.S(m, "type"))
	port := api.Int(m["server_port"])
	tag, host := api.S(m, "tag"), api.S(m, "server")
	if tag == "" || host == "" || port < 1 || port > 65535 || strings.ContainsAny(tag+host, "\r\n\x00") {
		return nil
	}
	via, issue := nodeDetour(m, old)
	if issue != "" {
		return nil
	}
	if t != api.S(old, "type") {
		old = nil
	}
	o := api.M{"type": t, "server": host, "server_port": port, "tag": tag}
	secret := func(k string) string {
		v, _ := m[k].(string)
		if v == "" {
			v, _ = old[k].(string)
		}
		put(o, k, v)
		return v
	}
	switch t {
	case "tuic", "vmess", "vless":
		if secret("uuid") == "" {
			return nil
		}
	case "anytls", "hysteria2", "trojan", "shadowsocks":
		if secret("password") == "" {
			return nil
		}
	case "http", "socks":
		u := secret("username")
		pw := secret("password")
		if t == "socks" {
			if (strings.TrimSpace(u) == "") != (strings.TrimSpace(pw) == "") {
				return nil
			}
			if (u != "" || pw != "") && (strings.TrimSpace(u) == "" || strings.TrimSpace(pw) == "") {
				return nil
			}
			if m["socks_tcp_only"] == true || (m["socks_tcp_only"] == nil && strings.EqualFold(api.S(old, "network"), "tcp")) {
				o["network"] = "tcp"
			}
		}
	default:
		return nil
	}
	switch t {
	case "tuic":
		secret("password")
		cc := strings.ReplaceAll(strings.ToLower(api.Or(api.S(m, "congestion_control"), api.S(old, "congestion_control"))), "-", "_")
		if cc == "cubic" || cc == "new_reno" || cc == "bbr" {
			o["congestion_control"] = cc
		}
		mode := strings.ToLower(api.Or(api.S(m, "udp_relay_mode"), api.S(old, "udp_relay_mode")))
		if mode == "native" || mode == "quic" {
			o["udp_relay_mode"] = mode
		}
	case "vless":
		put(o, "flow", api.S(m, "flow"))
	case "vmess":
		o["security"] = strings.ToLower(api.Or(api.S(m, "security"), api.S(old, "security"), "auto"))
		o["alter_id"] = api.Int(api.Default(m["alter_id"], old["alter_id"]))
	case "shadowsocks":
		o["method"] = api.Or(api.S(m, "method"), api.S(old, "method"), "aes-256-gcm")
		pl := pluginName(api.Or(api.S(m, "plugin"), api.S(old, "plugin")))
		put(o, "plugin", pl)
		put(o, "plugin_opts", api.Or(api.S(m, "plugin_opts"), api.S(old, "plugin_opts")))
	case "hysteria2":
		for k, v := range api.Copy(old, "_tls_pin_sha256", "obfs", "server_ports", "up_mbps", "down_mbps") {
			o[k] = v
		}
		put(o, "_tls_pin_sha256", api.S(m, "pinSHA256"))
		if x := strings.ToLower(api.S(m, "obfs")); x != "" && x != "none" {
			o["obfs"] = api.M{"type": x, "password": api.S(m, "obfs-password")}
		}
		if x := ports(m["ports"]); len(x) > 0 {
			o["server_ports"] = x
		}
		for _, k := range []string{"up", "down"} {
			if v := mbps(m[k]); v > 0 {
				o[k+"_mbps"] = v
			}
		}
	case "anytls":
		for _, k := range []string{"idle_session_check_interval", "idle_session_timeout", "min_idle_session"} {
			x := api.Or(api.S(m, k), api.S(m, strings.ReplaceAll(k, "_", "-")), api.S(old, k))
			if k == "min_idle_session" {
				if n := api.Int(api.Default(m[k], api.Default(m["min-idle-session"], old[k]))); n > 0 {
					o[k] = n
				}
			} else if x != "" {
				if api.Int(x) > 0 {
					x += "s"
				}
				o[k] = x
			}
		}
	}
	if t != "shadowsocks" && ((m["tls_enabled"] != false && t != "http" && t != "socks") || m["tls_enabled"] == true || m["reality_enabled"] == true || slices.Contains([]string{"hysteria2", "tuic", "trojan", "anytls"}, t)) {
		tls := api.M{"enabled": true}
		put(tls, "server_name", api.S(m, "sni"))
		for _, k := range []string{"insecure", "disable_sni"} {
			if yes(m[k]) {
				tls[k] = true
			}
		}
		alpn := api.Strings(m["alpn"])
		if s := api.S(m, "alpn"); s != "" {
			alpn = strings.Fields(strings.ReplaceAll(s, ",", " "))
		}
		if len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		fp := api.S(m, "fingerprint")
		if t == "vless" && m["reality_enabled"] == true {
			prev := api.Obj(api.Obj(old["tls"])["reality"])
			real := api.M{"enabled": true}
			for _, k := range []string{"public_key", "short_id"} {
				put(real, k, api.Or(api.S(m, "reality_"+k), api.S(prev, k)))
			}
			tls["reality"] = real
			fp = api.Or(fp, "chrome")
		}
		if fp != "" && t != "tuic" && t != "hysteria2" {
			tls["utls"] = api.M{"enabled": true, "fingerprint": fp}
		}
		o["tls"] = tls
	}
	if t == "vless" || t == "vmess" || t == "trojan" {
		switch strings.ToLower(api.S(m, "transport_type")) {
		case "ws":
			tr := api.M{"type": "ws"}
			put(tr, "path", api.S(m, "ws_path"))
			if h := api.S(m, "ws_host"); h != "" {
				tr["headers"] = api.M{"Host": h}
			}
			o["transport"] = tr
		case "grpc":
			tr := api.M{"type": "grpc"}
			put(tr, "service_name", api.S(m, "grpc_service_name"))
			o["transport"] = tr
		}
	}
	put(o, "detour", via)
	return o
}
