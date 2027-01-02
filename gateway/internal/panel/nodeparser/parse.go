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
	"policygate/gateway/pkg/render"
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

func parseStrictBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1", "yes":
			return true, true
		case "false", "0", "no":
			return false, true
		}
	}
	return false, false
}

func parseStrictInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), true
	case float64:
		if x == float64(int(x)) {
			return int(x), true
		}
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		n, err := strconv.Atoi(s)
		return n, err == nil
	}
	return 0, false
}

func unquoteSurgeToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		q := s[0]
		inner := s[1 : len(s)-1]
		var out strings.Builder
		out.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) && (inner[i+1] == q || inner[i+1] == '\\') {
				i++
			}
			out.WriteByte(inner[i])
		}
		return strings.TrimSpace(out.String())
	}
	return s
}

// IsPlainProxyInput 判断批量粘贴或外部订阅文本是否已为明文 URI 或原生 Surge Snell 节点声明，
// 避免明文 Surge 配置行因不含 "://" 而被误送入 Base64 解码清空。
func IsPlainProxyInput(raw string) bool {
	if strings.Contains(raw, "://") {
		return true
	}
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") || (strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")) {
			continue
		}
		lhs, rhs, ok := render.CutSurgeField(s, '=')
		if !ok || unquoteSurgeToken(lhs) == "" {
			continue
		}
		first, _, _ := render.CutSurgeField(rhs, ',')
		if strings.EqualFold(unquoteSurgeToken(first), "snell") {
			return true
		}
	}
	return false
}

func parseSurgeSnellLine(line string) api.M {
	lhs, rhs, ok := render.CutSurgeField(strings.TrimSpace(line), '=')
	if !ok {
		return nil
	}
	tag := unquoteSurgeToken(lhs)
	if tag == "" || strings.HasPrefix(tag, "#") || strings.HasPrefix(tag, ";") {
		return nil
	}
	tokens := []string{}
	for rhs != "" {
		tok, rest, hasMore := render.CutSurgeField(rhs, ',')
		tokens = append(tokens, tok)
		if !hasMore {
			break
		}
		rhs = rest
	}
	if len(tokens) < 4 || !strings.EqualFold(unquoteSurgeToken(tokens[0]), "snell") {
		return nil
	}
	host := unquoteSurgeToken(tokens[1])
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	port, ok := parseStrictInt(unquoteSurgeToken(tokens[2]))
	if !ok || port < 1 || port > 65535 {
		return nil
	}
	m := api.M{
		"type":        "snell",
		"tag":         tag,
		"server":      host,
		"server_port": port,
	}
	seenKeys := map[string]bool{}
	for _, rawTok := range tokens[3:] {
		if strings.TrimSpace(rawTok) == "" {
			continue
		}
		rk, rv, hasEq := render.CutSurgeField(rawTok, '=')
		if !hasEq {
			return nil
		}
		k := strings.ToLower(strings.TrimSpace(rk))
		canonKey := k
		switch canonKey {
		case "fast-open":
			canonKey = "tfo"
		case "underlying_proxy":
			canonKey = "underlying-proxy"
		}
		if seenKeys[canonKey] {
			return nil
		}
		seenKeys[canonKey] = true
		v := unquoteSurgeToken(rv)
		switch k {
		case "psk":
			m["psk"] = v
		case "version":
			m["version"] = v
		case "reuse":
			b, ok := parseStrictBool(v)
			if !ok {
				return nil
			}
			m["reuse"] = b
		case "tfo", "fast-open":
			b, ok := parseStrictBool(v)
			if !ok {
				return nil
			}
			m["tfo"] = b
		case "udp-port":
			up, ok := parseStrictInt(v)
			if !ok || up < 1 || up > 65535 {
				return nil
			}
			m["udp_port"] = up
		case "obfs":
			m["snell_obfs"] = v
		case "obfs-host":
			m["obfs_host"] = v
		case "obfs-uri":
			m["obfs_uri"] = v
		case "mode":
			m["snell_mode"] = v
		case "dns-ip-preference":
			m["dns_ip_preference"] = v
		case "underlying-proxy", "underlying_proxy":
			if v != "" {
				m["detour"] = v
			}
		case "udp-relay":
			if _, ok := parseStrictBool(v); !ok {
				return nil
			}
		default:
			return nil
		}
	}
	return Build(m, nil)
}

func parseSnellURI(line string) api.M {
	u, err := url.Parse(strings.TrimSpace(line))
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return nil
	}
	port, ok := parseStrictInt(u.Port())
	if !ok || port < 1 || port > 65535 {
		return nil
	}
	q := u.Query()
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
		if pw, has := u.User.Password(); has {
			psk += ":" + pw
		}
	}
	if psk == "" {
		psk = q.Get("psk")
	}
	firstPresent := func(keys ...string) (string, bool) {
		for _, k := range keys {
			if q.Has(k) {
				return q.Get(k), true
			}
		}
		return "", false
	}
	m := api.M{
		"type":        "snell",
		"tag":         api.Or(u.Fragment, fmt.Sprintf("snell-%s:%d", u.Hostname(), port)),
		"server":      u.Hostname(),
		"server_port": port,
		"psk":         psk,
	}
	if v, has := firstPresent("version", "v"); has {
		if strings.TrimSpace(v) == "" {
			return nil
		}
		m["version"] = v
	}
	if v, has := firstPresent("reuse"); has {
		b, ok := parseStrictBool(v)
		if !ok {
			return nil
		}
		m["reuse"] = b
	}
	if v, has := firstPresent("tfo", "fast-open", "fast_open"); has {
		b, ok := parseStrictBool(v)
		if !ok {
			return nil
		}
		m["tfo"] = b
	}
	if v, has := firstPresent("udp-port", "udp_port"); has {
		up, ok := parseStrictInt(v)
		if !ok || up < 1 || up > 65535 {
			return nil
		}
		m["udp_port"] = up
	}
	if v, has := firstPresent("obfs", "obfs-mode", "obfs_mode"); has {
		m["snell_obfs"] = v
	}
	if v, has := firstPresent("obfs-host", "obfs_host", "host"); has {
		m["obfs_host"] = v
	}
	if v, has := firstPresent("obfs-uri", "obfs_uri", "path"); has {
		m["obfs_uri"] = v
	}
	if v, has := firstPresent("mode"); has {
		m["snell_mode"] = v
	}
	if v, has := firstPresent("dns-ip-preference", "dns_ip_preference"); has {
		m["dns_ip_preference"] = v
	}
	if v, has := firstPresent("detour", "underlying-proxy", "underlying_proxy", "dialer-proxy"); has && strings.TrimSpace(v) != "" {
		m["detour"] = v
	}
	return Build(m, nil)
}

func Parse(line string) api.M {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(line), "://")
	if !ok {
		return parseSurgeSnellLine(line)
	}
	t := proto(scheme)
	if t == "snell" {
		return parseSnellURI(line)
	}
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
		if api.S(m, "plugin") == "" {
			if stls := get("shadow-tls", "shadow_tls"); stls != "" {
				m["plugin"] = "shadow-tls"
				m["plugin_opts"] = stls
			}
		}
		if pluginName(api.S(m, "plugin")) == "shadow-tls" {
			m["plugin_opts"] = pluginOptions("shadow-tls", m["plugin_opts"])
		}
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
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "obfs", "simple-obfs":
		return "obfs-local"
	case "shadow-tls", "shadowtls":
		return "shadow-tls"
	}
	return name
}

func decodeShadowTLSOptsJSON(raw string) api.M {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	var m api.M
	if strings.HasPrefix(s, "{") && json.Unmarshal([]byte(s), &m) == nil && m != nil {
		return m
	}
	if strings.Contains(s, ";") {
		return nil
	}
	if idx := strings.IndexByte(s, '='); idx >= 0 && strings.Trim(s[idx:], "=") != "" {
		return nil
	}
	if decoded := Decode(s); decoded != "" && json.Unmarshal([]byte(decoded), &m) == nil && m != nil {
		return m
	}
	return nil
}

func serializeShadowTLSOpts(pairs [][2]string) string {
	needsJSON := false
	for _, kv := range pairs {
		if strings.ContainsAny(kv[1], ";\r\n") {
			needsJSON = true
			break
		}
	}
	if needsJSON {
		m := api.M{}
		for _, kv := range pairs {
			m[kv[0]] = kv[1]
		}
		if b, err := json.Marshal(m); err == nil {
			return string(b)
		}
	}
	parts := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		parts = append(parts, kv[0]+"="+kv[1])
	}
	return strings.Join(parts, ";")
}

func mergeShadowTLSFingerprint(opts, fp string) string {
	fp = strings.TrimSpace(fp)
	if fp == "" || render.ParseShadowTLSPluginOpts(opts).ClientFingerprint != "" {
		return opts
	}
	if m := decodeShadowTLSOptsJSON(opts); m != nil {
		m["client-fingerprint"] = fp
		if b, err := json.Marshal(m); err == nil {
			return string(b)
		}
	}
	if strings.ContainsAny(fp, ";\r\n") {
		spec := render.ParseShadowTLSPluginOpts(opts)
		m := api.M{"client-fingerprint": fp}
		if spec.Host != "" {
			m["host"] = spec.Host
		}
		if spec.Password != "" {
			m["password"] = spec.Password
		}
		if spec.Version > 0 {
			m["version"] = spec.Version
		}
		if len(spec.ALPN) > 0 {
			m["alpn"] = strings.Join(spec.ALPN, ",")
		}
		if spec.SkipCertVerify {
			m["skip-cert-verify"] = true
		}
		if b, err := json.Marshal(m); err == nil {
			return string(b)
		}
	}
	if opts != "" {
		return opts + ";client-fingerprint=" + fp
	}
	return "client-fingerprint=" + fp
}

// ShadowTLSPluginOptsFromOutbound serializes a sing-box shadowtls outbound
// into canonical plugin_opts format for single-node storage.
func ShadowTLSPluginOptsFromOutbound(st api.M) string {
	if st == nil {
		return ""
	}
	tls := api.Obj(st["tls"])
	if tls["enabled"] != true {
		return ""
	}
	opts := api.M{}
	put(opts, "host", api.S(tls, "server_name"))
	if pw := scalarString(st["password"]); pw != "" {
		opts["password"] = pw
	}
	if v, exists := st["version"]; exists && v != nil {
		opts["version"] = v
	}
	if fp := api.S(api.Obj(tls["utls"]), "fingerprint"); fp != "" {
		opts["client-fingerprint"] = fp
	}
	if alpn := api.Strings(tls["alpn"]); len(alpn) > 0 {
		opts["alpn"] = strings.Join(alpn, ",")
	}
	if yes(tls["insecure"]) {
		opts["skip-cert-verify"] = true
	}
	return pluginOptions("shadow-tls", opts)
}

func pluginOptions(name string, raw any) string {
	if text, ok := raw.(string); ok {
		text = strings.TrimSpace(text)
		if name == "shadow-tls" {
			if m := decodeShadowTLSOptsJSON(text); m != nil {
				raw = m
			} else {
				return text
			}
		} else {
			return text
		}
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
	case "shadow-tls":
		pairs := [][2]string{}
		addPair := func(key, value string) {
			if value != "" {
				pairs = append(pairs, [2]string{key, value})
			}
		}
		addPair("host", api.Or(api.S(opts, "host"), api.S(opts, "sni")))
		addPair("password", scalarString(api.Default(opts["password"], opts["passwd"])))
		rawVer, hasVer := opts["version"]
		if !hasVer {
			rawVer, hasVer = opts["v"]
		}
		if hasVer && rawVer != nil {
			verStr := scalarString(rawVer)
			if verStr == "" {
				verStr = fmt.Sprint(rawVer)
				if verStr == "" {
					verStr = "invalid"
				}
			}
			addPair("version", verStr)
		}
		addPair("client-fingerprint", api.Or(api.S(opts, "client-fingerprint"), api.S(opts, "client_fingerprint"), api.S(opts, "fingerprint"), api.S(opts, "fp")))
		if rawALPN := opts["alpn"]; rawALPN != nil {
			if list := api.Strings(rawALPN); len(list) > 0 {
				addPair("alpn", strings.Join(list, ","))
			} else {
				addPair("alpn", scalarString(rawALPN))
			}
		}
		if rawSkip := api.Default(opts["skip-cert-verify"], api.Default(opts["skip_cert_verify"], opts["insecure"])); rawSkip != nil {
			if b, ok := parseStrictBool(rawSkip); ok {
				if b {
					addPair("skip-cert-verify", "true")
				}
			} else {
				skipStr := scalarString(rawSkip)
				if skipStr == "" {
					skipStr = fmt.Sprint(rawSkip)
				}
				addPair("skip-cert-verify", skipStr)
			}
		}
		return serializeShadowTLSOpts(pairs)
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
		opts := pluginOptions(plugin, api.Default(p["plugin-opts"], p["plugin_opts"]))
		if plugin == "shadow-tls" {
			opts = mergeShadowTLSFingerprint(opts, api.S(m, "fingerprint"))
		}
		m["plugin_opts"] = opts
	}
	if proto(api.S(p, "type")) == "socks" {
		if v, exists := p["udp"]; exists && !yes(v) {
			m["socks_tcp_only"] = true
		}
	}
	if proto(api.S(p, "type")) == "snell" {
		delete(m, "obfs")
		if v, exists := p["psk"]; exists && v != nil {
			switch x := v.(type) {
			case string:
				m["psk"] = x
			case int, int64, uint64, float64:
				m["psk"] = scalarString(x)
			default:
				return nil
			}
		}
		if v, exists := p["version"]; exists && v != nil {
			m["version"] = v
		}
		if v, exists := p["reuse"]; exists && v != nil {
			b, ok := parseStrictBool(v)
			if !ok {
				return nil
			}
			m["reuse"] = b
		}
		if rawTFO := api.Default(p["tfo"], p["fast-open"]); rawTFO != nil {
			b, ok := parseStrictBool(rawTFO)
			if !ok {
				return nil
			}
			m["tfo"] = b
		}
		if rawUP := api.Default(p["udp-port"], p["udp_port"]); rawUP != nil {
			m["udp_port"] = rawUP
		}
		if v, exists := p["mode"]; exists && v != nil {
			m["snell_mode"] = v
		}
		if rawPref := api.Default(p["dns-ip-preference"], p["dns_ip_preference"]); rawPref != nil {
			m["dns_ip_preference"] = rawPref
		} else if ver, okVer := parseStrictInt(p["version"]); okVer && ver == 6 {
			if rawIPVer := api.Default(p["ip-version"], p["ip_version"]); rawIPVer != nil {
				if mapped := map[string]string{
					"ipv4-prefer": "prefer-ipv4",
					"ipv6-prefer": "prefer-ipv6",
					"ipv4":        "ipv4-only",
					"ipv6":        "ipv6-only",
					"dual":        "default",
				}[strings.ToLower(strings.TrimSpace(api.Str(rawIPVer)))]; mapped != "" {
					m["dns_ip_preference"] = mapped
				}
			}
		}
		if v, exists := p["userkey"]; exists && v != nil {
			switch x := v.(type) {
			case string:
				m["userkey"] = x
			case int, int64, uint64, float64:
				m["userkey"] = scalarString(x)
			default:
				return nil
			}
		}
		if rawObfs := api.Default(p["obfs-opts"], p["obfs_opts"]); rawObfs != nil {
			ob := api.Obj(rawObfs)
			if ob == nil {
				return nil
			}
			if v, exists := ob["mode"]; exists && v != nil {
				s, ok := v.(string)
				if !ok {
					return nil
				}
				m["snell_obfs"] = s
			}
			if v, exists := ob["host"]; exists && v != nil {
				s, ok := v.(string)
				if !ok {
					return nil
				}
				m["obfs_host"] = s
			}
			if v, exists := ob["uri"]; exists && v != nil {
				s, ok := v.(string)
				if !ok {
					return nil
				}
				m["obfs_uri"] = s
			}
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
	case "snell":
		if rawPSK, exists := m["psk"]; exists && rawPSK != nil {
			s, ok := rawPSK.(string)
			if !ok {
				return nil
			}
			m = maps.Clone(m)
			m["psk"] = strings.TrimSpace(s)
		}
		if strings.TrimSpace(secret("psk")) == "" {
			return nil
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
	case "snell":
		if !buildSnellFields(o, m, old) {
			return nil
		}
	}
	if t != "shadowsocks" && t != "snell" && ((m["tls_enabled"] != false && t != "http" && t != "socks") || m["tls_enabled"] == true || m["reality_enabled"] == true || slices.Contains([]string{"hysteria2", "tuic", "trojan", "anytls"}, t)) {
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

func buildSnellFields(o, m, old api.M) bool {
	ver := 1
	rawVer, hasVer := m["snell_version"]
	if !hasVer {
		rawVer, hasVer = m["version"]
	}
	if hasVer && rawVer != nil && rawVer != "" {
		v, ok := parseStrictInt(rawVer)
		if !ok || v < 1 || v > 6 {
			return false
		}
		ver = v
	} else if old != nil && old["version"] != nil {
		v, ok := parseStrictInt(old["version"])
		if !ok || v < 1 || v > 6 {
			return false
		}
		ver = v
	}
	o["version"] = ver

	pickStr := func(keys []string, oldKey string, inherit bool) (string, bool) {
		for _, k := range keys {
			if v, exists := m[k]; exists {
				if v == nil {
					return "", true
				}
				s, ok := v.(string)
				if !ok {
					return "", false
				}
				return strings.TrimSpace(s), true
			}
		}
		if inherit && old != nil {
			return strings.TrimSpace(api.S(old, oldKey)), true
		}
		return "", true
	}

	if rawR, hasR := m["reuse"]; hasR {
		if rawR != nil && rawR != "" {
			b, ok := parseStrictBool(rawR)
			if !ok {
				return false
			}
			o["reuse"] = b
		}
	} else if old != nil {
		if b, ok := old["reuse"].(bool); ok {
			o["reuse"] = b
		}
	}

	if rawT, hasT := m["tfo"]; hasT {
		if rawT != nil && rawT != "" {
			b, ok := parseStrictBool(rawT)
			if !ok {
				return false
			}
			if b {
				o["tfo"] = true
			}
		}
	} else if old != nil && old["tfo"] == true {
		o["tfo"] = true
	}

	if rawUP, hasUP := m["udp_port"]; hasUP {
		if rawUP != nil && rawUP != "" && rawUP != 0 && rawUP != float64(0) {
			up, ok := parseStrictInt(rawUP)
			if !ok || up < 1 || up > 65535 {
				return false
			}
			o["udp_port"] = up
		}
	} else if old != nil && old["udp_port"] != nil {
		up, ok := parseStrictInt(old["udp_port"])
		if !ok || up < 1 || up > 65535 {
			return false
		}
		o["udp_port"] = up
	}

	canInheritObfs := ver <= 5 && !(ver >= 4 && strings.EqualFold(api.S(old, "obfs"), "tls"))
	ob, ok := pickStr([]string{"snell_obfs", "obfs"}, "obfs", canInheritObfs)
	if !ok {
		return false
	}
	ob = strings.ToLower(ob)
	if ob == "none" || ob == "off" {
		ob = ""
	}
	obHost, ok := pickStr([]string{"obfs_host"}, "obfs_host", canInheritObfs && ob != "")
	if !ok {
		return false
	}
	obURI, ok := pickStr([]string{"obfs_uri"}, "obfs_uri", canInheritObfs && ob == "http")
	if !ok {
		return false
	}
	put(o, "obfs", ob)
	put(o, "obfs_host", obHost)
	put(o, "obfs_uri", obURI)

	canInheritV6 := ver == 6
	userKey, ok := pickStr([]string{"userkey"}, "userkey", canInheritV6)
	if !ok {
		return false
	}
	if userKey != "" && (!canInheritV6 || len(userKey) > 255) {
		return false
	}
	put(o, "userkey", userKey)
	mode, ok := pickStr([]string{"snell_mode", "mode"}, "mode", canInheritV6)
	if !ok {
		return false
	}
	pref, ok := pickStr([]string{"dns_ip_preference"}, "dns_ip_preference", canInheritV6)
	if !ok {
		return false
	}
	put(o, "mode", strings.ToLower(mode))
	put(o, "dns_ip_preference", strings.ToLower(pref))

	if userKey != "" {
		return render.SingboxSnellCompatible(snellSpecFromMap(o)) || render.ClashSnellCompatible(snellSpecFromMap(o))
	}
	return render.SurgeSnellCompatible(snellSpecFromMap(o))
}

// NormalizeSingboxSnellOutbound 将外部 sing-box JSON 订阅中的原生 snell 出站字段
// （obfs_mode / tcp_fast_open / domain_strategy）归一化为面板统一存储结构。
func NormalizeSingboxSnellOutbound(o api.M) api.M {
	if o == nil || !strings.EqualFold(api.S(o, "type"), "snell") {
		return o
	}
	out := maps.Clone(o)
	out["type"] = "snell"
	if out["obfs"] == nil && out["obfs_mode"] != nil {
		if ob, ok := out["obfs_mode"].(string); ok {
			ob = strings.ToLower(strings.TrimSpace(ob))
			if ob != "" && ob != "none" {
				out["obfs"] = ob
			}
			delete(out, "obfs_mode")
		}
	}
	if out["tfo"] == nil && out["tcp_fast_open"] != nil {
		if b, ok := out["tcp_fast_open"].(bool); ok {
			if b {
				out["tfo"] = true
			}
			delete(out, "tcp_fast_open")
		}
	}
	if ver, ok := parseStrictInt(out["version"]); ok && ver == 6 && out["dns_ip_preference"] == nil {
		rawStrat := api.S(out, "domain_strategy")
		if rawStrat == "" {
			rawStrat = api.S(api.Obj(out["domain_resolver"]), "strategy")
		}
		if mapped := map[string]string{
			"prefer_ipv4": "prefer-ipv4",
			"prefer_ipv6": "prefer-ipv6",
			"ipv4_only":   "ipv4-only",
			"ipv6_only":   "ipv6-only",
		}[strings.ToLower(strings.TrimSpace(rawStrat))]; mapped != "" {
			out["dns_ip_preference"] = mapped
		}
	}
	return out
}
