package render

import (
	"strconv"
	"strings"
)

func plugin(n obj) (string, obj) {
	name := n.low("plugin")
	kv := newObj()
	for _, part := range strings.Split(n.s("plugin_opts"), ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if ok {
			kv.set(strings.TrimSpace(k), strings.TrimSpace(v))
		} else {
			kv.set(k, true)
		}
	}
	switch name {
	case "obfs", "obfs-local", "simple-obfs":
		o := newObj()
		o.optional("mode", kv, "obfs")
		o.optional("host", kv, "obfs-host")
		return "obfs", o
	case "v2ray-plugin":
		o := newObj("mode", kv.or("mode", "websocket"))
		if kv.truth("tls") {
			o.set("tls", true)
		}
		o.optional("host", kv, "host")
		o.optional("path", kv, "path")
		if kv.s("mux") == "0" || kv.s("mux") == "false" {
			o.set("mux", false)
		}
		if kv.s("skip-cert-verify") == "true" {
			o.set("skip-cert-verify", true)
		}
		return name, o
	}
	return name, kv
}

var clashTypes = names("shadowsocks", "vmess", "trojan", "vless", "hysteria2", "tuic", "anytls")

func clashCompatible(n obj) bool {
	return clashTypes[strings.ToLower(n.s("type"))] && n.truth("server") && n.truth("server_port")
}

func clashProxy(n obj) obj {
	t := strings.ToLower(n.s("type"))
	p := newObj("name", n.s("tag"), "server", n.get("server"), "port", n.get("server_port"), "type", t)
	switch t {
	case "shadowsocks":
		p.set("type", "ss", "cipher", n.or("method", "aes-256-gcm"), "password", n.s("password"), "udp", true)
		if name, opts := plugin(n); name != "" {
			p.set("plugin", name)
			if len(opts.keys) > 0 {
				p.set("plugin-opts", opts)
			}
		}
	case "vmess":
		p.set("uuid", n.s("uuid"), "alterId", n.num("alter_id", 0), "cipher", n.or("security", "auto"), "udp", true)
	case "vless":
		p.set("uuid", n.s("uuid"), "udp", true)
		p.optional("flow", n, "flow")
	case "tuic":
		p.set("uuid", n.s("uuid"))
		p.optional("password", n, "password")
		p.set("udp", true)
	default:
		if t == "hysteria2" {
			p.optional("fingerprint", n, "_tls_pin_sha256")
		}
		p.set("password", n.s("password"), "udp", true)
	}
	tls := n.sub("tls")
	explicit := t == "vmess" || t == "vless"
	if t != "shadowsocks" && tls != nil && (!explicit || tls.truth("enabled")) {
		if explicit {
			p.set("tls", true)
			p.optional("servername", tls, "server_name")
		} else {
			p.optional("sni", tls, "server_name")
		}
		if tls.truth("insecure") {
			p.set("skip-cert-verify", true)
		}
		if t == "tuic" && tls.truth("disable_sni") {
			p.set("disable-sni", true)
		}
		if len(tls.arr("alpn")) > 0 {
			p.set("alpn", tls.arr("alpn"))
		}
		if reality := tls.sub("reality"); t == "vless" && reality.truth("enabled") {
			opts := newObj()
			opts.optional("public-key", reality, "public_key")
			opts.optional("short-id", reality, "short_id")
			if len(opts.keys) > 0 {
				p.set("reality-opts", opts)
			}
		}
		if t != "tuic" && t != "hysteria2" {
			p.optional("client-fingerprint", tls.sub("utls"), "fingerprint")
		}
	}
	switch t {
	case "vmess", "vless", "trojan":
		tr := n.sub("transport")
		opts := newObj()
		switch tr.s("type") {
		case "ws":
			p.set("network", "ws")
			opts.optional("path", tr, "path")
			opts.optional("headers", tr, "headers")
		case "grpc":
			p.set("network", "grpc")
			opts.optional("grpc-service-name", tr, "service_name")
		}
		if len(opts.keys) > 0 {
			p.set(tr.s("type")+"-opts", opts)
		}
	case "hysteria2":
		if ob := n.sub("obfs"); ob.truth("type") {
			p.set("obfs", ob.s("type"))
			p.optional("obfs-password", ob, "password")
		}
		if ports := n.list("server_ports"); len(ports) > 0 {
			p.set("ports", strings.ReplaceAll(strings.Join(ports, ","), ":", "-"))
		}
		for _, k := range []string{"up", "down"} {
			if n.num(k+"_mbps", 0) > 0 {
				p.set(k, n.s(k+"_mbps")+" Mbps")
			}
		}
	case "tuic":
		if n.truth("congestion_control") {
			p.set("congestion-controller", strings.ReplaceAll(n.s("congestion_control"), "_", "-"))
		}
		p.optional("udp-relay-mode", n, "udp_relay_mode")
	case "anytls":
		for _, k := range []string{"idle_session_check_interval", "idle_session_timeout"} {
			if n.truth(k) {
				p.set(strings.ReplaceAll(k, "_", "-"), seconds(n.get(k), 30))
			}
		}
		if v, ok := n.get("min_idle_session").(float64); ok {
			p.set("min-idle-session", v)
		}
	}
	p.optional("dialer-proxy", n, "detour")
	return p
}

func portNumber(v any) int {
	s := strings.TrimSpace(str(v))
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

func surgeCompatible(n obj) bool {
	if n.trim("server") == "" || portNumber(n.get("server_port")) == 0 {
		return false
	}
	switch n.low("type") {
	case "trojan", "vmess":
		t := n.sub("transport").low("type")
		return t == "" || t == "ws"
	case "shadowsocks":
		m := n.low("method")
		if strings.HasPrefix(m, "2022-") && m != "2022-blake3-aes-128-gcm" && m != "2022-blake3-aes-256-gcm" {
			return false
		}
		switch n.low("plugin") {
		case "", "obfs", "obfs-local", "simple-obfs":
			return true
		}
	case "hysteria2":
		return !n.truth("_tls_pin_sha256") && n.sub("obfs").trim("type") == ""
	case "anytls":
		return true
	}
	return false
}

func surgeProxy(n obj) string {
	t := n.low("type")
	parts := []string{t, n.s("server"), strconv.Itoa(portNumber(n.get("server_port")))}
	tls, tr := n.sub("tls"), n.sub("transport")
	add := func(s string) { parts = append(parts, s) }
	switch t {
	case "shadowsocks":
		parts[0] = "ss"
		add("encrypt-method=" + n.or("method", "aes-256-gcm"))
		add("password=" + n.s("password"))
		add("udp-relay=true")
		if name, o := plugin(n); name == "obfs" {
			if o.truth("mode") {
				add("obfs=" + o.s("mode"))
			}
			if o.truth("host") {
				add("obfs-host=" + o.s("host"))
			}
		}
	case "vmess":
		add("username=" + n.s("uuid"))
		add("vmess-aead=true")
		if tls.truth("enabled") {
			add("tls=true")
		}
	default:
		add("password=" + n.s("password"))
		if t == "trojan" {
			add("skip-cert-verify=" + strconv.FormatBool(tls.truth("insecure")))
		}
	}
	if t != "shadowsocks" && (t != "vmess" || tls.truth("enabled")) {
		if tls.truth("server_name") {
			add("sni=" + tls.s("server_name"))
		}
		if t != "trojan" && tls.truth("insecure") {
			add("skip-cert-verify=true")
		}
	}
	if (t == "vmess" || t == "trojan") && tr.s("type") == "ws" {
		add("ws=true")
		if tr.truth("path") {
			add("ws-path=" + tr.s("path"))
		}
		h := tr.sub("headers")
		if host := h.or("Host", h.s("host")); host != "" {
			add("ws-headers=Host:" + host)
		}
	}
	if t == "hysteria2" && n.num("down_mbps", 0) > 0 {
		add("download-bandwidth=" + n.s("down_mbps"))
	}
	if n.truth("detour") {
		add("underlying-proxy=" + n.s("detour"))
	}
	return n.s("tag") + " = " + strings.Join(parts, ", ")
}
