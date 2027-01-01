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
	case "shadow-tls", "shadowtls":
		spec := ParseShadowTLSPluginOpts(n.s("plugin_opts"))
		o := newObj()
		if spec.Host != "" {
			o.set("host", spec.Host)
		}
		if spec.Version >= 2 && spec.Password != "" {
			o.set("password", spec.Password)
		}
		o.set("version", spec.Version)
		if len(spec.ALPN) > 0 {
			o.set("alpn", spec.ALPN)
		}
		if spec.SkipCertVerify {
			o.set("skip-cert-verify", true)
		}
		return "shadow-tls", o
	}
	return name, kv
}

var clashTypes = names("shadowsocks", "vmess", "trojan", "vless", "hysteria2", "tuic", "anytls", "socks", "snell")

// SnellSpec 描述校验 Surge Snell (v1-v6) 与 Mihomo Snell (v1-v3) 导出兼容性的归一化字段。
type SnellSpec struct {
	Tag             string
	Server          string
	Port            any
	PSK             string
	Version         int
	HasReuse        bool
	Reuse           bool
	TFO             bool
	UDPPort         int
	Obfs            string
	ObfsHost        string
	ObfsURI         string
	Mode            string
	DNSIPPreference string
	InvalidType     bool
}

// SurgeSnellCompatible 按 Surge 官方手册校验 Snell v1-v6 字段合法性、版本专属参数边界及防行注入约束。
func SurgeSnellCompatible(s SnellSpec) bool {
	if s.InvalidType || strings.TrimSpace(s.Server) == "" || portNumber(s.Port) == 0 || strings.TrimSpace(s.PSK) == "" || strings.TrimSpace(s.PSK) != s.PSK {
		return false
	}
	if s.Version < 1 || s.Version > 6 {
		return false
	}
	if s.Version == 6 && (len(s.PSK) < 12 || len(s.PSK) > 255) {
		return false
	}
	if s.UDPPort < 0 || s.UDPPort > 65535 {
		return false
	}
	if tag := strings.TrimSpace(s.Tag); tag != "" && (strings.HasPrefix(tag, "#") || strings.HasPrefix(tag, ";") || strings.Contains(tag, "=")) {
		return false
	}
	if !surgeCleanField(s.Tag, s.Server, s.PSK, s.Obfs, s.ObfsHost, s.ObfsURI, s.Mode, s.DNSIPPreference) {
		return false
	}
	ob := strings.ToLower(strings.TrimSpace(s.Obfs))
	host := strings.TrimSpace(s.ObfsHost)
	uri := strings.TrimSpace(s.ObfsURI)
	mode := strings.ToLower(strings.TrimSpace(s.Mode))
	pref := strings.ToLower(strings.TrimSpace(s.DNSIPPreference))
	switch {
	case s.Version == 6:
		if ob != "" || host != "" || uri != "" {
			return false
		}
		if mode != "" && mode != "default" && mode != "unshaped" && mode != "unsafe-raw" {
			return false
		}
		if pref != "" && pref != "default" && pref != "prefer-ipv4" && pref != "prefer-ipv6" && pref != "ipv4-only" && pref != "ipv6-only" {
			return false
		}
	case s.Version == 4 || s.Version == 5:
		if mode != "" || pref != "" {
			return false
		}
		if ob != "" && ob != "http" {
			return false
		}
		if ob == "" && (host != "" || uri != "") {
			return false
		}
	default:
		if mode != "" || pref != "" {
			return false
		}
		if ob != "" && ob != "http" && ob != "tls" {
			return false
		}
		if ob == "" && (host != "" || uri != "") {
			return false
		}
		if ob == "tls" && uri != "" {
			return false
		}
	}
	return true
}

// ClashSnellCompatible 校验 Snell 节点是否可无损导出为 Mihomo / Clash snell 代理（仅支持 v1-v3）。
func ClashSnellCompatible(s SnellSpec) bool {
	if s.InvalidType || strings.TrimSpace(s.Server) == "" || portNumber(s.Port) == 0 || strings.TrimSpace(s.PSK) == "" {
		return false
	}
	if s.Version < 1 || s.Version > 3 {
		return false
	}
	if s.UDPPort != 0 || strings.TrimSpace(s.ObfsURI) != "" || strings.TrimSpace(s.Mode) != "" || strings.TrimSpace(s.DNSIPPreference) != "" {
		return false
	}
	ob := strings.ToLower(strings.TrimSpace(s.Obfs))
	if ob != "" && ob != "http" && ob != "tls" {
		return false
	}
	if ob == "" && strings.TrimSpace(s.ObfsHost) != "" {
		return false
	}
	return true
}

func snellIntField(o obj, key string, defaultVal int) (int, bool) {
	if o == nil || !o.has(key) || o.get(key) == nil {
		return defaultVal, true
	}
	switch v := o.get(key).(type) {
	case int:
		return v, true
	case float64:
		if v == float64(int(v)) {
			return int(v), true
		}
		return 0, false
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return defaultVal, true
		}
		n, err := strconv.Atoi(s)
		return n, err == nil
	default:
		return 0, false
	}
}

func snellBoolField(o obj, key string) (val bool, present bool, ok bool) {
	if o == nil || !o.has(key) || o.get(key) == nil {
		return false, false, true
	}
	b, isBool := o.get(key).(bool)
	return b, isBool, isBool
}

func snellSpecFromObj(n obj) SnellSpec {
	tag, okT := socks5StringField(n, "tag")
	srv, okSrv := socks5StringField(n, "server")
	psk, okP := socks5StringField(n, "psk")
	ob, okOb := socks5StringField(n, "obfs")
	obHost, okOh := socks5StringField(n, "obfs_host")
	obURI, okOu := socks5StringField(n, "obfs_uri")
	mode, okM := socks5StringField(n, "mode")
	pref, okPref := socks5StringField(n, "dns_ip_preference")
	ver, okV := snellIntField(n, "version", 1)
	udpPort, okUP := 0, true
	if n != nil && n.has("udp_port") && n.get("udp_port") != nil {
		udpPort, okUP = snellIntField(n, "udp_port", 0)
		if okUP && (udpPort < 1 || udpPort > 65535) {
			okUP = false
		}
	}
	reuseVal, hasReuse, okR := snellBoolField(n, "reuse")
	tfoVal, _, okTFO := snellBoolField(n, "tfo")
	return SnellSpec{
		Tag:             tag,
		Server:          srv,
		Port:            n.get("server_port"),
		PSK:             psk,
		Version:         ver,
		HasReuse:        hasReuse,
		Reuse:           reuseVal,
		TFO:             tfoVal,
		UDPPort:         udpPort,
		Obfs:            ob,
		ObfsHost:        obHost,
		ObfsURI:         obURI,
		Mode:            mode,
		DNSIPPreference: pref,
		InvalidType:     !okT || !okSrv || !okP || !okOb || !okOh || !okOu || !okM || !okPref || !okV || !okUP || !okR || !okTFO,
	}
}

// SOCKS5Spec 描述校验 SOCKS 节点向 Clash / Surge 导出兼容性所需的归一化字段。
type SOCKS5Spec struct {
	Tag         string
	Server      string
	Port        any
	Version     string
	Network     string
	Username    string
	Password    string
	InvalidType bool
	UOT         bool
	TLS         bool
	SNI         string
	Reality     bool
	TLSPin      string
}

func validSOCKS5Version(v string) bool {
	s := strings.TrimSpace(v)
	return s == "" || s == "5"
}

func validSOCKS5Network(net string) bool {
	s := strings.ToLower(strings.TrimSpace(net))
	return s == "" || s == "tcp"
}

func validSOCKS5Auth(username, password string) bool {
	if username == "" && password == "" {
		return true
	}
	return strings.TrimSpace(username) != "" && strings.TrimSpace(password) != ""
}

// ClashSOCKS5Compatible 校验 SOCKS 节点是否可安全导出为 Mihomo / Clash socks5 代理。
func ClashSOCKS5Compatible(s SOCKS5Spec) bool {
	if s.InvalidType || strings.TrimSpace(s.Server) == "" || portNumber(s.Port) == 0 {
		return false
	}
	if !validSOCKS5Version(s.Version) || !validSOCKS5Network(s.Network) || s.UOT || s.Reality || strings.TrimSpace(s.TLSPin) != "" {
		return false
	}
	return validSOCKS5Auth(s.Username, s.Password)
}

// SurgeSOCKS5Compatible 按 Surge 官方手册校验 socks5 / socks5-tls 兼容性与行字段防注入边界。
func SurgeSOCKS5Compatible(s SOCKS5Spec) bool {
	if !ClashSOCKS5Compatible(s) {
		return false
	}
	if tag := strings.TrimSpace(s.Tag); tag != "" && (strings.HasPrefix(tag, "#") || strings.HasPrefix(tag, ";") || strings.Contains(tag, "=")) {
		return false
	}
	if !surgeCleanField(s.Tag, s.Server, s.Username, s.Password) {
		return false
	}
	if s.TLS && !surgeCleanField(s.SNI) {
		return false
	}
	return true
}

func socks5StringField(o obj, key string) (string, bool) {
	if o == nil || !o.has(key) || o.get(key) == nil {
		return "", true
	}
	s, ok := o.get(key).(string)
	return s, ok
}

func socks5VersionField(o obj) (string, bool) {
	if o == nil || !o.has("version") || o.get("version") == nil {
		return "", true
	}
	switch v := o.get("version").(type) {
	case string:
		return v, true
	case float64:
		if v == float64(int(v)) {
			return strconv.Itoa(int(v)), true
		}
		return "", false
	case int:
		return strconv.Itoa(v), true
	default:
		return "", false
	}
}

func socks5SpecFromObj(n obj) SOCKS5Spec {
	tls := n.sub("tls")
	real := tls.sub("reality")
	tag, okT := socks5StringField(n, "tag")
	srv, okSrv := socks5StringField(n, "server")
	user, okU := socks5StringField(n, "username")
	pass, okP := socks5StringField(n, "password")
	netVal, okN := socks5StringField(n, "network")
	sni, okS := socks5StringField(tls, "server_name")
	pin, okPin := socks5StringField(n, "_tls_pin_sha256")
	ver, okV := socks5VersionField(n)
	return SOCKS5Spec{
		Tag:         tag,
		Server:      srv,
		Port:        n.get("server_port"),
		Version:     ver,
		Network:     netVal,
		Username:    user,
		Password:    pass,
		InvalidType: !okT || !okSrv || !okU || !okP || !okN || !okS || !okPin || !okV,
		UOT:         n.yes("uot") || n.sub("uot").yes("enabled"),
		TLS:         tls.truth("enabled"),
		SNI:         sni,
		Reality:     real.truth("enabled"),
		TLSPin:      pin,
	}
}

func clashCompatible(n obj) bool {
	t := strings.ToLower(n.s("type"))
	if t == "socks" {
		return ClashSOCKS5Compatible(socks5SpecFromObj(n))
	}
	if t == "snell" {
		return ClashSnellCompatible(snellSpecFromObj(n))
	}
	if t == "shadowsocks" && IsShadowTLSPlugin(n.s("plugin")) {
		return n.truth("server") && portNumber(n.get("server_port")) > 0 && ClashShadowTLSCompatible(ParseShadowTLSPluginOpts(n.s("plugin_opts")))
	}
	return clashTypes[t] && n.truth("server") && n.truth("server_port")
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
			if name == "shadow-tls" {
				if fp := ParseShadowTLSPluginOpts(n.s("plugin_opts")).ClientFingerprint; fp != "" {
					p.set("client-fingerprint", fp)
				}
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
	case "socks":
		p.set("type", "socks5", "udp", n.low("network") != "tcp")
		if n.s("username") != "" && n.s("password") != "" {
			p.set("username", n.s("username"), "password", n.s("password"))
		}
	case "snell":
		ver, _ := snellIntField(n, "version", 1)
		p.set("psk", n.s("psk"), "version", ver, "udp", true)
		if b, present, ok := snellBoolField(n, "reuse"); ok && present {
			p.set("reuse", b)
		}
		if n.truth("tfo") {
			p.set("tfo", true)
		}
		if ob := strings.ToLower(strings.TrimSpace(n.s("obfs"))); ob != "" {
			opts := newObj("mode", ob)
			if host := strings.TrimSpace(n.s("obfs_host")); host != "" {
				opts.set("host", host)
			}
			p.set("obfs-opts", opts)
		}
	default:
		if t == "hysteria2" {
			p.optional("fingerprint", n, "_tls_pin_sha256")
		}
		p.set("password", n.s("password"), "udp", true)
	}
	tls := n.sub("tls")
	explicit := t == "vmess" || t == "vless" || t == "socks"
	if t != "shadowsocks" && t != "snell" && tls != nil && (!explicit || tls.truth("enabled")) {
		if explicit {
			p.set("tls", true)
			if t != "socks" {
				p.optional("servername", tls, "server_name")
			}
		} else {
			p.optional("sni", tls, "server_name")
		}
		if tls.truth("insecure") {
			p.set("skip-cert-verify", true)
		}
		if t == "tuic" && tls.truth("disable_sni") {
			p.set("disable-sni", true)
		}
		if t != "socks" && len(tls.arr("alpn")) > 0 {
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
		if t != "tuic" && t != "hysteria2" && t != "socks" {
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

// SurgeVLESSSpec 描述校验 Surge 6 VLESS 节点兼容性所需的归一化字段。
type SurgeVLESSSpec struct {
	Tag             string
	Server          string
	Port            any
	UUID            string
	Flow            string
	TLS             bool
	SNI             string
	Reality         bool
	RealityKey      string
	RealityShortID  string
	Transport       string
	WSPath          string
	WSHost          string
	GRPCServiceName string
}

func surgeCleanField(values ...string) bool {
	for _, s := range values {
		if strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 || r == ',' }) >= 0 {
			return false
		}
	}
	return true
}

// SurgeVLESSCompatible 按 Surge 6 官方手册校验 VLESS 端点、传输层、安全层、流控组合及行参数安全性。
func SurgeVLESSCompatible(s SurgeVLESSSpec) bool {
	if strings.TrimSpace(s.Server) == "" || portNumber(s.Port) == 0 {
		return false
	}
	if tag := strings.TrimSpace(s.Tag); tag != "" && (strings.HasPrefix(tag, "#") || strings.HasPrefix(tag, ";") || strings.Contains(tag, "=")) {
		return false
	}
	if !surgeCleanField(s.Tag, s.Server, s.UUID) {
		return false
	}
	if s.Reality && (!s.TLS || strings.TrimSpace(s.RealityKey) == "" || !surgeCleanField(s.RealityKey, s.RealityShortID)) {
		return false
	}
	if s.TLS && !surgeCleanField(s.SNI) {
		return false
	}
	tr := strings.ToLower(strings.TrimSpace(s.Transport))
	if f := strings.ToLower(strings.TrimSpace(s.Flow)); f != "" {
		if f != "xtls-rprx-vision" && f != "xtls-rprx-vision-udp443" {
			return false
		}
		if tr != "" || !s.TLS {
			return false
		}
	}
	switch tr {
	case "":
		return true
	case "ws":
		return !s.Reality && surgeCleanField(s.WSPath, s.WSHost) && !strings.Contains(s.WSHost, "|")
	case "grpc":
		return s.TLS && surgeCleanField(s.GRPCServiceName)
	default:
		return false
	}
}

func surgeCompatible(n obj) bool {
	if n.trim("server") == "" || portNumber(n.get("server_port")) == 0 {
		return false
	}
	switch n.low("type") {
	case "trojan", "vmess":
		t := n.sub("transport").low("type")
		return t == "" || t == "ws"
	case "vless":
		tls, tr := n.sub("tls"), n.sub("transport")
		real, h := tls.sub("reality"), tr.sub("headers")
		return !n.truth("_tls_pin_sha256") && SurgeVLESSCompatible(SurgeVLESSSpec{
			Tag:             n.s("tag"),
			Server:          n.s("server"),
			Port:            n.get("server_port"),
			UUID:            n.s("uuid"),
			Flow:            n.s("flow"),
			TLS:             tls.truth("enabled"),
			SNI:             tls.s("server_name"),
			Reality:         real.truth("enabled"),
			RealityKey:      real.s("public_key"),
			RealityShortID:  real.s("short_id"),
			Transport:       tr.s("type"),
			WSPath:          tr.s("path"),
			WSHost:          h.or("Host", h.s("host")),
			GRPCServiceName: tr.s("service_name"),
		})
	case "shadowsocks":
		if IsShadowTLSPlugin(n.s("plugin")) {
			return !n.truth("_tls_pin_sha256") && SurgeShadowTLSCompatible(
				ParseShadowTLSPluginOpts(n.s("plugin_opts")),
				n.s("tag"),
				n.s("server"),
				n.get("server_port"),
				n.s("method"),
				n.s("password"),
			)
		}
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
	case "socks":
		return SurgeSOCKS5Compatible(socks5SpecFromObj(n))
	case "snell":
		return !n.truth("_tls_pin_sha256") && SurgeSnellCompatible(snellSpecFromObj(n))
	}
	return false
}

func surgeProxy(n obj) string {
	t := n.low("type")
	parts := []string{t, n.s("server"), strconv.Itoa(portNumber(n.get("server_port")))}
	tls, tr := n.sub("tls"), n.sub("transport")
	reality := tls.sub("reality")
	real := t == "vless" && tls.truth("enabled") && reality.truth("enabled")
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
		} else if name == "shadow-tls" {
			spec := ParseShadowTLSPluginOpts(n.s("plugin_opts"))
			add("shadow-tls-password=" + spec.Password)
			add("shadow-tls-version=" + strconv.Itoa(spec.Version))
			if spec.Host != "" {
				add("shadow-tls-sni=" + spec.Host)
			}
		}
	case "vmess":
		add("username=" + n.s("uuid"))
		add("vmess-aead=true")
		if tls.truth("enabled") {
			add("tls=true")
		}
	case "vless":
		add("username=" + strings.TrimSpace(n.s("uuid")))
		if flow := n.low("flow"); flow != "" {
			add("flow=" + flow)
		}
		if tls.truth("enabled") && !real {
			add("tls=true")
		}
	case "socks":
		parts[0] = "socks5"
		if tls.truth("enabled") {
			parts[0] = "socks5-tls"
		}
		if n.s("username") != "" && n.s("password") != "" {
			add("username=" + n.s("username"))
			add("password=" + n.s("password"))
		}
		if n.low("network") != "tcp" {
			add("udp-relay=true")
		}
	case "snell":
		ver, _ := snellIntField(n, "version", 1)
		add("psk=" + n.s("psk"))
		add("version=" + strconv.Itoa(ver))
		if b, present, ok := snellBoolField(n, "reuse"); ok && present {
			add("reuse=" + strconv.FormatBool(b))
		}
		if n.truth("tfo") {
			add("tfo=true")
		}
		if up := portNumber(n.get("udp_port")); up > 0 {
			add("udp-port=" + strconv.Itoa(up))
		}
		if ob := strings.ToLower(strings.TrimSpace(n.s("obfs"))); ob != "" {
			add("obfs=" + ob)
			if host := strings.TrimSpace(n.s("obfs_host")); host != "" {
				add("obfs-host=" + host)
			}
			if ob == "http" {
				if uri := strings.TrimSpace(n.s("obfs_uri")); uri != "" {
					add("obfs-uri=" + uri)
				}
			}
		}
		if ver == 6 {
			if mode := strings.ToLower(strings.TrimSpace(n.s("mode"))); mode != "" {
				add("mode=" + mode)
			}
			if pref := strings.ToLower(strings.TrimSpace(n.s("dns_ip_preference"))); pref != "" {
				add("dns-ip-preference=" + pref)
			}
		}
	default:
		add("password=" + n.s("password"))
		if t == "trojan" {
			add("skip-cert-verify=" + strconv.FormatBool(tls.truth("insecure")))
		}
	}
	if t != "shadowsocks" && t != "snell" && (t != "vmess" && t != "vless" && t != "socks" || tls.truth("enabled")) {
		if sni := strings.TrimSpace(tls.s("server_name")); sni != "" {
			add("sni=" + sni)
		}
		if t != "trojan" && !real && tls.truth("insecure") {
			add("skip-cert-verify=true")
		}
	}
	if real {
		add("reality-public-key=" + strings.TrimSpace(reality.s("public_key")))
		if sid := strings.TrimSpace(reality.s("short_id")); sid != "" {
			add("reality-short-id=" + sid)
		}
	}
	switch tr.low("type") {
	case "ws":
		if t == "vmess" || t == "vless" || t == "trojan" {
			add("ws=true")
			if p := strings.TrimSpace(tr.s("path")); p != "" {
				add("ws-path=" + p)
			}
			h := tr.sub("headers")
			if host := strings.TrimSpace(h.or("Host", h.s("host"))); host != "" {
				add("ws-headers=Host:" + host)
			}
		}
	case "grpc":
		if t == "vless" {
			add("grpc=true")
			if name := strings.TrimSpace(tr.s("service_name")); name != "" {
				add("grpc-service-name=" + name)
			}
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
