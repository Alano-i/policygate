package render

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// ShadowTLSSpec describes normalized Shadowsocks shadow-tls plugin options
// shared by sing-box, Clash (Mihomo), Surge rendering and panel compatibility.
type ShadowTLSSpec struct {
	Host              string
	Password          string
	Version           int
	ClientFingerprint string
	ALPN              []string
	SkipCertVerify    bool
	Invalid           bool
}

// IsShadowTLSPlugin reports whether a Shadowsocks plugin name selects shadow-tls.
func IsShadowTLSPlugin(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "shadow-tls", "shadowtls":
		return true
	}
	return false
}

func decodeShadowTLSJSON(raw string) map[string]any {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	var m map[string]any
	if strings.HasPrefix(s, "{") && json.Unmarshal([]byte(s), &m) == nil && m != nil {
		return m
	}
	if strings.Contains(s, ";") {
		return nil
	}
	// Reject regular k=v strings where '=' appears before trailing base64 padding.
	if idx := strings.IndexByte(s, '='); idx >= 0 && strings.Trim(s[idx:], "=") != "" {
		return nil
	}
	norm := strings.NewReplacer("-", "+", "_", "/", " ", "", "\n", "", "\r", "").Replace(strings.TrimRight(s, "="))
	b, err := base64.RawStdEncoding.DecodeString(norm)
	if err != nil {
		return nil
	}
	if json.Unmarshal(b, &m) == nil && m != nil {
		return m
	}
	return nil
}

func parseShadowTLSVersion(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, v >= 1 && v <= 3
	case int64:
		return int(v), v >= 1 && v <= 3
	case float64:
		if v != float64(int(v)) {
			return 0, false
		}
		n := int(v)
		return n, n >= 1 && n <= 3
	case string:
		s := strings.TrimSpace(v)
		s = strings.TrimPrefix(strings.ToLower(s), "v")
		if s == "" {
			return 0, false
		}
		n, err := strconv.Atoi(s)
		return n, err == nil && n >= 1 && n <= 3
	default:
		return 0, false
	}
}

func parseShadowTLSBool(raw any) (bool, bool) {
	switch v := raw.(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "1", "yes":
			return true, true
		case "false", "0", "no":
			return false, true
		}
	}
	return false, false
}

func parseShadowTLSALPN(raw any) []string {
	var parts []string
	switch v := raw.(type) {
	case string:
		parts = strings.Split(v, ",")
	case []string:
		parts = v
	case []any:
		for _, item := range v {
			parts = append(parts, fmt.Sprint(item))
		}
	}
	var out []string
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return unique(out...)
}

func shadowTLSScalar(raw any) string {
	switch v := raw.(type) {
	case string:
		return v
	case int, int64, uint64:
		return fmt.Sprint(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return ""
	}
}

// ParseShadowTLSPluginOpts parses semicolon-separated k=v plugin_opts (or a
// base64/raw JSON object variant) into a normalized ShadowTLSSpec.
func ParseShadowTLSPluginOpts(raw string) ShadowTLSSpec {
	var spec ShadowTLSSpec
	hasVersion := false
	apply := func(k string, v any) {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host", "sni":
			if s := strings.TrimSpace(shadowTLSScalar(v)); s != "" {
				spec.Host = s
			}
		case "password", "passwd":
			if s := shadowTLSScalar(v); s != "" {
				spec.Password = s
			}
		case "version", "v":
			hasVersion = true
			ver, ok := parseShadowTLSVersion(v)
			if !ok {
				spec.Invalid = true
				return
			}
			spec.Version = ver
		case "client-fingerprint", "client_fingerprint", "fingerprint", "fp":
			if s := strings.TrimSpace(shadowTLSScalar(v)); s != "" {
				spec.ClientFingerprint = s
			}
		case "alpn":
			if alpn := parseShadowTLSALPN(v); len(alpn) > 0 {
				spec.ALPN = alpn
			}
		case "skip-cert-verify", "skip_cert_verify", "insecure":
			b, ok := parseShadowTLSBool(v)
			if !ok {
				spec.Invalid = true
				return
			}
			spec.SkipCertVerify = b
		}
	}
	if m := decodeShadowTLSJSON(raw); m != nil {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if m[k] != nil {
				apply(k, m[k])
			}
		}
	} else {
		for _, part := range strings.Split(raw, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, ok := strings.Cut(part, "=")
			if ok {
				apply(k, strings.TrimSpace(v))
			} else {
				apply(k, true)
			}
		}
	}
	if !hasVersion {
		if spec.Password != "" {
			spec.Version = 2
		} else {
			spec.Version = 1
		}
	}
	return spec
}

// SingboxShadowTLSCompatible reports whether a Shadowsocks shadow-tls spec can
// be expanded into a valid sing-box shadowtls + shadowsocks outbound pair.
func SingboxShadowTLSCompatible(s ShadowTLSSpec) bool {
	if s.Invalid || s.Version < 1 || s.Version > 3 || strings.TrimSpace(s.Host) == "" {
		return false
	}
	if s.Version >= 2 && strings.TrimSpace(s.Password) == "" {
		return false
	}
	return true
}

// ClashShadowTLSCompatible reports whether a Shadowsocks shadow-tls spec can
// be rendered cleanly as a Mihomo / Clash ss proxy with plugin: shadow-tls.
func ClashShadowTLSCompatible(s ShadowTLSSpec) bool {
	return SingboxShadowTLSCompatible(s)
}

// SurgeShadowTLSCompatible validates Surge Shadowsocks + Shadow TLS parameters
// (v2/v3, password required, SS2022 cipher allowlist, and anti-injection checks).
func SurgeShadowTLSCompatible(s ShadowTLSSpec, tag, server string, port any, method, ssPassword string) bool {
	if s.Invalid || strings.TrimSpace(server) == "" || portNumber(port) == 0 || strings.TrimSpace(ssPassword) == "" {
		return false
	}
	if s.Version != 2 && s.Version != 3 {
		return false
	}
	if strings.TrimSpace(s.Password) == "" || strings.TrimSpace(s.Password) != s.Password {
		return false
	}
	if t := strings.TrimSpace(tag); t != "" && (strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") || strings.Contains(t, "=")) {
		return false
	}
	if !surgeCleanField(tag, server, method, ssPassword, s.Password, s.Host) {
		return false
	}
	m := strings.ToLower(strings.TrimSpace(method))
	if strings.HasPrefix(m, "2022-") && m != "2022-blake3-aes-128-gcm" && m != "2022-blake3-aes-256-gcm" {
		return false
	}
	return true
}

var directDialOptions = []string{
	"domain_resolver", "default_domain_resolver", "domain_strategy",
	"bind_interface", "inet4_bind_address", "inet6_bind_address",
	"bind_address_no_port", "routing_mark", "reuse_addr", "netns",
	"connect_timeout", "tcp_fast_open", "tcp_multi_path",
	"disable_tcp_keep_alive", "tcp_keep_alive", "tcp_keep_alive_interval",
	"udp_fragment", "network_strategy", "network_type", "fallback_network_type", "fallback_delay",
}

// DirectDialOptionKeys returns the sing-box direct-dial outbound option keys
// carried by a direct outbound (and transferred to/from a shadowtls carrier).
func DirectDialOptionKeys() []string {
	return slices.Clone(directDialOptions)
}

func stripDialOptions(n obj) {
	n.del(directDialOptions...)
}

func allocateShadowTLSTag(nodeTag string, used set) string {
	base := nodeTag + "__shadowtls"
	tag := base
	for i := 2; used[tag]; i++ {
		tag = base + "-" + strconv.Itoa(i)
	}
	used.add(tag)
	return tag
}

// expandShadowTLSOutbound splits a canonical shadowsocks + shadow-tls node into
// a sing-box shadowsocks outbound (retaining the original user-facing tag and
// detouring through the helper) plus a dedicated shadowtls helper outbound.
func expandShadowTLSOutbound(n obj, used set) (ssOut, stlsOut obj) {
	spec := ParseShadowTLSPluginOpts(n.s("plugin_opts"))
	helperTag := allocateShadowTLSTag(n.s("tag"), used)

	stlsOut = newObj(
		"type", "shadowtls",
		"tag", helperTag,
		"server", n.get("server"),
		"server_port", n.get("server_port"),
		"version", spec.Version,
	)
	if spec.Version >= 2 && spec.Password != "" {
		stlsOut.set("password", spec.Password)
	}
	tlsObj := newObj("enabled", true, "server_name", spec.Host)
	if spec.SkipCertVerify {
		tlsObj.set("insecure", true)
	}
	if len(spec.ALPN) > 0 {
		tlsObj.set("alpn", spec.ALPN)
	}
	if spec.ClientFingerprint != "" {
		tlsObj.set("utls", newObj("enabled", true, "fingerprint", spec.ClientFingerprint))
	}
	stlsOut.set("tls", tlsObj)

	if userDetour := n.trim("detour"); userDetour != "" {
		stlsOut.set("detour", userDetour)
	} else {
		for _, k := range directDialOptions {
			if n.has(k) {
				stlsOut.set(k, n.get(k))
			}
		}
	}

	ssOut = &object{keys: slices.Clone(n.keys), fields: maps.Clone(n.fields)}
	ssOut.del("plugin", "plugin_opts", "server", "server_port")
	stripDialOptions(ssOut)
	ssOut.set("detour", helperTag)
	return ssOut, stlsOut
}
