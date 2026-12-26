// Package subdelivery reads only immutable, verified live artifacts.
package subdelivery

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
)

func equal(a, b string) bool {
	x, y := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1 && a != ""
}

var media = map[string]string{"singbox": "application/json", "clash": "text/yaml", "surge": "text/plain"}
var ext = map[string]string{"singbox": "json", "clash": "yaml", "surge": "conf"}

func Filename(key string) string {
	p := strings.Split(key, ":")
	if len(p) == 3 && p[0] == "device" && api.Device(p[1]) && (p[2] == "clash" || p[2] == "surge") {
		return "devices/" + p[1] + "." + ext[p[2]]
	}
	if ext[key] == "" {
		return ""
	}
	return key + "." + ext[key]
}

// downloadFilename 生成订阅下发给客户端的默认文件名（如 PolicyGate.conf / PolicyGate-iphone.conf），
// 让 Surge / Mihomo / Clash 等客户端导入后默认展示 PolicyGate 名称而非回退为 URL 路径段 sub。
// 仅当目标支持并实际下发设备专属制品（Clash / Surge）时才附加设备名后缀；sing-box 统一返回通用名。
func downloadFilename(target, device string) string {
	suffix := ext[target]
	if suffix == "" {
		return ""
	}
	if device != "" && (target == "clash" || target == "surge") && api.Device(device) {
		return "PolicyGate-" + device + "." + suffix
	}
	return "PolicyGate." + suffix
}

func Verified(s *api.State, m api.M, key string) []byte {
	file := Filename(key)
	digest := api.S(api.Obj(m["digests"]), key)
	if file == "" || len(digest) != 64 || m["artifact_storage"] == "private" {
		return nil
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return nil
	}
	b, e := store.ReadFile(s.DataDir, "live/rendered/"+file)
	if errors.Is(e, os.ErrNotExist) {
		b, e = store.ReadFile(s.DataDir, "live/artifacts/"+digest)
	}
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
		return nil
	}
	return b
}

func Register(m *http.ServeMux, s *api.State, fallback http.Handler) {
	m.HandleFunc("GET /sub", func(w http.ResponseWriter, r *http.Request) { serve(s, w, r, "") })
	m.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		for _, suffix := range []string{"/share/file/proxy-config", "/api/file/proxy-config"} {
			if prefix, ok := strings.CutSuffix(r.URL.Path, suffix); ok && len(prefix) > 1 {
				serve(s, w, r, prefix[1:])
				return
			}
		}
		fallback.ServeHTTP(w, r)
	})
}

func serve(s *api.State, w http.ResponseWriter, r *http.Request, prefix string) {
	w.Header().Set("Cache-Control", "no-store")
	snapshot, code, msg := resolve(s, r, prefix)
	if code != http.StatusOK {
		v := api.M{"detail": msg}
		if strings.HasPrefix(msg, "RA_") {
			v["detail"] = api.M{"code": msg, "detail": remoteaccess.Message(msg)}
		}
		auth.WriteJSON(w, code, v)
		return
	}
	w.Header().Set("Content-Type", media[snapshot.target]+"; charset=utf-8")
	if name := downloadFilename(snapshot.target, snapshot.device); name != "" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	}
	w.Header().Set("X-Policy-Commit", snapshot.commit)
	w.Header().Set("X-Policy-Target", snapshot.target)
	if snapshot.generation != "" {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Pragma", "no-cache")
		if snapshot.generation != "base_fallback" {
			w.Header().Set("X-Remote-Access-Generation", snapshot.generation)
		}
	}
	body := snapshot.body
	if snapshot.target == "surge" {
		body = withSurgeManagedConfig(s, r, body)
	}
	w.Write(body)
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

const surgeManagedConfigPrefix = "#!MANAGED-CONFIG"

// withSurgeManagedConfig prepends Surge's #!MANAGED-CONFIG directive to the
// HTTP response body without modifying on-disk artifacts or breaking Verified().
func withSurgeManagedConfig(s *api.State, r *http.Request, body []byte) []byte {
	if hasSurgeManagedConfig(body) {
		return body
	}
	rawURL := buildManagedConfigURL(s, r)
	if rawURL == "" {
		return body
	}
	header := fmt.Sprintf("%s %s interval=86400 strict=false\n", surgeManagedConfigPrefix, rawURL)
	out := make([]byte, 0, len(header)+len(body))
	if bytes.HasPrefix(body, utf8BOM) {
		out = append(out, utf8BOM...)
		out = append(out, header...)
		out = append(out, body[len(utf8BOM):]...)
		return out
	}
	out = append(out, header...)
	out = append(out, body...)
	return out
}

func hasSurgeManagedConfig(body []byte) bool {
	trimmed := bytes.TrimPrefix(body, utf8BOM)
	trimmed = bytes.TrimLeft(trimmed, " \t\r\n")
	return bytes.HasPrefix(trimmed, []byte(surgeManagedConfigPrefix))
}

// Use the configured public base exclusively when present.
func buildManagedConfigURL(s *api.State, r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	// Surge cannot replay Authorization. Only retain the token used by resolve.
	q := r.URL.Query()
	token := strings.TrimSpace(q.Get("token"))
	if r.URL.Path == "/sub" {
		kind, value, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if token == "" || (strings.EqualFold(kind, "Bearer") && strings.TrimSpace(value) != "" && !equal(token, strings.TrimSpace(value))) {
			return ""
		}
	}
	params := url.Values{}
	if token != "" {
		params.Set("token", token)
	}
	if q.Get("target") != "" {
		params.Set("target", "surge")
	}
	if device := strings.ToLower(q.Get("device")); device != "" {
		params.Set("device", device)
	}
	uri := r.URL.EscapedPath()
	if len(params) > 0 {
		uri += "?" + params.Encode()
	}
	if !strings.HasPrefix(uri, "/") || hasUnsafeURLChar(uri) {
		return ""
	}

	var scheme, host, prefix string
	if base := runtimeSubBaseURL(s); base != "" {
		u, err := url.Parse(base)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || !validHost(u.Host) || strings.ContainsAny(base, "?#") {
			return ""
		}
		if _, ok := cleanSafePrefix(u.Path); !ok {
			return ""
		}
		scheme, host, prefix = u.Scheme, u.Host, strings.TrimRight(u.EscapedPath(), "/")
	} else {
		scheme = "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if rawProto := r.Header.Get("X-Forwarded-Proto"); rawProto != "" && !hasControlChar(rawProto) {
			first, _, _ := strings.Cut(rawProto, ",")
			switch strings.ToLower(strings.Trim(first, " \t")) {
			case "http":
				scheme = "http"
			case "https":
				scheme = "https"
			}
		}

		if rawHost := r.Header.Get("X-Forwarded-Host"); rawHost != "" {
			if hasControlChar(rawHost) {
				return ""
			}
			first, _, _ := strings.Cut(rawHost, ",")
			host = strings.Trim(first, " \t")
			if !validHost(host) {
				return ""
			}
		} else if r.Host != "" {
			host = r.Host
			if !validHost(host) {
				return ""
			}
		} else {
			return ""
		}

		if rawPrefix := r.Header.Get("X-Forwarded-Prefix"); rawPrefix != "" {
			if hasControlChar(rawPrefix) {
				return ""
			}
			first, _, _ := strings.Cut(rawPrefix, ",")
			p, ok := cleanSafePrefix(strings.Trim(first, " \t"))
			if !ok {
				return ""
			}
			prefix = p
		}
	}
	if prefix != "" {
		pathPart, _, _ := strings.Cut(uri, "?")
		if pathPart != prefix && !strings.HasPrefix(pathPart, prefix+"/") {
			uri = prefix + uri
		}
	}

	rawURL := scheme + "://" + host + uri
	if hasUnsafeURLChar(rawURL) {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Host != host || u.Hostname() == "" || u.Fragment != "" {
		return ""
	}
	return rawURL
}

func runtimeSubBaseURL(s *api.State) string {
	if s == nil {
		return ""
	}
	if s.Settings != nil {
		return strings.TrimSpace(s.Runtime().SubBaseURL)
	}
	return strings.TrimSpace(s.Config.Runtime.SubBaseURL)
}

func cleanSafePrefix(raw string) (string, bool) {
	if raw == "" || raw == "/" {
		return "", true
	}
	if strings.HasPrefix(raw, "//") {
		return "", false
	}
	p := strings.TrimRight(raw, "/")
	if p == "" || !strings.HasPrefix(p, "/") || hasUnsafeURLChar(p) || strings.ContainsAny(p, "?#\\") {
		return "", false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return p, true
}

func validHost(h string) bool {
	if h == "" || hasUnsafeURLChar(h) || strings.HasSuffix(h, ":") || strings.ContainsAny(h, "/\\?#@%") {
		return false
	}
	u, err := url.Parse("http://" + h)
	if err != nil || u.Host != h || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasUnsafeURLChar(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

type artifact struct {
	target, device, commit, generation string
	body                               []byte
}

// Resolve and verify one generation while locked, then release it before
// writing to the client (which may be slow or disconnected).
func resolve(s *api.State, r *http.Request, prefix string) (artifact, int, string) {
	q := r.URL.Query()
	data, e := s.LoadTokens()
	if e != nil {
		return artifact{}, 503, "令牌不可用"
	}
	token := strings.TrimSpace(q.Get("token"))
	legacy := prefix != ""
	if legacy {
		want := strings.Trim(api.Or(s.Config.LegacySubPrefix, api.S(data, "legacy_prefix")), "/")
		if want == "" {
			return artifact{}, 404, "Legacy subscription route is not enabled"
		}
		if !equal(prefix, want) {
			return artifact{}, 403, "Invalid legacy subscription prefix"
		}
	} else if kind, val, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(kind, "Bearer") {
		token = api.Or(strings.TrimSpace(val), token)
	}
	s.Live.RLock()
	defer s.Live.RUnlock()
	s.Remote.RLock()
	defer s.Remote.RUnlock()
	m := s.Manifest()
	isolated := s.PrivateIsolation()
	if !legacy && token == "" {
		if isolated {
			return artifact{}, 401, "RA_TOKEN_MISSING"
		}
		return artifact{}, 401, "缺少订阅令牌 token"
	}
	valid := legacy && !q.Has("token")
	for _, v := range api.Arr(data["tokens"]) {
		x := api.Obj(v)
		if equal(token, api.S(x, "token")) && x["enabled"] != false {
			valid = true
		}
	}
	if !valid && !isolated {
		return artifact{}, 403, "订阅令牌无效或已禁用"
	}
	target := strings.ToLower(strings.TrimSpace(q.Get("target")))
	ua := strings.ToLower(r.UserAgent())
	switch target {
	case "mihomo":
		target = "clash"
	case "sing-box":
		target = "singbox"
	case "":
		switch {
		case strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo"):
			target = "clash"
		case strings.Contains(ua, "surge"):
			target = "surge"
		case isolated:
			return artifact{}, 400, "RA_TARGET_REQUIRED"
		default:
			target = "singbox"
		}
	}
	if media[target] == "" {
		return artifact{}, 400, "不支持的订阅目标"
	}
	dev := strings.ToLower(q.Get("device"))
	if q.Has("device") && (!isolated || dev != "") && !api.Device(dev) {
		return artifact{}, 400, "设备 ID 无效"
	}
	if isolated {
		body, gen, status, msg := remoteaccess.Deliver(s, m, target, dev, token, valid, legacy)
		artDev := ""
		if target == "clash" || target == "surge" {
			artDev = dev
		}
		return artifact{target, artDev, api.S(m, "short_sha"), gen, body}, status, msg
	}
	if m == nil {
		return artifact{}, 503, "尚无已发布配置"
	}
	key := target
	artDev := ""
	if dev != "" {
		sizes := api.Obj(m["device_sizes"])
		if target == "singbox" {
			if sizes[dev+":clash"] == nil && sizes[dev+":surge"] == nil {
				return artifact{}, 404, "未发布该设备的订阅"
			}
		} else {
			if sizes[dev+":"+target] == nil {
				return artifact{}, 404, "未发布该设备的订阅"
			}
			key = "device:" + dev + ":" + target
			artDev = dev
		}
	}
	b := Verified(s, m, key)
	if b == nil {
		return artifact{}, 503, "已发布订阅制品缺失或摘要不符"
	}
	// The SSH driver reloads by pulling the gateway subscription.
	if target == "singbox" && dev == "" && s.Settings != nil && s.Runtime().GatewayDriver == "legacy_ssh" {
		b, e = devices.Overlay(s, b)
		if e != nil {
			return artifact{}, 503, "临时加速配置无效"
		}
	}
	return artifact{target, artDev, api.S(m, "short_sha"), "", b}, http.StatusOK, ""
}
