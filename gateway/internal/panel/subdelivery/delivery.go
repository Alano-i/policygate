// Package subdelivery reads only immutable, verified live artifacts.
package subdelivery

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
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
	w.Header().Set("X-Policy-Commit", snapshot.commit)
	w.Header().Set("X-Policy-Target", snapshot.target)
	if snapshot.generation != "" {
		w.Header().Set("Cache-Control", "no-store, private")
		w.Header().Set("Pragma", "no-cache")
		if snapshot.generation != "base_fallback" {
			w.Header().Set("X-Remote-Access-Generation", snapshot.generation)
		}
	}
	w.Write(snapshot.body)
}

type artifact struct {
	target, commit, generation string
	body                       []byte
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
		return artifact{target, api.S(m, "short_sha"), gen, body}, status, msg
	}
	if m == nil {
		return artifact{}, 503, "尚无已发布配置"
	}
	key := target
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
		}
	}
	b := Verified(s, m, key)
	if b == nil {
		return artifact{}, 503, "已发布订阅制品缺失或摘要不符"
	}
	return artifact{target, api.S(m, "short_sha"), "", b}, http.StatusOK, ""
}
