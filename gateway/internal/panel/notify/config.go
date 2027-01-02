// Package notify delivers panel alerts without putting credentials in policy or history.
package notify

import (
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/fetchproxy"
	"policygate/gateway/internal/panel/store"
)

const configFile = "notifications.json"

type M = api.M

var channels = []string{"telegram", "feishu", "bark", "webhook"}
var secrets = map[string][]string{
	"telegram": {"bot_token"}, "feishu": {"webhook_url", "secret"}, "bark": {"device_key"}, "webhook": {"url", "auth_header"},
}

var required = map[string][]string{
	"telegram": {"bot_token", "chat_id"}, "feishu": {"webhook_url"}, "bark": {"device_key"}, "webhook": {"url"},
}

func defaults() M {
	return M{
		"telegram":         M{"enabled": false, "bot_token": "", "chat_id": "", "api_base": "https://api.telegram.org", "use_proxy": false},
		"feishu":           M{"enabled": false, "webhook_url": "", "secret": ""},
		"bark":             M{"enabled": false, "server_url": "https://api.day.app", "device_key": "", "group": "PolicyGate"},
		"webhook":          M{"enabled": false, "url": "", "auth_header": "", "use_proxy": false},
		"events":           M{"vps_quota_warn": true, "vps_quota_offload": true, "vps_quota_restore": true, "vps_fuse_trip": true, "vps_fuse_release": true, "vps_fuse_failed": true, "sub_sync_failed": true, "cert_expiring": true, "gateway_health": true, "sysupdate_succeeded": true, "sysupdate_rolled_back": true, "ha_failover": true, "ha_flapping": true, "ha_standby_offline": true},
		"cooldown_minutes": 30,
	}
}

func public(c M) M {
	out := maps.Clone(c)
	for name, keys := range secrets {
		ch := maps.Clone(api.Obj(c[name]))
		for _, key := range keys {
			set := api.S(ch, key) != ""
			delete(ch, key)
			ch[key+"_set"] = set
			if set {
				ch[key+"_masked"] = "••••••••"
			}
		}
		out[name] = ch
	}
	return out
}

func validURL(raw string, base, test bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(raw, " \t\r\n") || strings.HasSuffix(u.Host, ":") || base && (u.RawQuery != "" || u.ForceQuery) {
		return false
	}
	if p := u.Port(); p != "" && (api.Int(p) < 1 || api.Int(p) > 65535) {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if test && ip.IsLoopback() {
		return u.Scheme == "http" || u.Scheme == "https"
	}
	return u.Scheme == "https" && !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "localhost") && (err != nil || fetchproxy.Allowed(ip, nil))
}

// Config snapshots are immutable, including while a delivery is in flight.
func merge(old, patch M, test bool) (M, error) {
	bad := errors.New("通知配置字段无效")
	c := maps.Clone(old)
	d := defaults()
	for name, value := range patch {
		if name == "cooldown_minutes" {
			n, ok := value.(float64)
			if !ok || n < 1 || n > 1440 || float64(int(n)) != n {
				return nil, errors.New("冷却时间须为 1 到 1440 分钟的整数")
			}
			c[name] = int(n)
			continue
		}
		row, prev := api.Obj(value), api.Obj(old[name])
		if row == nil || prev == nil {
			return nil, bad
		}
		ch := maps.Clone(prev)
		for key, v := range row {
			if raw, clear := strings.CutPrefix(key, "clear_"); clear && slices.Contains(secrets[name], raw) {
				if _, ok := v.(bool); !ok {
					return nil, bad
				}
				continue
			}
			switch api.Obj(d[name])[key].(type) {
			case bool:
				if _, ok := v.(bool); !ok {
					return nil, bad
				}
				ch[key] = v
			case string:
				s, ok := v.(string)
				if !ok || len(s) > 4096 || strings.ContainsAny(s, "\r\n\x00") {
					return nil, bad
				}
				s = strings.TrimSpace(s)
				if s == "" && slices.Contains(secrets[name], key) {
					continue
				}
				ch[key] = api.Or(s, api.S(api.Obj(d[name]), key))
			default:
				// A previously returned view may be round-tripped by API clients.
				if !slices.Contains(secrets[name], strings.TrimSuffix(strings.TrimSuffix(key, "_set"), "_masked")) {
					return nil, bad
				}
			}
		}
		for _, key := range secrets[name] {
			if row["clear_"+key] == true {
				ch[key] = ""
				if slices.Contains(required[name], key) {
					ch["enabled"] = false
				}
			}
		}
		for _, key := range []string{"api_base", "server_url", "url", "webhook_url"} {
			if raw := api.S(ch, key); raw != "" && !validURL(raw, key == "api_base" || key == "server_url", test) {
				return nil, errors.New("通知地址须为有效的 HTTPS 公网地址")
			}
		}
		if ch["enabled"] == true {
			for _, key := range required[name] {
				if api.S(ch, key) == "" {
					return nil, errors.New("请补全已启用渠道的必填项，或先停用该渠道")
				}
			}
		}
		c[name] = ch
	}
	return c, nil
}

func (e *Engine) load() (M, error) {
	var patch M
	err := store.ReadJSON(e.state.SecretsDir, configFile, &patch)
	if errors.Is(err, os.ErrNotExist) {
		return defaults(), nil
	}
	if err != nil || patch == nil {
		return nil, errors.New("通知配置读取失败")
	}
	return merge(defaults(), patch, e.testClient != nil)
}

func (e *Engine) save(patch M) (M, *api.Failure) {
	e.write.Lock()
	defer e.write.Unlock()
	old := e.snapshot()
	if old == nil {
		return api.Fail(500, "通知配置读取失败")
	}
	next, err := merge(old, patch, e.testClient != nil)
	if err != nil {
		return api.Fail(422, err.Error())
	}
	if store.WriteJSON(filepath.Join(e.state.SecretsDir, configFile), next) != nil {
		return api.Fail(500, "通知配置保存失败")
	}
	e.mu.Lock()
	e.config = next
	e.mu.Unlock()
	return public(next), nil
}

func (e *Engine) Reload() error {
	e.write.Lock()
	defer e.write.Unlock()
	c, err := e.load()
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.config = c
	e.mu.Unlock()
	return nil
}
