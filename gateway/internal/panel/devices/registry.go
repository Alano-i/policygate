// Package devices resolves devices from an immutable snapshot per query.
package devices

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

type M = api.M

const aliasesFile = "device_aliases.json"
const clientsFile = "cache/unifi_clients.json"
const ikuaiClientsFile = "cache/ikuai_clients.json"

type DeviceRegistry struct {
	*api.State
	mu                         sync.RWMutex
	aliases, clients           map[string]M
	updated, lastError         any
	timestamp                  float64
	generation                 uint64
	ikuaiClients               map[string]M
	ikuaiUpdated, ikuaiLastErr any
	ikuaiTimestamp             float64
	ikuaiGeneration            uint64
}

func clean(ip string) string { v, _, _ := strings.Cut(ip, "/"); return strings.TrimSpace(v) }

func (d *DeviceRegistry) ikuaiEnvPath() string {
	if d.Config.IkuaiEnvPath != "" {
		return d.Config.IkuaiEnvPath
	}
	if d.SecretsDir != "" {
		return filepath.Join(d.SecretsDir, "ikuai.env")
	}
	return ""
}

func New(s *api.State) *DeviceRegistry {
	d := &DeviceRegistry{State: s, aliases: map[string]M{}, clients: map[string]M{}, ikuaiClients: map[string]M{}}
	var data M
	if file, err := store.OpenFile(s.DataDir, aliasesFile); err == nil {
		file.Chmod(0600)
		file.Close()
	}
	if store.ReadJSON(s.DataDir, aliasesFile, &data) == nil {
		for ip, v := range data {
			name := api.Or(api.Str(v), api.S(api.Obj(v), "alias"))
			if clean(ip) != "" && name != "" {
				d.aliases[clean(ip)] = M{"alias": name, "note": api.S(api.Obj(v), "note")}
			}
		}
	}
	u := Load(d.Config.UnifiEnvPath)
	var c M
	if store.ReadJSON(s.DataDir, clientsFile, &c) == nil {
		d.updated = c["updated_at"]
		d.timestamp, _ = c["updated_at_ts"].(float64)
		for ip, v := range api.Obj(c["clients"]) {
			if clean(ip) != "" && api.Obj(v) != nil {
				d.clients[clean(u.text(ip))] = api.Obj(api.Redact(v, u.Key))
			}
		}
	}
	ik := LoadIkuai(d.ikuaiEnvPath())
	var ikCache M
	if store.ReadJSON(s.DataDir, ikuaiClientsFile, &ikCache) == nil {
		d.ikuaiUpdated = ikCache["updated_at"]
		d.ikuaiTimestamp, _ = ikCache["updated_at_ts"].(float64)
		for ip, v := range api.Obj(ikCache["clients"]) {
			if clean(ip) != "" && api.Obj(v) != nil {
				d.ikuaiClients[clean(ik.text(ip))] = api.Obj(api.Redact(v, ik.Password))
			}
		}
	}
	return d
}

func (d *DeviceRegistry) Set(ip, alias, note string, remove bool) *api.Failure {
	d.mu.Lock()
	defer d.mu.Unlock()
	ip = clean(ip)
	a := maps.Clone(d.aliases)
	if remove {
		if a[ip] == nil {
			return &api.Failure{Status: 404, Detail: "该 IP 未设置手动别名"}
		}
		delete(a, ip)
	} else {
		if ip == "" || alias == "" {
			return &api.Failure{Status: 400, Detail: "IP 与设备别名不能为空"}
		}
		a[ip] = M{"alias": alias, "note": note}
	}
	if store.WriteJSON(filepath.Join(d.DataDir, aliasesFile), a) != nil {
		return &api.Failure{Status: 500, Detail: "写入失败"}
	}
	d.aliases = a
	return nil
}

type Snapshot struct {
	aliases, clients, ikuaiClients map[string]M
	wg                             map[string]string
	updated, lastError             any
	ikuaiUpdated, ikuaiLastError   any
	ikuaiTimestamp                 float64
}

// ikuaiOnlineFresh 仅当最近一次爱快同步成功且仍在 25 分钟新鲜窗口内时，才信任缓存的在线标记。
func (s Snapshot) ikuaiOnlineFresh(now time.Time) bool {
	if s.ikuaiLastError != nil || s.ikuaiTimestamp <= 0 {
		return false
	}
	syncedAt := time.UnixMicro(int64(s.ikuaiTimestamp * 1e6))
	return now.Sub(syncedAt) < 25*time.Minute
}

func (d *DeviceRegistry) Snapshot() Snapshot {
	d.mu.RLock()
	s := Snapshot{
		aliases:        d.aliases,
		clients:        d.clients,
		ikuaiClients:   d.ikuaiClients,
		wg:             map[string]string{},
		updated:        d.updated,
		lastError:      d.lastError,
		ikuaiUpdated:   d.ikuaiUpdated,
		ikuaiLastError: d.ikuaiLastErr,
		ikuaiTimestamp: d.ikuaiTimestamp,
	}
	d.mu.RUnlock()
	var wg M
	if store.ReadJSON(d.SecretsDir, "home-wg.json", &wg) == nil {
		policy, _, _ := d.Policy()
		for id, raw := range api.Obj(wg["devices"]) {
			v := api.Obj(raw)
			if ip := clean(api.Or(api.S(v, "ip"), api.S(v, "address"))); ip != "" {
				s.wg[ip] = api.Or(api.S(api.Obj(api.Obj(policy["devices"])[id]), "name"), id) + " (WG)"
			}
		}
	}
	return s
}

func (s Snapshot) Resolve(ip string) (string, string) {
	ip = clean(ip)
	if v := api.S(s.aliases[ip], "alias"); v != "" {
		return v, "manual"
	}
	c := s.clients[ip]
	if v := api.Or(api.S(c, "name"), api.S(c, "hostname")); v != "" {
		return v, "unifi"
	}
	ik := s.ikuaiClients[ip]
	if v := api.Or(api.S(ik, "name"), api.S(ik, "hostname")); v != "" {
		return v, "ikuai"
	}
	if v := s.wg[ip]; v != "" {
		return v, "wireguard"
	}
	return api.Or(ip, "未知"), "ip"
}

func (d *DeviceRegistry) List(observed []string, selected string) M {
	s := d.Snapshot()
	ips := map[string]bool{}
	for ip := range s.aliases {
		ips[ip] = true
	}
	for ip := range s.clients {
		ips[ip] = true
	}
	for ip := range s.ikuaiClients {
		ips[ip] = true
	}
	for ip := range s.wg {
		ips[ip] = true
	}
	for _, ip := range observed {
		if clean(ip) != "" {
			ips[clean(ip)] = true
		}
	}
	out := M{
		"unifi_configured": Load(d.Config.UnifiEnvPath).Configured(),
		"unifi_synced_at":  s.updated,
		"unifi_count":      len(s.clients),
		"unifi_last_error": s.lastError,
		"ikuai_configured": LoadIkuai(d.ikuaiEnvPath()).Configured(),
		"ikuai_synced_at":  s.ikuaiUpdated,
		"ikuai_count":      len(s.ikuaiClients),
		"ikuai_last_error": s.ikuaiLastError,
	}
	items := []M{}
	for _, ip := range slices.Sorted(maps.Keys(ips)) {
		name, src := s.Resolve(ip)
		a, c, ik := s.aliases[ip], s.clients[ip], s.ikuaiClients[ip]
		if ip == clean(selected) {
			out["device"] = M{"ip": ip, "display_name": name, "source": src, "note": a["note"]}
		}
		items = append(items, M{
			"ip":             ip,
			"display_name":   name,
			"source":         src,
			"manual_alias":   api.S(a, "alias"),
			"manual_note":    api.S(a, "note"),
			"unifi_name":     api.S(c, "name"),
			"unifi_hostname": api.S(c, "hostname"),
			"ikuai_name":     api.S(ik, "name"),
			"ikuai_hostname": api.S(ik, "hostname"),
			"mac":            api.Or(api.S(c, "mac"), api.S(ik, "mac")),
			"wg_name":        s.wg[ip],
		})
	}
	out["devices"] = items
	return out
}

func (d *DeviceRegistry) Clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	d.clients = map[string]M{}
	d.updated = nil
	d.timestamp = 0
	d.lastError = nil
	os.Remove(filepath.Join(d.DataDir, clientsFile))
}

func (d *DeviceRegistry) View() M {
	u := Load(d.Config.UnifiEnvPath)
	d.mu.RLock()
	defer d.mu.RUnlock()
	return M{
		"configured":   u.Configured(),
		"url":          u.Host,
		"site":         u.Site,
		"verify_ssl":   u.Verify,
		"has_api_key":  u.Key != "",
		"synced_count": len(d.clients),
		"synced_at":    d.updated,
		"last_error":   d.lastError,
	}
}

func (d *DeviceRegistry) Sync(ctx context.Context, force bool) M {
	u := Load(d.Config.UnifiEnvPath)
	d.mu.Lock()
	result := M{"ok": false, "configured": u.Configured(), "synced_count": len(d.clients), "updated_at": d.updated, "error": nil}
	if !u.Configured() {
		d.mu.Unlock()
		result["error"] = "未配置 SECRETS_DIR/unifi.env（UNIFI_HOST / UNIFI_API_KEY）"
		return result
	}
	if !force && float64(time.Now().Unix())-d.timestamp < 600 {
		d.mu.Unlock()
		result["cached"] = true
		result["ok"] = true
		return result
	}
	d.generation++
	gen := d.generation
	d.mu.Unlock()
	clients, err := u.Clients(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.generation || u != Load(d.Config.UnifiEnvPath) {
		result["error"] = "配置已更改"
		return result
	}
	now := api.Now()
	ts := float64(time.Now().UnixMicro()) / 1e6
	if err == nil && store.WriteJSON(filepath.Join(d.DataDir, clientsFile), M{
		"updated_at":    now,
		"updated_at_ts": ts,
		"clients":       clients,
	}) != nil {
		err = errors.New("写入失败")
	}
	if err != nil {
		d.lastError = err.Error()
		result["error"] = d.lastError
		return result
	}
	d.clients = clients
	d.updated = now
	d.timestamp = ts
	d.lastError = nil
	result["ok"] = true
	result["cached"] = false
	result["updated_at"] = now
	result["synced_count"] = len(clients)
	return result
}

func (d *DeviceRegistry) ClearIkuai() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ikuaiGeneration++
	d.ikuaiClients = map[string]M{}
	d.ikuaiUpdated = nil
	d.ikuaiTimestamp = 0
	d.ikuaiLastErr = nil
	os.Remove(filepath.Join(d.DataDir, ikuaiClientsFile))
}

func (d *DeviceRegistry) IkuaiView() M {
	ik := LoadIkuai(d.ikuaiEnvPath())
	d.mu.RLock()
	defer d.mu.RUnlock()
	authMode := ik.EffectiveAuthMode()
	if !ik.Configured() {
		if m := NormalizeIkuaiAuthMode(ik.AuthMode); m != "" {
			authMode = m
		} else {
			authMode = IkuaiAuthModeToken
		}
	}
	return M{
		"configured":   ik.Configured(),
		"auth_mode":    authMode,
		"url":          ik.Host,
		"username":     ik.Username,
		"verify_ssl":   ik.Verify,
		"has_token":    ik.Token != "",
		"has_password": ik.Password != "",
		"synced_count": len(d.ikuaiClients),
		"synced_at":    d.ikuaiUpdated,
		"last_error":   d.ikuaiLastErr,
	}
}

func (d *DeviceRegistry) SyncIkuai(ctx context.Context, force bool) M {
	ik := LoadIkuai(d.ikuaiEnvPath())
	d.mu.Lock()
	result := M{"ok": false, "configured": ik.Configured(), "synced_count": len(d.ikuaiClients), "updated_at": d.ikuaiUpdated, "error": nil}
	if !ik.Configured() {
		d.mu.Unlock()
		result["error"] = "未配置 SECRETS_DIR/ikuai.env（爱快地址与 API 令牌或账号密码）"
		return result
	}
	if !force && float64(time.Now().Unix())-d.ikuaiTimestamp < 600 {
		d.mu.Unlock()
		result["cached"] = true
		result["ok"] = true
		return result
	}
	d.ikuaiGeneration++
	gen := d.ikuaiGeneration
	d.mu.Unlock()
	clients, err := ik.Clients(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.ikuaiGeneration || ik != LoadIkuai(d.ikuaiEnvPath()) {
		result["error"] = "配置已更改"
		return result
	}
	now := api.Now()
	ts := float64(time.Now().UnixMicro()) / 1e6
	if err == nil && store.WriteJSON(filepath.Join(d.DataDir, ikuaiClientsFile), M{
		"updated_at":    now,
		"updated_at_ts": ts,
		"clients":       clients,
	}) != nil {
		err = errors.New("写入失败")
	}
	if err != nil {
		d.ikuaiLastErr = err.Error()
		result["error"] = d.ikuaiLastErr
		return result
	}
	d.ikuaiClients = clients
	d.ikuaiUpdated = now
	d.ikuaiTimestamp = ts
	d.ikuaiLastErr = nil
	result["ok"] = true
	result["cached"] = false
	result["updated_at"] = now
	result["synced_count"] = len(clients)
	return result
}
