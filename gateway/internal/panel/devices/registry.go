// Package devices resolves devices from an immutable snapshot per query.
package devices

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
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
const openwrtClientsFile = "cache/openwrt_clients.json"
const asusClientsFile = "cache/asus_clients.json"

type DeviceRegistry struct {
	*api.State
	icons                          *IconCache
	catalog                        *IconCatalog
	mu                             sync.RWMutex
	aliases, clients               map[string]M
	iconOverrides                  map[string]string
	updated, lastError             any
	timestamp                      float64
	generation                     uint64
	ikuaiClients                   map[string]M
	ikuaiUpdated, ikuaiLastErr     any
	ikuaiTimestamp                 float64
	ikuaiGeneration                uint64
	openwrtClients                 map[string]M
	openwrtUpdated, openwrtLastErr any
	openwrtTimestamp               float64
	openwrtGeneration              uint64
	// OpenWrtDialContext 仅用于测试注入本机 mock SSH 拨号器，生产路径恒为 nil。
	OpenWrtDialContext       func(ctx context.Context, network, addr string) (net.Conn, error)
	asusClients              map[string]M
	asusUpdated, asusLastErr any
	asusTimestamp            float64
	asusGeneration           uint64
	asusRouterModel          string
	// ASUSDialContext 仅用于测试注入本机 mock SSH 拨号器，生产路径恒为 nil。
	ASUSDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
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

func (d *DeviceRegistry) openwrtEnvPath() string {
	if d.Config.OpenWrtEnvPath != "" {
		return d.Config.OpenWrtEnvPath
	}
	if d.SecretsDir != "" {
		return filepath.Join(d.SecretsDir, "openwrt.env")
	}
	return ""
}

func (d *DeviceRegistry) openwrtSecretsDir() string {
	if d.SecretsDir != "" {
		return d.SecretsDir
	}
	if p := d.openwrtEnvPath(); p != "" {
		return filepath.Dir(p)
	}
	return ""
}

func (d *DeviceRegistry) asusEnvPath() string {
	if d.Config.ASUSEnvPath != "" {
		return d.Config.ASUSEnvPath
	}
	if d.SecretsDir != "" {
		return filepath.Join(d.SecretsDir, "asus.env")
	}
	return ""
}

func (d *DeviceRegistry) asusSecretsDir() string {
	if d.SecretsDir != "" {
		return d.SecretsDir
	}
	if p := d.asusEnvPath(); p != "" {
		return filepath.Dir(p)
	}
	return ""
}

// iconProxy reads the live setting so a panel change applies without restart.
func (d *DeviceRegistry) iconProxy() string {
	if d.Settings == nil {
		return strings.TrimSpace(d.Config.SubFetchProxy)
	}
	return strings.TrimSpace(d.Runtime().SubFetchProxy)
}

func New(s *api.State) *DeviceRegistry {
	d := &DeviceRegistry{
		State:          s,
		icons:          NewIconCache(filepath.Join(s.DataDir, "cache", "device_icons")),
		catalog:        NewIconCatalog(filepath.Join(s.DataDir, "cache", "icon_catalogs"), s.Config.UnifiEnvPath),
		aliases:        map[string]M{},
		clients:        map[string]M{},
		iconOverrides:  map[string]string{},
		ikuaiClients:   map[string]M{},
		openwrtClients: map[string]M{},
		asusClients:    map[string]M{},
	}
	d.icons.fetcher.proxyFunc = d.iconProxy
	d.icons.customImportClient = newCustomImportClient(d.iconProxy)
	d.catalog.fetcher.proxyFunc = d.iconProxy
	d.iconOverrides = d.loadIconOverrides()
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
	ow := LoadOpenWrt(d.openwrtEnvPath(), d.openwrtSecretsDir())
	if ow.Configured() {
		var owCache M
		if store.ReadJSON(s.DataDir, openwrtClientsFile, &owCache) == nil {
			d.openwrtUpdated = owCache["updated_at"]
			d.openwrtTimestamp, _ = owCache["updated_at_ts"].(float64)
			for ip, v := range api.Obj(owCache["clients"]) {
				if clean(ip) != "" && api.Obj(v) != nil {
					cleaned := api.Obj(api.Redact(v, ow.Password))
					if cleaned != nil {
						for _, field := range []string{"name", "hostname", "network"} {
							if sv := api.S(cleaned, field); sv != "" {
								cleaned[field] = ow.text(sv)
							}
						}
						d.openwrtClients[clean(ow.text(ip))] = cleaned
					}
				}
			}
		}
	}
	as := LoadASUS(d.asusEnvPath(), d.asusSecretsDir())
	if as.Configured() {
		var asCache M
		if store.ReadJSON(s.DataDir, asusClientsFile, &asCache) == nil {
			d.asusUpdated = asCache["updated_at"]
			d.asusTimestamp, _ = asCache["updated_at_ts"].(float64)
			d.asusRouterModel = as.text(api.S(asCache, "router_model"))
			for ip, v := range api.Obj(asCache["clients"]) {
				if clean(ip) != "" && api.Obj(v) != nil {
					cleaned := api.Obj(api.Redact(v, as.Password))
					if cleaned != nil {
						for _, field := range []string{"name", "hostname", "vendor", "network", "model"} {
							if sv := api.S(cleaned, field); sv != "" {
								cleaned[field] = as.text(sv)
							}
						}
						if d.asusRouterModel == "" && api.S(cleaned, "source") == "asus-router" {
							d.asusRouterModel = api.S(cleaned, "model")
						}
						d.asusClients[clean(as.text(ip))] = cleaned
					}
				}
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
	aliases, clients, ikuaiClients, openwrtClients, asusClients map[string]M
	iconOverrides                                               map[string]string
	catalog                                                     *IconCatalog
	wg                                                          map[string]string
	updated, lastError                                          any
	ikuaiUpdated, ikuaiLastError                                any
	ikuaiTimestamp                                              float64
	openwrtUpdated, openwrtLastError                            any
	openwrtTimestamp                                            float64
	asusUpdated, asusLastError                                  any
	asusTimestamp                                               float64
}

// ikuaiOnlineFresh 仅当最近一次爱快同步成功且仍在 25 分钟新鲜窗口内时，才信任缓存的在线标记。
func (s Snapshot) ikuaiOnlineFresh(now time.Time) bool {
	if s.ikuaiLastError != nil || s.ikuaiTimestamp <= 0 {
		return false
	}
	syncedAt := time.UnixMicro(int64(s.ikuaiTimestamp * 1e6))
	return now.Sub(syncedAt) < 25*time.Minute
}

// openwrtOnlineFresh 仅当最近一次 OpenWrt 同步成功且仍在 25 分钟新鲜窗口内时，才信任缓存的 ARP 在线标记。
func (s Snapshot) openwrtOnlineFresh(now time.Time) bool {
	if s.openwrtLastError != nil || s.openwrtTimestamp <= 0 {
		return false
	}
	syncedAt := time.UnixMicro(int64(s.openwrtTimestamp * 1e6))
	return now.Sub(syncedAt) < 25*time.Minute
}

// asusOnlineFresh 仅当最近一次华硕路由器同步成功且仍在 25 分钟新鲜窗口内时，才信任缓存的在线标记。
func (s Snapshot) asusOnlineFresh(now time.Time) bool {
	if s.asusLastError != nil || s.asusTimestamp <= 0 {
		return false
	}
	syncedAt := time.UnixMicro(int64(s.asusTimestamp * 1e6))
	return now.Sub(syncedAt) < 25*time.Minute
}

func (d *DeviceRegistry) Snapshot() Snapshot {
	d.mu.RLock()
	s := Snapshot{
		aliases:          d.aliases,
		clients:          d.clients,
		iconOverrides:    d.iconOverrides,
		catalog:          d.catalog,
		ikuaiClients:     d.ikuaiClients,
		openwrtClients:   d.openwrtClients,
		asusClients:      d.asusClients,
		wg:               map[string]string{},
		updated:          d.updated,
		lastError:        d.lastError,
		ikuaiUpdated:     d.ikuaiUpdated,
		ikuaiLastError:   d.ikuaiLastErr,
		ikuaiTimestamp:   d.ikuaiTimestamp,
		openwrtUpdated:   d.openwrtUpdated,
		openwrtLastError: d.openwrtLastErr,
		openwrtTimestamp: d.openwrtTimestamp,
		asusUpdated:      d.asusUpdated,
		asusLastError:    d.asusLastErr,
		asusTimestamp:    d.asusTimestamp,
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

func (d *DeviceRegistry) RegisterIcons(m *http.ServeMux) {
	if d.icons != nil {
		d.icons.Register(m)
		api.Bind(m, "POST /api/devices/icons/import-url", d.handleImportCustomIconURL)
		m.HandleFunc("POST /api/devices/icons/upload", d.handleUploadCustomIcon)
		api.Bind(m, "GET /api/devices/icons/custom", d.handleListCustomIcons)
		api.Bind(m, "DELETE /api/devices/icons/custom/{file}", d.handleDeleteCustomIcon)
	}
	if d.catalog != nil {
		api.Bind(m, "GET /api/devices/icons/catalog", d.handleIconCatalog)
	}
	api.Bind(m, "PUT /api/devices/icon-override", d.handleIconOverride)
	api.Bind(m, "DELETE /api/devices/icon-override", d.handleIconOverride)
}

func (d *DeviceRegistry) IconCache() *IconCache {
	return d.icons
}

func (d *DeviceRegistry) IconCatalog() *IconCatalog {
	return d.catalog
}

func (s Snapshot) HasCustomIcon(ip string) bool {
	if key := DeviceIconKey(ip); key != "" {
		return s.iconOverrides[key] != ""
	}
	return false
}

// IconURL resolves the icon of a physical/LAN device: the user's choice, then the
// exact UniFi fingerprint, then a default inferred from its names.
func (s Snapshot) IconURL(ip string) string {
	if key := DeviceIconKey(ip); key != "" {
		if custom := s.iconOverrides[key]; custom != "" {
			return custom
		}
	}
	c := s.clients[clean(ip)]
	if id := parsePositiveIconID(c["icon_id"]); id != "" {
		return IconURL(id, parseIconEngine(c["icon_engine"]))
	}
	return s.inferredIconURL(ip)
}

func (s Snapshot) HasCustomContainerIcon(host, name string) bool {
	if key := ContainerIconKey(host, name); key != "" {
		return s.iconOverrides[key] != ""
	}
	return false
}

func (s Snapshot) ContainerIconURL(host, name string) string {
	if key := ContainerIconKey(host, name); key != "" {
		if custom := s.iconOverrides[key]; custom != "" {
			return custom
		}
	}
	if s.catalog != nil {
		return s.catalog.ExactAppIcon(name, true)
	}
	return ""
}

func (s Snapshot) EffectiveIconURL(ip, containerHost, containerName string) string {
	if strings.TrimSpace(containerHost) != "" && strings.TrimSpace(containerName) != "" {
		return s.ContainerIconURL(containerHost, containerName)
	}
	return s.IconURL(ip)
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
	ow := s.openwrtClients[ip]
	if v := api.Or(api.S(ow, "name"), api.S(ow, "hostname")); v != "" {
		return v, "openwrt"
	}
	as := s.asusClients[ip]
	if v := api.Or(api.S(as, "name"), api.S(as, "hostname")); v != "" {
		return v, "asus"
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
	for ip := range s.openwrtClients {
		ips[ip] = true
	}
	for ip := range s.asusClients {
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
		"unifi_configured":   Load(d.Config.UnifiEnvPath).Configured(),
		"unifi_synced_at":    s.updated,
		"unifi_count":        len(s.clients),
		"unifi_last_error":   s.lastError,
		"ikuai_configured":   LoadIkuai(d.ikuaiEnvPath()).Configured(),
		"ikuai_synced_at":    s.ikuaiUpdated,
		"ikuai_count":        len(s.ikuaiClients),
		"ikuai_last_error":   s.ikuaiLastError,
		"openwrt_configured": LoadOpenWrt(d.openwrtEnvPath(), d.openwrtSecretsDir()).Configured(),
		"openwrt_synced_at":  s.openwrtUpdated,
		"openwrt_count":      len(s.openwrtClients),
		"openwrt_last_error": s.openwrtLastError,
		"asus_configured":    LoadASUS(d.asusEnvPath(), d.asusSecretsDir()).Configured(),
		"asus_synced_at":     s.asusUpdated,
		"asus_count":         len(s.asusClients),
		"asus_last_error":    s.asusLastError,
	}
	items := []M{}
	for _, ip := range slices.Sorted(maps.Keys(ips)) {
		name, src := s.Resolve(ip)
		iconURL := s.IconURL(ip)
		iconCustom := s.HasCustomIcon(ip)
		a, c, ik, ow, as := s.aliases[ip], s.clients[ip], s.ikuaiClients[ip], s.openwrtClients[ip], s.asusClients[ip]
		if ip == clean(selected) {
			out["device"] = M{"ip": ip, "display_name": name, "source": src, "note": a["note"], "device_icon_url": iconURL, "icon_custom": iconCustom}
		}
		items = append(items, M{
			"ip":               ip,
			"display_name":     name,
			"source":           src,
			"device_icon_url":  iconURL,
			"icon_custom":      iconCustom,
			"manual_alias":     api.S(a, "alias"),
			"manual_note":      api.S(a, "note"),
			"unifi_name":       api.S(c, "name"),
			"unifi_hostname":   api.S(c, "hostname"),
			"unifi_model":      api.S(c, "model_name"),
			"ikuai_name":       api.S(ik, "name"),
			"ikuai_hostname":   api.S(ik, "hostname"),
			"openwrt_name":     api.S(ow, "name"),
			"openwrt_hostname": api.S(ow, "hostname"),
			"asus_name":        api.S(as, "name"),
			"asus_hostname":    api.S(as, "hostname"),
			"asus_vendor":      api.S(as, "vendor"),
			"asus_network":     api.S(as, "network"),
			"mac":              api.Or(api.S(c, "mac"), api.S(ik, "mac"), api.S(ow, "mac"), api.S(as, "mac")),
			"wg_name":          s.wg[ip],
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
	if d.catalog != nil {
		d.catalog.ClearUniFi()
	}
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

func (d *DeviceRegistry) ClearOpenWrt() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.openwrtGeneration++
	d.openwrtClients = map[string]M{}
	d.openwrtUpdated = nil
	d.openwrtTimestamp = 0
	d.openwrtLastErr = nil
	os.Remove(filepath.Join(d.DataDir, openwrtClientsFile))
}

func (d *DeviceRegistry) OpenWrtView() M {
	ow := LoadOpenWrt(d.openwrtEnvPath(), d.openwrtSecretsDir())
	hostTrusted, hostFP := ow.HostKeyStatus()
	keyFP := ow.KeyFingerprint()
	d.mu.RLock()
	defer d.mu.RUnlock()
	authMode := ow.EffectiveAuthMode()
	if !ow.Configured() {
		if m := NormalizeOpenWrtAuthMode(ow.AuthMode); m != "" {
			authMode = m
		} else {
			authMode = OpenWrtAuthModeKey
		}
	}
	keySource := ow.EffectiveKeySource()
	if !ow.Configured() {
		if ks := NormalizeOpenWrtKeySource(ow.KeySource); ks != "" {
			keySource = ks
		} else {
			keySource = OpenWrtKeySourcePasted
		}
	}
	return M{
		"configured":           ow.Configured(),
		"auth_mode":            authMode,
		"host":                 ow.Host,
		"port":                 ow.EffectivePort(),
		"username":             ow.EffectiveUsername(),
		"key_source":           keySource,
		"key_path":             ow.KeyPath,
		"has_private_key":      authMode == OpenWrtAuthModeKey && keyFP != "",
		"key_fingerprint":      keyFP,
		"has_password":         ow.Password != "",
		"host_key_trusted":     hostTrusted,
		"host_key_fingerprint": hostFP,
		"synced_count":         len(d.openwrtClients),
		"synced_at":            d.openwrtUpdated,
		"last_error":           d.openwrtLastErr,
	}
}

func (d *DeviceRegistry) SyncOpenWrt(ctx context.Context, force bool) M {
	ow := LoadOpenWrt(d.openwrtEnvPath(), d.openwrtSecretsDir())
	ow.DialContext = d.OpenWrtDialContext
	d.mu.Lock()
	result := M{"ok": false, "configured": ow.Configured(), "synced_count": len(d.openwrtClients), "updated_at": d.openwrtUpdated, "error": nil}
	if !ow.Configured() {
		d.mu.Unlock()
		result["error"] = "未配置 SECRETS_DIR/openwrt.env（OpenWrt SSH 地址与私钥或密码）"
		return result
	}
	if !force && float64(time.Now().Unix())-d.openwrtTimestamp < 600 {
		d.mu.Unlock()
		result["cached"] = true
		result["ok"] = true
		return result
	}
	d.openwrtGeneration++
	gen := d.openwrtGeneration
	d.mu.Unlock()
	clients, err := ow.Clients(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.openwrtGeneration || !ow.SameConfig(LoadOpenWrt(d.openwrtEnvPath(), d.openwrtSecretsDir())) {
		result["error"] = "配置已更改"
		return result
	}
	now := api.Now()
	ts := float64(time.Now().UnixMicro()) / 1e6
	if err == nil && store.WriteJSON(filepath.Join(d.DataDir, openwrtClientsFile), M{
		"updated_at":    now,
		"updated_at_ts": ts,
		"clients":       clients,
	}) != nil {
		err = errors.New("写入失败")
	}
	if err != nil {
		d.openwrtLastErr = err.Error()
		result["error"] = d.openwrtLastErr
		return result
	}
	d.openwrtClients = clients
	d.openwrtUpdated = now
	d.openwrtTimestamp = ts
	d.openwrtLastErr = nil
	result["ok"] = true
	result["cached"] = false
	result["updated_at"] = now
	result["synced_count"] = len(clients)
	return result
}

func (d *DeviceRegistry) ClearASUS() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asusGeneration++
	d.asusClients = map[string]M{}
	d.asusUpdated = nil
	d.asusTimestamp = 0
	d.asusLastErr = nil
	d.asusRouterModel = ""
	os.Remove(filepath.Join(d.DataDir, asusClientsFile))
}

func (d *DeviceRegistry) ASUSView() M {
	as := LoadASUS(d.asusEnvPath(), d.asusSecretsDir())
	hostTrusted, hostFP := as.HostKeyStatus()
	keyFP := as.KeyFingerprint()
	d.mu.RLock()
	defer d.mu.RUnlock()
	authMode := as.EffectiveAuthMode()
	if !as.Configured() {
		if m := NormalizeASUSAuthMode(as.AuthMode); m != "" {
			authMode = m
		} else {
			authMode = ASUSAuthModeKey
		}
	}
	keySource := as.EffectiveKeySource()
	if !as.Configured() {
		if ks := NormalizeASUSKeySource(as.KeySource); ks != "" {
			keySource = ks
		} else {
			keySource = ASUSKeySourcePasted
		}
	}
	onlineCount := 0
	for _, c := range d.asusClients {
		if c["online"] == true {
			onlineCount++
		}
	}
	return M{
		"configured":           as.Configured(),
		"auth_mode":            authMode,
		"host":                 as.Host,
		"port":                 as.EffectivePort(),
		"username":             as.EffectiveUsername(),
		"key_source":           keySource,
		"key_path":             as.KeyPath,
		"has_private_key":      authMode == ASUSAuthModeKey && keyFP != "",
		"key_fingerprint":      keyFP,
		"has_password":         as.Password != "",
		"verify_ssl":           as.VerifySSL,
		"host_key_trusted":     hostTrusted,
		"host_key_fingerprint": hostFP,
		"router_model":         d.asusRouterModel,
		"online_count":         onlineCount,
		"synced_count":         len(d.asusClients),
		"synced_at":            d.asusUpdated,
		"last_error":           d.asusLastErr,
	}
}

func (d *DeviceRegistry) SyncASUS(ctx context.Context, force bool) M {
	as := LoadASUS(d.asusEnvPath(), d.asusSecretsDir())
	as.DialContext = d.ASUSDialContext
	d.mu.Lock()
	result := M{"ok": false, "configured": as.Configured(), "synced_count": len(d.asusClients), "updated_at": d.asusUpdated, "error": nil}
	if !as.Configured() {
		d.mu.Unlock()
		result["error"] = "未配置 SECRETS_DIR/asus.env（华硕路由器地址与认证凭据）"
		return result
	}
	if !force && float64(time.Now().Unix())-d.asusTimestamp < 600 {
		d.mu.Unlock()
		result["cached"] = true
		result["ok"] = true
		return result
	}
	d.asusGeneration++
	gen := d.asusGeneration
	d.mu.Unlock()
	probeRes, err := as.Probe(ctx, ASUSProbeOptions{TrustUnknown: true})
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.asusGeneration || !as.SameConfig(LoadASUS(d.asusEnvPath(), d.asusSecretsDir())) {
		result["error"] = "配置已更改"
		return result
	}
	now := api.Now()
	ts := float64(time.Now().UnixMicro()) / 1e6
	if err == nil && store.WriteJSON(filepath.Join(d.DataDir, asusClientsFile), M{
		"updated_at":    now,
		"updated_at_ts": ts,
		"router_model":  probeRes.RouterModel,
		"clients":       probeRes.Clients,
	}) != nil {
		err = errors.New("写入失败")
	}
	if err != nil {
		d.asusLastErr = err.Error()
		result["error"] = d.asusLastErr
		return result
	}
	d.asusClients = probeRes.Clients
	d.asusUpdated = now
	d.asusTimestamp = ts
	d.asusLastErr = nil
	d.asusRouterModel = probeRes.RouterModel
	result["ok"] = true
	result["cached"] = false
	result["updated_at"] = now
	result["router_model"] = probeRes.RouterModel
	result["online_count"] = probeRes.OnlineCount
	result["synced_count"] = len(probeRes.Clients)
	return result
}
