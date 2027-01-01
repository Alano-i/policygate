package gwdriver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

const PrimaryID = "gw-primary"
const MaxGateways = 4
const poolFile = "gateways.json"

var ErrOffline = errors.New("网关连接失败，请检查网络后补发")
var gatewayID = regexp.MustCompile(`^gw-[a-zA-Z0-9_-]{1,48}$`)

type GatewayEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	Driver      string `json:"driver"`
	Transport   string `json:"transport"`
	CtlSocket   string `json:"ctl_socket"`
	CtlURL      string `json:"ctl_url"`
	CtlToken    string `json:"ctl_token"`
	APIURL      string `json:"api_url"`
	APISecret   string `json:"api_secret"`
	Priority    int    `json:"ha_priority"`
	Maintenance bool   `json:"maintenance"`
	Created     string `json:"created_at"`
}

type PoolStore struct {
	Schema   int            `json:"schema_version"`
	Revision uint64         `json:"pool_revision"`
	Gateways []GatewayEntry `json:"gateways"`
}

func (g GatewayEntry) Runtime(rt config.Runtime) config.Runtime {
	rt.GatewayDriver, rt.GatewayCtlSocket, rt.GatewayCtlURL, rt.GatewayCtlToken, rt.GatewayAPIURL, rt.GatewayAPISecret = g.Driver, g.CtlSocket, g.CtlURL, g.CtlToken, g.APIURL, g.APISecret
	return rt
}

func (m *Manager) primary(rt config.Runtime, g GatewayEntry) GatewayEntry {
	if g.ID == "" {
		g = GatewayEntry{ID: PrimaryID, Name: "主网关", Role: "primary", Enabled: true, Priority: 120}
	}
	g.Driver, g.CtlSocket, g.CtlURL, g.CtlToken, g.APIURL, g.APISecret = rt.GatewayDriver, rt.GatewayCtlSocket, rt.GatewayCtlURL, rt.GatewayCtlToken, rt.GatewayAPIURL, rt.GatewayAPISecret
	g.Transport = "http"
	if m.For(rt).Metadata()["is_uds_transport"] == true {
		g.Transport = "uds"
	}
	if g.Driver == "legacy_ssh" {
		g.Transport = "ssh"
	}
	return g
}

func validLAN(raw string, local bool) bool {
	u, e := url.Parse(raw)
	if e != nil || !ValidURL(raw) || u.Path != "" || u.Port() == "" {
		return false
	}
	ip, e := netip.ParseAddr(u.Hostname())
	return e == nil && ip.Zone() == "" && (ip.Unmap().IsPrivate() || local && ip.Unmap().IsLoopback())
}

func (p PoolStore) validate() error {
	if p.Schema != 1 || len(p.Gateways) < 1 || len(p.Gateways) > MaxGateways {
		return errors.New("网关池格式错误或超过四台上限")
	}
	ids, urls := map[string]bool{}, map[string]bool{}
	for i, g := range p.Gateways {
		if g.Driver != "native_agent" || !gatewayID.MatchString(g.ID) || ids[g.ID] || g.Name == "" || len(g.Name) > 160 || g.Priority < 1 || g.Priority > 254 || strings.ContainsAny(g.Name+g.CtlToken+g.APISecret, "\r\n\x00") {
			return errors.New("请检查网关名称、原生驱动、凭据与优先级（1 至 254）")
		}
		if g.CtlURL != "" && urls[g.CtlURL] {
			return errors.New("网关控制地址已存在，请修改后重试")
		}
		ids[g.ID], urls[g.CtlURL] = true, true
		if g.APIURL != "" && !ValidURL(g.APIURL) || g.CtlURL != "" && !ValidURL(g.CtlURL) {
			return errors.New("请检查网关地址")
		}
		if i == 0 {
			if g.ID != PrimaryID || g.Role != "primary" || !g.Enabled || g.Maintenance {
				return errors.New("主网关必须保持启用且不能设为维护")
			}
		} else if g.Role != "standby" || g.Transport != "http" || g.CtlSocket != "" || !validLAN(g.CtlURL, true) || strings.TrimSpace(g.CtlToken) == "" || g.APIURL != "" && !validLAN(g.APIURL, true) {
			return errors.New("备用网关需要内网 IP、端口和控制令牌，请检查后重试")
		}
	}
	return nil
}

func ValidatePool(raw []byte) bool {
	var p PoolStore
	return json.Unmarshal(raw, &p) == nil && p.validate() == nil
}

func (m *Manager) loadPool(rt config.Runtime) (PoolStore, error) {
	one := PoolStore{Schema: 1, Gateways: []GatewayEntry{m.primary(rt, GatewayEntry{})}}
	if rt.GatewayDriver != "native_agent" || rt.DeploymentMode == "client_only" || m.PolicyStore == nil {
		return one, nil
	}
	var p PoolStore
	if err := store.ReadJSON(m.SecretsDir, poolFile, &p); err != nil {
		if os.IsNotExist(err) {
			return one, nil
		}
		return one, errors.New("网关池读取失败，请检查配置文件")
	}
	if err := p.validate(); err != nil {
		return one, err
	}
	p.Gateways[0] = m.primary(rt, p.Gateways[0])
	if err := p.validate(); err != nil {
		return one, err
	}
	return p, nil
}

func (m *Manager) savePool(p PoolStore) error {
	if err := p.validate(); err != nil {
		return err
	}
	p.Revision++
	if p.Gateways[0].Created == "" {
		p.Gateways[0].Created = api.Now()
	}
	if store.WriteJSON(filepath.Join(m.SecretsDir, poolFile), p) != nil {
		return errors.New("保存网关池失败，请检查目录权限")
	}
	return nil
}

func (m *Manager) mirror(rt config.Runtime) error {
	if rt.GatewayDriver != "native_agent" {
		return nil
	}
	var p PoolStore
	err := store.ReadJSON(m.SecretsDir, poolFile, &p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || p.validate() != nil {
		return errors.New("网关池读取失败")
	}
	g := m.primary(rt, p.Gateways[0])
	if g == p.Gateways[0] {
		return nil
	}
	p.Gateways[0] = g
	return m.savePool(p)
}

func (m *Manager) Inventory() (PoolStore, error) { return m.loadPool(m.Runtime()) }
func (m *Manager) Pool() []GatewayEntry          { p, _ := m.loadPool(m.Runtime()); return p.Gateways }
func (m *Manager) Targets(includeDisabled bool) []GatewayEntry {
	return slices.DeleteFunc(m.Pool(), func(g GatewayEntry) bool { return !includeDisabled && !g.Enabled })
}

func (m *Manager) Primary() GatewayController { return m.ForCurrent(m.Runtime()) }
func (m *Manager) Driver(id string) (GatewayController, GatewayEntry, bool) {
	rt := m.Runtime()
	p, _ := m.loadPool(rt)
	for _, g := range p.Gateways {
		if id == g.ID {
			return m.ForCurrent(g.Runtime(rt)), g, true
		}
	}
	return nil, GatewayEntry{}, false
}

// SetActiveResolver is called during panel construction, before serving requests.
func (m *Manager) SetActiveResolver(fn func() string) { m.Holder = fn }

func (m *Manager) ActiveID() string {
	if m.Holder != nil {
		id := m.Holder()
		if id == "" || id == PrimaryID {
			return PrimaryID
		}
		if _, g, ok := m.Driver(id); ok && g.Enabled && !g.Maintenance {
			return g.ID
		}
	}
	return PrimaryID
}

func (m *Manager) Active() GatewayController {
	d, _, ok := m.Driver(m.ActiveID())
	if !ok {
		return m.Primary()
	}
	return d
}

func (m *Manager) Select(id string) (config.Runtime, bool) {
	if id == "" {
		id = m.ActiveID()
	}
	rt := m.Runtime()
	if id == PrimaryID {
		return rt, true
	}
	_, g, ok := m.Driver(id)
	return g.Runtime(rt), ok
}

// Each collects bounded, independent results in inventory order.
func Each[T any](ctx context.Context, targets []GatewayEntry, timeout time.Duration, fn func(context.Context, GatewayEntry) T) []T {
	out := make([]T, len(targets))
	var wg sync.WaitGroup
	for i, g := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			out[i] = fn(c, g)
		}()
	}
	wg.Wait()
	return out
}

func (m *Manager) Online() []GatewayEntry {
	return slices.DeleteFunc(m.Targets(false), func(g GatewayEntry) bool {
		return g.Maintenance || g.ID != PrimaryID && m.Status.Get(g)["sync_state"] == "unreachable"
	})
}

type PoolStatusCache struct {
	mu      sync.RWMutex
	entries map[string]api.M
	refresh chan struct{}
}

func (c *PoolStatusCache) Get(g GatewayEntry) api.M {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if s := c.entries[g.ID]; s != nil && (s["sync_state"] == "maintenance") == g.Maintenance {
		return s
	}
	state, cause := "pending_sync", "等待探测，请测试连接或补发配置"
	if g.Maintenance {
		state, cause = "maintenance", "维护中，退出维护后请补发配置"
	}
	return api.M{"sync_state": state, "last_error": cause, "reachable": false, "last_checked_at": nil,
		"singbox_running": false, "singbox_version": "", "config_sha256": "", "clash_reachable": false,
		"dns_enabled": false, "dns_rewrites_sha256": "", "dns_upstreams_sha256": ""}
}

func (m *Manager) Refresh() {
	select {
	case m.Status.refresh <- struct{}{}:
	default:
	}
}

func (m *Manager) dnsDrift(status api.M) bool {
	if status["enabled"] != true {
		return false
	}
	var rewrites []gateway.DNSRewrite
	var upstreams gateway.DNSUpstreams
	return api.S(status, "rewrites_sha256") != "" && store.ReadJSON(m.DataDir, "dns_rewrites.json", &rewrites) == nil && gateway.DNSDigest(rewrites) != status["rewrites_sha256"] ||
		api.S(status, "upstreams_sha256") != "" && store.ReadJSON(m.DataDir, "dns_upstreams.json", &upstreams) == nil && gateway.DNSDigest(upstreams) != status["upstreams_sha256"]
}

func (m *Manager) Probe(ctx context.Context, g GatewayEntry) api.M {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	d := m.ForCurrent(g.Runtime(m.Runtime()))
	h, he := d.Call(ctx, "GET", "/v1/healthz", nil)
	info, err := d.Call(ctx, "GET", "/v1/info", nil)
	dns, de := d.Call(ctx, "GET", "/v1/dns/status", nil)
	var clash api.M
	if g.APIURL != "" {
		if r, e := Request(ctx, http.MethodGet, g.APIURL+"/version", nil); e == nil {
			r.Header = Bearer(g.APISecret)
			_ = JSON(Client(3*time.Second), r, &clash)
		}
	}
	if err == nil && m.OnInfo != nil {
		m.OnInfo(g, info)
	}
	sha := api.S(api.Obj(info["active_config"]), "sha256")
	state, cause := "synced", ""
	manifest := m.Manifest()
	rec := api.Obj(api.Obj(manifest["gateway_syncs"])[g.ID])
	switch {
	case g.Maintenance:
		state, cause = "maintenance", "维护中，退出维护后请补发配置"
	case err != nil:
		state, cause = "unreachable", "无法访问网关，请检查地址和令牌后重新测试并补发"
	case rec["status"] == "pending_sync":
		state, cause = "out_of_sync", "网关已恢复连接，上次未同步，请补发配置"
	case rec["ok"] == false || api.S(rec, "config_sha256") != "" && sha != rec["config_sha256"] || g.ID != PrimaryID && rec["ok"] != true:
		state, cause = "out_of_sync", "网关配置未同步，请补发配置"
	case m.dnsDrift(dns):
		state, cause = "out_of_sync", "内置 DNS 配置不一致，请重试 DNS 同步"
	case he != nil || de != nil || g.APIURL != "" && clash == nil:
		cause = "健康检查、DNS 或运行接口不可用，请检查服务后重新测试"
	}
	s := api.M{"reachable": err == nil, "singbox_running": api.Obj(h["singbox"])["running"] == true, "singbox_version": api.S(api.Obj(info["singbox"]), "version"), "config_sha256": sha, "dns_enabled": dns["enabled"] == true, "dns_rewrites_sha256": api.S(dns, "rewrites_sha256"), "dns_upstreams_sha256": api.S(dns, "upstreams_sha256"), "sync_state": state, "last_checked_at": api.Now(), "last_error": cause, "clash_reachable": clash != nil}
	c := &m.Status
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]api.M{}
	}
	c.entries[g.ID] = s
	c.mu.Unlock()
	return s
}

func (m *Manager) Watch(ctx context.Context) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	// A virtual single gateway acquires its first snapshot at the first tick.
	// Opening the panel and reading settings must never trigger a remote dial.
	periodic := false
	for {
		targets := m.Targets(false)
		if (periodic || len(targets) > 1) && targets[0].Driver == "native_agent" && m.Runtime().DeploymentMode != "client_only" && !m.AdminLocked() {
			Each(ctx, targets, 6*time.Second, m.Probe)
		}
		periodic = false
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			periodic = true
		case <-m.Status.refresh:
		}
	}
}
