package gwdriver

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

var (
	errHADelete = errors.New("该备用网关正处于双机高可用模式，请先停用高可用后再移除")
	errHAUpdate = errors.New("该网关正处于双机高可用模式，请使用高可用的维护排空功能，或先停用高可用再修改网关")
)

func (m *Manager) view(g GatewayEntry) api.M {
	return api.M{
		"id": g.ID, "name": g.Name, "driver": g.Driver, "role": g.Role,
		"enabled": g.Enabled, "maintenance": g.Maintenance, "transport": g.Transport,
		"ctl_socket": g.CtlSocket, "ctl_url": g.CtlURL, "ctl_token_set": g.CtlToken != "",
		"api_url": g.APIURL, "api_secret_set": g.APISecret != "", "created_at": g.Created,
		"ha_priority": g.Priority, "status": m.Status.Get(g),
	}
}

func (m *Manager) Summary() api.M {
	p, err := m.loadPool(m.Runtime())
	entries := []api.M{}
	for _, g := range p.Gateways {
		entries = append(entries, m.view(g))
	}
	result := api.M{"gateways": entries, "pool_revision": p.Revision, "active_gateway_id": m.ActiveID(), "max_gateways": MaxGateways}
	if err != nil {
		result["error"] = err.Error()
	}
	return result
}

func (m *Manager) Register(mux *http.ServeMux) {
	m.Settings.MirrorPrimary = m.mirror
	m.Status.refresh = make(chan struct{}, 1)
	api.Bind(mux, "GET /api/gateways", func(*http.Request, api.M) (api.M, *api.Failure) { return m.Summary(), nil })
	api.Bind(mux, "POST /api/gateways/join-token", m.issue)
	mux.HandleFunc("POST /api/gateways/enroll", m.enroll)
	for _, path := range []string{"POST /api/gateways", "PUT /api/gateways/{id}", "DELETE /api/gateways/{id}"} {
		api.Bind(mux, path, func(r *http.Request, b api.M) (api.M, *api.Failure) {
			g, err := m.change(r.Method, r.PathValue("id"), b)
			if err != nil {
				if errors.Is(err, errHADelete) || errors.Is(err, errHAUpdate) {
					return api.Fail(http.StatusConflict, err.Error())
				}
				return api.Bad(err.Error())
			}
			if b["probe"] == true && r.Method != "DELETE" {
				m.Probe(r.Context(), g)
			}
			return api.M{"ok": true, "gateway_id": g.ID, "gateway": m.view(g)}, nil
		})
	}
	api.Bind(mux, "POST /api/gateways/{id}/test", func(r *http.Request, _ api.M) (api.M, *api.Failure) {
		_, g, ok := m.Driver(r.PathValue("id"))
		if !ok || g.Driver != "native_agent" {
			return api.Bad("请选择有效的原生网关")
		}
		status := m.Probe(r.Context(), g)
		return api.M{"ok": status["reachable"], "gateway_id": g.ID, "status": status}, nil
	})
	api.Bind(mux, "POST /api/gateways/{id}/reapply", func(r *http.Request, _ api.M) (api.M, *api.Failure) {
		_, g, ok := m.Driver(r.PathValue("id"))
		if !ok || g.Role != "standby" || !g.Enabled || g.Maintenance {
			return api.Bad("请选择已启用且未维护的备用网关")
		}
		return m.reconcile(r.Context(), g), nil
	})
}

func (m *Manager) reconcile(ctx context.Context, g GatewayEntry) api.M {
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	defer m.Refresh()
	warnings := []string{}
	applied := m.Reapply != nil && m.Reapply(ctx, g) == nil
	if !applied {
		warnings = append(warnings, "未能补发线上配置，请检查发布状态、连接及内核版本后重试补发")
	}
	synced := m.SyncDNS != nil && m.SyncDNS(ctx, g) == nil
	if !synced {
		warnings = append(warnings, "内置 DNS 未同步，请检查服务后重试 DNS 同步")
	}
	return api.M{"ok": applied && synced, "gateway_id": g.ID, "initial_config_synced": applied, "initial_dns_synced": synced, "warnings": warnings}
}

func edit(g *GatewayEntry, b api.M) error {
	if config.Unsafe(b) || b["driver"] != nil && b["driver"] != "native_agent" || b["role"] != nil && b["role"] != g.Role || b["ctl_socket"] != nil || b["transport"] != nil && b["transport"] != "http" {
		return errors.New("仅支持原生网关，备用网关需使用 HTTP 控制地址")
	}
	for key, to := range map[string]*string{"name": &g.Name, "ctl_token": &g.CtlToken, "api_secret": &g.APISecret, "ctl_url": &g.CtlURL, "api_url": &g.APIURL} {
		if raw, ok := b[key]; ok {
			v, ok := raw.(string)
			if !ok {
				return errors.New("请检查名称、地址与凭据格式")
			}
			if strings.HasSuffix(key, "_url") {
				v = strings.TrimRight(strings.TrimSpace(v), "/")
			}
			*to = v
		}
	}
	g.Name = strings.TrimSpace(g.Name)
	for k, to := range map[string]*bool{"enabled": &g.Enabled, "maintenance": &g.Maintenance} {
		if v, exists := b[k]; exists {
			flag, ok := v.(bool)
			if !ok {
				return errors.New("启用与维护参数必须为布尔值")
			}
			*to = flag
		}
	}
	if v, exists := b["ha_priority"]; exists {
		g.Priority = api.Int(v)
		if v != float64(g.Priority) && v != g.Priority {
			return errors.New("优先级必须为整数")
		}
	}
	return nil
}

func newStandby() GatewayEntry {
	return GatewayEntry{ID: "gw-" + api.ID(), Name: "备用网关", Role: "standby", Enabled: true, Driver: "native_agent", Transport: "http", Priority: 100, Created: api.Now()}
}

func (m *Manager) change(method, id string, b api.M) (GatewayEntry, error) {
	m.ConfigWrite.Lock()
	defer m.ConfigWrite.Unlock()
	var g GatewayEntry
	rt := m.Runtime()
	if rt.GatewayDriver != "native_agent" || rt.DeploymentMode == "client_only" {
		return g, errors.New("请先配置原生主网关")
	}
	p, err := m.loadPool(rt)
	if err != nil {
		return g, err
	}
	i := slices.IndexFunc(p.Gateways, func(x GatewayEntry) bool { return x.ID == id })
	if method == "POST" {
		g = newStandby()
		i = len(p.Gateways)
		p.Gateways = append(p.Gateways, g)
	} else if i < 0 {
		return g, errors.New("未找到网关，请刷新列表")
	} else {
		g = p.Gateways[i]
	}
	protected := method != "POST" && m.HAMember != nil && m.HAMember(g.ID)
	if method == "DELETE" {
		if i == 0 {
			return g, errors.New("主网关不可删除")
		}
		if protected {
			return g, errHADelete
		}
		p.Gateways = slices.Delete(p.Gateways, i, i+1)
	} else {
		if err := edit(&g, b); err != nil {
			return g, err
		}
		if protected && (b["enabled"] == false || b["maintenance"] == true || g.CtlURL != p.Gateways[i].CtlURL) {
			return g, errHAUpdate
		}
		p.Gateways[i] = g
	}
	if i == 0 {
		if p.Revision == 0 && (b["name"] != nil || b["ha_priority"] != nil) {
			return g, errors.New("请先添加备用网关再编辑主网关元数据")
		}
		if g.CtlURL != rt.GatewayCtlURL {
			m.Live.RLock()
			m.Remote.RLock()
			var draft struct{ Enabled bool }
			readErr := store.ReadJSON(m.SecretsDir, "remote-access/draft.json", &draft)
			locked := readErr != nil && !os.IsNotExist(readErr) || draft.Enabled || m.PrivateIsolation()
			m.Remote.RUnlock()
			m.Live.RUnlock()
			if locked {
				return g, errors.New("远程接入启用期间禁止切换至非本机控制端，请保留本机套接字")
			}
			if g.CtlURL == "" || g.CtlToken == "" || b["ctl_token"] == nil {
				return g, errors.New("更换主网关地址时请重新输入控制令牌")
			}
			g.CtlSocket = ""
			g.Transport = "http"
		}
		if g.APIURL != rt.GatewayAPIURL && g.APISecret != "" && b["api_secret"] == nil {
			return g, errors.New("更换运行地址时请重新输入密钥")
		}
		p.Gateways[0] = g
		if err = p.validate(); err != nil {
			return g, err
		}
		if b["ctl_url"] == nil && b["ctl_token"] == nil && b["api_url"] == nil && b["api_secret"] == nil {
			if p.Revision != 0 {
				err = m.Settings.Restore(func() error { return m.savePool(p) })
			}
		} else {
			data := m.Settings.LoadPanelData()
			for key, value := range map[string]string{"ctl_url": g.CtlURL, "ctl_token": g.CtlToken, "api_url": g.APIURL, "api_secret": g.APISecret} {
				if _, ok := b[key]; ok {
					data["gateway_"+key] = value
				}
			}
			if g.CtlURL != rt.GatewayCtlURL {
				data["gateway_ctl_socket"] = ""
			}
			err = m.Settings.SaveWithMirror(data, func(config.Runtime) error {
				if p.Revision == 0 {
					return nil
				}
				return m.savePool(p)
			})
		}
		if err != nil {
			return g, errors.New("保存主网关设置失败，请检查存储权限")
		}
	} else if err = m.Settings.Restore(func() error { return m.savePool(p) }); err != nil {
		return g, err
	}
	m.Status.mu.Lock()
	delete(m.Status.entries, g.ID)
	m.Status.mu.Unlock()
	if m.Changed != nil {
		m.Changed()
	}
	m.Refresh()
	return g, nil
}
