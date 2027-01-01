// Package settings provides atomic panel updates and transient connection probes.
package settings

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/store"
)

type Service struct {
	*gwdriver.Manager
	Kernel        *kernelcaps.Resolver
	Devices       *devices.DeviceRegistry
	Reconnect     func()
	AGHConfigured func() bool
	// openwrtDialContext 仅用于包内单测注入本机 mock SSH 拨号器，生产路径恒为 nil。
	openwrtDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// asusDialContext 仅用于包内单测注入本机 mock SSH 拨号器，生产路径恒为 nil。
	asusDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (s *Service) Register(m *http.ServeMux) {
	for _, path := range []string{"GET /api/settings", "PUT /api/settings", "GET /api/settings/runtime", "PUT /api/settings/runtime", "GET /api/setup/status", "POST /api/setup/complete"} {
		api.Bind(m, path, s.runtime)
	}
	for _, path := range []string{"GET /api/settings/ssh", "POST /api/settings/ssh/generate", "POST /api/settings/ssh/test"} {
		api.Bind(m, path, s.ssh)
	}
	for _, path := range []string{"GET /api/settings/unifi", "PUT /api/settings/unifi", "DELETE /api/settings/unifi", "POST /api/settings/unifi/test"} {
		api.Bind(m, path, s.unifi)
	}
	for _, path := range []string{"GET /api/settings/ikuai", "PUT /api/settings/ikuai", "DELETE /api/settings/ikuai", "POST /api/settings/ikuai/test"} {
		api.Bind(m, path, s.ikuai)
	}
	for _, path := range []string{"GET /api/settings/openwrt", "PUT /api/settings/openwrt", "DELETE /api/settings/openwrt", "POST /api/settings/openwrt/test"} {
		api.Bind(m, path, s.openwrt)
	}
	for _, path := range []string{"GET /api/settings/asus", "PUT /api/settings/asus", "DELETE /api/settings/asus", "POST /api/settings/asus/test"} {
		api.Bind(m, path, s.asus)
	}
	for _, path := range []string{"GET /api/settings/gateway/overlay", "PUT /api/settings/gateway/overlay"} {
		api.Bind(m, path, s.overlay)
	}
	api.Bind(m, "POST /api/settings/gateway/test", s.test)
	api.Bind(m, "POST /api/settings/gateway/overlay/detect", s.test)
}

func (s *Service) Setup() api.M {
	v := s.Runtime()
	_, err := store.ReadFile(s.DataDir, "live/policy.yaml")
	var nodes, subs api.M
	store.ReadJSON(s.SecretsDir, "nodes.json", &nodes)
	store.ReadJSON(s.SecretsDir, "subscriptions.json", &subs)
	anyNodes := len(api.Arr(subs["subscriptions"])) > 0
	for _, item := range api.Arr(nodes["nodes"]) {
		if api.Obj(item)["enabled"] != false {
			anyNodes = true
		}
	}
	completed := v.SetupCompleted != nil && *v.SetupCompleted
	agh := s.AGHConfigured != nil && s.AGHConfigured()
	// Stack and AIO supply a native API endpoint even on an empty volume.
	legacyAPI := v.GatewayDriver != "native_agent" && s.Config.MomoAPIURL != ""
	existing := (v.SetupCompleted == nil || completed) && (err == nil || legacyAPI || anyNodes || v.RouterSSH != "" || agh)
	return api.M{
		"setup_completed":        completed,
		"auto_detected_existing": existing,
		"needs_setup":            !completed && !existing,
		"deployment_mode":        v.DeploymentMode,
		"gateway_driver":         v.GatewayDriver,
		"has_live_policy":        err == nil,
		"has_nodes_or_subs":      anyNodes,
		"gateway_configured":     v.GatewayAPIURL != "" || v.GatewayDriver == "native_agent",
		"agh_configured":         agh,
		"ssh_configured":         v.RouterSSH != "",
	}
}

func (s *Service) Features() api.M {
	f := api.Copy(s.Setup(), "setup_completed", "needs_setup", "agh_configured")
	f["unifi_configured"] = s.Devices.View()["configured"]
	f["ikuai_configured"] = s.Devices.IkuaiView()["configured"]
	f["openwrt_configured"] = s.Devices.OpenWrtView()["configured"]
	f["asus_configured"] = s.Devices.ASUSView()["configured"]
	return f
}

func (s *Service) view() api.M {
	p := s.Settings.LoadPanelData()
	v := s.Runtime()
	for i, a := range v.ConnAgents {
		v.ConnAgents[i].URL = a.PublicURL()
	}
	sources := api.M{}
	raw := s.Config.GatewayDriver
	if _, ok := p["gateway_driver"]; ok {
		raw = api.S(p, "gateway_driver")
	}
	proxy := v.SubFetchProxy
	if u, e := url.Parse(proxy); e != nil || u.Hostname() == "" {
		proxy = ""
	} else {
		// Only the endpoint is public. A malformed environment value or
		// credential-bearing path must never reach the settings response.
		proxy = (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	}
	view := api.M{
		"deployment_mode":         v.DeploymentMode,
		"gateway_driver":          v.GatewayDriver,
		"dns_provider":            v.DNSProvider,
		"gateway_ctl_socket":      v.GatewayCtlSocket,
		"gateway_ctl_url":         v.GatewayCtlURL,
		"sub_base_url":            v.SubBaseURL,
		"gateway_api_url":         v.GatewayAPIURL,
		"router_ssh":              v.RouterSSH,
		"gateway_reload_cmd":      v.GatewayReloadCmd,
		"gateway_local_check_url": v.GatewayLocalCheckURL,
		"sub_fetch_proxy":         proxy,
		"conn_agents":             v.ConnAgents,
		"diag_domestic_domain":    v.DiagDomesticDomain,
		"diag_overseas_domain":    v.DiagOverseasDomain,
		"diag_dns_server":         v.DiagDNSServer,
		"diag_pbr_probe_enabled":  p["diag_pbr_probe_enabled"],
		"delay_test_url":          v.DelayTestURL,
		"direct_delay_test_url":   v.DirectDelayTestURL,
		"target_singbox_version":  v.TargetSingBoxVersion,
		"kernel_feature_toggles":  v.KernelFeatureToggles,
	}
	for key := range view {
		src := "default"
		if os.Getenv(strings.ToUpper(key)) != "" || key == "gateway_api_url" && s.Config.MomoAPIURL != "" || key == "sub_fetch_proxy" && s.Config.SubFetchProxy != "" {
			src = "env"
		}
		if p[key] != nil {
			src = "panel"
		}
		sources[key] = src
	}
	if raw == "" {
		sources["gateway_driver"] = "default"
	}
	sources["gateway_api_secret"] = "default"
	sources["gateway_ctl_token"] = "default"
	if p["gateway_api_secret"] != nil {
		sources["gateway_api_secret"] = "panel"
	} else if v.GatewayAPISecret != "" {
		sources["gateway_api_secret"] = "overlay"
	}
	if p["gateway_ctl_token"] != nil {
		sources["gateway_ctl_token"] = "panel"
	} else if v.GatewayCtlToken != "" {
		sources["gateway_ctl_token"] = "env"
	}
	view["sources"] = sources
	view["setup_completed"] = v.SetupCompleted != nil && *v.SetupCompleted
	view["gateway_driver_setting"] = raw
	view["momo_api_url"] = v.GatewayAPIURL
	view["gateway_api_secret_set"] = v.GatewayAPISecret != ""
	view["gateway_ctl_token_set"] = v.GatewayCtlToken != ""
	view["gateway_ctl_token_file_available"] = s.Settings.EffectiveGatewayCtlToken(config.Runtime{}) != ""
	view["effective_diag_pbr_probe_enabled"] = v.DiagPBRProbeEnabled
	view["embedded_gateway"] = s.Config.Embedded
	return view
}

var choices = map[string][]string{
	"deployment_mode": {"pbr_router", "side_router", "client_only"}, "gateway_driver": {"", "legacy_ssh", "native_agent"}, "dns_provider": {"auto", "builtin", "disabled", "adguard"}, "target_singbox_version": {"auto", "1.12", "1.13", "1.14"},
}

var domain = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func validSocket(v string) bool {
	return v == "" || filepath.IsAbs(v) && filepath.Clean(v) == v && !strings.ContainsAny(v, " \t")
}

func validDNS(v string) bool {
	if v == "" {
		return true
	}
	if host, port, e := net.SplitHostPort(v); e == nil {
		if api.Int(port) < 1 || api.Int(port) > 65535 {
			return false
		}
		v = host
	}
	return domain.MatchString(v) || net.ParseIP(strings.Trim(v, "[]")) != nil
}

func (s *Service) runtime(r *http.Request, b api.M) (api.M, *api.Failure) {
	setup := strings.HasPrefix(r.URL.Path, "/api/setup/")
	if r.Method != "GET" {
		if setup {
			b = api.Copy(b, "deployment_mode", "gateway_driver", "sub_base_url")
			b["setup_completed"] = true
		}
		if fail := s.update(b); fail != nil {
			return nil, fail
		}
		s.Refresh()
		if s.Reconnect != nil {
			s.Reconnect()
		}
	}
	if setup {
		return s.Setup(), nil
	}
	return s.view(), nil
}

func (s *Service) update(b api.M) *api.Failure {
	s.ConfigWrite.Lock()
	defer s.ConfigWrite.Unlock()
	invalid := &api.Failure{Status: 422, Detail: "参数无效"}
	bad := &api.Failure{Status: 400, Detail: "设置无效"}
	if config.Unsafe(b) {
		return bad
	}
	p := s.Settings.LoadPanelData()
	prior := s.Runtime()
	if b["gateway_api_url"] == nil {
		b["gateway_api_url"] = b["momo_api_url"]
	}
	for k, v := range b {
		if v == nil {
			if k == "diag_pbr_probe_enabled" {
				delete(p, k)
			}
			continue
		}
		str, isString := v.(string)
		x := strings.TrimSpace(str)
		if options, ok := choices[k]; ok {
			if !isString || !slices.Contains(options, str) {
				return invalid
			}
			p[k] = str
			continue
		}
		switch k {
		case "setup_completed", "diag_pbr_probe_enabled", "clear_gateway_api_secret", "clear_gateway_ctl_token":
			if _, ok := v.(bool); !ok {
				return invalid
			}
			if !strings.HasPrefix(k, "clear_") {
				p[k] = v
			}
			continue
		case "conn_agents":
			if api.Arr(v) == nil {
				return invalid
			}
			agents := []api.M{}
			seen := map[string]int{}
			for _, item := range api.Arr(v) {
				a := api.Obj(item)
				name, u := api.S(a, "name"), strings.TrimRight(api.S(a, "url"), "/")
				if a == nil || a["name"] == nil || a["url"] == nil {
					return invalid
				}
				if config.Unsafe(a) || name == "" || !gwdriver.ValidURL(u) {
					return bad
				}
				row := api.M{"name": name, "url": u}
				if value, present := a["token"]; present {
					token, ok := value.(string)
					if !ok {
						return invalid
					}
					if token != "" {
						row["token"] = token
					}
				} else {
					// A settings round trip omits credentials. Preserve them only for
					// an unchanged agent, never for a different host.
					for _, priorAgent := range prior.ConnAgents {
						if name == priorAgent.Name && u == priorAgent.PublicURL() {
							row["url"] = priorAgent.URL
							if priorAgent.Token != "" {
								row["token"] = priorAgent.Token
							}
							break
						}
					}
				}
				if i, ok := seen[name]; ok {
					agents[i] = row
				} else {
					seen[name] = len(agents)
					agents = append(agents, row)
				}

			}
			p[k] = agents
			continue
		case "kernel_feature_toggles":
			if api.Obj(v) == nil {
				return invalid
			}
			toggles := prior.KernelFeatureToggles
			for key, val := range api.Obj(v) {
				flag, ok := val.(bool)
				if !ok {
					return invalid
				}
				if _, ok = toggles[key]; !ok {
					return bad
				}
				toggles[key] = flag
			}
			p[k] = toggles
			continue
		case "gateway_ctl_socket":
			if !validSocket(x) {
				return bad
			}
		case "gateway_ctl_url", "gateway_api_url", "sub_base_url", "gateway_local_check_url":
			if x != "" && !gwdriver.ValidURL(x) || x == "" && k == "gateway_local_check_url" {
				return bad
			}
			if k != "gateway_local_check_url" {
				x = strings.TrimRight(x, "/")
			}
		case "router_ssh":
			if _, addr := gwdriver.Target(x); x != "" && addr == "" {
				return bad
			}
		case "gateway_reload_cmd":
			x = strings.Join(strings.Fields(x), " ")
			if !gwdriver.ReloadCommand.MatchString(x) {
				return bad
			}
		case "direct_delay_test_url":
			if !isString {
				return invalid
			}
			if str == "" {
				delete(p, k)
				if s.Config.DirectDelayTestURL != "" && s.Config.DirectDelayTestURL != config.DefaultDirectDelayTestURL {
					p[k] = ""
				}
				continue
			}
			if !config.ValidDirectDelayURL(str) {
				return invalid
			}
		case "delay_test_url":
			if !isString {
				return invalid
			}
			if str == "" {
				delete(p, k)
				if s.Config.DelayTestURL != "" && s.Config.DelayTestURL != config.DefaultDelayURL {
					p[k] = ""
				}
				continue
			}
			if !config.ValidDelayURL(str) {
				return invalid
			}
		case "sub_fetch_proxy":
			if x != "" {
				u, e := url.Parse(x)
				if e != nil || u.Hostname() == "" || !slices.Contains([]string{"http", "https", "socks5", "socks5h"}, u.Scheme) {
					return bad
				}
			}
		case "diag_domestic_domain", "diag_overseas_domain":
			x = strings.TrimSuffix(x, ".")
			if !domain.MatchString(x) {
				return bad
			}
		case "diag_dns_server":
			if !validDNS(x) {
				return bad
			}
		case "gateway_ctl_token", "gateway_api_secret":
			if !isString {
				return invalid
			}
			continue
		default:
			continue
		}
		if !isString {
			return invalid
		}
		p[k] = x
	}
	next, e := s.Settings.Preview(p)
	if e != nil {
		return bad
	}
	if b["deployment_mode"] != nil || b["gateway_driver"] != nil || b["gateway_ctl_socket"] != nil || b["gateway_ctl_url"] != nil {
		var draft struct{ Enabled bool }
		s.Live.RLock()
		s.Remote.RLock()
		err := store.ReadJSON(s.SecretsDir, "remote-access/draft.json", &draft)
		locked := err != nil && !errors.Is(err, os.ErrNotExist) || draft.Enabled || s.PrivateIsolation()
		s.Remote.RUnlock()
		s.Live.RUnlock()
		if locked && (next.DeploymentMode == "client_only" || next.GatewayDriver != "native_agent" || s.For(next).Metadata()["is_uds_transport"] != true) {
			return &api.Failure{Status: 409, Detail: api.M{"code": "RA_DRIVER_SWITCH_BLOCKED", "detail": "远程接入启用期间禁止切换至不兼容驱动或部署模式"}}
		}
	}
	changed := api.Or(next.GatewayCtlSocket, next.GatewayCtlURL) != api.Or(prior.GatewayCtlSocket, prior.GatewayCtlURL)
	for k, reset := range map[string]bool{"gateway_ctl_token": changed, "gateway_api_secret": next.GatewayAPIURL != prior.GatewayAPIURL} {
		if reset || b["clear_"+k] == true {
			p[k] = ""
		}
		if b["clear_"+k] != true && api.S(b, k) != "" {
			p[k] = b[k]
		}
	}
	if s.Settings.SavePanelData(p) != nil {
		return &api.Failure{Status: 500, Detail: "设置写入失败"}
	}
	return nil
}
