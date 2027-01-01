package ha

import (
	"context"
	"reflect"
	"strings"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
)

type CheckSummary struct {
	Pass int `json:"pass"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
}
type Preflight struct {
	OK        bool              `json:"ok"`
	Ready     bool              `json:"ready_to_activate"`
	CheckedAt time.Time         `json:"checked_at"`
	Summary   CheckSummary      `json:"summary"`
	Checks    []gateway.HACheck `json:"checks"`
}

func (r *Preflight) add(check gateway.HACheck) {
	switch check.Status {
	case "pass":
		r.Summary.Pass++
	case "warn":
		r.Summary.Warn++
	default:
		r.Summary.Fail++
	}
	r.Checks = append(r.Checks, check)
}
func (r *Preflight) check(id, code string, pass bool, severity, msg, hint string) {
	if pass {
		severity = "pass"
		hint = ""
		msg += "：通过"
	} else {
		msg += "：未通过"
	}
	r.add(gateway.HACheck{GatewayID: id, Code: code, Status: severity, Summary: msg, Remediation: hint})
}

type snapshot struct {
	node      Node
	info, dns api.M
	ready     bool
}

func (s *Service) snapshots(ctx context.Context, p []gwdriver.GatewayEntry) []snapshot {
	return gwdriver.Each(ctx, p, 5*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) snapshot {
		var a snapshot
		a.node = s.node(ctx, g)
		var health api.M
		a.ready = a.node.Online && s.call(ctx, g, "GET", "healthz", nil, &health) == nil && health["ok"] == true && health["status"] != "degraded"
		if s.call(ctx, g, "GET", "info", nil, &a.info) != nil || s.call(ctx, g, "GET", "dns/status", nil, &a.dns) != nil {
			a.ready = false
		}
		return a
	})
}
func synced(c Config, a, b snapshot) bool {
	sha := api.S(api.Obj(a.info["active_config"]), "sha256")
	if !a.ready || !b.ready || a.node.ConfigGen != c.Revision || b.node.ConfigGen != c.Revision || sha == "" || sha != api.S(api.Obj(b.info["active_config"]), "sha256") || a.dns["enabled"] != b.dns["enabled"] {
		return false
	}
	for _, k := range []string{"rewrites_sha256", "upstreams_sha256"} {
		if a.dns["enabled"] == true && (api.S(a.dns, k) == "" || api.S(a.dns, k) != api.S(b.dns, k)) {
			return false
		}
	}
	return true
}
func (s *Service) preflight(ctx context.Context, c Config, p []gwdriver.GatewayEntry) Preflight {
	r := Preflight{CheckedAt: time.Now().UTC()}
	a := s.snapshots(ctx, p)
	checks := gwdriver.Each(ctx, p, 10*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) gateway.HAPreflight {
		peer := a[0].node
		if g.ID == p[0].ID {
			peer = a[1].node
		}
		var macs []string
		for _, v := range peer.VIPBindings {
			if v.MAC != "" {
				macs = append(macs, v.MAC)
			}
		}
		var local gateway.HAPreflight
		if s.call(ctx, g, "POST", "ha/preflight", api.M{"peer_macs": macs}, &local) != nil {
			return gateway.HAPreflight{}
		}
		return local
	})
	for i, v := range a {
		id := p[i].ID
		eligible := c.Enabled && v.node.State != "maintenance_drain" || !c.Enabled && v.node.State == "shadow_standby" && v.node.ready(c)
		r.check(id, "HA_PEER_CTL_REACHABLE", v.ready && v.node.LocalHealthy && !v.node.ReloadHold && eligible, "fail", "控制通道与服务状态", "检查控制令牌、服务健康状态以及是否处于维护中。")
		udp, failed := false, false
		for _, check := range checks[i].Checks {
			check.GatewayID = id
			if check.Code == "HA_PEER_HEARTBEAT_UDP" {
				udp = true
			}
			failed = failed || check.Status == "fail"
			r.add(check)
		}
		if !udp {
			r.check(id, "HA_PEER_HEARTBEAT_UDP", false, "fail", "对端心跳 UDP 通信", "重新保存高可用配置并放行两端心跳 UDP 端口。")
		}
		if !checks[i].OK && !failed {
			r.check(id, "HA_PEER_CTL_REACHABLE", false, "fail", "节点预检响应异常", "检查两端网关版本和网络连接。")
		}
		topo := api.Obj(v.info["network_topology"])
		for _, vip := range c.VIPBindings {
			ip, _, _ := strings.Cut(vip.VIPCIDR, "/")
			r.check(id, "HA_VIP_EQUALS_HOST_IP", ip != api.S(topo, "lan_ip") && ip != api.S(topo, "transit_ip"), "fail", vip.VIPCIDR+" 不与网关固定地址冲突", "浮动 VIP 不能和主备网关固定 IP 相同，请换一个空闲 IP。")
		}
	}
	r.check("", "HA_CONFIG_PARITY", synced(c, a[0], a[1]), "fail", "策略、DNS 与高可用配置一致", "给备用网关补发策略，并同步 DNS 和高可用配置。")
	primary, standby := a[0].info, a[1].info
	k1, k2 := api.Obj(primary["singbox"]), api.Obj(standby["singbox"])
	r.check("", "HA_KERNEL_VERSION_DRIFT", api.S(k1, "version") != "" && api.S(k1, "version") == api.S(k2, "version") && reflect.DeepEqual(k1["tags"], k2["tags"]), "warn", "sing-box 版本与编译标签一致", "建议两端使用相同的 sing-box 版本和构建标签。")
	r.check("", "HA_TOPOLOGY_MODE_MISMATCH", api.S(primary, "network_mode") != "" && api.S(primary, "network_mode") == api.S(standby, "network_mode") && api.S(primary, "proxy_engine") != "" && api.S(primary, "proxy_engine") == api.S(standby, "proxy_engine"), "fail", "网络模式与代理引擎一致", "主备网关的网络模式和代理引擎需保持一致。")
	r.OK = r.Summary.Fail == 0
	r.Ready = r.OK && !c.Enabled
	return r
}
