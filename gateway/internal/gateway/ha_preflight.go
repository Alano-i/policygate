package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

type HACheck struct {
	Code        string `json:"code"`
	GatewayID   string `json:"gateway_id,omitempty"`
	Status      string `json:"status"`
	Summary     string `json:"summary"`
	Remediation string `json:"remediation"`
}
type HAPreflight struct {
	OK     bool      `json:"ok"`
	Checks []HACheck `json:"checks"`
}

func haPreflight(ctx context.Context, c HAConfig, mode string, dns *builtinDNS, b VIPBinder, l2 L2Announcer, local HAStatus, ignore ...net.HardwareAddr) HAPreflight {
	r := HAPreflight{OK: true}
	check := func(code string, ok bool, severity, description, hint string) {
		status := "pass"
		if ok {
			hint = ""
			description += "：通过"
		} else {
			status = severity
			description += "：未通过"
			if severity == "fail" {
				r.OK = false
			}
		}
		r.Checks = append(r.Checks, HACheck{code, "", status, description, hint})
	}
	admin, raw := haCaps()
	check("HA_CAP_NET_ADMIN", admin, "fail", "网络地址管理权限", "给网关加上 NET_ADMIN 权限，用来绑定和释放浮动 VIP。")
	check("HA_CAP_NET_RAW", raw, "fail", "二层报文权限", "给网关加上 NET_RAW 权限，用来发 ARP 通告和检查地址冲突。")
	owned := map[netip.Addr]bool{}
	for _, v := range local.VIPBindings {
		if v.Bound {
			owned[v.ip()] = true
		}
	}
	ips, _ := net.InterfaceAddrs()
	for _, v := range c.VIPBindings {
		nic, e := net.InterfaceByName(v.Iface)
		up := e == nil && nic.Flags&net.FlagUp != 0
		prefixes, err := b.ListInterfaceIPs(v.Iface)
		subnet, host := false, false
		for _, a := range ips {
			p, _ := netip.ParsePrefix(a.String())
			if p.Addr() == v.ip() && !owned[v.ip()] {
				host = true
			}
		}
		for _, p := range prefixes {
			if p.Addr() == v.ip() {
				host = host || !owned[v.ip()]
			} else if !owned[p.Addr()] && p.Contains(v.ip()) {
				subnet = true
			}
		}
		label := v.Iface + " " + v.VIPCIDR
		check("HA_IFACE_MISSING", up && err == nil && subnet, "fail", label+" 网卡与子网", "启用该网卡并配置同网段的固定 IPv4 地址。")
		check("HA_VIP_EQUALS_HOST_IP", !host, "fail", label+" 不与本机地址冲突", "浮动 VIP 不能和网关固定 IP 相同，请换一个空闲 IP。")
		conflict, mac, err := l2.ProbeConflict(ctx, v.Iface, v.ip(), ignore)
		conflictHint := "二层冲突探测失败，检查 NET_RAW 权限和网卡状态后重测。"
		if mac != "" {
			label += " 冲突设备 " + mac
			conflictHint = fmt.Sprintf("%s 已被 %s 占用，停掉冲突设备或换一个空闲 IP 后重测。", v.ip(), mac)
		}
		check("HA_VIP_ARP_CONFLICT", !conflict && err == nil, "fail", label+" 冲突检查", conflictHint)
	}
	if dns == nil || !dns.cfg.Enabled {
		check("HA_DNS_PORT_53_READY", false, "warn", "内置 DNS 未开启", "如用外部 DNS，请确认能随浮动 VIP 一起切换。")
	} else {
		host, port, e := net.SplitHostPort(dns.cfg.Listen)
		check("HA_DNS_PORT_53_READY", e == nil && port == "53" && (host == "" || net.ParseIP(host).IsUnspecified()) && dns.running.Load(), "fail", "内置 :53 DNS 通配监听", "请让内置 DNS 监听所有网卡的 TCP/UDP 53 端口。")
	}
	if len(c.WitnessIPs) == 0 {
		check("HA_WITNESS_REACHABLE", false, "warn", "未配主路由仲裁（网络隔离时有双主风险）", "建议填一个局域网内常在线的主路由 IP。")
	}
	for _, w := range c.WitnessIPs {
		ip, e := netip.ParseAddr(w)
		check("HA_WITNESS_REACHABLE", e == nil && checkWitness(ctx, c, l2, ip), "fail", "主路由仲裁 "+w, "检查主路由 IP 是否在同二层网段且可达。")
	}
	if c.PeerAddr != "" {
		check("HA_PEER_HEARTBEAT_UDP", probeHeartbeat(ctx, c), "fail", "对端心跳 UDP 通信", "确认两端配置一致，并在防火墙放行心跳 UDP 端口。")
	}
	sys := func(name, value string) bool {
		b, e := os.ReadFile("/proc/sys/net/ipv4/" + name)
		return e == nil && strings.TrimSpace(string(b)) == value
	}
	ok := sys("ip_forward", "1")
	for _, nic := range append([]string{"all"}, witnessInterfaces(c)...) {
		ok = ok && sys("conf/"+nic+"/rp_filter", "0") && (mode != "side_router" || sys("conf/"+nic+"/send_redirects", "0"))
	}
	check("HA_SYSCTL_CHECK", ok, "warn", fmt.Sprintf("%s 内核转发参数", mode), "开启 ip_forward 并关闭 rp_filter，旁路由模式还需关闭 send_redirects。")
	return r
}
