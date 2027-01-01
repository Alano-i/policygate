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
	check("HA_CAP_NET_ADMIN", admin, "fail", "内核地址管理权限", "请为网关容器或进程授予 NET_ADMIN 权限，以管理浮动 VIP 地址。")
	check("HA_CAP_NET_RAW", raw, "fail", "二层报文权限", "请为网关容器或进程授予 NET_RAW 权限，以发送局域网地址通告并探测地址冲突。")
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
		check("HA_IFACE_MISSING", up && err == nil && subnet, "fail", label+" 网卡与子网", "请启用网卡并配置同网段的固定 IPv4 地址。")
		check("HA_VIP_EQUALS_HOST_IP", !host, "fail", label+" 与本机地址区分", "请使用不同于两台网关固定地址的空闲地址。")
		conflict, mac, err := l2.ProbeConflict(ctx, v.Iface, v.ip(), ignore)
		if mac != "" {
			label += " 冲突设备 " + mac
		}
		check("HA_VIP_ARP_CONFLICT", !conflict && err == nil, "fail", label+" 地址冲突检测", "请排除二层地址冲突，检查原始套接字权限后重试。")
	}
	if dns == nil || !dns.cfg.Enabled {
		check("HA_DNS_PORT_53_READY", false, "warn", "内置 DNS 未启用", "请确认外部 DNS 可随虚拟地址切换。")
	} else {
		host, port, e := net.SplitHostPort(dns.cfg.Listen)
		check("HA_DNS_PORT_53_READY", e == nil && port == "53" && (host == "" || net.ParseIP(host).IsUnspecified()) && dns.running.Load(), "fail", "内置 DNS 通配监听", "请启用内置 DNS 并监听所有地址的 TCP 和 UDP 53 端口。")
	}
	if len(c.WitnessIPs) == 0 {
		check("HA_WITNESS_REACHABLE", false, "warn", "未配置见证，网络隔离时存在双主风险", "建议配置本地网段内长期在线的路由器地址。")
	}
	for _, w := range c.WitnessIPs {
		ip, e := netip.ParseAddr(w)
		check("HA_WITNESS_REACHABLE", e == nil && checkWitness(ctx, c, l2, ip), "fail", "见证地址 "+w, "请检查见证设备、网卡与二层连通性。")
	}
	if c.PeerAddr != "" {
		check("HA_PEER_HEARTBEAT_UDP", probeHeartbeat(ctx, c), "fail", "对端心跳认证与往返通信", "请在两端保存相同集群配置、核对密钥并放行心跳 UDP 端口。")
	}
	sys := func(name, value string) bool {
		b, e := os.ReadFile("/proc/sys/net/ipv4/" + name)
		return e == nil && strings.TrimSpace(string(b)) == value
	}
	ok := sys("ip_forward", "1")
	for _, nic := range append([]string{"all"}, witnessInterfaces(c)...) {
		ok = ok && sys("conf/"+nic+"/rp_filter", "0") && (mode != "side_router" || sys("conf/"+nic+"/send_redirects", "0"))
	}
	check("HA_SYSCTL_CHECK", ok, "warn", fmt.Sprintf("%s 内核转发参数", mode), "请启用 ip_forward、关闭 rp_filter，旁路由模式还需关闭 send_redirects。")
	return r
}
