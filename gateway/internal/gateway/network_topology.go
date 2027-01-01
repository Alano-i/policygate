package gateway

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

type NetworkTopology struct {
	HAVIPs        []string `json:"ha_vips"`
	NetworkMode   string   `json:"network_mode,omitempty"`
	LANIface      string   `json:"lan_iface,omitempty"`
	LANIP         string   `json:"lan_ip,omitempty"`
	LANSubnet     string   `json:"lan_subnet,omitempty"`
	LANGatewayIP  string   `json:"lan_gateway_ip,omitempty"`
	TransitIface  string   `json:"transit_iface,omitempty"`
	TransitIP     string   `json:"transit_ip,omitempty"`
	TransitSubnet string   `json:"transit_subnet,omitempty"`
	PBRGW         string   `json:"pbr_gw,omitempty"`
}

func parseDefaultGatewayFromProcRoute(r io.Reader) (iface, gateway string) {
	scanner := bufio.NewScanner(r)
	best := uint64(1) << 32
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || len(f[2]) != 8 {
			continue
		}
		flags, e1 := strconv.ParseUint(f[3], 16, 32)
		metric, e2 := strconv.ParseUint(f[6], 10, 32)
		raw, e3 := strconv.ParseUint(f[2], 16, 32)
		if e1 != nil || e2 != nil || e3 != nil || flags&3 != 3 || metric >= best {
			continue
		}
		best, iface = metric, f[0]
		ip := netip.AddrFrom4([4]byte{byte(raw), byte(raw >> 8), byte(raw >> 16), byte(raw >> 24)})
		gateway = ""
		if ip.IsPrivate() {
			gateway = ip.String()
		}
	}
	if scanner.Err() != nil {
		return "", ""
	}
	return
}

func interfaceNetwork(name string, exclude ...string) (string, string) {
	if name == "" {
		return "", ""
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return "", ""
	}
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Bits() > 0 && !slices.Contains(exclude, p.Addr().String()) {
			return p.Addr().String(), p.Masked().String()
		}
	}
	return "", ""
}

type interfacePrefix struct {
	name   string
	prefix netip.Prefix
}

func localInterfacePrefixes() []interfacePrefix {
	var candidates []interfacePrefix
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if p, err := netip.ParsePrefix(addr.String()); err == nil {
				candidates = append(candidates, interfacePrefix{iface.Name, p})
			}
		}
	}
	return candidates
}

func findInterfaceForPeer(candidates []interfacePrefix, peer netip.Addr, exclude string) (string, string, string) {
	var fallback interfacePrefix
	for _, c := range candidates {
		p := c.prefix
		if !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() <= 0 || !p.Contains(peer) {
			continue
		}
		if c.name != exclude {
			return c.name, p.Addr().String(), p.Masked().String()
		}
		// A single-arm gateway can share the LAN interface.
		if fallback.name == "" {
			fallback = c
		}
	}
	if fallback.name != "" {
		return fallback.name, fallback.prefix.Addr().String(), fallback.prefix.Masked().String()
	}
	return "", "", ""
}

func (n *NetworkTopology) resolveTransit(prefixes func() []interfacePrefix, boundVIPs ...string) {
	pbrGW, _ := netip.ParseAddr(strings.TrimSpace(os.Getenv("GATEWAY_PBR_GW")))
	if pbrGW.Is4() && pbrGW.IsPrivate() {
		n.PBRGW = pbrGW.String()
	}
	if n.TransitIface == "auto" {
		n.TransitIface = ""
	}
	if n.TransitIface != "" {
		n.TransitIP, n.TransitSubnet = interfaceNetwork(n.TransitIface, boundVIPs...)
	} else if n.PBRGW != "" {
		candidates := slices.DeleteFunc(prefixes(), func(p interfacePrefix) bool {
			return slices.Contains(boundVIPs, p.prefix.Addr().String())
		})
		n.TransitIface, n.TransitIP, n.TransitSubnet = findInterfaceForPeer(candidates, pbrGW, n.LANIface)
	}
	if n.TransitSubnet == "" && n.PBRGW != "" {
		n.TransitSubnet = netip.PrefixFrom(pbrGW, 24).Masked().String()
	}
}

func (n *NetworkTopology) applyDefaultRoute(iface, gw string) {
	if n.LANIface == "" {
		n.LANIface = iface
	}
	if iface == n.LANIface {
		n.LANGatewayIP = gw
	}
}

func networkTopology(cfg Config, boundVIPs ...string) NetworkTopology {
	n := NetworkTopology{NetworkMode: cfg.NetworkMode, LANIface: cfg.LANIface, TransitIface: cfg.TransitIface}
	if n.LANIface == "auto" {
		n.LANIface = ""
	}
	if runtime.GOOS == "linux" {
		if f, err := os.Open("/proc/net/route"); err == nil {
			iface, gw := parseDefaultGatewayFromProcRoute(f)
			f.Close()
			n.applyDefaultRoute(iface, gw)
		}
	}
	n.LANIP, n.LANSubnet = interfaceNetwork(n.LANIface, boundVIPs...)
	if ip, e := netip.ParseAddr(strings.TrimSpace(os.Getenv("GATEWAY_LAN_IP"))); e == nil && ip.Is4() && ip.IsPrivate() && !slices.Contains(boundVIPs, ip.String()) {
		n.LANIP = ip.String()
	}
	if p, e := netip.ParsePrefix(strings.TrimSpace(os.Getenv("GATEWAY_LAN_SUBNET"))); e == nil && p.Addr().Is4() && p.Masked().Addr().IsPrivate() {
		n.LANSubnet = p.Masked().String()
	}
	if n.LANGatewayIP == n.LANIP {
		n.LANGatewayIP = ""
	}
	n.resolveTransit(localInterfacePrefixes, boundVIPs...)
	return n
}
