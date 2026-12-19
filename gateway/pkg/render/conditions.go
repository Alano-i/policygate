package render

import (
	"net/netip"
	"strings"
)

func privateDirect(r obj) bool {
	if out := r.s("outbound"); out != direct && out != "DIRECT" {
		return false
	}
	if r.s("category") == "private" {
		return true
	}
	if r.s("type") != "advanced" || len(r.arr("ip_cidr")) == 0 {
		return false
	}
	for _, cidr := range r.list("ip_cidr") {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Masked().Addr().IsPrivate() {
			return false
		}
	}
	return true
}

// A list of destinations or ports is a union. Preserve constraints on the
// other dimensions instead of emitting independently matching broad rules.
func clientMatches(r obj, clash bool, base, out string, noResolve bool) []string {
	network, port := "PROTOCOL", "DEST-PORT"
	if clash {
		network, port = "NETWORK", "DST-PORT"
	}
	// no-resolve is a policy suffix on atomic rules but a predicate
	// option inside AND/OR. Each CIDR in a list remains an atomic rule
	// when it has no other dimensions.
	hasIP := len(r.arr("ip_cidr")) > 0
	hasPort := len(r.arr("port")) > 0 || len(r.arr("port_range")) > 0
	composite := base != "" && (r.s("network") != "" || hasIP || hasPort) ||
		hasIP && (r.s("network") != "" || hasPort)
	// Leave legacy atomic Surge RULE-SET lines unchanged.
	if !composite && (clash && noResolve || hasIP) {
		out += ",no-resolve"
	} else if composite && noResolve && base != "" {
		base += ",no-resolve"
	}
	var required, ips, ports []string
	if base != "" {
		required = append(required, base)
	}
	if n := r.s("network"); n != "" {
		required = append(required, network+","+strings.ToUpper(n))
	}
	for _, cidr := range r.list("ip_cidr") {
		kind := "IP-CIDR"
		if strings.Contains(cidr, ":") {
			kind += "6"
		}
		if composite {
			cidr += ",no-resolve"
		}
		ips = append(ips, kind+","+cidr)
	}
	for _, v := range append(r.list("port"), r.list("port_range")...) {
		ports = append(ports, port+","+strings.Replace(v, ":", "-", 1))
	}
	if len(ips) == 0 && len(ports) == 0 {
		if len(required) == 0 {
			fail("路由缺少有效匹配条件")
		}
		return []string{logical("AND", required) + "," + out}
	}
	if len(ports) == 0 {
		ports = ips
	} else if len(ips) > 0 {
		required = append(required, logical("OR", ips), logical("OR", ports))
		return []string{logical("AND", required) + "," + out}
	}
	lines := make([]string, 0, len(ports))
	for _, part := range ports {
		lines = append(lines, logical("AND", append(required[:len(required):len(required)], part))+","+out)
	}
	return lines
}

func logical(op string, parts []string) string {
	if len(parts) == 1 {
		return parts[0]
	}
	return op + ",((" + strings.Join(parts, "),(") + "))"
}
