// Package routetrace runs a bounded NextTrace probe on the gateway.
package routetrace

import (
	"context"
	"net/netip"
	"strings"
)

type Request struct {
	Target       string `json:"target"`
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
	MaxHops      int    `json:"max_hops"`
	Queries      int    `json:"queries"`
	IPVersion    string `json:"ip_version"`
	DisableGeoIP bool   `json:"disable_geoip"`
}

// DefaultRequest is applied before JSON decoding so explicit zeros are rejected.
func DefaultRequest() Request {
	return Request{Protocol: "icmp", Port: 443, MaxHops: 24, Queries: 2, IPVersion: "auto"}
}

func (q Request) valid() bool {
	return q.Target != "" && (q.Protocol == "icmp" || q.Protocol == "tcp" || q.Protocol == "udp") &&
		q.Port >= 1 && q.Port <= 65535 && q.MaxHops >= 1 && q.MaxHops <= 30 &&
		q.Queries >= 1 && q.Queries <= 3 &&
		(q.IPVersion == "auto" || q.IPVersion == "4" || q.IPVersion == "6")
}

// IsGlobalUnicast includes special-use, documentation and benchmarking ranges.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func public(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && ip.As16()[0]&0xe0 != 0x20) {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func validHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	s = strings.TrimSuffix(s, ".")
	if strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != "" {
		return false
	}
	s = strings.ToLower(s)
	if s == "localhost" || strings.HasSuffix(s, ".localhost") || strings.HasSuffix(s, ".local") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	// Exclude ambiguous numeric hostnames and malformed IPv4 literals.
	return strings.Trim(s, "0123456789.") != ""
}

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)

// Resolve exactly once and pass only a canonical, validated address to the child.
// Even if a DNS answer changes during the trace, it cannot redirect probes.
func (q Request) resolve(ctx context.Context, lookup lookupFunc) (netip.Addr, error) {
	ip, err := netip.ParseAddr(q.Target)
	ips := []netip.Addr{ip}
	if err != nil {
		if !validHost(q.Target) {
			return netip.Addr{}, ErrInvalid
		}
		network := "ip"
		if q.IPVersion != "auto" {
			network += q.IPVersion
		}
		ips, err = lookup(ctx, network, q.Target)
		if err != nil {
			return netip.Addr{}, ErrResolve
		}
	}
	for _, addr := range ips {
		addr = addr.Unmap()
		if public(addr) && (q.IPVersion == "auto" || addr.Is4() == (q.IPVersion == "4")) {
			return addr, nil
		}
	}
	return netip.Addr{}, ErrInvalid
}
