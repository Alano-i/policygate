package compiler

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"policygate/gateway/internal/panel/api"
)

var conditions = []string{"ip_cidr", "port", "port_range", "protocol", "network"}
var protocols = strings.Fields("bittorrent quic tls http dns ssh stun dtls rdp")
var portRange = regexp.MustCompile(`^([0-9]{1,5})[:-]([0-9]{1,5})$`)

func conditional(m api.M) bool {
	for _, k := range conditions {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// Keep constraints on the route, outside the shared rule-set definition.
func (c *Result) conditions(m, r api.M, i int) {
	for _, k := range conditions {
		raw, exists := m[k]
		if !exists {
			continue
		}
		if k == "network" {
			if raw != "tcp" && raw != "udp" {
				c.bad("routes[%d].network 必须为 tcp 或 udp", i)
			} else {
				r[k] = raw
			}
			continue
		}
		a := api.Arr(raw)
		if len(a) == 0 {
			c.bad("routes[%d].%s 必须为非空列表", i, k)
			continue
		}
		out := make([]any, 0, len(a))
		for _, v := range a {
			s := api.Str(v)
			switch k {
			case "ip_cidr":
				prefix, err := netip.ParsePrefix(s)
				if addr, e := netip.ParseAddr(s); e == nil && addr.Zone() == "" {
					prefix = netip.PrefixFrom(addr, addr.BitLen())
				} else if err != nil {
					c.bad("routes[%d].ip_cidr 需要有效的 IPv4 或 IPv6 地址或前缀", i)
					continue
				}
				v = prefix.Masked().String()
			case "port":
				n := api.Int(v)
				if n < 1 || n > 65535 || v != n && v != float64(n) {
					c.bad("routes[%d].port 必须为 1 至 65535 的整数", i)
					continue
				}
				v = n
			case "port_range":
				match := portRange.FindStringSubmatch(s)
				if match != nil {
					start, end := api.Int(match[1]), api.Int(match[2])
					if start >= 1 && start < end && end <= 65535 {
						v = strconv.Itoa(start) + ":" + strconv.Itoa(end)
						break
					}
				}
				c.bad("routes[%d].port_range 需要 1 ≤ 起始端口 < 结束端口 ≤ 65535，如 6881:6889", i)
				continue
			case "protocol":
				if !slices.Contains(protocols, s) {
					c.bad("routes[%d].protocol 不支持该嗅探协议", i)
					continue
				}
				v = s
			}
			out = append(out, v)
		}
		r[k] = out
	}
}
