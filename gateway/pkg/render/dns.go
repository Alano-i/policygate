package render

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

func resolverTag(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return asObj(v).s("server")
}

var dotted = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

func domainHost(host string) bool {
	return host != "" && !dotted.MatchString(host) && !strings.Contains(host, ":")
}

var strictDirectRemoteDNSTypes = map[string]bool{
	"udp":   true,
	"tcp":   true,
	"tls":   true,
	"https": true,
	"quic":  true,
	"h3":    true,
}

func prefixOverlapsAny(p netip.Prefix, cidrs []string) bool {
	for _, raw := range cidrs {
		if other, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Overlaps(other) {
			return true
		}
	}
	return false
}

func isStrictDirectRemoteDNS(servers map[string]obj, tag string, protected []string) bool {
	seen := names()
	for tag != "" && !seen[tag] {
		seen.add(tag)
		s := servers[tag]
		if s == nil {
			return false
		}
		typ := s.low("type")
		if !strictDirectRemoteDNSTypes[typ] {
			return false
		}
		detour := s.trim("detour")
		if detour != "" && detour != direct {
			return false
		}
		host := s.trim("server")
		if host == "" {
			return false
		}
		stripped := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
		if addr, err := netip.ParseAddr(stripped); err == nil {
			if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
				return false
			}
			return !prefixOverlapsAny(netip.PrefixFrom(addr, addr.BitLen()), protected)
		}
		if strings.ContainsAny(host, ":/\\") || strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return false
		}
		if !s.truth("domain_resolver") {
			return false
		}
		tag = strings.TrimSpace(resolverTag(s.get("domain_resolver")))
	}
	return false
}

func selectRemoteAccessExitDNS(doc obj, protected []string) string {
	if doc == nil {
		return ""
	}
	servers := map[string]obj{}
	var order []string
	for _, s := range doc.sub("dns").objects("servers") {
		tag := s.trim("tag")
		if tag == "" {
			continue
		}
		servers[tag] = s
		order = append(order, tag)
	}
	if len(servers) == 0 {
		return ""
	}
	var candidates []string
	if def := strings.TrimSpace(resolverTag(doc.sub("route").get("default_domain_resolver"))); def != "" {
		candidates = append(candidates, def)
	}
	candidates = append(candidates, "public", "local")
	candidates = append(candidates, order...)
	for _, tag := range unique(candidates...) {
		if isStrictDirectRemoteDNS(servers, tag, protected) {
			return tag
		}
	}
	return ""
}

// HasStrictDirectExitDNS reports whether a policy JSON object contains at least one
// direct, non-FakeIP, non-protected remote DNS server usable by allow_domain_targets.
func HasStrictDirectExitDNS(policy map[string]any, protected []string) bool {
	if len(policy) == 0 {
		return false
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return false
	}
	v, err := decode(json.NewDecoder(bytes.NewReader(raw)), 0)
	if err != nil {
		return false
	}
	p := asObj(v)
	if p == nil {
		return false
	}
	dns := p.sub("dns")
	rawServers := dns.sub("servers")
	if rawServers == nil {
		return false
	}
	servers := map[string]obj{}
	var order []string
	for _, tag := range rawServers.keys {
		s := rawServers.sub(tag)
		if s == nil {
			continue
		}
		servers[tag] = s
		order = append(order, tag)
	}
	if len(servers) == 0 {
		return false
	}
	fullProtected := protectedCIDRs(protected)
	var candidates []string
	for _, raw := range []any{p.sub("route").get("default_domain_resolver"), dns.get("default_domain_resolver")} {
		if def := strings.TrimSpace(resolverTag(raw)); def != "" {
			candidates = append(candidates, def)
		}
	}
	candidates = append(candidates, "public", "local")
	candidates = append(candidates, order...)
	for _, tag := range unique(candidates...) {
		if isStrictDirectRemoteDNS(servers, tag, fullProtected) {
			return true
		}
	}
	return false
}

func resolveDNS(servers, route, dns obj, outbounds []obj) any {
	bootstrap := func(tag string) bool {
		seen := names()
		for tag != "" && !seen[tag] {
			seen.add(tag)
			s := servers.sub(tag)
			if s == nil || s.or("detour", direct) != direct || s.s("type") == "fakeip" || s.s("type") == "rcode" {
				return false
			}
			if !s.truth("domain_resolver") {
				return !domainHost(s.s("server"))
			}
			tag = resolverTag(s.get("domain_resolver"))
		}
		return false
	}
	resolver := route.get("default_domain_resolver")
	if !route.truth("default_domain_resolver") {
		resolver = dns.get("default_domain_resolver")
	}
	if route.truth("default_domain_resolver") || dns.truth("default_domain_resolver") {
		if !bootstrap(resolverTag(resolver)) {
			fail("default_domain_resolver 无效或无法直接启动")
		}
	} else {
		resolver = nil
		for _, tag := range append([]string{"public", "local"}, servers.keys...) {
			if bootstrap(tag) {
				resolver = newObj("server", tag)
				break
			}
		}
	}
	for _, n := range outbounds {
		if !n.truth("detour") && domainHost(n.s("server")) {
			v := resolver
			if n.truth("domain_resolver") {
				v = n.get("domain_resolver")
			}
			if !bootstrap(resolverTag(v)) {
				fail("域名节点缺少可用的 default_domain_resolver")
			}
		}
	}
	return resolver
}

func hasValidMatchResponse(r obj) bool {
	if !r.has("match_response") {
		return false
	}
	mr := r.trim("match_response")
	if mr == "" {
		fail("dns.rules 中的 match_response 必须是非空字符串")
	}
	r.set("match_response", mr)
	return true
}

func validateDNSMatchResponse(items []obj) {
	for _, r := range items {
		hasValidMatchResponse(r)
		validateDNSMatchResponse(r.objects("rules"))
	}
}

func appendEvaluation(rules []obj, eval, servers obj, final string) []obj {
	server := eval.trim("server")
	if !servers.truth(server) {
		if servers.truth("local") {
			server = "local"
		} else if len(servers.keys) > 0 {
			server = servers.keys[0]
		} else {
			fail("dns.evaluate_cn_fallback 缺少 DNS 服务器")
		}
	}
	used := names()
	var inspect func([]obj, bool)
	inspect = func(items []obj, inheritedMatchResp bool) {
		for _, r := range items {
			used.add(r.s("tag"))
			hasMR := hasValidMatchResponse(r)
			ruleMatchResp := inheritedMatchResp || hasMR
			for _, k := range []string{"strategy", "ip_is_private", "ip_cidr", "geoip", "ip_accept_any"} {
				if r.has(k) && (k == "strategy" || !ruleMatchResp) {
					fail("dns.rules 与 evaluate_cn_fallback 冲突")
				}
			}
			inspect(r.objects("rules"), ruleMatchResp)
		}
	}
	inspect(rules, false)
	tag := "pg_cn_resp"
	for i := 2; used[tag]; i++ {
		tag = "pg_cn_resp_" + strconv.Itoa(i)
	}
	respond := newObj("match_response", tag, "rule_set", []string{"geoip-cn"}, "action", "respond")
	if eval.get("race") != false {
		respond.set("race", true)
	}
	rules = append(rules, newObj("action", "evaluate", "server", server, "tag", tag), respond)
	if fb := eval.trim("fallback_server"); fb != "" && servers.truth(fb) && fb != strings.TrimSpace(final) {
		rules = append(rules, newObj("match_response", tag, "server", fb))
	}
	return rules
}

func (j job) dnsOptions(c compat, dns, d obj) {
	opt := dns.sub("optimistic")
	if dns.yes("optimistic") || opt.yes("enabled") || dns.get("optimistic") == nil && c.optimistic && c.modern {
		switch {
		case !c.modern:
			j.degrade("dns_optimistic", "omit_safely", "dns.optimistic", c.prefix()+" 低于 1.14.0，不支持 DNS 乐观缓存（dns.optimistic），发布时已安全跳过，原配置保留")
		case d.yes("disable_cache") || d.yes("disable_expire"):
			j.degrade("dns_optimistic", "omit_safely", "dns.optimistic", "DNS 乐观缓存与 dns.disable_cache / dns.disable_expire 冲突，发布时已安全省略 dns.optimistic")
		case opt.trim("timeout") != "":
			d.set("optimistic", newObj("enabled", true, "timeout", opt.trim("timeout")))
		default:
			d.set("optimistic", true)
		}
	}
	if timeout := dns.trim("timeout"); timeout != "" {
		if c.modern {
			d.set("timeout", timeout)
		} else {
			j.degrade("dns_timeout", "omit_safely", "dns.timeout", c.prefix()+" 低于 1.14.0，不支持 DNS 全局超时（dns.timeout），发布时已安全跳过，原配置保留")
		}
	}
}

func clientTarget(match obj) obj {
	target := newObj()
	for _, key := range []string{"domain", "domain_suffix", "ip_cidr", "port", "port_range"} {
		if values := match.arr(key); len(values) > 0 {
			target.set(key, values)
		}
	}
	target.optional("network", match, "network")
	var sets []string
	for _, cat := range match.list("geosite") {
		sets = append(sets, "geosite-"+cat)
	}
	sets = append(sets, match.list("rule_set")...)
	if len(sets) > 0 {
		target.set("rule_set", unique(sets...))
	}
	return target
}

func (j job) clientRoutes(c compat, valid set) ([]obj, bool) {
	var conditional, all, nonDirect, guards []obj
	neighbor := false
	for i, raw := range j.cfg.arr("client_routes") {
		cr := asObj(raw)
		if cr == nil || cr.get("enabled") == false {
			continue
		}
		tag := cr.trim("tag")
		if tag == "" {
			tag = "client-route-" + strconv.Itoa(i)
		}
		match := cr.sub("match")
		clean := func(k string) []string {
			var out []string
			for _, s := range match.list(k) {
				s = strings.TrimSpace(s)
				if k == "source_mac_address" {
					s = strings.ToLower(s)
				}
				if s != "" {
					out = append(out, s)
				}
			}
			return out
		}
		ips, mac, hosts := clean("source_ip_cidr"), clean("source_mac_address"), clean("source_hostname")
		if len(ips)+len(mac)+len(hosts) == 0 {
			continue
		}
		target := strings.TrimSpace(cr.or("outbound", cr.s("to")))
		reject := strings.EqualFold(target, "reject")
		if strings.EqualFold(target, "direct") {
			target = direct
		}
		label := "client_routes." + tag
		if !reject && !valid[target] {
			action, msg := "omit_safely", "已跳过该规则，流量将继续匹配后续规则"
			if cr.yes("strict") {
				action, msg = "block_with_warning", "严格模式阻止发布"
			}
			j.degrade("client_route_target", action, label, "设备分流规则 "+tag+" 的目标 "+target+" 无可用节点，已被裁剪，"+msg)
			continue
		}
		r := newObj()
		if len(ips) > 0 {
			r.set("source_ip_cidr", ips)
		}
		if len(mac)+len(hosts) > 0 {
			if c.modern {
				neighbor = true
				if len(mac) > 0 {
					r.set("source_mac_address", mac)
				}
				if len(hosts) > 0 {
					r.set("source_hostname", hosts)
				}
			} else {
				id, desc := "source_hostname_rule", "设备主机名"
				if len(mac) > 0 {
					id, desc = "source_mac_rule", "MAC 地址"
					if len(hosts) > 0 {
						desc = "MAC/主机名"
					}
				}
				switch {
				case len(ips) > 0:
					j.degrade(id, "fallback", label, "设备分流规则 "+tag+" 的 "+desc+" 匹配需 sing-box >= 1.14.0（当前 "+c.version+"），已自动回退为仅按 source_ip_cidr 匹配，原配置保留")
				case cr.yes("strict"):
					j.degrade(id, "block_with_warning", label, "严格模式设备分流规则 "+tag+" 仅配置了 "+desc+" 匹配且无 source_ip_cidr 回退，当前目标内核 sing-box "+c.version+"（需 >= 1.14.0）无法执行；请升级内核至 >= 1.14.0、补充 source_ip_cidr 回退或关闭 strict 模式")
					continue
				default:
					j.degrade(id, "fallback", label, "设备分流规则 "+tag+" 仅包含需 sing-box >= 1.14.0 的 "+desc+" 匹配（当前 "+c.version+"），发布时已安全跳过，原配置保留")
					continue
				}
			}
		}
		dest := clientTarget(match)
		switch {
		case len(dest.keys) > 0:
			conditional = append(conditional, r.merge(dest))
		case cr.s("scope") == "non_direct":
			if target != direct {
				if guards == nil {
					guards = j.directGuards()
				}
				for _, guard := range guards {
					nonDirect = append(nonDirect, newObj().merge(r).merge(guard).set("outbound", direct))
				}
			}
			nonDirect = append(nonDirect, r)
		default:
			all = append(all, r)
		}
		if reject {
			r.set("action", "reject")
		} else {
			r.set("outbound", target)
		}
	}
	return slices.Concat(conditional, all, nonDirect), neighbor
}
