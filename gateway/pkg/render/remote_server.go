package render

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
)

func stripLegacy(doc, ra obj) {
	if len(ra.arr("legacy_strip_targets")) == 0 && len(ra.arr("legacy_strip_tags")) > 0 {
		fail("存量入站接管抑制必须同时提供类型与 source_fingerprint")
	}
	specs := map[string]obj{}
	for _, s := range ra.objects("legacy_strip_targets") {
		if t := s.trim("tag"); t != "" {
			specs[t] = s
		}
	}
	if len(specs) == 0 {
		return
	}
	removed := names()
	var in []obj
	for _, ib := range doc.objects("inbounds") {
		tag := ib.trim("tag")
		spec := specs[tag]
		if spec == nil {
			in = append(in, ib)
			continue
		}
		typ := spec.low("type")
		if _, ok := spec.get("type").(string); !ok {
			typ = "vmess"
		}
		if (typ != "vmess" && typ != "trojan" && typ != "hysteria2" && typ != "anytls") || typ != ib.low("type") {
			fail("接管标记与现有入站的类型不匹配，已拒绝静默删除")
		}
		fp := fmt.Sprintf("%x", sha256.Sum256(encode(ib, true)))
		if spec.low("source_fingerprint") != fp {
			fail("接管标记与现有入站的内容指纹不匹配，已拒绝静默删除，请确认 source_fingerprint")
		}
		removed.add(tag)
	}
	if len(removed) == 0 {
		return
	}
	doc.set("inbounds", in)
	route := doc.sub("route")
	var rules []obj
	for _, r := range route.objects("rules") {
		if removed[r.trim("inbound")] {
			continue
		}
		if r.arr("inbound") != nil {
			var refs []any
			for _, v := range r.arr("inbound") {
				if !removed[strings.TrimSpace(str(v))] {
					refs = append(refs, v)
				}
			}
			if len(refs) == 0 {
				continue
			}
			r.set("inbound", refs)
		}
		rules = append(rules, r)
	}
	route.set("rules", rules)
}

var protectedBase = strings.Fields("0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 169.254.169.254/32 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32 ::/128 ::1/128 ::ffff:0:0/96 64:ff9b::/96 fe80::/10 ff00::/8 fd00:ec2::254/128")
var nonPublic = strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4")

// Emit aligned CIDRs covering only gaps in the sorted excluded intervals.
// Half-open 64-bit endpoints represent the address past 255.255.255.255.
func publicIPv4(protected []string) []string {
	type interval struct{ lo, hi uint64 }
	var excluded []interval
	all := make([]string, 0, len(protected)+len(nonPublic))
	all = append(all, protected...)
	all = append(all, nonPublic...)
	for _, s := range all {
		p, e := netip.ParsePrefix(s)
		if e != nil || !p.Addr().Is4() {
			continue
		}
		addr := p.Masked().Addr().As4()
		lo := uint64(binary.BigEndian.Uint32(addr[:]))
		excluded = append(excluded, interval{lo, lo + 1<<(32-p.Bits())})
	}
	sort.Slice(excluded, func(i, j int) bool { return excluded[i].lo < excluded[j].lo })
	var cursor uint64
	var out []string
	for _, iv := range excluded {
		for cursor < iv.lo {
			shift := min(bits.TrailingZeros64(cursor), bits.Len64(iv.lo-cursor)-1, 31)
			var addr [4]byte
			binary.BigEndian.PutUint32(addr[:], uint32(cursor))
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(addr), 32-shift).String())
			cursor += 1 << shift
		}
		cursor = max(cursor, iv.hi)
	}
	if len(out) == 0 {
		fail("ra-exit 禁止使用空前缀集")
	}
	return out
}

func protectedCIDRs(values []string) []string {
	var out []string
	for _, s := range values {
		s = strings.TrimSpace(s)
		if !strings.Contains(s, "/") {
			if strings.Contains(s, ":") {
				s += "/128"
			} else if a, e := netip.ParseAddr(s); e == nil && a.Is4() {
				s += "/32"
			} else {
				continue
			}
		}
		out = append(out, s)
	}
	return unique(append(out, protectedBase...)...)
}

func gatewayHostPrefix(raw string) (netip.Prefix, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, false
	}
	var p netip.Prefix
	if strings.Contains(s, "/") {
		parsed, err := netip.ParsePrefix(s)
		if err != nil || !parsed.IsSingleIP() || parsed.Masked() != parsed {
			return netip.Prefix{}, false
		}
		p = parsed
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	addr := p.Addr()
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return netip.Prefix{}, false
	}
	for _, base := range protectedBase {
		if p.Overlaps(netip.MustParsePrefix(base)) {
			return netip.Prefix{}, false
		}
	}
	return p, true
}

func parseStrictPorts(v any) ([]int, bool) {
	if v == nil {
		return nil, true
	}
	var ports []int
	switch xs := v.(type) {
	case []int:
		for _, p := range xs {
			if p < 1 || p > 65535 {
				return nil, false
			}
			ports = append(ports, p)
		}
	case []any:
		for _, item := range xs {
			var p int
			switch n := item.(type) {
			case int:
				p = n
			case float64:
				if n != float64(int(n)) {
					return nil, false
				}
				p = int(n)
			default:
				return nil, false
			}
			if p < 1 || p > 65535 {
				return nil, false
			}
			ports = append(ports, p)
		}
	default:
		return nil, false
	}
	slices.Sort(ports)
	return slices.Compact(ports), true
}

func extractHostPort(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if u, err := url.Parse(raw); err == nil && u.Port() != "" {
		return portNumber(u.Port())
	}
	if _, port, err := net.SplitHostPort(raw); err == nil && port != "" {
		return portNumber(port)
	}
	return 0
}

func forbiddenGatewayPorts(doc, ra obj) map[int]bool {
	ports := map[int]bool{53: true, 1053: true, 7890: true, 7895: true, 9095: true}
	add := func(p int) {
		if p >= 1 && p <= 65535 {
			ports[p] = true
		}
	}
	if doc != nil {
		add(extractHostPort(doc.sub("experimental").sub("clash_api").trim("external_controller")))
		for _, ib := range doc.objects("inbounds") {
			add(portNumber(ib.get("listen_port")))
		}
	}
	if ra != nil {
		for _, v := range ra.arr("forbidden_gateway_ports") {
			add(portNumber(v))
		}
	}
	return ports
}

func managedTag(t string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "ra-")
}

func managedInbound(ep, ra obj) obj {
	proto, tag, listen := ep.low("protocol"), ep.trim("tag"), ep.trim("bind_address")
	if proto != "trojan" && proto != "vmess" && proto != "hysteria2" && proto != "anytls" {
		fail("不支持的受管远程接入协议")
	}
	if !managedTag(tag) {
		fail("受管远程接入入站 tag 必须以 ra- 开头")
	}
	if listen == "" || listen == "0.0.0.0" || listen == "::" || listen == "*" {
		fail("受管远程接入入站禁止通配绑定地址")
	}
	port := portNumber(ep.get("listen_port"))
	if port == 0 {
		fail("受管远程接入入站端口无效")
	}
	cert, key := ra.trim("cert_chain_path"), ra.trim("cert_key_path")
	if cert == "" || key == "" {
		fail("受管远程接入入站缺少 TLS 证书链或私钥路径")
	}
	var users []obj
	for _, u := range ep.objects("users") {
		name, secret := u.trim("name"), u.trim("secret")
		if name == "" || secret == "" {
			continue
		}
		if proto == "vmess" {
			if !uuidPattern.MatchString(secret) {
				fail("受管 VMess 入站凭据必须为合法的 36 位 UUID")
			}
			users = append(users, newObj("name", name, "uuid", secret, "alterId", 0))
		} else {
			users = append(users, newObj("name", name, "password", secret))
		}
	}
	if len(users) == 0 {
		return nil
	}
	return newObj("type", proto, "tag", tag, "listen", listen, "listen_port", port, "users", users, "tls", newObj("enabled", true, "certificate_path", cert, "key_path", key))
}

type endpoint struct {
	tag        string
	bind       string
	users      []string
	exit       bool
	exitDomain bool
	lanCIDRs   []string
	spec       obj
	mgmtPorts  []int
	mgmtHosts  []string
}

func (j job) remoteServer(doc, ra obj, c compat) {
	if len(ra.arr("endpoints")) == 0 {
		return
	}
	in, out := doc.objects("inbounds"), doc.objects("outbounds")
	var normal, managed, protected []string
	seen := names()
	for _, ib := range in {
		t := ib.trim("tag")
		if t == "" {
			continue
		}
		if managedTag(t) {
			fail("普通网关 overlay 禁止包含受管保留入站标签")
		}
		seen.add(t)
		normal = append(normal, t)
	}
	var active []endpoint
	exit := false
	hasExitDomain := false
	for _, ep := range ra.objects("endpoints") {
		ib := managedInbound(ep, ra)
		if ib == nil {
			continue
		}
		tag := ib.s("tag")
		if seen[tag] {
			fail("受管远程接入入站 tag 重复冲突")
		}
		if ep.has("allow_domain_targets") && ep.get("allow_domain_targets") != nil {
			if _, ok := ep.get("allow_domain_targets").(bool); !ok {
				fail("受管远程接入 allow_domain_targets 必须为布尔值")
			}
		}
		if ib.s("type") == "hysteria2" && c.tagsKnown && !c.tags["with_quic"] {
			j.degrade("remote_access_hysteria2_quic", "block_with_warning", tag, "目标网关 sing-box 缺少编译标签 with_quic，禁止启用 Hysteria2 受管远程接入入站 ("+tag+")")
		}
		if ib.s("type") == "anytls" && !c.anytls {
			j.degrade("remote_access_anytls_version", "block_with_warning", tag, c.prefix()+" 低于 1.12.0，不支持 AnyTLS 受管远程接入入站 ("+tag+")")
		}
		seen.add(tag)
		managed = append(managed, tag)
		protected = append(protected, ib.s("listen"))
		in = append(in, ib)
		e := endpoint{tag: tag, bind: ib.s("listen"), exit: ep.s("scope") == "lan_direct_exit", spec: ep}
		for _, v := range ep.arr("lan_cidrs") {
			if s, ok := v.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					e.lanCIDRs = append(e.lanCIDRs, s)
				}
			}
		}
		if ep.yes("allow_domain_targets") {
			if !e.exit {
				fail("受管远程接入 allow_domain_targets 仅允许用于 lan_direct_exit 作用域")
			}
			if !c.exitDomainResolve {
				j.degrade("remote_access_exit_domain_version", "block_with_warning", tag, "目标网关 sing-box 版本未知或低于 1.12.0，不支持公网出口域名目标解析（allow_domain_targets），请确认目标内核 >= 1.12.0 或关闭该开关 ("+tag+")")
			} else {
				e.exitDomain = true
				hasExitDomain = true
			}
		}
		for _, u := range ib.objects("users") {
			e.users = append(e.users, u.s("name"))
		}
		active = append(active, e)
		exit = exit || e.exit
	}
	if len(active) == 0 {
		return
	}
	for _, ob := range out {
		if ob.s("tag") == "ra-lan" || ob.s("tag") == "ra-exit" {
			fail("受管远程接入出站 tag 重复冲突")
		}
	}
	out = append(out, newObj("type", "direct", "tag", "ra-lan", "routing_mark", 16896))
	if exit {
		out = append(out, newObj("type", "direct", "tag", "ra-exit", "routing_mark", 33280))
	}
	doc.set("inbounds", in, "outbounds", out)
	var gatewayHosts []string
	if ra.has("gateway_host_cidrs") && ra.get("gateway_host_cidrs") != nil {
		rawHosts := ra.arr("gateway_host_cidrs")
		if rawHosts == nil {
			fail("受管远程接入宿主机管理白名单目标地址格式无效")
		}
		for _, v := range rawHosts {
			s, ok := v.(string)
			if !ok {
				fail("受管远程接入宿主机管理白名单目标地址格式无效")
			}
			p, ok := gatewayHostPrefix(s)
			if !ok {
				fail("受管远程接入宿主机管理白名单包含非法目标地址")
			}
			gatewayHosts = append(gatewayHosts, p.String())
		}
		gatewayHosts = unique(gatewayHosts...)
	}
	forbiddenPorts := forbiddenGatewayPorts(doc, ra)
	hasMgmt := false
	for i := range active {
		e := &active[i]
		if !e.spec.has("allowed_gateway_ports") || e.spec.get("allowed_gateway_ports") == nil {
			continue
		}
		mgmtPorts, ok := parseStrictPorts(e.spec.get("allowed_gateway_ports"))
		if !ok {
			fail("受管远程接入宿主机管理端口白名单无效")
		}
		for _, p := range mgmtPorts {
			if forbiddenPorts[p] {
				fail("受管远程接入禁止将保留或监听端口加入宿主机管理白名单")
			}
		}
		if len(mgmtPorts) == 0 {
			continue
		}
		epHosts := append([]string(nil), gatewayHosts...)
		if p, ok := gatewayHostPrefix(e.bind); ok {
			epHosts = append(epHosts, p.String())
		} else {
			fail("受管远程接入端点绑定地址不满足宿主机管理白名单单播校验")
		}
		epHosts = unique(epHosts...)
		if len(epHosts) == 0 {
			fail("受管远程接入宿主机管理白名单缺少受控宿主机单播地址")
		}
		e.mgmtPorts = mgmtPorts
		e.mgmtHosts = epHosts
		hasMgmt = true
	}
	protected = protectedCIDRs(append(append(protected, gatewayHosts...), ra.list("protected_cidrs")...))
	exitDNSTag := ""
	if hasExitDomain {
		exitDNSTag = selectRemoteAccessExitDNS(doc, protected)
		if exitDNSTag == "" {
			for i := range active {
				if active[i].exitDomain {
					j.degrade("remote_access_exit_domain_dns_unavailable", "block_with_warning", active[i].tag, "缺少可用的直连非 FakeIP 上游 DNS 服务器，无法启用公网出口域名目标解析（allow_domain_targets） ("+active[i].tag+")")
					active[i].exitDomain = false
				}
			}
			hasExitDomain = false
		}
	}
	var strictNoDomainTags, exitDomainTags []string
	for _, e := range active {
		if e.exitDomain {
			exitDomainTags = append(exitDomainTags, e.tag)
		} else {
			strictNoDomainTags = append(strictNoDomainTags, e.tag)
		}
	}
	var acl []obj
	if !hasMgmt && !hasExitDomain {
		acl = []obj{
			newObj("inbound", managed, "ip_cidr", protected, "action", "reject"),
			newObj("inbound", managed, "domain_regex", []string{".+"}, "action", "reject"),
		}
	} else {
		if !hasExitDomain {
			acl = []obj{newObj("inbound", managed, "domain_regex", []string{".+"}, "action", "reject")}
		} else {
			if len(strictNoDomainTags) > 0 {
				acl = append(acl, newObj("inbound", strictNoDomainTags, "domain_regex", []string{".+"}, "action", "reject"))
			}
			acl = append(acl, newObj("inbound", exitDomainTags, "network", "udp", "domain_regex", []string{".+"}, "action", "reject"))
		}
		for _, e := range active {
			if len(e.mgmtPorts) == 0 {
				continue
			}
			for _, family := range []int{4, 6} {
				var cidrs []string
				for _, s := range e.mgmtHosts {
					if strings.Contains(s, ":") == (family == 6) {
						cidrs = append(cidrs, s)
					}
				}
				if len(cidrs) > 0 {
					acl = append(acl, newObj(
						"inbound", []string{e.tag},
						"auth_user", e.users,
						"network", "tcp",
						"ip_version", family,
						"ip_cidr", cidrs,
						"port", e.mgmtPorts,
						"action", "route",
						"outbound", "ra-lan",
					))
				}
			}
		}
		acl = append(acl, newObj("inbound", managed, "ip_cidr", protected, "action", "reject"))
	}
	for _, e := range active {
		var ports []any
		for _, v := range e.spec.arr("allowed_ports") {
			if _, ok := v.(float64); ok && portNumber(v) > 0 {
				ports = append(ports, v)
			}
		}
		for _, family := range []int{4, 6} {
			var cidrs []string
			for _, s := range e.lanCIDRs {
				if strings.Contains(s, ":") == (family == 6) {
					cidrs = append(cidrs, s)
				}
			}
			if len(cidrs) > 0 {
				r := newObj("inbound", []string{e.tag}, "auth_user", e.users, "ip_version", family, "ip_cidr", cidrs, "action", "route", "outbound", "ra-lan")
				if len(ports) > 0 {
					r.set("port", ports)
				}
				acl = append(acl, r)
			}
		}
	}
	if hasExitDomain {
		acl = append(acl, newObj(
			"inbound", exitDomainTags,
			"network", "tcp",
			"domain_regex", []string{".+"},
			"action", "resolve",
			"server", exitDNSTag,
			"strategy", "ipv4_only",
			"disable_cache", true,
		))
	}
	if exit {
		public := publicIPv4(protected)
		for _, e := range active {
			if !e.exit {
				continue
			}
			if !e.exitDomain {
				acl = append(acl,
					newObj("inbound", []string{e.tag}, "ip_is_private", true, "action", "reject"),
					newObj("inbound", []string{e.tag}, "auth_user", e.users, "ip_version", 4,
						"ip_cidr", public, "action", "route", "outbound", "ra-exit"),
				)
				continue
			}
			exitDeny := unique(append(append(append(append([]string(nil), protected...), nonPublic...), e.lanCIDRs...), "::/0")...)
			exitPublic := publicIPv4(append(append([]string(nil), protected...), e.lanCIDRs...))
			acl = append(acl,
				newObj("inbound", []string{e.tag}, "ip_cidr", exitDeny, "action", "reject"),
				newObj("inbound", []string{e.tag}, "ip_is_private", true, "action", "reject"),
				newObj("inbound", []string{e.tag}, "auth_user", e.users, "ip_version", 4,
					"ip_cidr", exitPublic, "action", "route", "outbound", "ra-exit"),
				newObj("inbound", []string{e.tag}, "auth_user", e.users, "network", "tcp",
					"ip_cidr", exitPublic, "action", "route", "outbound", "ra-exit"),
			)
		}
	}
	acl = append(acl, newObj("inbound", managed, "action", "reject"))
	aclCount := len(acl)
	route := doc.sub("route")
	for _, r := range route.objects("rules") {
		if r.s("action") == "sniff" {
			refs := normal
			if r.get("inbound") != nil {
				refs = nil
				for _, t := range r.oneOrMany("inbound") {
					if strings.TrimSpace(t) != "" && !managedTag(t) {
						refs = append(refs, t)
					}
				}
			}
			if len(refs) == 0 {
				continue
			}
			r.set("inbound", refs)
		}
		if managedTag(r.s("outbound")) {
			fail("普通路由规则禁止引用受管出站")
		}
		acl = append(acl, r)
	}
	route.set("rules", acl)
	checkManagedACL(doc, managed, exit, aclCount, gatewayHosts, forbiddenPorts, active, exitDNSTag)
}

func ruleIPVersion(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		if n == float64(int(n)) {
			return int(n)
		}
	}
	return 0
}

// Verify the finished document, including the boundary between the managed
// ACL and the ordinary policy. No later adapter should rewrite these rules.
func checkManagedACL(doc obj, managed []string, exit bool, count int, gatewayHosts []string, extraForbidden map[int]bool, active []endpoint, exitDNSTag string) {
	require := func(ok bool) {
		if !ok {
			fail("受管远程接入后置校验失败：入站、路由或 ACL 结构异常")
		}
	}
	out := doc.objects("outbounds")
	lan, wan := find(out, "tag", "ra-lan"), find(out, "tag", "ra-exit")
	require(lan.s("type") == "direct" && (lan.get("routing_mark") == 16896 || lan.get("routing_mark") == float64(16896)))
	require((wan != nil) == exit)
	if exit {
		require(wan.s("type") == "direct" && (wan.get("routing_mark") == 33280 || wan.get("routing_mark") == float64(33280)))
	}
	in := doc.objects("inbounds")
	managedUsers := map[string]map[string]bool{}
	managedBind := map[string]string{}
	for _, tag := range managed {
		ib := find(in, "tag", tag)
		tls := ib.sub("tls")
		users := ib.objects("users")
		require(len(users) > 0 && tls.yes("enabled") && tls.truth("certificate_path") && tls.truth("key_path"))
		uSet := map[string]bool{}
		for _, u := range users {
			uSet[u.s("name")] = true
		}
		managedUsers[tag] = uSet
		if p, ok := gatewayHostPrefix(ib.s("listen")); ok {
			managedBind[tag] = p.String()
		}
		for _, key := range []string{"sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy", "udp_disable_domain_unmapping", "fallback", "fallback_for_alpn", "masquerade", "obfs"} {
			require(!ib.has(key))
		}
	}
	baseHostSet := map[string]bool{}
	for _, h := range gatewayHosts {
		p, ok := gatewayHostPrefix(h)
		require(ok)
		baseHostSet[p.String()] = true
	}
	forbiddenPorts := forbiddenGatewayPorts(doc, nil)
	for p := range extraForbidden {
		if p >= 1 && p <= 65535 {
			forbiddenPorts[p] = true
		}
	}
	var strictNoDomainTags, exitDomainTags []string
	exitDomainSet := map[string]bool{}
	epLanCIDRs := map[string][]string{}
	for _, e := range active {
		epLanCIDRs[e.tag] = e.lanCIDRs
		if e.exitDomain {
			require(e.exit)
			exitDomainTags = append(exitDomainTags, e.tag)
			exitDomainSet[e.tag] = true
		} else {
			strictNoDomainTags = append(strictNoDomainTags, e.tag)
		}
	}
	require(len(strictNoDomainTags)+len(exitDomainTags) == len(managed))
	hasExitDomain := len(exitDomainTags) > 0

	rules := doc.sub("route").objects("rules")
	require(count >= 3 && len(rules) >= count)
	last := rules[count-1]
	require(last.s("action") == "reject" && slices.Equal(last.oneOrMany("inbound"), managed) && len(last.keys) == 2)

	isDomainRejectFor := func(r obj, tags []string) bool {
		return r.s("action") == "reject" &&
			slices.Equal(r.oneOrMany("inbound"), tags) &&
			slices.Equal(r.oneOrMany("domain_regex"), []string{".+"}) &&
			len(r.keys) == 3
	}
	isUDPDomainRejectFor := func(r obj, tags []string) bool {
		return r.s("action") == "reject" &&
			r.s("network") == "udp" &&
			slices.Equal(r.oneOrMany("inbound"), tags) &&
			slices.Equal(r.oneOrMany("domain_regex"), []string{".+"}) &&
			len(r.keys) == 4
	}
	isProtectedReject := func(r obj) bool {
		return r.s("action") == "reject" &&
			slices.Equal(r.oneOrMany("inbound"), managed) &&
			len(r.oneOrMany("ip_cidr")) > 0 &&
			len(r.keys) == 3
	}

	var protIdx, bodyStart int
	var mgmtRules []obj
	if !hasExitDomain {
		switch {
		case isProtectedReject(rules[0]) && isDomainRejectFor(rules[1], managed):
			protIdx = 0
			bodyStart = 2
		case isDomainRejectFor(rules[0], managed):
			protIdx = -1
			for i := 1; i < count-1; i++ {
				if isProtectedReject(rules[i]) {
					protIdx = i
					break
				}
			}
			require(protIdx >= 2 && protIdx < count-1)
			mgmtRules = rules[1:protIdx]
			bodyStart = protIdx + 1
		default:
			require(false)
		}
	} else {
		idx := 0
		if len(strictNoDomainTags) > 0 {
			require(idx < count-1 && isDomainRejectFor(rules[idx], strictNoDomainTags))
			idx++
		}
		require(idx < count-1 && isUDPDomainRejectFor(rules[idx], exitDomainTags))
		idx++
		protIdx = -1
		for i := idx; i < count-1; i++ {
			if isProtectedReject(rules[i]) {
				protIdx = i
				break
			}
		}
		require(protIdx >= idx && protIdx < count-1)
		mgmtRules = rules[idx:protIdx]
		bodyStart = protIdx + 1
	}

	protList := rules[protIdx].oneOrMany("ip_cidr")
	protSet := map[string]bool{}
	for _, c := range protList {
		protSet[c] = true
	}
	for _, base := range protectedBase {
		require(protSet[base])
	}
	for h := range baseHostSet {
		require(protSet[h])
	}
	for _, h := range managedBind {
		require(protSet[h])
	}

	allowedMgmtKeys := map[string]bool{
		"inbound": true, "auth_user": true, "network": true, "ip_version": true,
		"ip_cidr": true, "port": true, "action": true, "outbound": true,
	}
	for _, rule := range mgmtRules {
		require(rule.s("action") == "route" && rule.s("outbound") == "ra-lan")
		require(rule.s("network") == "tcp")
		for _, k := range rule.keys {
			require(allowedMgmtKeys[k])
		}
		inTags := rule.oneOrMany("inbound")
		require(len(inTags) == 1 && slices.Contains(managed, inTags[0]))
		tag := inTags[0]
		authUsers := rule.oneOrMany("auth_user")
		require(len(authUsers) > 0)
		for _, u := range authUsers {
			require(managedUsers[tag][u])
		}
		ver := ruleIPVersion(rule.get("ip_version"))
		require(ver == 4 || ver == 6)
		cidrs := rule.oneOrMany("ip_cidr")
		require(len(cidrs) > 0)
		for _, raw := range cidrs {
			p, ok := gatewayHostPrefix(raw)
			require(ok && p.Addr().Is4() == (ver == 4))
			canon := p.String()
			require(baseHostSet[canon] || (managedBind[tag] != "" && managedBind[tag] == canon))
			require(protSet[canon])
		}
		ports, ok := parseStrictPorts(rule.get("port"))
		require(ok && len(ports) > 0)
		for _, p := range ports {
			require(!forbiddenPorts[p])
		}
	}

	if !hasExitDomain {
		for _, rule := range rules[bodyStart : count-1] {
			require(rule.s("action") != "resolve")
			if !rule.has("outbound") {
				continue
			}
			require(rule.s("outbound") == "ra-lan" || exit && rule.s("outbound") == "ra-exit")
			if rule.s("outbound") == "ra-exit" {
				cidrs := rule.oneOrMany("ip_cidr")
				require(len(cidrs) > 0 && !slices.Contains(cidrs, "0.0.0.0/0") && !slices.Contains(cidrs, "::/0"))
			}
		}
	} else {
		serversMap := map[string]obj{}
		for _, s := range doc.sub("dns").objects("servers") {
			if t := s.trim("tag"); t != "" {
				serversMap[t] = s
			}
		}
		resolveIdx := -1
		for i := bodyStart; i < count-1; i++ {
			if rules[i].s("action") == "resolve" {
				require(resolveIdx == -1)
				resolveIdx = i
			}
		}
		require(resolveIdx >= bodyStart && resolveIdx < count-1)

		// All rules before resolve must strictly be literal-IP ra-lan rules (no ra-exit).
		for _, rule := range rules[bodyStart:resolveIdx] {
			require(rule.s("action") != "resolve")
			require(rule.s("outbound") == "ra-lan")
			ver := ruleIPVersion(rule.get("ip_version"))
			require((ver == 4 || ver == 6) && len(rule.oneOrMany("ip_cidr")) > 0)
		}

		// Verify resolve rule exact structure and DNS server safety.
		resRule := rules[resolveIdx]
		require(len(resRule.keys) == 7)
		require(slices.Equal(resRule.oneOrMany("inbound"), exitDomainTags))
		require(resRule.s("network") == "tcp")
		require(slices.Equal(resRule.oneOrMany("domain_regex"), []string{".+"}))
		require(resRule.s("action") == "resolve")
		require(resRule.s("strategy") == "ipv4_only")
		require(resRule.yes("disable_cache"))
		serverTag := resRule.trim("server")
		require(serverTag != "" && (exitDNSTag == "" || serverTag == exitDNSTag))
		require(isStrictDirectRemoteDNS(serversMap, serverTag, protList))

		// Verify post-resolve rules: zero ra-lan, zero resolve, mandatory exitDeny + ip_is_private before ra-exit.
		sawExitDeny := map[string]bool{}
		sawPrivateReject := map[string]bool{}
		expectedDeny := map[string][]string{}
		for _, tag := range exitDomainTags {
			expectedDeny[tag] = unique(append(append(append(append([]string(nil), protList...), nonPublic...), epLanCIDRs[tag]...), "::/0")...)
		}
		for _, rule := range rules[resolveIdx+1 : count-1] {
			require(rule.s("action") != "resolve")
			require(rule.s("outbound") != "ra-lan")
			inTags := rule.oneOrMany("inbound")
			require(len(inTags) == 1 && slices.Contains(managed, inTags[0]))
			tag := inTags[0]
			if rule.s("action") == "reject" {
				if rule.yes("ip_is_private") && len(rule.keys) == 3 {
					sawPrivateReject[tag] = true
				} else if len(rule.oneOrMany("ip_cidr")) > 0 && len(rule.keys) == 3 && exitDomainSet[tag] {
					gotSet := map[string]bool{}
					for _, c := range rule.oneOrMany("ip_cidr") {
						gotSet[c] = true
					}
					allCovered := true
					for _, reqCIDR := range expectedDeny[tag] {
						if !gotSet[reqCIDR] {
							allCovered = false
							break
						}
					}
					if allCovered {
						sawExitDeny[tag] = true
					}
				}
				continue
			}
			require(exit && rule.s("action") == "route" && rule.s("outbound") == "ra-exit")
			for _, domKey := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex"} {
				require(!rule.has(domKey))
			}
			authUsers := rule.oneOrMany("auth_user")
			require(len(authUsers) > 0)
			for _, u := range authUsers {
				require(managedUsers[tag][u])
			}
			cidrs := rule.oneOrMany("ip_cidr")
			require(len(cidrs) > 0 && !slices.Contains(cidrs, "0.0.0.0/0") && !slices.Contains(cidrs, "::/0"))
			if exitDomainSet[tag] {
				require(sawExitDeny[tag] && sawPrivateReject[tag])
				require(ruleIPVersion(rule.get("ip_version")) == 4 || rule.s("network") == "tcp")
				for _, raw := range cidrs {
					p, err := netip.ParsePrefix(raw)
					require(err == nil && p.Addr().Is4() && !prefixOverlapsAny(p, expectedDeny[tag]))
				}
			}
		}
		for _, tag := range exitDomainTags {
			require(sawExitDeny[tag] && sawPrivateReject[tag])
		}
	}
	for _, rule := range rules[count:] {
		require(!managedTag(rule.s("outbound")))
		if rule.s("action") == "sniff" {
			refs := rule.oneOrMany("inbound")
			require(len(refs) > 0 && !slices.ContainsFunc(refs, managedTag))
		}
	}
}
