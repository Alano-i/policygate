package render

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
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
	for _, s := range append(protected, nonPublic...) {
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
	tag   string
	users []string
	exit  bool
	spec  obj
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
	for _, ep := range ra.objects("endpoints") {
		ib := managedInbound(ep, ra)
		if ib == nil {
			continue
		}
		tag := ib.s("tag")
		if seen[tag] {
			fail("受管远程接入入站 tag 重复冲突")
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
		e := endpoint{tag: tag, exit: ep.s("scope") == "lan_direct_exit", spec: ep}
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
	protected = protectedCIDRs(append(protected, ra.list("protected_cidrs")...))
	acl := []obj{newObj("inbound", managed, "ip_cidr", protected, "action", "reject"), newObj("inbound", managed, "domain_regex", []string{".+"}, "action", "reject")}
	for _, e := range active {
		var ports []any
		for _, v := range e.spec.arr("allowed_ports") {
			if _, ok := v.(float64); ok && portNumber(v) > 0 {
				ports = append(ports, v)
			}
		}
		for _, family := range []int{4, 6} {
			var cidrs []string
			for _, v := range e.spec.arr("lan_cidrs") {
				s, _ := v.(string)
				s = strings.TrimSpace(s)
				if s != "" && strings.Contains(s, ":") == (family == 6) {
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
	if exit {
		public := publicIPv4(protected)
		for _, e := range active {
			if e.exit {
				acl = append(acl,
					newObj("inbound", []string{e.tag}, "ip_is_private", true, "action", "reject"),
					newObj("inbound", []string{e.tag}, "auth_user", e.users, "ip_version", 4,
						"ip_cidr", public, "action", "route", "outbound", "ra-exit"),
				)
			}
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
	checkManagedACL(doc, managed, exit, aclCount)
}

// Verify the finished document, including the boundary between the managed
// ACL and the ordinary policy. No later adapter should rewrite these rules.
func checkManagedACL(doc obj, managed []string, exit bool, count int) {
	require := func(ok bool) {
		if !ok {
			fail("受管远程接入后置校验失败：入站、路由或 ACL 结构异常")
		}
	}
	out := doc.objects("outbounds")
	lan, wan := find(out, "tag", "ra-lan"), find(out, "tag", "ra-exit")
	require(lan.s("type") == "direct" && lan.get("routing_mark") == 16896)
	require((wan != nil) == exit)
	if exit {
		require(wan.s("type") == "direct" && wan.get("routing_mark") == 33280)
	}
	in := doc.objects("inbounds")
	for _, tag := range managed {
		ib := find(in, "tag", tag)
		tls := ib.sub("tls")
		require(len(ib.objects("users")) > 0 && tls.yes("enabled") && tls.truth("certificate_path") && tls.truth("key_path"))
		for _, key := range []string{"sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy", "udp_disable_domain_unmapping", "fallback", "fallback_for_alpn", "masquerade", "obfs"} {
			require(!ib.has(key))
		}
	}
	rules := doc.sub("route").objects("rules")
	require(count >= 3 && len(rules) >= count)
	for _, i := range []int{0, 1, count - 1} {
		require(rules[i].s("action") == "reject" && slices.Equal(rules[i].oneOrMany("inbound"), managed))
	}
	require(len(rules[0].oneOrMany("ip_cidr")) > 0 && slices.Contains(rules[1].oneOrMany("domain_regex"), ".+"))
	for _, rule := range rules[:count] {
		if !rule.has("outbound") {
			continue
		}
		require(rule.s("outbound") == "ra-lan" || exit && rule.s("outbound") == "ra-exit")
		if rule.s("outbound") == "ra-exit" {
			cidrs := rule.oneOrMany("ip_cidr")
			require(len(cidrs) > 0 && !slices.Contains(cidrs, "0.0.0.0/0") && !slices.Contains(cidrs, "::/0"))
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
