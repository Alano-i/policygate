package render

import (
	"bytes"
	"math"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func (j *job) resolveSingbox(tc ...compat) map[string]string {
	c := compatibility(nil)
	if len(tc) > 0 {
		c = tc[0]
	}
	var active []obj
	for _, n := range j.nodes {
		if _, ok := n.get("server").(string); !ok && n.has("server") {
			continue
		}
		if _, ok := n.get("tag").(string); !ok && n.has("tag") {
			continue
		}
		if n.truth("_tls_pin_sha256") && !n.sub("tls").yes("insecure") {
			j.degrade("tls_pin_sha256", "omit_safely", n.s("tag"), "sing-box 不支持 Hysteria2 叶证书 pinSHA256，已跳过节点 "+n.s("tag"))
			continue
		}
		if n.low("type") == "socks" && n.sub("tls").yes("enabled") {
			j.degrade("socks_tls", "omit_safely", n.s("tag"), "sing-box 原生 socks 出站不支持 TLS，已跳过节点 "+n.s("tag"))
			continue
		}
		if n.low("type") == "snell" {
			spec := snellSpecFromObj(n)
			if !SingboxSnellCompatible(spec) {
				j.degrade("snell_outbound", "omit_safely", n.s("tag"), "sing-box 仅支持标准 Snell v4–v6 出站（不支持 v1–v3 或独立 udp-port / obfs-uri），已跳过节点 "+n.s("tag"))
				continue
			}
			if !c.snell {
				j.degrade("snell_outbound", "omit_safely", n.s("tag"), c.prefix()+" 低于 1.14.0 或尚未确认内核版本，不支持 Snell 出站，已跳过节点 "+n.s("tag"))
				continue
			}
			active = append(active, singboxSnellOutbound(n))
			continue
		}
		if n.low("type") == "shadowsocks" && IsShadowTLSPlugin(n.s("plugin")) {
			if !SingboxShadowTLSCompatible(ParseShadowTLSPluginOpts(n.s("plugin_opts"))) {
				j.degrade("shadowsocks_shadow_tls", "omit_safely", n.s("tag"), "节点 "+n.s("tag")+" 的 shadow-tls 插件配置无效或不完整，已在 sing-box 配置中安全跳过")
				continue
			}
		}
		n.del("_tls_pin_sha256")
		active = append(active, n)
	}
	j.nodes = active
	problems := j.resolve()
	for _, n := range j.nodes {
		if n.trim("detour") != "" {
			// The upstream outbound owns the socket and DNS lookup. Remove
			// direct dial options before adapting legacy resolver settings.
			stripDialOptions(n)
		}
	}
	return problems
}

func (j job) outbounds(tc ...compat) []obj {
	j.resolveSingbox(tc...)
	regions, groups, _ := j.groups()
	var out []obj
	aux := []string{direct}
	global := []string{auto}
	for _, g := range append(groups, regions...) {
		if g.kind == "service" && isPrimaryGroup(g.id) {
			aux = []string{g.id, direct}
			if len(g.children) > 0 && g.children[0] != direct {
				global = []string{g.id, auto}
			}
		}
		b := newObj("type", "selector", "tag", g.id, "outbounds", g.children)
		if typ := g.raw.s("type"); typ == "urltest" || typ == "smart" {
			b.set("type", "urltest", "url", j.delay(g.raw))
			if g.kind == "region" {
				b.set("interval", g.raw.or("interval", "10m"))
				if n, ok := g.raw.get("tolerance").(float64); ok {
					b.set("tolerance", n)
				}
			}
		} else if g.raw.s("type") == "fallback" && len(g.children) > 0 {
			b.set("default", g.children[0])
		}
		out = append(out, b)
	}
	a := j.autoRegion()
	all := tags(j.nodes)
	if len(all) == 0 {
		all = []string{"COMPATIBLE"}
		global = all
	} else {
		global = unique(append(global, all...)...)
	}
	var tolerance any = 100
	if a.truth("tolerance") {
		tolerance = a.get("tolerance")
	}
	out = append(out, newObj("type", "selector", "tag", manual, "outbounds", all),
		newObj("type", "urltest", "tag", auto, "outbounds", all, "url", j.delay(a), "interval", a.or("interval", "10m"), "tolerance", tolerance),
		newObj("type", "urltest", "tag", helper, "outbounds", aux, "url", j.delay(nil), "interval", "5m", "tolerance", 50),
		newObj("type", "selector", "tag", "GLOBAL", "outbounds", global),
		newObj("type", "direct", "tag", direct))
	if len(j.nodes) == 0 {
		out = append(out, newObj("type", "direct", "tag", "COMPATIBLE"))
	}
	used := names(tags(out)...)
	used.add(tags(j.nodes)...)
	used.add("direct", "block", "dns-out")
	for _, n := range j.nodes {
		if n.low("type") == "shadowsocks" && IsShadowTLSPlugin(n.s("plugin")) {
			ssOut, stlsOut := expandShadowTLSOutbound(n, used)
			out = append(out, ssOut, stlsOut)
			continue
		}
		out = append(out, n)
	}
	return out
}

func (j job) definitions() []obj {
	indices := map[string]int{}
	var out []obj
	add := func(r obj) {
		tag := r.s("tag")
		if tag == "" {
			fail("rule_set 缺少有效定义")
		}
		if i, ok := indices[tag]; ok {
			if !bytes.Equal(encode(out[i], true), encode(r, true)) {
				fail("rule_set 定义冲突")
			}
			out[i] = r
			return
		}
		indices[tag] = len(out)
		out = append(out, r)
	}
	for _, r := range j.cfg.objects("rules") {
		if r.s("type") != "advanced" {
			add(j.ruleSet(r))
		}
	}
	for _, client := range j.cfg.objects("client_routes") {
		if client.get("enabled") != false {
			for _, cat := range client.sub("match").list("geosite") {
				add(j.ruleSet(newObj("type", "geosite", "category", cat)))
			}
		}
	}
	for _, section := range []string{"route", "dns"} {
		for _, r := range j.cfg.sub(section).objects("rule_set") {
			if d := j.downloadDetour(); d != direct && r.s("type") == "remote" {
				r.set("download_detour", d)
				if r.truth("url") {
					r.set("url", j.github(r.s("url"), d))
				}
			}
			add(r)
		}
	}
	return out
}

func panelMatcher(r obj) obj {
	match := newObj()
	if r.s("type") != "advanced" {
		match.set("rule_set", ruleTag(r))
	}
	for _, key := range []string{"ip_cidr", "port", "port_range", "protocol", "network"} {
		if r.has(key) {
			match.set(key, r.get(key))
		}
	}
	if len(match.keys) == 0 {
		fail("路由缺少有效匹配条件")
	}
	return match
}

// Keep domain and IP sets separate so a domain preview can resolve the first
// guard independently of opaque GeoIP data. Never widen a constrained set.
func (j job) directGuards() []obj {
	var domains, ips []string
	var advanced []obj
	for _, r := range j.cfg.objects("rules") {
		if r.get("enabled") == false || r.s("outbound") != direct && r.low("outbound") != "direct" {
			continue
		}
		if slices.ContainsFunc(r.keys, func(k string) bool { return strings.HasPrefix(k, "source_") }) {
			continue
		}
		match := panelMatcher(r)
		switch {
		case !match.has("rule_set") || len(match.keys) > 1:
			advanced = append(advanced, match)
		case r.s("type") == "geoip" || r.s("type") == "geoip-lite" || r.s("behavior") == "ipcidr":
			ips = append(ips, ruleTag(r))
		default:
			domains = append(domains, ruleTag(r))
		}
	}
	guards := []obj{}
	for _, sets := range [][]string{domains, ips} {
		if len(sets) > 0 {
			guards = append(guards, newObj("rule_set", unique(sets...)))
		}
	}
	return append(guards, advanced...)
}

func checkReferences(rules []obj, defined set) {
	for _, r := range rules {
		for _, tag := range r.oneOrMany("rule_set") {
			if !defined[tag] {
				fail("未定义的 rule_set")
			}
		}
		checkReferences(r.objects("rules"), defined)
	}
}

// The standard overlay restricts sniff to HTTP, TLS and QUIC. Extend an
// explicit allowlist only when a policy actually requests another protocol.
func (j job) ensureSniff(rules []obj) []obj {
	var protocols []string
	if j.cfg.sub("settings").yes("bittorrent_direct") {
		protocols = append(protocols, "bittorrent")
	}
	if j.cfg.sub("settings").yes("block_quic") {
		protocols = append(protocols, "quic")
	}
	for _, r := range j.cfg.objects("rules") {
		protocols = append(protocols, r.list("protocol")...)
	}
	if len(protocols) == 0 {
		return rules
	}
	for _, r := range rules {
		if r.s("action") != "sniff" {
			continue
		}
		if list := r.oneOrMany("sniffer"); len(list) > 0 {
			r.set("sniffer", unique(append(list, protocols...)...))
		}
		return rules
	}
	return append(rules, newObj("action", "sniff"))
}

// isDedicatedInboundBypass 判断是否为纯专口入站直通规则（仅按非空 inbound 绑定目标 outbound，不依赖协议嗅探，
// 且不含透明代理、显式启用 sniff 或 hijack-dns 的入站）。
func isDedicatedInboundBypass(r obj, excluded set) bool {
	inbounds := r.oneOrMany("inbound")
	if len(inbounds) == 0 || !r.truth("outbound") {
		return false
	}
	for _, ib := range inbounds {
		if strings.TrimSpace(ib) == "" || excluded[ib] {
			return false
		}
	}
	for _, k := range r.keys {
		if k != "inbound" && k != "outbound" && !(k == "action" && r.s("action") == "route") {
			return false
		}
	}
	return true
}

func (j job) singbox(version any, ra, ts obj) obj {
	return j.buildSingbox(version, ra, ts, nil)
}

func (j job) buildSingbox(version any, ra, ts obj, origins routeOrigins) obj {
	c := compatibility(version)
	outbound := j.outbounds(c)
	valid := names(tags(outbound)...)
	dns, route := j.cfg.sub("dns"), j.cfg.sub("route")
	servers := dns.sub("servers")
	if servers == nil {
		servers = newObj()
	}
	var entries []obj
	for _, tag := range servers.keys {
		e := newObj("tag", tag).merge(servers.sub(tag))
		if e.truth("detour") && !valid[e.s("detour")] {
			e.del("detour")
		}
		entries = append(entries, e)
	}
	sets := j.definitions()
	dnsRules := dns.objects("rules")
	var resolver any
	if origins == nil {
		validateDNSMatchResponse(dnsRules)
		resolver = resolveDNS(servers, route, dns, outbound)
	}
	dnsFinal := dns.trim("final")
	if dnsFinal == "" {
		dnsFinal = strings.TrimSpace(resolverTag(resolver))
	}
	if dnsFinal == "" && len(servers.keys) > 0 {
		dnsFinal = servers.keys[0]
	}
	if eval := dns.sub("evaluate_cn_fallback"); eval != nil {
		if eval.has("speculative") {
			j.degrade("dns_evaluate", "omit_safely", "dns.evaluate_cn_fallback.speculative", "dns.evaluate_cn_fallback.speculative 已弃用（deprecated）且不会生效，已安全忽略，原配置保留")
		}
		if eval.yes("enabled") {
			if c.modern && c.evaluate {
				if find(sets, "tag", "geoip-cn") == nil {
					sets = append(sets, j.ruleSet(newObj("type", "geoip", "category", "cn")))
				}
				dnsRules = appendEvaluation(dnsRules, eval, servers, dnsFinal)
			} else {
				j.degrade("dns_evaluate", "fallback", "dns.rules", c.prefix()+" 低于 1.14.0，不支持 DNS 响应评估防污染（evaluate / match_response），已自动回退为标准 rule_set 静态 DNS 规则，原配置保留")
			}
		}
	}
	// Mode overrides must see traffic before policy decisions, but never
	// bypass protocol detection, DNS interception or local destinations.
	// 当 overlay.route_prepend_rules 将纯专口入站绑定（inbound -> outbound）显式写在 sniff 之前，
	// 且目标入站既不是透明代理（tproxy/tun/redirect）也未被 sniff.inbound 显式点名时，
	// 保留其前置顺序以跳过协议嗅探（消除 300ms 延迟与 BT uTP 误判）及后续全局规则抢占。
	overlayPrepends := j.overlay.objects("route_prepend_rules")
	firstSniffIdx := -1
	bypassExcluded := names()
	if j.overlay.low("proxy_engine") == "tun" {
		bypassExcluded.add(j.overlay.or("tun_tag", "tun-in"))
	}
	for _, ib := range j.overlay.objects("inbounds") {
		tag := ib.s("tag")
		if tag == "" {
			continue
		}
		switch ib.low("type") {
		case "tproxy", "tun", "redirect":
			bypassExcluded.add(tag)
		default:
			if ib.yes("sniff") {
				bypassExcluded.add(tag)
			}
		}
	}
	for i, r := range overlayPrepends {
		switch r.s("action") {
		case "sniff":
			if firstSniffIdx < 0 {
				firstSniffIdx = i
			}
			bypassExcluded.add(r.oneOrMany("inbound")...)
		case "hijack-dns":
			bypassExcluded.add(r.oneOrMany("inbound")...)
		}
	}
	var rules, policy []obj
	for i, r := range overlayPrepends {
		if r.truth("outbound") && !valid[r.s("outbound")] {
			continue
		}
		if action := r.s("action"); action == "sniff" || action == "hijack-dns" ||
			(r.yes("ip_is_private") && r.s("outbound") == direct) ||
			(firstSniffIdx > i && isDedicatedInboundBypass(r, bypassExcluded)) {
			rules = append(rules, r)
		} else {
			policy = append(policy, r)
		}
	}
	for _, r := range route.objects("rules") {
		if r.truth("outbound") && !valid[r.s("outbound")] {
			continue
		}
		if action := r.s("action"); action == "sniff" || action == "hijack-dns" || r.yes("ip_is_private") && r.s("outbound") == direct {
			rules = append(rules, r)
		} else {
			policy = append(policy, r)
		}
	}
	rules = j.ensureSniff(rules)
	rules = append(rules,
		origins.builtin("builtin_private", newObj("ip_is_private", true, "outbound", direct)),
		origins.builtin("builtin_clash_mode", newObj("clash_mode", "direct", "outbound", direct)),
		origins.builtin("builtin_clash_mode", newObj("clash_mode", "global", "outbound", "GLOBAL")),
	)
	if j.cfg.sub("settings").yes("bittorrent_direct") {
		rules = append(rules, origins.builtin("builtin_bt", newObj("protocol", "bittorrent", "outbound", direct)))
	}
	rules = append(rules, policy...)
	if j.cfg.sub("settings").yes("block_quic") {
		// Reject UDP/443 unconditionally alongside sniffed QUIC so
		// post-quantum QUIC handshakes that evade sniffing still fall back to TCP,
		// while keeping private/direct and user-prepended overrides ahead of it.
		rules = append(rules,
			origins.builtin("builtin_quic", newObj("protocol", "quic", "action", "reject")),
			origins.builtin("builtin_quic", newObj("network", "udp", "port", 443, "action", "reject")),
		)
	}
	clients, neighbor := j.clientRoutes(c, valid)
	for _, rule := range clients {
		origins.builtin("client_route", rule)
	}
	rules = append(rules, clients...)
	for i, r := range j.cfg.objects("rules") {
		out := r.s("outbound")
		match := panelMatcher(r)
		if origins != nil {
			origins[match] = RouteRule{Source: "panel", SourceIndex: i, Kind: "panel_route"}
		}
		if out == "REJECT" {
			rules = append(rules, match.set("action", "reject"))
		} else if valid[out] {
			rules = append(rules, match.set("outbound", out))
		}
	}
	if origins == nil {
		// Draft previews can retain unresolved references as unknown predicates.
		// DNS bootstrap validation is only needed for a complete configuration.
		defined := names(tags(sets)...)
		checkReferences(rules, defined)
		checkReferences(dnsRules, defined)
	}
	d := newObj("servers", entries, "rules", dnsRules, "strategy", dns.or("strategy", "ipv4_only"))
	if dnsFinal != "" {
		d.set("final", dnsFinal)
	}
	d.set("independent_cache", dns.yes("independent_cache"), "cache_capacity", dns.num("cache_capacity", 10240))
	d.optional("client_subnet", dns, "client_subnet")
	for _, k := range []string{"disable_cache", "disable_expire"} {
		if b, ok := dns.get(k).(bool); ok {
			d.set(k, b)
		}
	}
	j.dnsOptions(c, dns, d)
	r := newObj("auto_detect_interface", true, "rule_set", sets, "rules", rules, "final", j.final(valid, direct))
	if resolver != nil {
		r.set("default_domain_resolver", resolver)
	}
	log := newObj("level", "info", "timestamp", true)
	if l := j.overlay.sub("log"); l != nil {
		log = l
	}
	inbound := j.applyOverlay(c, r, neighbor)
	exp := newObj("cache_file", newObj("enabled", true)).merge(j.overlay.sub("experimental"))
	exp.ensure("clash_api").set("default_mode", "rule")
	doc := newObj("log", log, "dns", d, "inbounds", inbound, "outbounds", outbound, "route", r, "experimental", exp)
	stripLegacy(doc, ra)
	j.adapt(doc, c)
	if ra.yes("enabled") {
		j.remoteServer(doc, ra, c)
	}
	if ts.yes("enabled") {
		if !c.tailscale {
			j.degrade("tailscale_endpoint", "omit_safely", "endpoints", "目标网关需 sing-box 1.12+ 和 with_tailscale 标签，已跳过 Tailscale 并保留配置")
		} else {
			// The endpoint uses the dialer's inherited route.default_mark.
			ep := newObj("type", "tailscale", "tag", "ra-tailscale", "udp_timeout", "5m")
			for _, key := range []string{"hostname", "state_directory", "advertise_routes", "advertise_exit_node", "accept_routes", "ephemeral"} {
				ep.optional(key, ts, key)
			}
			if ts.trim("control_url") != "" {
				ep.set("control_url", ts.s("control_url"))
			}
			doc.set("endpoints", []obj{ep})
		}
	}
	return doc
}

var leasePattern = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

func (j job) applyOverlay(c compat, route obj, neighbor bool) []obj {
	o := j.overlay
	leases := o.sub("route").get("dhcp_lease_files")
	if leases == nil {
		leases = j.cfg.sub("route").get("dhcp_lease_files")
	}
	if leases != nil {
		items, ok := leases.([]any)
		if !ok {
			fail("route.dhcp_lease_files 必须是绝对文件路径列表")
		}
		for _, v := range items {
			s := str(v)
			if !leasePattern.MatchString(s) || path.Clean(s) != s {
				fail("route.dhcp_lease_files 必须是无相对路径段的绝对文件路径列表")
			}
		}
		if c.modern {
			route.set("dhcp_lease_files", items)
		} else if len(items) > 0 {
			j.degrade("source_hostname_rule", "omit_safely", "route.dhcp_lease_files", "目标 sing-box 低于 1.14.0，已跳过 route.dhcp_lease_files")
		}
	}
	if neighbor {
		route.set("find_neighbor", true)
	}
	in := o.objects("inbounds")
	tun := o.low("proxy_engine") == "tun"
	if tun && find(in, "type", "tun") == nil {
		addr := o.list("tun_address")
		if len(addr) == 0 {
			// Use the first host of the default tunnel subnet.
			subnet := netip.MustParsePrefix("172.19.0.0/30")
			addr = []string{netip.PrefixFrom(subnet.Addr().Next(), subnet.Bits()).String()}
			if s := o.trim("tun_address"); s != "" {
				addr = []string{s}
			}
		}
		t := newObj(
			"type", "tun",
			"tag", o.or("tun_tag", "tun-in"),
			"interface_name", o.or("tun_interface_name", "tun0"),
			"address", addr,
			"auto_route", false,
			"stack", o.or("tun_stack", "mixed"),
		)
		if mtu := o.num("tun_mtu", 0); mtu > 0 {
			t.set("mtu", math.Floor(mtu))
		}
		rest := in
		in = []obj{t}
		for _, ib := range rest {
			if ib.s("type") != "tproxy" {
				in = append(in, ib)
			}
		}
	}
	var mark any
	switch {
	case o.has("default_mark"):
		mark = o.get("default_mark")
	case o.has("route_default_mark"):
		mark = o.get("route_default_mark")
	case o.sub("route").has("default_mark"):
		mark = o.sub("route").get("default_mark")
	case tun || o.yes("native_gateway"):
		mark = 512
	}
	s := strings.TrimSpace(str(mark))
	n, e := strconv.ParseFloat(s, 64)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		var i uint64
		i, e = strconv.ParseUint(s, 0, 64)
		n = float64(i)
	}
	if e == nil && n > 0 && !math.IsInf(n, 0) {
		route.set("default_mark", math.Floor(n))
	}
	return in
}
