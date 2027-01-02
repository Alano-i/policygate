package render

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

type compat struct {
	version                                       string
	versionKnown                                  bool
	seeds                                         obj
	tailscale, anytls, snell, exitDomainResolve   bool
	modern, typed, resolver, tunArray             bool
	removeInbound, removeOutbound                 bool
	removeStrategy, removeDNSOutbound, removeRDRC bool
	ktls, evaluate, optimistic, initialPath       bool
	tags                                          set
	tagsKnown                                     bool
}

func (c compat) prefix() string { return "目标内核 sing-box " + c.version }

var versionPattern = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?`)

func anytlsPrereleaseSupported(pre string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(pre)), ".")
	if len(parts) == 0 || parts[0] == "" {
		return false
	}
	id0 := parts[0]
	if _, err := strconv.Atoi(id0); err == nil {
		return false
	}
	if id0 != "alpha" {
		return id0 > "alpha"
	}
	if len(parts) < 2 {
		return false
	}
	n, err := strconv.Atoi(parts[1])
	return err == nil && n >= 10
}

func anytlsSupported(major, minor int, rawVersion string) bool {
	if major != 1 {
		return major > 1
	}
	if minor != 12 {
		return minor > 12
	}
	m := versionPattern.FindStringSubmatch(strings.TrimSpace(rawVersion))
	if len(m) < 5 || m[4] == "" {
		return true
	}
	patch := 0
	if m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	if patch > 0 {
		return true
	}
	return anytlsPrereleaseSupported(m[4])
}

func snellSupported(major, minor int, rawVersion string) bool {
	if major != 1 {
		return major > 1
	}
	if minor != 14 {
		return minor > 14
	}
	m := versionPattern.FindStringSubmatch(strings.TrimSpace(rawVersion))
	return len(m) < 5 || m[4] == "" || (m[3] != "" && m[3] != "0")
}

// SingboxSnellEnabled 报告给定目标内核兼容快照（或版本字符串）是否已确认支持原生 Snell 出站（sing-box >= 1.14.0）。
func SingboxSnellEnabled(targetCompat any) bool {
	return compatibility(targetCompat).snell
}

func compatibility(v any) compat {
	input := asObj(v)
	if input == nil && v != nil {
		if _, isStr := v.(string); !isStr {
			if raw, err := json.Marshal(v); err == nil {
				if decoded, err := decode(json.NewDecoder(bytes.NewReader(raw)), 0); err == nil {
					input = asObj(decoded)
				}
			}
		}
	}
	version := input.trim("semver")
	if s, ok := v.(string); ok {
		version = versionPattern.FindString(s)
	}
	major, minor := 1, 12
	m := versionPattern.FindStringSubmatch(version)
	if m == nil && !input.has("major") && !input.has("minor") {
		m = versionPattern.FindStringSubmatch(input.s("profile"))
	}
	if m != nil {
		major, _ = strconv.Atoi(m[1])
		minor, _ = strconv.Atoi(m[2])
	}
	source := strings.ToLower(input.trim("source"))
	versionKnown := m != nil || input.has("major") || input.has("minor")
	switch source {
	case "safe_baseline_112", "fallback", "unknown":
		versionKnown = false
	case "manual_override":
		if input.has("detected_version") && input.trim("detected_version") == "" {
			versionKnown = false
		}
	}
	if version == "" {
		version = "1.12.0"
	}
	major = int(input.num("major", float64(major)))
	minor = int(input.num("minor", float64(minor)))
	ge := func(n int) bool { return major > 1 || major == 1 && minor >= n }
	features := input.sub("features")
	explicitOpt := features.yes("dns_optimistic")
	if features == nil {
		features = input
	}
	flag := func(key string, def bool) bool {
		if b, ok := features.get(key).(bool); ok {
			return b
		}
		return def
	}
	typed := flag("typed_dns_servers", flag("typed_dns", ge(12)))
	resolver := flag("default_domain_resolver", ge(12))
	tags := names()
	for _, t := range input.list("tags") {
		tags.add(strings.ToLower(strings.TrimSpace(t)))
	}
	rawVersion := input.trim("semver")
	if s, ok := v.(string); ok {
		rawVersion = s
	} else if rawVersion == "" {
		rawVersion = input.s("profile")
	}
	return compat{
		version:           version,
		versionKnown:      versionKnown,
		modern:            ge(14),
		typed:             typed,
		resolver:          resolver,
		tunArray:          flag("tun_address_array", ge(11)),
		removeInbound:     flag("legacy_inbound_fields_removed", ge(13)),
		removeOutbound:    flag("legacy_outbound_fields_removed", ge(13)),
		removeStrategy:    flag("legacy_domain_strategy_removed", ge(14)),
		removeDNSOutbound: flag("legacy_dns_outbound_rule_removed", ge(14)),
		removeRDRC:        flag("store_rdrc_deprecated", ge(14)),
		ktls:              flag("tls_ktls", flag("ktls", ge(13))),
		evaluate:          flag("dns_evaluate", ge(14)),
		optimistic:        explicitOpt,
		initialPath:       ge(14) && flag("ruleset_initial_path", true),
		seeds:             input.sub("options").sub("ruleset_seeds"),
		tailscale:         ge(12) && m != nil && tags["with_tailscale"] && flag("tailscale_endpoint", true),
		anytls:            anytlsSupported(major, minor, rawVersion),
		snell:             versionKnown && snellSupported(major, minor, rawVersion) && flag("snell_outbound", true),
		exitDomainResolve: versionKnown && ge(12) && typed && resolver,
		tags:              tags,
		tagsKnown:         len(tags) > 0 || input.yes("tags_known"),
	}
}

func (j job) adapt(doc obj, c compat) {
	dns, r := doc.sub("dns"), doc.sub("route")
	if !c.typed {
		for _, s := range dns.objects("servers") {
			if s.trim("type") != "" {
				j.degrade("typed_dns_servers", "block_with_warning", "dns.servers", c.prefix()+" 低于 1.12.0，不支持强类型 DNS 服务器语法，请升级目标内核")
				break
			}
		}
	}
	if !c.resolver && r.truth("default_domain_resolver") {
		r.del("default_domain_resolver")
		j.degrade("default_domain_resolver", "omit_safely", "route.default_domain_resolver", c.prefix()+" 不支持 route.default_domain_resolver，已在渲染输出中安全剥离")
	}
	adaptInbounds(doc, c)
	adaptOutbounds(doc, c)
	if c.removeRDRC {
		doc.sub("experimental").sub("cache_file").del("store_rdrc", "rdrc_timeout")
	}
	j.adaptDNSRules(dns, c)
	if c.modern {
		j.adaptRuleSetClients(doc)
	} else {
		r.del("find_neighbor")
	}
	if c.initialPath {
		for _, rs := range r.objects("rule_set") {
			if c.seeds != nil {
				rs.del("initial_path")
			}
			if rs.s("type") == "remote" && rs.s("format") == "binary" {
				if path := c.seeds.s(rs.s("tag")); path != "" {
					rs.set("initial_path", path)
				}
			}
		}
	} else {
		n := 0
		for _, rs := range r.objects("rule_set") {
			if rs.has("initial_path") {
				rs.del("initial_path")
				n++
			}
		}
		if n > 0 {
			j.degrade("ruleset_initial_path", "omit_safely", "route.rule_set[].initial_path", c.prefix()+" 未启用规则集本地预置，已安全剥离 "+strconv.Itoa(n)+" 项 initial_path")
		}
	}
	if !c.ktls {
		n := 0
		for _, ob := range doc.objects("outbounds") {
			tls := ob.sub("tls")
			if tls.has("kernel_tx") || tls.has("kernel_rx") {
				tls.del("kernel_tx", "kernel_rx")
				n++
			}
		}
		if n > 0 {
			j.degrade("tls_ktls", "omit_safely", "outbounds[].tls.kernel_tx", "目标环境不支持 Linux kTLS，已安全剥离 "+strconv.Itoa(n)+" 个节点的 kTLS 字段")
		}
	}
}

// Allocate one client per download path. User clients can carry unrelated
// settings (headers, TLS, etc.), so only share clients we generate here.
func (j job) adaptRuleSetClients(doc obj) {
	route := doc.sub("route")
	var clients []obj
	for _, src := range []obj{j.cfg, j.overlay} {
		route.optional("default_http_client", src.sub("route"), "default_http_client")
		if src.has("http_clients") {
			items := src.objects("http_clients")
			if src.arr("http_clients") == nil || len(items) != len(src.arr("http_clients")) {
				fail("http_clients 必须是对象列表")
			}
			clients = append(clients, items...)
		}
	}
	used := names(tags(clients)...)
	byDetour := map[string]string{}
	const base = "pg-ruleset-http"
	next := 2
	for _, rs := range route.objects("rule_set") {
		if rs.s("type") != "remote" || !rs.has("download_detour") {
			continue
		}
		detour := rs.trim("download_detour")
		if detour == "" {
			fail("download_detour 缺少有效出站")
		}
		tag := byDetour[detour]
		if tag == "" {
			tag = base
			for used[tag] {
				tag = base + "-" + strconv.Itoa(next)
				next++
			}
			used.add(tag)
			byDetour[detour] = tag
			client := newObj("tag", tag)
			// sing-box 1.14 accepts an empty direct outbound in check but
			// rejects detouring to it on the first fetch. Dial directly instead.
			if detour != direct {
				client.set("detour", detour)
			}
			clients = append(clients, client)
		}
		rs.del("download_detour")
		rs.set("http_client", tag)
	}
	if len(clients) != 0 {
		doc.set("http_clients", clients)
	}
}

func adaptInbounds(doc obj, c compat) {
	sniff, timeout := false, ""
	for _, ib := range doc.objects("inbounds") {
		if !c.tunArray && ib.s("type") == "tun" {
			addr, ok := ib.get("address").([]string)
			if ib.arr("address") != nil {
				addr = ib.list("address")
				ok = true
			}
			if ok {
				for _, family := range []string{"inet4_address", "inet6_address"} {
					var values []string
					for _, s := range addr {
						if strings.Contains(s, ":") == (family == "inet6_address") {
							values = append(values, s)
						}
					}
					if len(values) == 1 {
						ib.set(family, values[0])
					} else if len(values) > 1 {
						ib.set(family, values)
					}
				}
				ib.del("address")
			}
		}
		if c.removeInbound {
			if ib.yes("sniff") {
				sniff = true
				if timeout == "" {
					timeout = ib.trim("sniff_timeout")
				}
			}
			ib.del("sniff", "sniff_override_destination", "sniff_timeout", "domain_strategy", "udp_disable_domain_unmapping")
		}
	}
	r := doc.sub("route")
	rules := r.objects("rules")
	if sniff && find(rules, "action", "sniff") == nil {
		rule := newObj("action", "sniff")
		if timeout != "" {
			rule.set("timeout", timeout)
		}
		i := 0
		for i < len(rules) && rules[i].s("action") == "hijack-dns" {
			i++
		}
		r.set("rules", append(rules[:i:i], append([]obj{rule}, rules[i:]...)...))
	}
}

func adaptOutbounds(doc obj, c compat) {
	def := strings.TrimSpace(resolverTag(doc.sub("route").get("default_domain_resolver")))
	var out []obj
	for _, ob := range doc.objects("outbounds") {
		t := ob.s("type")
		if c.removeOutbound && t == "dns" {
			continue
		}
		if c.removeStrategy && ob.has("domain_strategy") {
			strategy := ob.trim("domain_strategy")
			ob.del("domain_strategy")
			if strategy != "" && t != "direct" && t != "block" && t != "selector" && t != "urltest" {
				if v := ob.sub("domain_resolver"); v != nil {
					if !v.truth("strategy") {
						v.set("strategy", strategy)
					}
				} else {
					server := ob.trim("domain_resolver")
					if !ob.truth("domain_resolver") {
						server = def
					}
					if server != "" {
						ob.set("domain_resolver", newObj("server", server, "strategy", strategy))
					}
				}
			}
		} else if c.removeOutbound && (t == "direct" || t == "block") {
			ob.del("domain_strategy")
		}
		out = append(out, ob)
	}
	doc.set("outbounds", out)
}

var dnsActions = names("server", "action", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "client_subnet", "strategy", "rcode", "no_drop", "invert", "mode", "timeout", "tag", "speculative", "race")

func (j job) adaptDNSRules(dns obj, c compat) {
	timeouts, opts, eval, speculatives := 0, 0, 0, 0
	var adapt func(obj) bool
	adapt = func(r obj) bool {
		if (!c.modern || !c.evaluate) && (r.s("action") == "evaluate" || r.s("action") == "respond" || r.has("match_response")) {
			return false
		}
		if r.has("speculative") {
			speculatives++
			r.del("speculative")
		}
		if !c.modern {
			if r.has("timeout") {
				timeouts++
			}
			if r.has("disable_optimistic_cache") {
				opts++
			}
			r.del("race", "timeout", "disable_optimistic_cache")
		}
		for _, child := range r.objects("rules") {
			if !adapt(child) {
				return false
			}
		}
		return true
	}
	var kept []obj
	for _, r := range dns.objects("rules") {
		if c.removeDNSOutbound && r.has("outbound") {
			r.del("outbound")
			matcher := false
			for _, k := range r.keys {
				if !dnsActions[k] {
					matcher = true
					break
				}
			}
			if !matcher {
				continue
			}
		}
		if adapt(r) {
			kept = append(kept, r)
		} else {
			eval++
		}
	}
	dns.set("rules", kept)
	msg := c.prefix() + " 低于 1.14.0，已安全剥离 "
	if timeouts > 0 {
		j.degrade("dns_timeout", "omit_safely", "dns.rules[].timeout", msg+strconv.Itoa(timeouts)+" 条 DNS 规则级 timeout 字段")
	}
	if opts > 0 {
		j.degrade("dns_optimistic", "omit_safely", "dns.rules[].disable_optimistic_cache", msg+strconv.Itoa(opts)+" 条 DNS 规则级 disable_optimistic_cache 字段")
	}
	if speculatives > 0 {
		j.degrade("dns_evaluate", "omit_safely", "dns.rules[].speculative", "DNS 规则中的 speculative 字段已弃用（deprecated），已安全省略 "+strconv.Itoa(speculatives)+" 条，原配置保留")
	}
	if eval > 0 {
		j.degrade("dns_evaluate", "fallback", "dns.rules", c.prefix()+" 低于 1.14.0，已安全回退并跳过 "+strconv.Itoa(eval)+" 条 DNS 响应评估规则（evaluate / match_response）")
	}
}
