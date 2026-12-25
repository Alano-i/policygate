package render

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

const wgName = "🏠 WG"
const homeName = "🏠 Home"

var uuidPattern = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func (j job) homeWG(wg obj, device string) {
	dev := wg.sub("devices").sub(device)
	if dev == nil {
		return
	}
	nodes := j.overlay.ensure("nodes")
	if j.target == "clash" {
		nodes.push("clash", newObj(
			"name", wgName,
			"type", "wireguard",
			"server", wg.get("endpoint"),
			"port", wg.get("port"),
			"ip", dev.get("ip"),
			"private-key", dev.get("private_key"),
			"public-key", wg.get("public_key"),
			"allowed-ips", []string{"0.0.0.0/0"},
			"mtu", 1280,
			"udp", true,
		))
		return
	}
	line := wgName + " = wireguard, section-name=HomeWG"
	if test := dev.or("test_url", wg.s("test_url")); test != "" {
		line += ", test-url=" + test
	}
	nodes.push("surge", newObj("name", wgName, "line", line))
	lines := []string{"[WireGuard HomeWG]", "private-key = " + dev.s("private_key"), "self-ip = " + dev.s("ip")}
	if dns := dev.or("dns", wg.s("dns")); dns != "" {
		lines = append(lines, "dns-server = "+dns)
	}
	lines = append(lines, "mtu = 1280", `peer = (public-key = `+wg.s("public_key")+`, allowed-ips = "0.0.0.0/0, ::/0", endpoint = `+wg.s("endpoint")+":"+wg.s("port")+", keepalive = 25)")
	j.overlay.ensure("surge").push("wireguard_sections", strings.Join(lines, "\n"))
}

func safeToken(s string) bool {
	return strings.TrimSpace(s) != "" && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 || r == ',' }) < 0
}

func (j job) managedProxy(ep obj, host, name string) obj {
	proto, port, secret := ep.low("protocol"), portNumber(ep.get("port")), ep.s("secret")
	if !safeToken(secret) || strings.Contains(secret, "=") {
		fail("受管客户端凭据包含非法字符")
	}
	if proto != "trojan" && proto != "vmess" && proto != "hysteria2" {
		fail("不支持的受管客户端协议")
	}
	if port == 0 {
		fail("受管客户端端口无效")
	}
	if proto == "vmess" && !uuidPattern.MatchString(secret) {
		fail("受管 VMess 客户端凭据必须为合法的 36 位 UUID")
	}
	if j.target == "surge" {
		if !safeToken(name) || !safeToken(host) {
			fail("受管 Surge 客户端节点名或域名包含非法字符")
		}
		auth := "password=" + secret
		if proto == "vmess" {
			auth = "username=" + secret + ", vmess-aead=true, tls=true"
		}
		return newObj("name", name, "line", name+" = "+proto+", "+host+", "+strconv.Itoa(port)+", "+auth+", sni="+host+", skip-cert-verify=false")
	}
	p := newObj("name", name, "type", proto, "server", host, "port", port)
	if proto == "vmess" {
		p.set("uuid", secret, "alterId", 0, "cipher", "auto", "tls", true, "servername", host)
	} else {
		p.set("password", secret, "sni", host)
	}
	return p.set("skip-cert-verify", false, "udp", true)
}

func (j job) remoteClient(ra obj) {
	host := ra.trim("fqdn")
	if host == "" || len(ra.arr("endpoints")) == 0 {
		return
	}
	o := j.overlay
	nodes := o.ensure("nodes")
	// Nil entries reserve main and already injected names. Only exact overlay
	// matches may be reused, never a subscription proxy with a matching tag.
	taken := map[string]obj{}
	for _, n := range j.nodes {
		taken[n.trim("tag")] = nil
	}
	if j.target == "surge" {
		for _, line := range o.sub("surge").list("extra_proxies") {
			taken[parseProxy(line).name] = newObj("line", line)
		}
	}
	for _, p := range nodes.objects(j.target) {
		taken[p.s("name")] = p
	}
	_, wg := taken[wgName]
	var injected, cidrs []string
	for _, ep := range ra.objects("endpoints") {
		base := ep.trim("proxy_name")
		if base == "" {
			base = "Home-" + ep.or("id", ep.or("protocol", "ra"))
		}
		name := base
		p := j.managedProxy(ep, host, name)
		old, exists := taken[name]
		same := old != nil && bytes.Equal(encode(old, true), encode(p, true))
		if j.target == "surge" {
			same = old != nil && old.trim("line") == p.s("line")
		}
		if exists && !same {
			name = base + " (Managed)"
			for i := 2; ; i++ {
				if _, ok := taken[name]; !ok {
					break
				}
				name = base + " (Managed " + strconv.Itoa(i) + ")"
			}
			p = j.managedProxy(ep, host, name)
			j.meta.push("remote_access_conflicts", newObj(
				"code", "RA_CLIENT_PROXY_NAME_CONFLICT",
				"severity", "warning",
				"target", j.target,
				"device", ra.s("device"),
				"proxy_name", base,
				"resolved_name", name,
				"message", "存量配置中已存在同名节点「"+base+"」，已保留原节点并将受管回家节点命名为「"+name+"」",
			))
		}
		if !same {
			nodes.push(j.target, p)
		}
		taken[name] = nil
		injected = append(injected, name)
		for _, v := range ep.arr("lan_cidrs") {
			if s, ok := v.(string); ok {
				cidrs = append(cidrs, strings.TrimSpace(s))
			}
		}
	}
	if len(injected) == 0 {
		return
	}
	group := j.homeGroup(ra, injected, wg)
	o.set("_ra_rules_prepend", []any{newObj("type", "domain", "value", host, "outbound", "DIRECT")})
	for _, cidr := range unique(cidrs...) {
		t := "ip-cidr"
		if strings.Contains(cidr, ":") {
			t = "ip-cidr6"
		}
		o.push("_ra_rules_prepend", newObj("type", t, "cidr", cidr, "outbound", group, "no_resolve", true))
	}
}

func (j job) homeGroup(ra obj, injected []string, wg bool) string {
	o := j.overlay
	groups := o.objects("groups")
	home := find(groups, "id", homeName)
	var override obj
	var extra group
	if j.target == "surge" {
		override = o.sub("group_overrides").sub("surge").sub(homeName)
		for _, line := range o.sub("surge").list("extra_groups") {
			g := parseGroup(line)
			if g.id == homeName {
				extra = g
				break
			}
		}
	}
	members := func(existing []string) []any {
		vs := append(injected, existing...)
		if wg {
			vs = append(vs, wgName)
		}
		var out []any
		for _, s := range unique(vs...) {
			out = append(out, s)
		}
		return out
	}
	target := homeName
	if home != nil || extra.id != "" {
		typ, children := extra.typ, extra.children
		if home != nil {
			typ = home.or("type", "select")
			children = home.list("children")
		}
		typ = strings.ToLower(strings.TrimSpace(typ))
		hasDirect := false
		for _, s := range append(children, override.list("children")...) {
			s = NormalizeSystemGroupName(strings.TrimSpace(s))
			if strings.EqualFold(s, "direct") || s == direct {
				hasDirect = true
			}
		}
		if typ == "select" && !hasDirect && extra.id == "" {
			home.set("children", members(children))
			if override.arr("children") != nil {
				override.set("children", members(override.list("children")))
			}
			return target
		}
		base := homeName + " (Remote)"
		target = base
		for i := 2; find(groups, "id", target) != nil; i++ {
			target = base + " " + strconv.Itoa(i)
		}
		suffix := ""
		if hasDirect {
			suffix = "（含 DIRECT 回落）"
		}
		j.meta.push("remote_access_conflicts", newObj(
			"code", "RA_CLIENT_HOME_GROUP_CONFLICT",
			"severity", "warning",
			"target", j.target,
			"device", ra.s("device"),
			"group", homeName,
			"existing_type", typ,
			"has_direct", hasDirect,
			"managed_group", target,
			"message", "存量 client-overlay 中的「🏠 Home」策略组为 "+typ+suffix+"，与受管远程接入安全策略冲突；已保留原组不静默覆盖，并创建独立安全 select 组「"+target+"」承接回家流量",
			"recommendation", "建议将 client-overlay.json 中的「🏠 Home」改为 select 并移除 DIRECT（可保留 🏠 WG）后重新发布",
		))
	}
	o.push("groups", newObj("id", target, "type", "select", "children", members(nil)))
	return target
}
