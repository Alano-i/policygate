package render

import (
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	manual     = "🐸 手动选择"
	auto       = "♻️ 自动选择"
	helper     = "🍃 延迟辅助"
	direct     = "🎯 全球直连"
	primary    = "🚀 默认代理"
	primaryAlt = "默认代理"
	defaultURL = "http://cp.cloudflare.com/generate_204"
)

func isPrimaryGroup(id string) bool {
	return id == primary || id == primaryAlt || id == "节点选择"
}

type set map[string]bool

func names(items ...string) set { s := set{}; s.add(items...); return s }

func (s set) add(items ...string) {
	for _, item := range items {
		s[item] = true
	}
}

func unique(items ...string) []string {
	seen := set{}
	out := []string{}
	for _, v := range items {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func tags(nodes []obj) []string {
	out := []string{}
	for _, n := range nodes {
		out = append(out, n.s("tag"))
	}
	return out
}

func find(items []obj, key, value string) obj {
	for _, item := range items {
		if item.s(key) == value {
			return item
		}
	}
	return nil
}

func (j job) final(known set, fallback string) string {
	v := j.cfg.s("final")
	if v == "" {
		if known["漏网之鱼"] {
			return "漏网之鱼"
		}
		v = "🐠 漏网之鱼"
	}
	if known[v] {
		return v
	}
	for _, p := range []string{primaryAlt, primary, "节点选择"} {
		if known[p] {
			return p
		}
	}
	return fallback
}

var durationPattern = regexp.MustCompile(`^([0-9]+)([smhd])$`)

func seconds(raw any, fallback int) int {
	s := strings.ToLower(strings.TrimSpace(str(raw)))
	if s == "" {
		return fallback
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return max(1, int(d/time.Second))
	}
	if m := durationPattern.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return max(1, n*map[string]int{"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]])
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) && n > 0 {
		return max(1, int(n))
	}
	return fallback
}

func (j job) delay(group obj) string {
	raw := group.or("url", j.cfg.or("delayTestUrl", defaultURL))
	u, err := url.Parse(raw)
	if err != nil || utf8.RuneCountInString(raw) > 256 || u.Hostname() == "" ||
		u.User != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		strings.ContainsAny(raw, "\"'` ,\\<>{}|^") ||
		strings.IndexFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		fail("节点测速 URL 格式无效")
	}
	if _, err = url.PathUnescape(raw); err != nil {
		fail("节点测速 URL 格式无效")
	}
	if u.Port() != "" {
		p, e := strconv.Atoi(u.Port())
		if e != nil || p < 1 || p > 65535 {
			fail("节点测速 URL 主机名或端口无效")
		}
	}
	return raw
}

func (j job) autoRegion() obj { return find(j.cfg.objects("regions"), "id", auto) }

type group struct {
	id, kind        string
	raw             obj
	children        []string
	line, typ       string
	subnet, dynamic bool
	options         []string
}

func (j job) regions() []group {
	var out []group
	for _, r := range j.cfg.objects("regions") {
		id := r.s("id")
		if id == auto || id == manual {
			continue
		}
		filter := regionFilter(r.s("filter"), true)
		prefer := regionFilter(r.s("prefer"), false)
		var head, tail []string
		for _, n := range j.nodes {
			t := n.s("tag")
			if !filter(t) {
				continue
			}
			if prefer(t) {
				head = append(head, t)
			} else {
				tail = append(tail, t)
			}
		}
		if len(head)+len(tail) > 0 {
			out = append(out, group{id: id, kind: "region", raw: r, children: append(head, tail...)})
		}
	}
	return out
}

func (j job) candidates() []group {
	var groups []group
	add := func(src obj, kind string) {
		for _, g := range src.objects("groups") {
			id := g.s("id")
			children := g.list("children")
			if kind == "overlay" && j.target == "surge" {
				ov := src.sub("group_overrides").sub("surge").sub(id)
				if ov.arr("children") != nil {
					children = ov.list("children")
				}
			}
			if id != "" && len(children) > 0 {
				groups = append(groups, group{id: id, kind: kind, raw: g, children: children})
			}
		}
	}
	add(j.cfg, "service")
	if j.target != "singbox" {
		add(j.overlay, "overlay")
	}
	if j.target == "surge" {
		for _, line := range j.overlay.sub("surge").list("extra_groups") {
			g := parseGroup(line)
			if g.id != "" && (g.dynamic || g.subnet || len(g.children) > 0) {
				groups = append(groups, g)
			}
		}
	}
	return groups
}

func (j job) base() set {
	s := names(direct, helper)
	if j.target != "singbox" {
		s.add("DIRECT", "REJECT", "REJECT-DROP")
	}
	if j.target == "surge" {
		s.add("REJECT-TINYGIF", "REJECT-NO-DROP", "COMPATIBLE")
	}
	return s
}

func (j job) groups() ([]group, []group, set) {
	known := j.base()
	known.add(manual, auto, "GLOBAL")
	known.add(tags(j.nodes)...)
	for _, n := range j.overlayProxies() {
		known.add(n.name)
	}
	regions := j.regions()
	for _, r := range regions {
		known.add(r.id)
	}
	groups := j.prune(j.candidates(), known)
	for _, g := range groups {
		known.add(g.id)
	}
	return regions, groups, known
}

// Remove intracomponent edges first, then keep only groups with a path
// to a usable policy. Dynamic Surge selectors need no static members.
func (j job) prune(groups []group, base set) []group {
	primaryID := primary
	for _, g := range groups {
		if isPrimaryGroup(g.id) {
			primaryID = g.id
			break
		}
	}
	edges := graph{helper: {primaryID}}
	// Only sing-box can route GLOBAL back through the primary group.
	if j.target == "singbox" && len(j.nodes) > 0 {
		edges["GLOBAL"] = []string{primaryID}
	}
	for _, g := range groups {
		edges[g.id] = g.children
	}
	comp := components(edges)
	reachable := names()
	for k := range base {
		reachable.add(k)
	}
	parents := graph{}
	for i, g := range groups {
		if g.subnet || g.dynamic {
			reachable.add(g.id)
		}
		kept := []string{}
		for _, child := range g.children {
			if comp[g.id] != comp[child] {
				kept = append(kept, child)
				parents[child] = append(parents[child], g.id)
			}
		}
		groups[i].children = kept
	}
	propagate(reachable, parents)
	var out []group
	for _, g := range groups {
		kept := []string{}
		for _, child := range g.children {
			if reachable[child] {
				kept = append(kept, child)
			}
		}
		g.children = kept
		if len(kept) > 0 || g.subnet || g.dynamic {
			out = append(out, g)
		}
	}
	return out
}

func (j job) clientGroup(g group) obj {
	item := newObj("name", g.id, "type", "select", "proxies", g.children)
	switch g.raw.s("type") {
	case "fallback":
		item.set("type", "fallback", "url", j.delay(g.raw), "interval", seconds(g.raw.or("interval", "60s"), 60))
	case "urltest", "url-test":
		item.set("type", "url-test", "url", j.delay(g.raw), "interval", seconds(g.raw.or("interval", "10m"), 600), "tolerance", g.raw.num("tolerance", 100))
	case "smart":
		if j.target == "surge" {
			item.set("type", "smart")
		} else {
			item.set("type", "url-test", "url", j.delay(g.raw), "interval", seconds(g.raw.or("interval", "10m"), 600), "tolerance", g.raw.num("tolerance", 100))
		}
	}
	if icon := resolveGroupIconFor(j.target, g.id, g.kind, g.raw.get("icon"), j.cfg.sub("group_icons")); icon != "" {
		item.set("icon", icon)
	}
	return item
}

func (j job) clientGroups() ([]obj, []group, set) {
	regions, groups, known := j.groups()
	var reg, svc, extra []obj
	var raw []group
	aux := []string{"DIRECT"}
	for _, g := range regions {
		reg = append(reg, j.clientGroup(g))
	}
	for _, g := range groups {
		switch g.kind {
		case "service":
			if isPrimaryGroup(g.id) {
				aux = []string{g.id, "DIRECT"}
			}
			svc = append(svc, j.clientGroup(g))
		case "overlay":
			extra = append(extra, j.clientGroup(g))
		case "extra":
			raw = append(raw, g)
		}
	}
	all := tags(j.nodes)
	out := append(reg, svc...)
	if j.target == "surge" {
		out = append(svc, reg...)
		if len(all) == 0 {
			all = []string{"COMPATIBLE"}
		}
	}
	if len(all) == 0 {
		all = []string{"DIRECT"}
	}
	autoItem := newObj("name", auto, "type", "url-test", "proxies", all, "url", j.delay(j.autoRegion()), "interval", 600, "tolerance", 100)
	if j.target == "surge" && j.autoRegion().s("type") == "smart" && len(j.nodes) > 0 {
		autoItem = newObj("name", auto, "type", "smart", "proxies", all)
	}
	system := []obj{
		newObj("name", manual, "type", "select", "proxies", all),
		autoItem,
		newObj("name", helper, "type", "url-test", "proxies", aux, "url", j.delay(nil), "interval", 300, "tolerance", 50),
		newObj("name", "GLOBAL", "type", "select", "proxies", all),
		newObj("name", direct, "type", "select", "proxies", []string{"DIRECT"}),
	}
	for _, item := range system {
		if icon := resolveGroupIconFor(j.target, item.s("name"), "service", "", j.cfg.sub("group_icons")); icon != "" {
			item.set("icon", icon)
		}
	}
	out = append(out, system...)
	return append(out, extra...), raw, known
}
