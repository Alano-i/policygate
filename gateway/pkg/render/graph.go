package render

import (
	"fmt"
	"maps"
	"strings"
)

type graph map[string][]string

// Tarjan's strongly connected components identify cyclic dependencies even
// when the same component also has a working direct exit.
func components(edges graph) map[string]int {
	index, low, comp := map[string]int{}, map[string]int{}, map[string]int{}
	var stack []string
	var visit func(string)
	visit = func(v string) {
		index[v] = len(index) + 1
		low[v] = index[v]
		stack = append(stack, v)
		for _, child := range edges[v] {
			if index[child] == 0 {
				visit(child)
				low[v] = min(low[v], low[child])
			} else if comp[child] == 0 {
				low[v] = min(low[v], index[child])
			}
		}
		if low[v] == index[v] {
			for {
				last := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				comp[last] = index[v]
				if last == v {
					break
				}
			}
		}
	}
	for v := range edges {
		if index[v] == 0 {
			visit(v)
		}
	}
	return comp
}

func propagate(known set, parents graph) {
	var queue []string
	for k := range known {
		queue = append(queue, k)
	}
	for i := 0; i < len(queue); i++ {
		for _, p := range parents[queue[i]] {
			if !known[p] {
				known[p] = true
				queue = append(queue, p)
			}
		}
	}
}

var omitDetour = names("direct", direct, "🎯 全球直连", "reject", "reject-drop", "reject-tinygif", "reject-no-drop", "block")

func detour(raw string) string {
	s := NormalizeSystemGroupName(strings.TrimSpace(raw))
	if omitDetour[strings.ToLower(s)] || strings.ContainsAny(s, ",=") || strings.IndexFunc(s, func(c rune) bool { return c < 32 }) >= 0 {
		return ""
	}
	return s
}

// NodeDetourTarget excludes system policies and names that cannot be
// represented as a single underlying-proxy value.
func NodeDetourTarget(tag string) bool {
	norm := NormalizeSystemGroupName(tag)
	switch strings.ToLower(norm) {
	case "", "global", "compatible", "pass", "🚫 拦截", "拦截", helper:
		return false
	}
	return detour(tag) == norm
}

type proxyRef struct {
	name, via string
	hasRaw    bool
}

func (j job) overlayProxies() []proxyRef {
	var refs []proxyRef
	if j.target == "surge" {
		for _, line := range j.overlay.sub("surge").list("extra_proxies") {
			refs = append(refs, parseProxy(line))
		}
	}
	for _, n := range j.overlay.sub("nodes").objects(j.target) {
		switch j.target {
		case "clash":
			via := n.trim("dialer-proxy")
			if !n.has("dialer-proxy") {
				via = n.trim("dialer_proxy")
			}
			refs = append(refs, proxyRef{name: n.s("name"), via: detour(via)})
		case "surge":
			refs = append(refs, parseProxy(n.s("line")))
		}
	}
	return refs
}

func (j job) invalidDetours() (map[string]string, set) {
	valid := names()
	ground := names("DIRECT", "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP", direct, "COMPATIBLE")
	edges := graph{helper: {"DIRECT"}}
	var refs []proxyRef
	add := func(n proxyRef) {
		if n.name == "" {
			return
		}
		valid.add(n.name)
		if n.via == "" {
			ground.add(n.name)
		} else {
			refs = append(refs, n)
		}
	}
	for _, n := range j.nodes {
		add(proxyRef{name: n.s("tag"), via: n.s("detour")})
	}
	mainCount := len(refs)
	for _, n := range j.overlayProxies() {
		if j.target == "surge" && (n.name == "COMPATIBLE" || omitDetour[strings.ToLower(n.name)]) {
			continue
		}
		add(n)
	}
	for _, r := range j.regions() {
		edges[r.id] = r.children
		valid.add(r.id)
	}
	if len(j.nodes) > 0 {
		for _, id := range []string{manual, auto, "GLOBAL"} {
			valid.add(id)
			edges[id] = tags(j.nodes)
		}
	}
	known := j.base()
	for k := range valid {
		known.add(k)
	}
		for _, g := range j.prune(j.candidates(), known) {
			valid.add(g.id)
			if g.subnet {
				ground.add(g.id)
			} else {
				edges[g.id] = g.children
			}
			if isPrimaryGroup(g.id) {
				edges[helper] = []string{g.id, "DIRECT"}
			}
		}
	valid.add(helper)
	for _, id := range []string{"DIRECT", "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP", "BLOCK", "COMPATIBLE", direct} {
		delete(valid, id)
	}
	parents := graph{}
	for id, children := range edges {
		for _, child := range children {
			parents[child] = append(parents[child], id)
		}
	}
	for _, n := range refs {
		edges[n.name] = []string{n.via}
		if valid[n.via] {
			parents[n.via] = append(parents[n.via], n.name)
		}
	}
	propagate(ground, parents)
	comp := components(edges)
	main, overlay := map[string]string{}, names()
	for i, n := range refs {
		if comp[n.name] == comp[n.via] || !ground[n.name] || i < mainCount && !valid[n.via] {
			if i < mainCount {
				switch {
				case n.name == n.via:
					main[n.name] = fmt.Sprintf("节点「%s」不能将自身设为前置中转", n.name)
				case comp[n.name] == comp[n.via]:
					main[n.name] = fmt.Sprintf("节点「%s」经「%s」中转形成循环依赖，请改选中转节点或调整分组成员、地区过滤词", n.name, n.via)
				default:
					main[n.name] = fmt.Sprintf("节点「%s」的前置中转「%s」不存在、已禁用或没有可用出口", n.name, n.via)
				}
			} else {
				overlay.add(n.name)
			}
		}
	}
	return main, overlay
}

// Removing a proxy can empty a region, invalidating further detours.
func (j *job) resolve() map[string]string {
	var active []obj
	problems := map[string]string{}
	check := false
	for _, n := range j.nodes {
		if j.target == "clash" && !clashCompatible(n) || j.target == "surge" && !surgeCompatible(n) {
			continue
		}
		d := NormalizeSystemGroupName(n.trim("detour"))
		_, isString := n.get("detour").(string)
		if n.has("detour") && !isString || d != "" && !NodeDetourTarget(d) {
			problems[n.s("tag")] = fmt.Sprintf("节点「%s」的前置中转必须是有效的节点或分组名称，不能使用系统保留项", n.s("tag"))
			// Preserve legacy omission at render time. The compiler still
			// rejects explicit manual selections via the diagnostic above.
			d = ""
		}
		if d != "" {
			n.set("detour", d)
			check = true
		} else {
			n.del("detour")
		}
		active = append(active, n)
	}
	j.nodes = active
	for _, n := range j.overlayProxies() {
		if n.via != "" {
			check = true
		}
	}
	if !check {
		return problems
	}
	for {
		bad, invalid := j.invalidDetours()
		if len(bad) == 0 && len(invalid) == 0 {
			return problems
		}
		maps.Copy(problems, bad)
		kept := j.nodes[:0]
		for _, n := range j.nodes {
			if !n.truth("detour") || bad[n.s("tag")] == "" {
				kept = append(kept, n)
			}
		}
		j.nodes = kept
		if len(invalid) > 0 {
			nodes := j.overlay.sub("nodes")
			if nodes != nil {
				kept := []any{}
				for _, item := range nodes.objects(j.target) {
					name := item.s("name")
					if j.target == "surge" {
						name = parseProxy(item.s("line")).name
					}
					if !invalid[name] {
						kept = append(kept, item)
					}
				}
				nodes.set(j.target, kept)
			}
			if extra := j.overlay.sub("surge"); j.target == "surge" && extra != nil {
				kept := []any{}
				for _, line := range extra.list("extra_proxies") {
					if !invalid[parseProxy(line).name] {
						kept = append(kept, line)
					}
				}
				extra.set("extra_proxies", kept)
			}
		}
	}
}
