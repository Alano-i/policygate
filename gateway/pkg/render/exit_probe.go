package render

import (
	"encoding/json"
	"errors"
)

// ExitOutbounds uses the publishing graph but emits only the requested
// landing node and its concrete relays. Never start a selector or urltest.
func ExitOutbounds(config map[string]any, proxies []map[string]any, target, version string) ([]map[string]any, error) {
	c := compatibility(version)
	j := snapshotJob(config, proxies)
	problems := j.resolveSingbox(c)
	regions, groups, _ := j.groups()
	nodes := map[string]obj{}
	for _, node := range j.nodes {
		nodes[node.s("tag")] = node
	}
	children := graph{}
	for _, g := range append(groups, regions...) {
		children[g.id] = g.children
	}
	invalid := errors.New("节点或中转不可用，请检查节点协议、前置中转和分组成员")
	// Group order already reflects region preferences and pruned members.
	var first func(string) string
	resolved := map[string]string{}
	first = func(tag string) string {
		if problems[tag] != "" {
			return ""
		}
		if nodes[tag] != nil {
			if children[tag] != nil {
				return ""
			}
			return tag
		}
		if name, ok := resolved[tag]; ok {
			return name
		}
		resolved[tag] = ""
		for _, member := range children[tag] {
			if name := first(member); name != "" {
				resolved[tag] = name
				return name
			}
		}
		return ""
	}
	var chain []obj
	seen := names()
	for tag := target; tag != ""; {
		node := nodes[tag]
		if node == nil || first(tag) != tag || seen[tag] {
			return nil, invalid
		}
		seen.add(tag)
		chain = append(chain, node)
		via := node.s("detour")
		if via == "" {
			break
		}
		tag = first(via)
		if tag == "" {
			return nil, invalid
		}
		node.set("detour", tag)
	}
	if len(chain) == 0 {
		return nil, invalid
	}
	used := names(tags(chain)...)
	used.add("direct", "block", "dns-out")
	var expanded []obj
	for _, node := range chain {
		if node.low("type") == "shadowsocks" && IsShadowTLSPlugin(node.s("plugin")) {
			ssOut, stlsOut := expandShadowTLSOutbound(node, used)
			expanded = append(expanded, ssOut, stlsOut)
			continue
		}
		expanded = append(expanded, node)
	}
	chain = expanded
	// All supported versions accept typed resolvers. Never refer to DNS
	// tags owned by a live gateway or emit deprecated domain_strategy.
	c.removeStrategy = true
	for _, node := range chain {
		if strategy := node.sub("domain_resolver").s("strategy"); strategy != "" {
			node.set("domain_strategy", strategy)
		}
		node.del("domain_resolver", "default_domain_resolver")
		// A compatible binary does not guarantee host kernel TLS support.
		node.sub("tls").del("kernel_tx", "kernel_rx")
	}
	doc := newObj("route", newObj("default_domain_resolver", "bootstrap"), "outbounds", chain)
	adaptOutbounds(doc, c)
	var out []map[string]any
	if json.Unmarshal(encode(doc.get("outbounds"), false), &out) != nil {
		return nil, invalid
	}
	return out, nil
}
