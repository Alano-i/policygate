package render

import (
	"fmt"
	"maps"
	"slices"
)

// DetourReport contains public names and diagnostics only. Targets reflect
// sing-box, while the other sets account for protocol and cascading removals.
type DetourReport struct {
	Targets       DownloadOptions
	AllNodeGroups map[string]bool
	Surge, Clash  map[string]bool
	Problems      map[string]string
	Warnings      []string
}

// AnalyzeDetours runs the actual renderer's resolution on an isolated copy of
// the enabled snapshot. Preserve the first reason each chain was removed so
// the editor and publisher can reject it before rendering a partial config.
func AnalyzeDetours(config map[string]any, proxies []map[string]any, targetCompat ...any) DetourReport {
	j := snapshotJob(config, proxies)
	client := func(target string) set {
		c := job{target: target, cfg: j.cfg}
		for _, n := range j.nodes {
			// Resolution mutates top-level fields only.
			c.nodes = append(c.nodes, &object{keys: slices.Clone(n.keys), fields: maps.Clone(n.fields)})
		}
		c.resolve()
		_, _, known := c.groups()
		return known
	}
	r := DetourReport{Surge: client("surge"), Clash: client("clash")}
	nodes := j.nodes
	r.Problems = j.resolveSingbox(optionalCompat(targetCompat))
	regions, scenes, _ := j.groups()
	r.Targets = j.downloadOptions(regions, scenes)
	// A scene reaching either selector always contains the landing node.
	// Keep these groups available for rule downloads, but hide them in the
	// node editor even when no landing node has been created yet.
	parents := graph{}
	for _, scene := range scenes {
		for _, child := range scene.children {
			parents[child] = append(parents[child], scene.id)
		}
	}
	r.AllNodeGroups = names(auto, manual)
	propagate(r.AllNodeGroups, parents)
	groups := names(r.Targets.Groups...)
	leaves := names(tags(j.nodes)...)
	for _, n := range nodes {
		tag, via := n.s("tag"), n.trim("detour")
		if via == "" || r.Problems[tag] != "" {
			continue
		}
		if groups[tag] || tag == direct {
			r.Problems[tag] = fmt.Sprintf("节点「%s」与分组或系统出口重名，请修改节点名称后再设置前置中转", tag)
			continue
		}
		if groups[via] && leaves[via] {
			r.Problems[tag] = fmt.Sprintf("节点「%s」的前置中转「%s」同时是节点名和分组名，请先解决重名", tag, via)
			continue
		}
		if surgeCompatible(n) && !r.Surge[tag] {
			r.Warnings = append(r.Warnings, fmt.Sprintf("节点「%s」的前置中转「%s」在 Surge 中不可用，该链式节点已在 Surge 配置中跳过", tag, via))
		}
	}
	return r
}
