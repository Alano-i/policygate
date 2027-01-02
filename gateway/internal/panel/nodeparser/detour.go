package nodeparser

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/pkg/render"
)

type detourAnalyzer func(api.M, []api.M) render.DetourReport

// NormalizeSubscriptionDetour applies the legacy feed rules before tag
// remapping. Keep unknown names for graph validation, including self-loops.
func NormalizeSubscriptionDetour(o api.M) {
	if via := api.S(o, "detour"); render.NodeDetourTarget(via) {
		o["detour"] = via
	} else {
		delete(o, "detour")
	}
}

// Omission preserves an existing chain. Only an explicit empty string
// clears it, including when switching protocols.
func nodeDetour(m, old api.M) (string, string) {
	raw, exists := m["detour"]
	if !exists {
		raw, exists = old["detour"]
	}
	via, ok := raw.(string)
	via = strings.TrimSpace(via)
	if exists && !ok || via != "" && !render.NodeDetourTarget(via) {
		return "", "前置中转必须是有效的节点或分组名称，不能使用系统保留项"
	}
	if via != "" && via == api.S(m, "tag") {
		return "", "节点不能将自身设为前置中转"
	}
	return via, ""
}

type detourView struct {
	render.DetourReport
	tags      map[string]string
	available map[string]bool
	options   map[string][]api.M
}

// merge emits enabled manual nodes first, in editor order, then enabled
// subscriptions. Always reference their final (possibly suffixed) names.
func manualTags(records, merged []api.M) map[string]string {
	tags := map[string]string{}
	for _, n := range records {
		if n["enabled"] != false && api.Obj(n["outbound"]) != nil {
			tags[api.S(n, "id")] = api.S(merged[0], "tag")
			merged = merged[1:]
		}
	}
	return tags
}

func nodeView(records []api.M, merged Inventory, report render.DetourReport) detourView {
	v := detourView{
		DetourReport: report,
		tags:         manualTags(records, merged.Nodes),
		available:    map[string]bool{},
		options:      map[string][]api.M{"manual": {}, "groups": {}, "subscriptions": {}},
	}
	add := func(kind, tag string) {
		if !render.NodeDetourTarget(tag) || v.available[tag] {
			return
		}
		v.available[tag] = true
		v.options[kind] = append(v.options[kind], api.M{"tag": tag, "surge": report.Surge[tag]})
	}
	for _, tag := range report.Targets.Groups {
		if !report.AllNodeGroups[tag] {
			add("groups", tag)
		}
	}
	for _, tag := range report.Targets.Nodes {
		if merged.Subscribed[tag] {
			add("subscriptions", tag)
		} else {
			add("manual", tag)
		}
	}
	return v
}

func (v detourView) mask(records []api.M, regions map[string][]string, targetCompat ...any) []api.M {
	result := []api.M{}
	for _, n := range records {
		o := api.Obj(n["outbound"])
		tag := api.Or(v.tags[api.S(n, "id")], api.S(o, "tag"))
		m := Mask(o, regions[tag], targetCompat...)
		maps.Copy(m, api.Copy(n, "id", "note", "tier", "tags", "enabled"))
		if tag != api.S(o, "tag") {
			m["effective_tag"] = tag
		}
		if via := api.S(o, "detour"); via != "" {
			compat := api.Obj(m["client_compat"])
			issue := v.Problems[tag]
			if issue == "" && !v.available[via] && !(compat["singbox"] != true && (v.Surge[tag] || v.Clash[tag])) {
				issue = "前置中转不存在、已禁用或没有可用出口"
			}
			m["detour_status"] = api.M{"valid": issue == "", "surge": v.Surge[via], "message": issue}
			compat["singbox"] = compat["singbox"] == true && issue == ""
			compat["surge"] = compat["surge"] == true && issue == "" && v.Surge[via]
			compat["clash"] = compat["clash"] == true && issue == "" && v.Clash[via]
		}
		result = append(result, m)
	}
	return result
}

// Protect referenced identities even when another node would inherit the
// same name. Allow repairing one pre-existing broken chain at a time.
func (v detourView) checkChanges(s *api.State, p api.M, before, after []api.M, edited string, analyze detourAnalyzer) string {
	refs := map[string][]string{}
	for i, n := range after {
		o := api.Obj(n["outbound"])
		via := api.S(o, "detour")
		if via == "" {
			continue
		}
		refs[via] = append(refs[via], api.S(o, "tag"))
		if n["enabled"] == false && edited != "" && api.S(n, "id") == edited {
			// Disabling an existing broken chain, or saving its metadata,
			// must remain possible without changing its original detour.
			if i < len(before) {
				old := api.Obj(before[i]["outbound"])
				if api.S(old, "tag") == api.S(o, "tag") && api.S(old, "detour") == via {
					continue
				}
			}
			// Preflight a disabled draft as if the user enabled it.
			candidate := slices.Clone(after)
			candidate[i] = maps.Clone(n)
			candidate[i]["enabled"] = true
			draft, err := merge(s, candidate)
			if err != nil {
				return "订阅缓存读取失败"
			}
			if issue := analyze(p, draft.Nodes).Problems[manualTags(candidate, draft.Nodes)[edited]]; issue != "" {
				return issue
			}
		}
	}
	// 收集场景组直接引用的自建节点（排除系统保留出口与现有地区组/场景组名称）
	groupNames := map[string]bool{
		"DIRECT": true, "REJECT": true, "GLOBAL": true,
		"🐸 手动选择": true, "♻️ 自动选择": true, "🍃 延迟辅助": true, "🎯 全球直连": true, "🚫 拦截": true,
	}
	for _, item := range api.Arr(api.Obj(p["regions"])["list"]) {
		if n := api.S(api.Obj(item), "name"); n != "" {
			groupNames[n] = true
		}
	}
	for _, item := range api.Arr(p["scenes"]) {
		if n := api.S(api.Obj(item), "name"); n != "" {
			groupNames[n] = true
		}
	}
	sceneRefs := map[string][]string{}
	for _, item := range api.Arr(p["scenes"]) {
		sc := api.Obj(item)
		scName := api.S(sc, "name")
		for _, opt := range api.Strings(sc["options"]) {
			// 编译器区分大小写，此处仅做精确组名排除，避免大小写不同的合法节点引用被漏拦。
			if !groupNames[opt] && render.NodeDetourTarget(opt) {
				sceneRefs[opt] = append(sceneRefs[opt], scName)
			}
		}
	}
	if len(refs) == 0 && len(sceneRefs) == 0 {
		return ""
	}
	prev, err := merge(s, before)
	if err != nil {
		return "订阅缓存读取失败"
	}
	oldTags := manualTags(before, prev.Nodes)
	for id, tag := range oldTags {
		if v.tags[id] != tag && len(refs[tag]) != 0 {
			return fmt.Sprintf("节点「%s」正被「%s」用作前置中转，请先修改这些节点的中转设置", tag, strings.Join(refs[tag], "」「"))
		}
		if v.tags[id] != tag && len(sceneRefs[tag]) != 0 {
			return fmt.Sprintf("节点「%s」正被场景组「%s」直接引用为候选出口，请先从这些场景组移除后再修改、停用或删除", tag, strings.Join(api.Unique(sceneRefs[tag]), "」「"))
		}
	}
	// A newly added or renamed manual node can also displace a subscribed
	// relay. Reject that change instead of silently redirecting the chain.
	for _, tag := range v.tags {
		if len(refs[tag]) > 0 && prev.Subscribed[tag] {
			return fmt.Sprintf("订阅节点「%s」正被用作前置中转，请为自建节点选择其他名称", tag)
		}
	}
	if len(v.Problems) > 0 {
		if issue := v.Problems[v.tags[edited]]; issue != "" {
			return issue
		}
		old := analyze(p, prev.Nodes)
		for _, tag := range v.tags {
			if issue := v.Problems[tag]; issue != "" && old.Problems[tag] != issue {
				return issue
			}
		}
	}
	return ""
}
