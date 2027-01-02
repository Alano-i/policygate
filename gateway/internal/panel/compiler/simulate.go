package compiler

import (
	"fmt"
	"net/netip"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/pkg/render"
)

const simulationAssumptions = "按规则模式下的普通公网非 DNS 域名流量模拟，不含远程访问受管入站、临时设备加速及内置 BT、QUIC 特殊流量。"

// TestDomain is shared by the quick test and the static part of diagnostics.
func TestDomain(s *api.State, idx *rulesets.Service, query string) (api.M, *api.Failure) {
	return TestDomainWithSource(s, idx, query, "")
}

// TestDomainWithSource optionally evaluates the source address of the connection.
func TestDomainWithSource(s *api.State, idx *rulesets.Service, query, sourceIP string) (api.M, *api.Failure) {
	var sourceAddr netip.Addr
	if sourceIP = strings.TrimSpace(sourceIP); sourceIP != "" {
		addr, err := netip.ParseAddr(sourceIP)
		if err != nil || addr.Zone() != "" {
			return api.Bad("source_ip 必须是有效的 IPv4 或 IPv6 地址")
		}
		sourceAddr = addr.Unmap()
	}
	p, _, err := s.Policy()
	if err != nil || p == nil {
		return api.Bad("读取草稿失败")
	}
	overlay, err := s.LoadOverlay()
	if err != nil {
		return api.Bad("读取网关配置失败")
	}
	inventory, err := nodeparser.SnapshotReadOnly(s)
	if err != nil {
		return api.Bad("节点读取失败")
	}
	return simulateDraft(p, query, sourceAddr, inventory, overlay, kernelcaps.CachedCompat(s), idx.Index())
}

func routingTarget(r render.RouteRule) string {
	switch r.Kind {
	case "remote_access_acl", "builtin_sniff", "builtin_clash_mode", "builtin_bt", "builtin_quic":
		return ""
	}
	switch api.S(r.Rule, "action") {
	case "reject":
		return "REJECT"
	case "", "route":
		return api.S(r.Rule, "outbound")
	default:
		// Includes sniff, resolve, route-options and hijack-dns.
		return ""
	}
}

func shortLabel(s string) string {
	r := []rune(s)
	if len(r) > 96 {
		return string(r[:95]) + "…"
	}
	return s
}

func matchedRule(r render.RouteRule, hit ruleMatch, routes []any, target string) api.M {
	index, k, why := -1, r.Kind, ""
	field, value := hit.field, hit.value
	if r.Rule["type"] == "logical" {
		field, value = "logical", api.S(r.Rule, "mode")
	} else if tags := api.Strings(r.Rule["rule_set"]); len(tags) > 0 && r.Source != "panel" {
		field, value = "rule_set", strings.Join(tags, ", ")
	}
	if field == "" {
		field, value = "default", "全部流量"
	}
	id := field + ": " + value
	if r.Rule["invert"] == true {
		id = "取反 " + id
	}
	if r.Source == "panel" {
		index = r.SourceIndex
		raw := api.Obj(routes[index])
		k, why, id = kind(raw), api.S(raw, "why"), ident(raw, index)
		if k == "geosite" {
			id = "geosite:" + id
		}
	}
	return api.M{
		"index": index, "source": r.Source, "source_index": r.SourceIndex,
		"kind": k, "ident": shortLabel(id), "to": target, "why": why,
		"type": field, "value": shortLabel(value), "note": why,
	}
}

type pendingRule struct {
	rule           render.RouteRule
	target, reason string
}

func precedingConditions(pending []pendingRule, target string) api.M {
	var source, first string
	index := -1
	reasons := []string{}
	count := 0
	for _, item := range pending {
		if norm(item.target) == norm(target) {
			continue
		}
		count++
		if len(reasons) >= 3 {
			continue
		}
		r := item.rule
		label := map[string]string{"panel": "面板", "native": "原生", "overlay": "网关前置", "builtin": "内置"}[r.Source]
		if r.Kind == "client_route" {
			label = "设备分流"
		}
		if r.SourceIndex >= 0 {
			label += fmt.Sprintf(" #%d", r.SourceIndex+1)
		}
		reason := label + " 含非域名或未展开条件（" + shortLabel(item.reason) + "）"
		reasons = append(reasons, reason)
		if count == 1 {
			source, index, first = r.Source, r.SourceIndex, reason
		}
	}
	return api.M{"count": count, "first_source": source, "first_source_index": index, "first_reason": first, "reasons": reasons}
}

func simulateDraft(p api.M, query string, sourceAddr netip.Addr, inventory nodeparser.Inventory, overlay, compat api.M, idx *rulesets.Index) (api.M, *api.Failure) {
	host := rulesets.Host(query)
	if host == "" {
		return api.Bad("请输入有效的域名或 URL")
	}
	compiled := compile(p, &inventory, compat)
	routes := api.Arr(p["routes"])
	// Compilation skips unrecognized rows, but editing uses raw draft indexes.
	panelIndexes := make([]int, 0, len(routes))
	for i, row := range routes {
		if kind(api.Obj(row)) != "unknown" {
			panelIndexes = append(panelIndexes, i)
		}
	}
	preview, err := render.BuildSingboxRoutePreview(api.M{
		"config": compiled.Rules, "proxies": inventory.Nodes, "overlay": overlay, "compat": compat,
	})
	if err != nil {
		return api.Bad("草稿路由无法生成，请检查规则集及网关配置")
	}
	ip, _ := netip.ParseAddr(host)
	matcher := domainMatcher{host: host, ip: ip.Unmap(), sourceAddr: sourceAddr, preview: preview, geosite: idx.Matcher(host)}
	panel, groups := panelTarget(p, host, matcher.geosite)
	target := preview.Final
	if raw := api.S(p, "final"); norm(raw) == target {
		target = raw
	}
	decision, confidence := "final", "final"
	detail := "未命中具体规则，落入兜底 " + target
	var pending []pendingRule
	var matched any
	for _, r := range preview.Rules {
		if r.Source == "panel" {
			r.SourceIndex = panelIndexes[r.SourceIndex]
		}
		out := routingTarget(r)
		if out == "" {
			continue
		}
		hit := matcher.match(r.Rule)
		switch hit.state {
		case matchFalse:
			continue
		case matchUnknown:
			pending = append(pending, pendingRule{r, out, hit.field})
			continue
		}
		target = out
		if r.Source == "panel" {
			// Keep the editable policy spelling of DIRECT for legacy clients.
			target = api.S(api.Obj(routes[r.SourceIndex]), "to")
		}
		decision, confidence = "matched", "exact"
		if hit.indexed {
			confidence = "geosite_exact"
		}
		rule := matchedRule(r, hit, routes, target)
		matched = rule
		detail = api.S(rule, "ident")
		if r.Source == "panel" || hit.indexed {
			detail = hit.field + ":" + hit.value
			if r.Rule["invert"] == true {
				detail = "取反 " + detail
			}
		}
		break
	}
	conditions := precedingConditions(pending, target)
	singbox := resolve(p, target, inventory.Nodes, "singbox", compat)
	possibleFinal, possibleChain := "", []string{}
	warn := ""
	if conditions["count"] != 0 {
		warn = api.S(conditions, "first_reason") + "，可能改变出口"
		if matched == nil {
			decision, confidence = "uncertain", "unknown"
			possibleFinal, possibleChain = target, api.Strings(singbox["chain"])
			target = ""
			detail = warn + "，无法确定是否落入兜底 " + possibleFinal
			singbox = api.M{"status": "warn", "chain": []string{}, "exit": "", "note": warn}
		} else {
			decision = "conditional"
			detail += "。" + warn
			if singbox["status"] == "ok" {
				singbox["status"] = "warn"
			}
		}
	}
	singbox["target"], singbox["warn"] = target, warn
	clients := api.M{"singbox": singbox}
	for _, client := range []string{"clash", "surge"} {
		c := resolve(p, panel, inventory.Nodes, client)
		c["target"] = panel
		clients[client] = c
	}
	return api.M{
		"query": query, "domain": host, "host": host, "assumptions": simulationAssumptions,
		"decision": decision, "preceding_conditions": conditions,
		"possible_final": possibleFinal, "possible_final_chain": possibleChain,
		"index_backed": confidence == "geosite_exact", "index_ready": idx.Ready(),
		"is_final_fallback": decision == "final", "match_confidence": confidence, "match_detail": detail,
		"matched_rule": matched, "target": target, "chain": singbox["chain"], "default_exit": singbox["exit"],
		"per_client": clients, "clients": clients, "available_inline_groups": groups,
		"matching_rulesets": idx.Lookup(host, p, 1<<30),
	}, nil
}
