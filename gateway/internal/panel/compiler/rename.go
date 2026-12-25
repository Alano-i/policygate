package compiler

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

// validCustomGroupName 校验用户自定义的场景组或地区组名称（仅返回固定提示，不回显用户输入）。
func validCustomGroupName(name string) string {
	if name == "" {
		return "策略组名称不能为空"
	}
	if utf8.RuneCountInString(name) > 64 {
		return "策略组名称最多 64 个字符"
	}
	if strings.ContainsAny(name, ",=") ||
		strings.HasPrefix(name, `"`) || strings.HasSuffix(name, `"`) ||
		strings.HasPrefix(name, `'`) || strings.HasSuffix(name, `'`) ||
		strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return "策略组名称不能包含逗号、等号、首尾引号或控制字符"
	}
	normed := norm(name)
	if normed == direct || normed == manual || normed == auto || normed == helper {
		return "不能使用内置系统策略组名称"
	}
	switch strings.ToUpper(normed) {
	case "DIRECT", "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP", "COMPATIBLE", "PASS", "GLOBAL":
		return "不能使用系统保留出口名称"
	}
	return ""
}

func yamlMapNode(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		n = n.Content[0]
	}
	if n != nil && n.Kind == yaml.MappingNode {
		return n
	}
	return nil
}

func yamlMapGet(m *yaml.Node, key string) *yaml.Node {
	if m = yamlMapNode(m); m == nil {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func yamlMapSetOrDeleteScalar(m *yaml.Node, key, val string) {
	if m = yamlMapNode(m); m == nil {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			if val == "" {
				m.Content = slices.Delete(m.Content, i, i+2)
			} else {
				m.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val}
			}
			return
		}
	}
	if val != "" {
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val},
		)
	}
}

func replaceScalarIfMatch(n *yaml.Node, oldName, newName string) int {
	if n != nil && n.Kind == yaml.ScalarNode && strings.TrimSpace(n.Value) == oldName {
		n.Value = newName
		return 1
	}
	return 0
}

func replaceRouteRulesAST(seq *yaml.Node, oldName, newName string) int {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return 0
	}
	n := 0
	for _, item := range seq.Content {
		n += replaceScalarIfMatch(yamlMapGet(item, "outbound"), oldName, newName)
		n += replaceRouteRulesAST(yamlMapGet(item, "rules"), oldName, newName)
	}
	return n
}

func hasActiveDeviceBoostRef(secretsDir, targetName string, now time.Time) bool {
	var list []struct {
		Target  string    `json:"target_outbound"`
		Expires time.Time `json:"expires_at"`
	}
	if err := store.ReadJSON(secretsDir, "device_boosts.json", &list); err != nil || len(list) == 0 {
		return false
	}
	for _, item := range list {
		if strings.TrimSpace(item.Target) == targetName && item.Expires.After(now) {
			return true
		}
	}
	return false
}

// prepareRenameGroup 在保留原 YAML 注释与排版的前提下生成重命名后的草稿字节，并返回草稿写盘成功后的外部关联文件同步回调。
func prepareRenameGroup(s *api.State, b api.M) ([]byte, func() api.M, *api.Failure) {
	rawKind, okKind := b["kind"].(string)
	rawOld, okOld := b["old_name"].(string)
	rawNew, okNew := b["new_name"].(string)
	if !okKind || !okOld || !okNew {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "kind、old_name 与 new_name 必须是字符串"}
	}
	groupKind := strings.TrimSpace(rawKind)
	if groupKind != "scene" && groupKind != "region" {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "kind 必须是 scene 或 region"}
	}
	oldName := strings.TrimSpace(rawOld)
	newName := strings.TrimSpace(rawNew)
	if oldName == "" {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "old_name 不能为空"}
	}
	if msg := validCustomGroupName(newName); msg != "" {
		return nil, nil, &api.Failure{Status: http.StatusUnprocessableEntity, Detail: msg}
	}

	var nextIcon string
	_, hasIcon := b["icon"]
	if hasIcon && b["icon"] != nil {
		strIcon, ok := b["icon"].(string)
		if !ok || !render.ValidateGroupIconValue(strIcon) {
			return nil, nil, &api.Failure{Status: http.StatusUnprocessableEntity, Detail: "策略组图标格式无效"}
		}
		nextIcon = normalizedIcon(strings.TrimSpace(strIcon))
	}

	// 运行态临时加速直接绑定已发布网关配置；若存在未过期加速指向 oldName，先拦截以避免未发布前热重载失败。
	if newName != oldName && hasActiveDeviceBoostRef(s.SecretsDir, oldName, time.Now().UTC()) {
		return nil, nil, &api.Failure{
			Status: http.StatusConflict,
			Detail: "当前有生效中的设备临时加速正在使用该策略组，请先在设备中心调整或结束后再重命名",
		}
	}

	rawBytes, err := s.ReadPolicy()
	if err != nil {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "草稿无效"}
	}
	var doc yaml.Node
	var parsed api.M
	dec := yaml.NewDecoder(bytes.NewReader(rawBytes))
	if dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF || doc.Decode(&parsed) != nil || parsed == nil {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "草稿 YAML 解析失败"}
	}
	root := yamlMapNode(&doc)
	if root == nil {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "草稿根节点必须是映射对象"}
	}

	scenesNode := yamlMapGet(root, "scenes")
	regionsListNode := yamlMapGet(yamlMapGet(root, "regions"), "list")

	var targetGroupNode *yaml.Node
	checkList := func(seq *yaml.Node, matchKind string) *api.Failure {
		if seq == nil || seq.Kind != yaml.SequenceNode {
			return nil
		}
		for _, item := range seq.Content {
			nameNode := yamlMapGet(item, "name")
			if nameNode == nil || nameNode.Kind != yaml.ScalarNode {
				continue
			}
			cur := strings.TrimSpace(nameNode.Value)
			if matchKind == groupKind && cur == oldName && targetGroupNode == nil {
				targetGroupNode = item
				continue
			}
			if newName != oldName && (cur == newName || norm(cur) == newName) {
				return &api.Failure{Status: http.StatusConflict, Detail: "策略组名称已存在，请使用其他名称"}
			}
		}
		return nil
	}
	if fail := checkList(scenesNode, "scene"); fail != nil {
		return nil, nil, fail
	}
	if fail := checkList(regionsListNode, "region"); fail != nil {
		return nil, nil, fail
	}
	if targetGroupNode == nil {
		return nil, nil, &api.Failure{Status: http.StatusNotFound, Detail: "未找到要重命名的策略组"}
	}

	counts := map[string]int{
		"scene_options":   0,
		"routes":          0,
		"client_routes":   0,
		"final":           0,
		"download_detour": 0,
		"advanced_policy": 0,
		"nodes_detour":    0,
		"singbox_overlay": 0,
		"client_overlay":  0,
		"device_boosts":   0,
	}

	if newName != oldName {
		if nameNode := yamlMapGet(targetGroupNode, "name"); nameNode != nil {
			nameNode.Value = newName
		}
		if scenesNode != nil && scenesNode.Kind == yaml.SequenceNode {
			for _, sc := range scenesNode.Content {
				optsNode := yamlMapGet(sc, "options")
				if optsNode == nil || optsNode.Kind != yaml.SequenceNode {
					continue
				}
				seen := map[string]bool{}
				kept := make([]*yaml.Node, 0, len(optsNode.Content))
				for _, opt := range optsNode.Content {
					if opt.Kind == yaml.ScalarNode && strings.TrimSpace(opt.Value) == oldName {
						opt.Value = newName
						counts["scene_options"]++
					}
					if opt.Kind == yaml.ScalarNode {
						val := strings.TrimSpace(opt.Value)
						if seen[val] {
							continue
						}
						seen[val] = true
					}
					kept = append(kept, opt)
				}
				optsNode.Content = kept
			}
		}
		if routesNode := yamlMapGet(root, "routes"); routesNode != nil && routesNode.Kind == yaml.SequenceNode {
			for _, r := range routesNode.Content {
				counts["routes"] += replaceScalarIfMatch(yamlMapGet(r, "to"), oldName, newName)
			}
		}
		if clientRoutesNode := yamlMapGet(root, "client_routes"); clientRoutesNode != nil && clientRoutesNode.Kind == yaml.SequenceNode {
			for _, r := range clientRoutesNode.Content {
				hit := replaceScalarIfMatch(yamlMapGet(r, "to"), oldName, newName)
				hit += replaceScalarIfMatch(yamlMapGet(r, "outbound"), oldName, newName)
				if hit > 0 {
					counts["client_routes"]++
				}
			}
		}
		counts["final"] += replaceScalarIfMatch(yamlMapGet(root, "final"), oldName, newName)
		counts["download_detour"] += replaceScalarIfMatch(yamlMapGet(yamlMapGet(root, "settings"), "ruleset_download_detour"), oldName, newName)

		if dnsNode := yamlMapGet(root, "dns"); dnsNode != nil {
			if servers := yamlMapNode(yamlMapGet(dnsNode, "servers")); servers != nil {
				for i := 0; i+1 < len(servers.Content); i += 2 {
					counts["advanced_policy"] += replaceScalarIfMatch(yamlMapGet(servers.Content[i+1], "detour"), oldName, newName)
				}
			}
			if rs := yamlMapGet(dnsNode, "rule_set"); rs != nil && rs.Kind == yaml.SequenceNode {
				for _, item := range rs.Content {
					counts["advanced_policy"] += replaceScalarIfMatch(yamlMapGet(item, "download_detour"), oldName, newName)
				}
			}
		}
		if routeNode := yamlMapGet(root, "route"); routeNode != nil {
			if rs := yamlMapGet(routeNode, "rule_set"); rs != nil && rs.Kind == yaml.SequenceNode {
				for _, item := range rs.Content {
					counts["advanced_policy"] += replaceScalarIfMatch(yamlMapGet(item, "download_detour"), oldName, newName)
				}
			}
			counts["advanced_policy"] += replaceRouteRulesAST(yamlMapGet(routeNode, "rules"), oldName, newName)
		}
		if hcs := yamlMapGet(root, "http_clients"); hcs != nil && hcs.Kind == yaml.SequenceNode {
			for _, item := range hcs.Content {
				counts["advanced_policy"] += replaceScalarIfMatch(yamlMapGet(item, "detour"), oldName, newName)
			}
		}
	}

	if hasIcon {
		yamlMapSetOrDeleteScalar(targetGroupNode, "icon", nextIcon)
	}
	normalizeDraftIcons(root)

	outRaw, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "YAML 序列化失败"}
	}

	var verify api.M
	if yaml.Unmarshal(outRaw, &verify) != nil || verify == nil {
		return nil, nil, &api.Failure{Status: http.StatusBadRequest, Detail: "更新后的 YAML 解析失败"}
	}
	if err := ValidateGroupIcons(verify); err != nil {
		return nil, nil, &api.Failure{Status: http.StatusUnprocessableEntity, Detail: err.Error()}
	}

	finalize := func() api.M {
		if newName != oldName {
			counts["nodes_detour"] = syncNodesDetourRef(s, oldName, newName)
			singboxCount, clientCount := syncOverlaysGroupRef(s, oldName, newName)
			counts["singbox_overlay"] = singboxCount
			counts["client_overlay"] = clientCount
			counts["device_boosts"] = syncExpiredDeviceBoostsRef(s, oldName, newName)
		}
		totalRefs := 0
		for _, n := range counts {
			totalRefs += n
		}
		return api.M{
			"kind":         groupKind,
			"old_name":     oldName,
			"new_name":     newName,
			"total_refs":   totalRefs,
			"updated_refs": counts,
		}
	}
	return outRaw, finalize, nil
}

func syncNodesDetourRef(s *api.State, oldName, newName string) int {
	s.Nodes.Lock()
	defer s.Nodes.Unlock()
	var doc api.M
	if err := store.ReadJSON(s.SecretsDir, "nodes.json", &doc); err != nil || doc == nil {
		return 0
	}
	updated := 0
	for _, item := range api.Arr(doc["nodes"]) {
		ob := api.Obj(api.Obj(item)["outbound"])
		if ob != nil && api.S(ob, "detour") == oldName {
			ob["detour"] = newName
			updated++
		}
	}
	if updated > 0 {
		if err := store.WriteJSON(filepath.Join(s.SecretsDir, "nodes.json"), doc); err != nil {
			return 0
		}
	}
	return updated
}

func replaceMapRouteRules(list []any, oldName, newName string) int {
	updated := 0
	for _, item := range list {
		m := api.Obj(item)
		if m == nil {
			continue
		}
		if api.S(m, "outbound") == oldName {
			m["outbound"] = newName
			updated++
		}
		if sub := api.Arr(m["rules"]); len(sub) > 0 {
			updated += replaceMapRouteRules(sub, oldName, newName)
		}
	}
	return updated
}

func replaceStringListRef(list []any, oldName, newName string) ([]any, int) {
	if len(list) == 0 {
		return list, 0
	}
	updated := 0
	seen := map[string]bool{}
	out := make([]any, 0, len(list))
	for _, raw := range list {
		strVal, ok := raw.(string)
		if !ok {
			out = append(out, raw)
			continue
		}
		trimmed := strings.TrimSpace(strVal)
		if trimmed == oldName {
			strVal = newName
			trimmed = newName
			updated++
		}
		if seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, strVal)
	}
	return out, updated
}

// rewriteSurgeExtraGroupRef 安全替换 Surge extra_groups 行中对 oldName 的引用（成员、subnet default/规则及 include-other-group）。
func rewriteSurgeExtraGroupRef(line, oldName, newName string) (string, int) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return line, 0
	}
	lhs, rhs, ok := render.CutSurgeField(line, '=')
	if !ok {
		return line, 0
	}
	groupName := strings.TrimSpace(lhs)
	groupRenamed := 0
	if groupName == oldName {
		groupName = newName
		groupRenamed = 1
	}

	tokens := []string{}
	rest := rhs
	for rest != "" {
		tok, next, _ := render.CutSurgeField(rest, ',')
		rest = next
		tok = strings.TrimSpace(tok)
		if tok != "" {
			tokens = append(tokens, tok)
		}
	}
	if len(tokens) == 0 {
		return line, 0
	}

	isSubnet := strings.EqualFold(tokens[0], "subnet")
	updated := groupRenamed
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		k, v, hasEq := render.CutSurgeField(tok, '=')
		if !hasEq {
			if !isSubnet {
				unq := strings.Trim(tok, `"' `)
				if tok == oldName || unq == oldName {
					tokens[i] = newName
					updated++
				}
			}
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch {
		case strings.EqualFold(key, "include-other-group"):
			quote := byte(0)
			inner := val
			if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
				quote = val[0]
				inner = val[1 : len(val)-1]
			}
			parts := strings.Split(inner, ",")
			localChanged := false
			for pi, p := range parts {
				if strings.TrimSpace(p) == oldName {
					parts[pi] = newName
					localChanged = true
					updated++
				}
			}
			if localChanged {
				joined := strings.Join(parts, ", ")
				if quote != 0 || strings.Contains(joined, ",") {
					if quote == 0 {
						quote = '"'
					}
					tokens[i] = key + "=" + string(quote) + joined + string(quote)
				} else {
					tokens[i] = key + "=" + joined
				}
			}
		case isSubnet && !strings.EqualFold(key, "icon-url") && !strings.EqualFold(key, "hidden") && !strings.EqualFold(key, "no-alert"):
			unq := strings.Trim(val, `"' `)
			if val == oldName || unq == oldName {
				tokens[i] = key + " = " + newName
				updated++
			}
		}
	}

	if updated == 0 {
		return line, 0
	}
	return groupName + " = " + strings.Join(tokens, ", "), updated
}

// splitSurgeRuleTopFields 按顶层逗号切分 Surge 规则字段（忽略逻辑规则嵌套圆括号内的逗号）。
func splitSurgeRuleTopFields(line string) []string {
	var fields []string
	depth := 0
	start := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				fields = append(fields, line[start:i])
				start = i + 1
			}
		}
	}
	fields = append(fields, line[start:])
	return fields
}

func rewriteSurgeExtraRuleRef(line, oldName, newName string) (string, int) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return line, 0
	}
	parts := splitSurgeRuleTopFields(line)
	if len(parts) < 2 {
		return line, 0
	}
	kindToken := strings.ToUpper(strings.TrimSpace(parts[0]))
	idx := 2
	if kindToken == "FINAL" {
		idx = 1
	}
	if idx < len(parts) && strings.TrimSpace(parts[idx]) == oldName {
		prefixSpace := ""
		if strings.HasPrefix(parts[idx], " ") {
			prefixSpace = " "
		}
		parts[idx] = prefixSpace + newName
		return strings.Join(parts, ","), 1
	}
	return line, 0
}

func syncOverlaysGroupRef(s *api.State, oldName, newName string) (singboxUpdated int, clientUpdated int) {
	s.ConfigWrite.Lock()
	defer s.ConfigWrite.Unlock()

	if sbOverlay, err := s.LoadOverlay(); err == nil && sbOverlay != nil {
		singboxUpdated += replaceMapRouteRules(api.Arr(sbOverlay["route_prepend_rules"]), oldName, newName)
		singboxUpdated += replaceMapRouteRules(api.Arr(sbOverlay["rules_prepend"]), oldName, newName)
		if routeObj := api.Obj(sbOverlay["route"]); routeObj != nil {
			singboxUpdated += replaceMapRouteRules(api.Arr(routeObj["rules"]), oldName, newName)
		}
		for _, item := range api.Arr(sbOverlay["http_clients"]) {
			if hc := api.Obj(item); hc != nil && api.S(hc, "detour") == oldName {
				hc["detour"] = newName
				singboxUpdated++
			}
		}
		if servers := api.Obj(api.Obj(sbOverlay["dns"])["servers"]); servers != nil {
			for _, v := range servers {
				if srv := api.Obj(v); srv != nil && api.S(srv, "detour") == oldName {
					srv["detour"] = newName
					singboxUpdated++
				}
			}
		}
		if singboxUpdated > 0 {
			if s.SaveOverlay(sbOverlay) != nil {
				singboxUpdated = 0
			}
		}
	}

	var client api.M
	if err := store.ReadJSON(s.SecretsDir, "client-overlay.json", &client); err == nil && client != nil {
		for _, item := range api.Arr(client["groups"]) {
			g := api.Obj(item)
			if g == nil {
				continue
			}
			if api.S(g, "id") == oldName {
				g["id"] = newName
				clientUpdated++
			}
			if children, n := replaceStringListRef(api.Arr(g["children"]), oldName, newName); n > 0 {
				g["children"] = children
				clientUpdated += n
			}
		}
		if gov := api.Obj(client["group_overrides"]); gov != nil {
			for _, target := range []string{"surge", "clash"} {
				tmap := api.Obj(gov[target])
				if tmap == nil {
					continue
				}
				if val, ok := tmap[oldName]; ok {
					delete(tmap, oldName)
					if _, exists := tmap[newName]; !exists {
						tmap[newName] = val
					}
					clientUpdated++
				}
				for _, v := range tmap {
					sub := api.Obj(v)
					if sub == nil {
						continue
					}
					if children, n := replaceStringListRef(api.Arr(sub["children"]), oldName, newName); n > 0 {
						sub["children"] = children
						clientUpdated += n
					}
				}
			}
		}
		clientUpdated += replaceMapRouteRules(api.Arr(client["rules_prepend"]), oldName, newName)
		clientUpdated += replaceMapRouteRules(api.Arr(client["route_prepend_rules"]), oldName, newName)
		if surgeObj := api.Obj(client["surge"]); surgeObj != nil {
			if extraGroups := api.Arr(surgeObj["extra_groups"]); len(extraGroups) > 0 {
				for i, raw := range extraGroups {
					if line, ok := raw.(string); ok {
						if nextLine, n := rewriteSurgeExtraGroupRef(line, oldName, newName); n > 0 {
							extraGroups[i] = nextLine
							clientUpdated += n
						}
					}
				}
			}
			if extraRules := api.Arr(surgeObj["extra_rules"]); len(extraRules) > 0 {
				for i, raw := range extraRules {
					if line, ok := raw.(string); ok {
						if nextLine, n := rewriteSurgeExtraRuleRef(line, oldName, newName); n > 0 {
							extraRules[i] = nextLine
							clientUpdated += n
						}
					}
				}
			}
		}
		if clientUpdated > 0 {
			if store.WriteJSON(filepath.Join(s.SecretsDir, "client-overlay.json"), client) != nil {
				clientUpdated = 0
			}
		}
	}

	return singboxUpdated, clientUpdated
}

func syncExpiredDeviceBoostsRef(s *api.State, oldName, newName string) int {
	var list []api.M
	err := store.ReadJSON(s.SecretsDir, "device_boosts.json", &list)
	if errors.Is(err, os.ErrNotExist) || err != nil || len(list) == 0 {
		return 0
	}
	updated := 0
	for _, item := range list {
		if item != nil && api.S(item, "target_outbound") == oldName {
			item["target_outbound"] = newName
			updated++
		}
	}
	if updated > 0 {
		if store.WriteJSON(filepath.Join(s.SecretsDir, "device_boosts.json"), list) != nil {
			return 0
		}
	}
	return updated
}
