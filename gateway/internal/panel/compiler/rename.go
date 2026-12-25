package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	if normed == direct || normed == manual || normed == auto || normed == helper || normed == "🚫 拦截" {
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

type stagedFileWrite struct {
	path      string
	origBytes []byte
	nextBytes []byte
}

func marshalIndentedJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// executeRenameGroup 在持锁状态下对草稿与全部关联文件进行两阶段预检暂存与原子写入，任一步骤失败均全量回滚。
// 调用方已按全仓锁序持有 s.ConfigWrite.Lock() -> s.Draft.Lock()，本函数继续获取 s.Nodes.Lock()。
func executeRenameGroup(s *api.State, b api.M) (api.M, *api.Failure) {
	rawKind, okKind := b["kind"].(string)
	rawOld, okOld := b["old_name"].(string)
	rawNew, okNew := b["new_name"].(string)
	if !okKind || !okOld || !okNew {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "kind、old_name 与 new_name 必须是字符串"}
	}
	groupKind := strings.TrimSpace(rawKind)
	if groupKind != "scene" && groupKind != "region" {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "kind 必须是 scene 或 region"}
	}
	oldName := strings.TrimSpace(rawOld)
	newName := strings.TrimSpace(rawNew)
	if oldName == "" {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "old_name 不能为空"}
	}
	if msg := validCustomGroupName(newName); msg != "" {
		return nil, &api.Failure{Status: http.StatusUnprocessableEntity, Detail: msg}
	}

	var nextIcon string
	_, hasIcon := b["icon"]
	if hasIcon && b["icon"] != nil {
		strIcon, ok := b["icon"].(string)
		if !ok || !render.ValidateGroupIconValue(strIcon) {
			return nil, &api.Failure{Status: http.StatusUnprocessableEntity, Detail: "策略组图标格式无效"}
		}
		nextIcon = normalizedIcon(strings.TrimSpace(strIcon))
	}

	s.Nodes.Lock()
	defer s.Nodes.Unlock()

	rawBytes, err := s.ReadPolicy()
	if err != nil {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "草稿无效"}
	}
	var doc yaml.Node
	var parsed api.M
	dec := yaml.NewDecoder(bytes.NewReader(rawBytes))
	if dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF || doc.Decode(&parsed) != nil || parsed == nil {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "草稿 YAML 解析失败"}
	}
	root := yamlMapNode(&doc)
	if root == nil {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "草稿根节点必须是映射对象"}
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
		return nil, fail
	}
	if fail := checkList(regionsListNode, "region"); fail != nil {
		return nil, fail
	}
	if targetGroupNode == nil {
		return nil, &api.Failure{Status: http.StatusNotFound, Detail: "未找到要重命名的策略组"}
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
			counts["advanced_policy"] += replaceRouteRulesAST(yamlMapGet(dnsNode, "rules"), oldName, newName)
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

	// 先对修改后的结构做类型校验，再做默认空值清理（保持与 PUT /api/policy 完全一致的布尔/URL 校验契约）
	var preClean api.M
	if doc.Decode(&preClean) != nil || preClean == nil {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "更新后的 YAML 解析失败"}
	}
	if err := ValidateGroupIcons(preClean); err != nil {
		return nil, &api.Failure{Status: http.StatusUnprocessableEntity, Detail: err.Error()}
	}
	normalizeDraftIcons(root)

	outPolicyBytes, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "YAML 序列化失败"}
	}
	var verifyDoc yaml.Node
	var verifyMap api.M
	vdec := yaml.NewDecoder(bytes.NewReader(outPolicyBytes))
	if vdec.Decode(&verifyDoc) != nil || vdec.Decode(new(yaml.Node)) != io.EOF ||
		verifyDoc.Decode(&verifyMap) != nil || verifyMap == nil {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "YAML 解析或写入失败"}
	}

	// 准备外部关联文件暂存事务（全部在内存中完成解析、冲突预检与序列化，未全部通过前不落盘）
	var staged []stagedFileWrite
	if newName != oldName {
		extStaged, fail := stageExternalGroupRename(s, oldName, newName, counts, time.Now().UTC())
		if fail != nil {
			return nil, fail
		}
		staged = extStaged
	}

	// 提交写入：先写 policy.yaml，再依次写需要变更的外部关联文件；任何一步失败立即逆序原样回滚全部文件！
	policyPath := filepath.Join(s.DataDir, "policy.yaml")
	if err := s.WritePolicy(outPolicyBytes); err != nil {
		_ = store.AtomicWrite(policyPath, rawBytes)
		return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "草稿写入失败"}
	}
	for i, item := range staged {
		if err := store.AtomicWrite(item.path, item.nextBytes); err != nil {
			for j := i; j >= 0; j-- {
				_ = store.AtomicWrite(staged[j].path, staged[j].origBytes)
			}
			_ = store.AtomicWrite(policyPath, rawBytes)
			return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "关联配置同步写入失败，已回滚本次重命名"}
		}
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
	}, nil
}

func stageOptionalJSONFile(path string, target any) ([]byte, bool, *api.Failure) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil || json.Unmarshal(raw, target) != nil {
		return nil, false, &api.Failure{Status: http.StatusInternalServerError, Detail: "读取关联配置文件失败"}
	}
	return raw, true, nil
}

func stageExternalGroupRename(
	s *api.State,
	oldName, newName string,
	counts map[string]int,
	now time.Time,
) ([]stagedFileWrite, *api.Failure) {
	var staged []stagedFileWrite

	// 1. device_boosts.json：检查是否存在未过期的活跃加速引用；仅同步已过期记录
	boostPath := filepath.Join(s.SecretsDir, "device_boosts.json")
	var boostList []api.M
	if origBoost, exists, fail := stageOptionalJSONFile(boostPath, &boostList); fail != nil {
		return nil, fail
	} else if exists {
		boostHits := 0
		for _, item := range boostList {
			if item == nil || api.S(item, "target_outbound") != oldName {
				continue
			}
			if expStr := api.S(item, "expires_at"); expStr != "" {
				if exp, err := time.Parse(time.RFC3339Nano, expStr); err == nil && exp.After(now) {
					return nil, &api.Failure{
						Status: http.StatusConflict,
						Detail: "当前有生效中的设备临时加速正在使用该策略组，请先在设备中心调整或结束后再重命名",
					}
				}
			}
			item["target_outbound"] = newName
			boostHits++
		}
		if boostHits > 0 {
			nextBytes, err := marshalIndentedJSON(boostList)
			if err != nil {
				return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "序列化临时加速配置失败"}
			}
			counts["device_boosts"] = boostHits
			staged = append(staged, stagedFileWrite{path: boostPath, origBytes: origBoost, nextBytes: nextBytes})
		}
	}

	// 2. nodes.json：校验不与已启用自建节点（含重名后缀有效标签）重名，并同步节点前置中转 detour
	nodesPath := filepath.Join(s.SecretsDir, "nodes.json")
	var nodesDoc api.M
	if origNodes, exists, fail := stageOptionalJSONFile(nodesPath, &nodesDoc); fail != nil {
		return nil, fail
	} else if exists && nodesDoc != nil {
		nodeHits := 0
		seenManualTags := map[string]bool{}
		for _, item := range api.Arr(nodesDoc["nodes"]) {
			rec := api.Obj(item)
			ob := api.Obj(rec["outbound"])
			if ob == nil {
				continue
			}
			if rec["enabled"] != false {
				base := api.Or(api.S(ob, "tag"), "node")
				effTag := base
				for i := 2; seenManualTags[effTag]; i++ {
					effTag = fmt.Sprintf("%s #%d", base, i)
				}
				seenManualTags[effTag] = true
				if effTag == newName {
					return nil, &api.Failure{
						Status: http.StatusConflict,
						Detail: "该名称与现有自建节点重名，请换用其他名称",
					}
				}
			}
			if api.S(ob, "detour") == oldName {
				ob["detour"] = newName
				nodeHits++
			}
		}
		if nodeHits > 0 {
			nextBytes, err := marshalIndentedJSON(nodesDoc)
			if err != nil {
				return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "序列化节点配置失败"}
			}
			counts["nodes_detour"] = nodeHits
			staged = append(staged, stagedFileWrite{path: nodesPath, origBytes: origNodes, nextBytes: nextBytes})
		}
	}

	// 3. singbox-overlay.json（或历史 singbox-momo-overlay.json）
	overlayPath, err := s.OverlayPath()
	if err != nil {
		return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "读取网关覆写路径失败"}
	}
	var sbOverlay api.M
	if origSB, exists, fail := stageOptionalJSONFile(overlayPath, &sbOverlay); fail != nil {
		return nil, fail
	} else if exists && sbOverlay != nil {
		sbHits := 0
		sbHits += replaceMapRouteRules(api.Arr(sbOverlay["route_prepend_rules"]), oldName, newName)
		sbHits += replaceMapRouteRules(api.Arr(sbOverlay["rules_prepend"]), oldName, newName)
		if routeObj := api.Obj(sbOverlay["route"]); routeObj != nil {
			sbHits += replaceMapRouteRules(api.Arr(routeObj["rules"]), oldName, newName)
			for _, item := range api.Arr(routeObj["rule_set"]) {
				if rs := api.Obj(item); rs != nil && api.S(rs, "download_detour") == oldName {
					rs["download_detour"] = newName
					sbHits++
				}
			}
		}
		for _, item := range api.Arr(sbOverlay["http_clients"]) {
			if hc := api.Obj(item); hc != nil && api.S(hc, "detour") == oldName {
				hc["detour"] = newName
				sbHits++
			}
		}
		if dnsObj := api.Obj(sbOverlay["dns"]); dnsObj != nil {
			if servers := api.Obj(dnsObj["servers"]); servers != nil {
				for _, v := range servers {
					if srv := api.Obj(v); srv != nil && api.S(srv, "detour") == oldName {
						srv["detour"] = newName
						sbHits++
					}
				}
			}
			sbHits += replaceMapRouteRules(api.Arr(dnsObj["rules"]), oldName, newName)
			for _, item := range api.Arr(dnsObj["rule_set"]) {
				if rs := api.Obj(item); rs != nil && api.S(rs, "download_detour") == oldName {
					rs["download_detour"] = newName
					sbHits++
				}
			}
		}
		if sbHits > 0 {
			nextBytes, err := marshalIndentedJSON(sbOverlay)
			if err != nil {
				return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "序列化网关覆写配置失败"}
			}
			counts["singbox_overlay"] = sbHits
			staged = append(staged, stagedFileWrite{path: overlayPath, origBytes: origSB, nextBytes: nextBytes})
		}
	}

	// 4. client-overlay.json
	clientPath := filepath.Join(s.SecretsDir, "client-overlay.json")
	var clientOverlay api.M
	if origClient, exists, fail := stageOptionalJSONFile(clientPath, &clientOverlay); fail != nil {
		return nil, fail
	} else if exists && clientOverlay != nil {
		clHits := 0
		for _, item := range api.Arr(clientOverlay["groups"]) {
			g := api.Obj(item)
			if g == nil {
				continue
			}
			if api.S(g, "id") == oldName {
				g["id"] = newName
				clHits++
			}
			if children, n := replaceStringListRef(api.Arr(g["children"]), oldName, newName); n > 0 {
				g["children"] = children
				clHits += n
			}
		}
		if gov := api.Obj(clientOverlay["group_overrides"]); gov != nil {
			for _, target := range []string{"surge", "clash"} {
				tmap := api.Obj(gov[target])
				if tmap == nil {
					continue
				}
				if val, hasOld := tmap[oldName]; hasOld {
					if _, hasNew := tmap[newName]; hasNew {
						return nil, &api.Failure{
							Status: http.StatusConflict,
							Detail: "客户端覆写配置中已存在同名策略组，请先清理冲突覆写后再重命名",
						}
					}
					delete(tmap, oldName)
					tmap[newName] = val
					clHits++
				}
				for _, v := range tmap {
					sub := api.Obj(v)
					if sub == nil {
						continue
					}
					if children, n := replaceStringListRef(api.Arr(sub["children"]), oldName, newName); n > 0 {
						sub["children"] = children
						clHits += n
					}
				}
			}
		}
		clHits += replaceMapRouteRules(api.Arr(clientOverlay["rules_prepend"]), oldName, newName)
		clHits += replaceMapRouteRules(api.Arr(clientOverlay["route_prepend_rules"]), oldName, newName)
		if surgeObj := api.Obj(clientOverlay["surge"]); surgeObj != nil {
			if extraGroups := api.Arr(surgeObj["extra_groups"]); len(extraGroups) > 0 {
				for i, raw := range extraGroups {
					if line, ok := raw.(string); ok {
						if nextLine, n := rewriteSurgeExtraGroupRef(line, oldName, newName); n > 0 {
							extraGroups[i] = nextLine
							clHits += n
						}
					}
				}
			}
			for _, ruleKey := range []string{"extra_rules", "extra_rules_prepend", "process_rules"} {
				ruleLines := api.Arr(surgeObj[ruleKey])
				for i, raw := range ruleLines {
					line, ok := raw.(string)
					if !ok {
						continue
					}
					if nextLine, n := rewriteSurgeExtraRuleRef(line, oldName, newName); n > 0 {
						ruleLines[i] = nextLine
						clHits += n
					}
				}
			}
		}
		if clHits > 0 {
			nextBytes, err := marshalIndentedJSON(clientOverlay)
			if err != nil {
				return nil, &api.Failure{Status: http.StatusInternalServerError, Detail: "序列化客户端覆写配置失败"}
			}
			counts["client_overlay"] = clHits
			staged = append(staged, stagedFileWrite{path: clientPath, origBytes: origClient, nextBytes: nextBytes})
		}
	}

	return staged, nil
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
