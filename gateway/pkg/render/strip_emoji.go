package render

import (
	"strings"
	"unicode"
)

func validStrippedGroupName(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name ||
		omitDetour[strings.ToLower(trimmed)] || !NodeDetourTarget(name) ||
		strings.HasPrefix(name, "#") || strings.HasPrefix(name, ";") ||
		strings.ContainsAny(name, ",=\"'") {
		return false
	}
	return strings.IndexFunc(name, unicode.IsControl) < 0
}

func quoteSurgePolicyIfNeeded(name string) string {
	if strings.ContainsAny(name, ",=\"'") || strings.TrimSpace(name) != name {
		return `"` + strings.ReplaceAll(name, `"`, `\"`) + `"`
	}
	return name
}

func unquotePolicyToken(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func rawGroupEffectiveIcon(g group, iconCfg obj) (hasIcon bool, autoIcon string) {
	for _, opt := range g.options {
		if k, v := assignment(opt); strings.EqualFold(k, "icon-url") {
			icon := strings.TrimSpace(unquotePolicyToken(v))
			return icon != "" && (ValidateGroupIconURL(icon) || ValidateSurgeGroupIcon(icon)), ""
		}
	}
	resolved := resolveGroupIconFor("surge", g.id, g.kind, "", iconCfg)
	return resolved != "", resolved
}

func (j job) collectOccupiedNames(groups []obj, raw []group, clashProxies []obj) set {
	taken := names(
		"DIRECT", "REJECT", "REJECT-DROP", "REJECT-TINYGIF", "REJECT-NO-DROP",
		"COMPATIBLE", "PASS", "GLOBAL",
	)
	taken.add(tags(j.nodes)...)
	for _, p := range j.overlayProxies() {
		if p.name != "" {
			taken.add(p.name)
		}
	}
	for _, p := range clashProxies {
		if name := p.s("name"); name != "" {
			taken.add(name)
		}
	}
	for _, g := range groups {
		if name := g.s("name"); name != "" {
			taken.add(name)
		}
	}
	for _, g := range raw {
		if g.id != "" {
			taken.add(g.id)
		}
	}
	return taken
}

// buildEmojiStripMap 为当前导出端（surge / clash）构建有图标策略组的前缀 Emoji 剥离映射表。
// 仅当 group_icons.strip_emoji 为 true、当前策略组在该端实际产出了非空图标、
// 且剥离后的名称不与任何现有节点、保留字或其他策略组碰撞时才执行剥离。
func (j job) buildEmojiStripMap(groups []obj, raw []group, rawHasIcon []bool, clashProxies []obj) map[string]string {
	iconCfg := j.cfg.sub("group_icons")
	if !iconCfg.yes("strip_emoji") || (j.target != "surge" && j.target != "clash") {
		return nil
	}
	taken := j.collectOccupiedNames(groups, raw, clashProxies)
	renameMap := map[string]string{}
	tryStrip := func(orig string) {
		if orig == "" || renameMap[orig] != "" {
			return
		}
		stripped := StripLeadingGroupEmoji(orig)
		if stripped == "" || stripped == orig || !validStrippedGroupName(stripped) || taken[stripped] {
			return
		}
		renameMap[orig] = stripped
		taken.add(stripped)
	}
	for _, g := range groups {
		if g.s("icon") != "" {
			tryStrip(g.s("name"))
		}
	}
	for i, g := range raw {
		if i < len(rawHasIcon) && rawHasIcon[i] {
			tryStrip(g.id)
		}
	}
	if len(renameMap) == 0 {
		return nil
	}
	return renameMap
}

func rewriteIncludeOtherGroupOption(opt string, renameMap map[string]string) string {
	k, v := assignment(opt)
	if !strings.EqualFold(k, "include-other-group") {
		return opt
	}
	trimmed := strings.TrimSpace(v)
	quoted := len(trimmed) >= 2 && ((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\''))
	inner := unquotePolicyToken(trimmed)
	if inner == "" {
		return opt
	}
	parts := strings.Split(inner, ",")
	changed := false
	for i, p := range parts {
		name := unquotePolicyToken(p)
		if nn := renameMap[name]; nn != "" {
			parts[i] = nn
			changed = true
		} else {
			parts[i] = strings.TrimSpace(p)
		}
	}
	if !changed {
		return opt
	}
	joined := strings.Join(parts, ", ")
	if quoted || len(parts) > 1 {
		return `include-other-group="` + joined + `"`
	}
	return "include-other-group=" + joined
}

func rewriteSubnetGroupLine(line string, renameMap map[string]string) string {
	id, rhs := assignment(line)
	if id == "" {
		return line
	}
	if nn := renameMap[id]; nn != "" {
		id = nn
	}
	var segs []string
	for rhs != "" {
		token, rest, _ := CutSurgeField(rhs, ',')
		rhs = rest
		seg := strings.TrimSpace(token)
		if seg == "" {
			continue
		}
		if len(segs) == 0 {
			segs = append(segs, seg)
			continue
		}
		if eq := unquoted(seg, '='); eq > 0 {
			lhs := strings.TrimSpace(seg[:eq])
			low := strings.ToLower(lhs)
			if low != "icon-url" && low != "hidden" && low != "no-alert" {
				target := unquotePolicyToken(seg[eq+1:])
				if nn := renameMap[target]; nn != "" {
					seg = lhs + " = " + quoteSurgePolicyIfNeeded(nn)
				}
			}
		}
		segs = append(segs, seg)
	}
	return id + " = " + strings.Join(segs, ", ")
}

func rewriteSurgeProxyUnderlying(line string, renameMap map[string]string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") || !strings.Contains(strings.ToLower(s), "underlying-proxy") {
		return line
	}
	name, rhs := assignment(line)
	if name == "" {
		return line
	}
	var segs []string
	changed := false
	for rhs != "" {
		token, rest, _ := CutSurgeField(rhs, ',')
		rhs = rest
		seg := strings.TrimSpace(token)
		if k, v := assignment(seg); strings.EqualFold(k, "underlying-proxy") {
			target := unquotePolicyToken(v)
			if nn := renameMap[target]; nn != "" {
				seg = "underlying-proxy=" + quoteSurgePolicyIfNeeded(nn)
				changed = true
			}
		}
		segs = append(segs, seg)
	}
	if !changed {
		return line
	}
	return name + " = " + strings.Join(segs, ", ")
}

func canOpenRuleQuote(s string, idx int) bool {
	for j := idx - 1; j >= 0; j-- {
		switch s[j] {
		case ' ', '\t':
			continue
		case ',', '(', '=':
			return true
		default:
			return false
		}
	}
	return true
}

func splitTrailingRuleComment(line string) (body, comment string) {
	var quote byte
	for i := 0; i+2 < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if (c == '"' || c == '\'') && canOpenRuleQuote(line, i) {
			quote = c
			continue
		}
		if (c == ' ' || c == '\t') && line[i+1] == '/' && line[i+2] == '/' {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

func splitTopLevelRuleFields(s string) []string {
	var fields []string
	var quote byte
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			if canOpenRuleQuote(s, i) {
				quote = c
			}
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				fields = append(fields, s[start:i])
				start = i + 1
			}
		}
	}
	fields = append(fields, s[start:])
	return fields
}

func rewriteRulePolicy(line string, renameMap map[string]string, quoteSpecial bool) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return line
	}
	body, comment := splitTrailingRuleComment(line)
	fields := splitTopLevelRuleFields(body)
	if len(fields) < 2 {
		return line
	}
	kind := strings.ToUpper(strings.TrimSpace(fields[0]))
	idx := 2
	if kind == "FINAL" || kind == "MATCH" {
		idx = 1
	}
	if len(fields) <= idx {
		return line
	}
	target := unquotePolicyToken(fields[idx])
	nn := renameMap[target]
	if nn == "" {
		return line
	}
	if quoteSpecial {
		fields[idx] = quoteSurgePolicyIfNeeded(nn)
	} else {
		fields[idx] = nn
	}
	return strings.Join(fields, ",") + comment
}

func applyClientGroupRenames(
	renameMap map[string]string,
	groups []obj,
	raw []group,
	known set,
	rules []string,
	clashProxies []obj,
	providers obj,
	quoteSurge bool,
) {
	if len(renameMap) == 0 {
		return
	}
	for _, g := range groups {
		if nn := renameMap[g.s("name")]; nn != "" {
			g.set("name", nn)
		}
		if proxies, ok := g.get("proxies").([]string); ok {
			next := make([]string, len(proxies))
			for i, m := range proxies {
				if nn := renameMap[m]; nn != "" {
					next[i] = nn
				} else {
					next[i] = m
				}
			}
			g.set("proxies", next)
		}
	}
	for i := range raw {
		if nn := renameMap[raw[i].id]; nn != "" {
			raw[i].id = nn
		}
		if raw[i].subnet {
			raw[i].line = rewriteSubnetGroupLine(raw[i].line, renameMap)
			continue
		}
		for k, m := range raw[i].children {
			if nn := renameMap[m]; nn != "" {
				raw[i].children[k] = nn
			}
		}
		for k, opt := range raw[i].options {
			raw[i].options[k] = rewriteIncludeOtherGroupOption(opt, renameMap)
		}
	}
	for oldName := range renameMap {
		delete(known, oldName)
	}
	for _, newName := range renameMap {
		known.add(newName)
	}
	for i, r := range rules {
		rules[i] = rewriteRulePolicy(r, renameMap, quoteSurge)
	}
	for _, p := range clashProxies {
		if nn := renameMap[p.s("dialer-proxy")]; nn != "" {
			p.set("dialer-proxy", nn)
		}
	}
	if providers != nil {
		for _, k := range providers.keys {
			if p := providers.sub(k); p != nil {
				if nn := renameMap[p.s("proxy")]; nn != "" {
					p.set("proxy", nn)
				}
			}
		}
	}
}
