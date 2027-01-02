// Package compiler translates editable policy into the renderer's rules schema.
package compiler

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/pkg/render"
)

const (
	direct = "🎯 全球直连"
	manual = "🐸 手动选择"
	auto   = "♻️ 自动选择"
	helper = "🍃 延迟辅助"
)

var fields = []string{"domain", "domain_suffix", "domain_keyword"}
var geo = []string{"geosite", "geoip", "geoip-lite"}
var duration = regexp.MustCompile(`^(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h|d))+$`)
var positive = regexp.MustCompile("[1-9]")
var mac = regexp.MustCompile("^([a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$")
var hostname = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9._-]{0,251}[a-zA-Z0-9])?$")
var lease = regexp.MustCompile("^/[a-zA-Z0-9_./-]+$")

func validCustomRulesetURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == ',' || r == '"' || r == '\'' || r == '`' {
			return "", false
		}
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	if p := u.Port(); p != "" {
		portNum, err := strconv.Atoi(p)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", false
		}
	}
	return s, true
}

func optionalStringField(m api.M, key string) (val string, present, ok bool) {
	if m == nil {
		return "", false, true
	}
	raw, exists := m[key]
	if !exists || raw == nil {
		return "", false, true
	}
	s, isStr := raw.(string)
	return s, true, isStr
}

func isMrsRuleset(customObj, urlsObj api.M) bool {
	if strings.EqualFold(strings.TrimSpace(api.S(customObj, "format")), "mrs") {
		return true
	}
	cl := strings.TrimSpace(api.S(urlsObj, "clash"))
	if cl == "" {
		return false
	}
	if u, err := url.Parse(cl); err == nil {
		return strings.HasSuffix(strings.ToLower(u.Path), ".mrs")
	}
	return strings.HasSuffix(strings.ToLower(cl), ".mrs")
}

func validCustomFormat(s string) bool {
	return s == "yaml" || s == "mrs" || s == "text"
}

func validCustomBehavior(s string) bool {
	return s == "domain" || s == "ipcidr" || s == "classical"
}

func norm(t string) string {
	if t == "DIRECT" {
		return direct
	}
	return t
}

func kind(m api.M) string {
	if _, ok := m["custom"]; ok {
		return "custom"
	}
	for _, k := range fields {
		if _, ok := m[k]; ok {
			return "inline"
		}
	}
	for _, k := range geo {
		if _, ok := m[k]; ok {
			return k
		}
	}
	if conditional(m) {
		return "advanced"
	}
	return "unknown"
}

func ident(m api.M, i int) string {
	return api.Or(api.S(m, "tag"), api.S(m, "geosite"), api.S(m, "geoip"), api.S(m, "geoip-lite"), fmt.Sprintf("routes[%d]", i))
}

type Result struct {
	downloadOptions render.DownloadOptions
	OK              bool     `json:"ok"`
	Errors          []string `json:"errors"`
	Warnings        []string `json:"warnings"`
	Stats           api.M    `json:"stats"`
	Rules           api.M    `json:"-"`
}

func (c *Result) bad(s string, a ...any) { c.Errors = append(c.Errors, fmt.Sprintf(s, a...)) }

// NodeDetours supplies the node editor with the same normalized groups used
// for publishing, independently of unrelated draft validation errors.
func NodeDetours(p api.M, nodes []api.M, targetCompat ...any) render.DetourReport {
	return render.AnalyzeDetours(Compile(p).Rules, nodes, targetCompat...)
}

// NodeDetoursFor binds NodeDetours to the last confirmed gateway compatibility snapshot.
func NodeDetoursFor(s *api.State) func(api.M, []api.M) render.DetourReport {
	return func(p api.M, nodes []api.M) render.DetourReport {
		return NodeDetours(p, nodes, kernelcaps.CachedCompat(s))
	}
}

func (c *Result) list(m api.M, k string, required bool) []any {
	a, ok := m[k].([]any)
	if !ok && (required || m[k] != nil) {
		c.bad("%s 必须是列表", k)
	}
	return a
}

func (c *Result) object(m api.M, k string) api.M {
	v := api.Obj(m[k])
	if v == nil {
		if m[k] != nil {
			c.bad("%s 必须是映射对象", k)
		}
		return api.M{}
	}
	return v
}

func (c *Result) bools(m api.M, ks ...string) {
	for _, k := range ks {
		if _, ok := m[k].(bool); !ok && m[k] != nil {
			c.bad("%s 必须是布尔值", k)
		}
	}
}

// ValidateGroupIcons is shared by draft writes and publish preflight.
// Keep diagnostics independent of user-supplied URLs and override keys.
func ValidateGroupIcons(p api.M) error {
	cfg := api.Obj(p["group_icons"])
	if _, exists := p["group_icons"]; exists && cfg == nil {
		return fmt.Errorf("group_icons 必须是映射对象")
	}
	if v, exists := cfg["auto_match"]; exists {
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("group_icons.auto_match 必须是布尔值")
		}
	}
	if v, exists := cfg["clash_b1_icons"]; exists {
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("group_icons.clash_b1_icons 必须是布尔值")
		}
	}
	if v, exists := cfg["strip_emoji"]; exists {
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("group_icons.strip_emoji 必须是布尔值")
		}
	}
	if v, exists := cfg["preset"]; exists {
		if s, ok := v.(string); !ok || !render.ValidateGroupIconPreset(s) {
			return fmt.Errorf("group_icons.preset 仅支持 qure、clash-verge 或空字符串")
		}
	}
	if v, exists := cfg["surge_mode"]; exists {
		if s, ok := v.(string); !ok || !render.ValidateGroupIconSurgeMode(s) {
			return fmt.Errorf("group_icons.surge_mode 仅支持 image、native 或空字符串")
		}
	}
	if v, exists := cfg["base_url"]; exists {
		if s, ok := v.(string); !ok || s != "" && !render.ValidateGroupIconBaseURL(s) {
			return fmt.Errorf("group_icons.base_url 无效，请使用不含查询参数的 HTTP(S) 前缀")
		}
	}
	if v, exists := cfg["emoji_base_url"]; exists {
		if s, ok := v.(string); !ok || s != "" && !render.ValidateGroupIconBaseURL(s) {
			return fmt.Errorf("group_icons.emoji_base_url 无效，请使用不含查询参数的 HTTP(S) 前缀")
		}
	}
	if v, exists := cfg["system_overrides"]; exists {
		if api.Obj(v) == nil {
			return fmt.Errorf("group_icons.system_overrides 必须是映射对象")
		}
		for name, icon := range api.Obj(v) {
			if strings.TrimSpace(name) == "" || !render.ValidateGroupIconSpec(icon) {
				return fmt.Errorf("group_icons.system_overrides 组名或图标无效")
			}
		}
	}
	for _, list := range []struct {
		path  string
		items []any
	}{
		{"regions.list", api.Arr(api.Obj(p["regions"])["list"])},
		{"scenes", api.Arr(p["scenes"])},
	} {
		for i, item := range list.items {
			if icon, exists := api.Obj(item)["icon"]; exists && !render.ValidateGroupIconSpec(icon) {
				return fmt.Errorf("%s[%d].icon 无效，请使用 HTTP(S) 地址、内置预设（preset:<id>）、Surge 内置图标（B1:: / EMOJI:: / SF::）、分端对象（{ surge, clash }）、none 或空字符串", list.path, i)
			}
		}
	}
	return nil
}

func normalizedIconString(raw string) string {
	if strings.EqualFold(raw, render.GroupIconNone) {
		return render.GroupIconNone
	}
	return raw
}

func normalizedIcon(value any) any {
	switch v := value.(type) {
	case string:
		normed := normalizedIconString(v)
		if normed == "" {
			return nil
		}
		return normed
	case api.M:
		if v == nil {
			return nil
		}
		out := api.M{}
		for _, key := range []string{"surge", "clash"} {
			if raw, ok := v[key].(string); ok {
				if normed := normalizedIconString(raw); normed != "" {
					out[key] = normed
				}
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		return nil
	}
}

func compiledIcons(cfg api.M) api.M {
	out := api.M{}
	if cfg["auto_match"] == true {
		out["auto_match"] = true
	}
	if cfg["clash_b1_icons"] == true {
		out["clash_b1_icons"] = true
	}
	if cfg["strip_emoji"] == true {
		out["strip_emoji"] = true
	}
	for _, key := range []string{"preset", "base_url", "surge_mode", "emoji_base_url"} {
		if value := api.S(cfg, key); value != "" {
			out[key] = value
		}
	}
	overrides := api.M{}
	for name, value := range api.Obj(cfg["system_overrides"]) {
		if render.ValidateGroupIconSpec(value) {
			if icon := normalizedIcon(value); icon != nil {
				overrides[name] = icon
			}
		}
	}
	if len(overrides) != 0 {
		out["system_overrides"] = overrides
	}
	return out
}

func parsePositiveIntInRange(v any, minVal, maxVal int) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, n >= minVal && n <= maxVal
	case int64:
		return int(n), n >= int64(minVal) && n <= int64(maxVal)
	case float64:
		if float64(int(n)) != n {
			return 0, false
		}
		return int(n), int(n) >= minVal && int(n) <= maxVal
	default:
		return 0, false
	}
}

func parseBoundedDuration(v any, minD, maxD time.Duration) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	d, err := time.ParseDuration(s)
	if err != nil || d < minD || d > maxD {
		return "", false
	}
	return s, true
}

func (c *Result) probe(m api.M, t string) api.M {
	defaultType := t
	rawType := api.S(m, "type")
	switch typ := strings.ToLower(strings.TrimSpace(rawType)); typ {
	case "urltest", "url-test":
		t = "urltest"
	case "fallback":
		t = "fallback"
	case "selector", "select":
		t = "selector"
	case "smart":
		if defaultType == "fallback" {
			t = "smart"
		} else {
			c.bad("场景 %s 不支持 smart 类型，smart 仅适用于地区组与 ♻️ 自动选择", api.S(m, "name"))
		}
	default:
		if defaultType == "fallback" && strings.TrimSpace(rawType) != "" {
			c.Warnings = append(c.Warnings, fmt.Sprintf("区域 %s 的 type %q 未知，已按 fallback 处理", api.S(m, "name"), rawType))
		}
	}
	g := api.M{"id": api.S(m, "name"), "type": t}
	if raw, exists := m["icon"]; exists && render.ValidateGroupIconSpec(raw) {
		if icon := normalizedIcon(raw); icon != nil {
			g["icon"] = icon
		}
	}
	if t != "selector" && m["url"] != nil && m["url"] != "" {
		v, _ := m["url"].(string)
		if !config.ValidDelayURL(v) {
			c.bad("策略组 %s URL 无效", api.S(m, "name"))
		} else {
			g["url"] = v
		}
	}
	return g
}

// Compile accepts an optional snapshot of enabled outbounds. Policy-only
// callers can validate group names without access to private node data.
func Compile(p api.M, snapshot ...[]api.M) Result {
	if len(snapshot) == 0 {
		return compile(p, nil)
	}
	return compile(p, &nodeparser.Inventory{Nodes: snapshot[0]})
}

func compile(p api.M, snapshot *nodeparser.Inventory, targetCompat ...any) Result {
	c := Result{Errors: []string{}, Warnings: []string{}}
	var icons api.M
	if err := ValidateGroupIcons(p); err != nil {
		c.bad("%s", err)
	} else {
		icons = compiledIcons(api.Obj(p["group_icons"]))
	}
	devices := map[string]bool{}
	for k, v := range c.object(p, "devices") {
		if api.Obj(v) == nil {
			c.bad("设备 %s 配置必须为映射对象", k)
		} else if clients := c.list(api.Obj(v), "clients", false); len(clients) != len(api.Strings(clients)) {
			c.bad("设备 %s 客户端列表无效", k)
		}
		id := strings.ToLower(k)
		if !api.Device(k) || devices[id] {
			c.bad("设备 ID 非法或重复：%s", k)
		}
		devices[id] = true
	}
	reg := c.object(p, "regions")
	rs := c.list(reg, "list", true)
	ss := c.list(p, "scenes", true)
	known := map[string]bool{direct: true, "REJECT": true, auto: true, manual: true}
	region := map[string]bool{auto: true, manual: true}
	used := map[string]bool{}
	enabledManual := map[string]bool{}
	if snapshot != nil {
		for _, n := range snapshot.Nodes {
			tag := api.S(n, "tag")
			if tag != "" && !snapshot.Subscribed[tag] {
				enabledManual[tag] = true
			}
		}
	}
	for _, v := range slices.Concat(rs, ss) {
		n := api.S(api.Obj(v), "name")
		if n == "" || known[n] {
			c.bad("名称为空或重名：%s", n)
		} else if enabledManual[n] {
			c.bad("策略组「%s」与已启用自建节点重名，请更换名称以避免遮蔽", n)
		}
		known[n] = true
	}
	// 已启用的自建节点（不含外部订阅节点）可直接作为场景组候选出口，排除系统保留项、非法符号与现有分组重名。
	manualNodes := map[string]bool{}
	for tag := range enabledManual {
		if !known[tag] && render.NodeDetourTarget(tag) {
			manualNodes[tag] = true
		}
	}
	regions, groups, rules := []api.M{}, []api.M{}, []api.M{}
	for _, v := range rs {
		m := api.Obj(v)
		g := c.probe(m, "fallback")
		region[api.S(m, "name")] = true
		for _, k := range []string{"filter", "prefer"} {
			x := api.S(m, k)
			if k == "prefer" && x == "" {
				continue
			}
			if _, ok := render.Filter(x); !ok {
				c.bad("区域 %s %s 正则无效", api.S(m, "name"), k)
			}
			g[k] = x
		}
		if g["type"] != "selector" {
			if raw, exists := m["interval"]; exists && raw != nil {
				if str, ok := raw.(string); !ok {
					c.bad("区域 %s interval 无效，须在 10s 到 1h 之间", api.S(m, "name"))
				} else if strings.TrimSpace(str) != "" {
					if iv, ok := parseBoundedDuration(str, 10*time.Second, time.Hour); ok {
						g["interval"] = iv
					} else {
						c.bad("区域 %s interval 无效，须在 10s 到 1h 之间", api.S(m, "name"))
					}
				} else {
					g["interval"] = api.Default(reg["probe_interval"], "60s")
				}
			} else {
				g["interval"] = api.Default(reg["probe_interval"], "60s")
			}
		}
		regions = append(regions, g)
	}
	fallbackCfg := api.M{}
	if v, exists := reg["fallback_max_failed"]; exists && v != nil {
		if n, ok := parsePositiveIntInRange(v, 1, 10); ok {
			fallbackCfg["max_failed_times"] = n
		} else {
			c.bad("regions.fallback_max_failed 必须是 1 到 10 的整数")
		}
	}
	if v, exists := reg["fallback_recover_times"]; exists && v != nil {
		if n, ok := parsePositiveIntInRange(v, 1, 10); ok {
			fallbackCfg["recover_success_times"] = n
		} else {
			c.bad("regions.fallback_recover_times 必须是 1 到 10 的整数")
		}
	}
	if v, exists := reg["fallback_cooldown"]; exists && v != nil {
		if str, ok := v.(string); !ok {
			c.bad("regions.fallback_cooldown 必须是 1s 到 1h 的有效时长")
		} else if strings.TrimSpace(str) != "" {
			if cd, ok := parseBoundedDuration(str, time.Second, time.Hour); ok {
				fallbackCfg["switch_cooldown"] = cd
			} else {
				c.bad("regions.fallback_cooldown 必须是 1s 到 1h 的有效时长")
			}
		}
	}
	if v, exists := reg["fallback_auto_failback"]; exists && v != nil {
		if b, ok := v.(bool); ok {
			fallbackCfg["auto_failback"] = b
		} else {
			c.bad("regions.fallback_auto_failback 必须是布尔值")
		}
	}
	autoType := "urltest"
	if v, exists := reg["auto_type"]; exists && v != nil {
		if str, ok := v.(string); !ok {
			c.bad("regions.auto_type 必须是 urltest 或 smart")
		} else {
			switch strings.ToLower(strings.TrimSpace(str)) {
			case "", "urltest", "url-test":
				autoType = "urltest"
			case "smart":
				autoType = "smart"
			default:
				c.bad("regions.auto_type 仅支持 urltest 或 smart")
			}
		}
	}
	regions = append(regions, api.M{"id": manual, "type": "selector", "filter": ".*"}, api.M{
		"id":        auto,
		"type":      autoType,
		"filter":    ".*",
		"interval":  api.Default(reg["auto_interval"], "10m"),
		"tolerance": api.Default(reg["auto_tolerance"], 100),
	})
	graph := map[string][]string{}
	for _, v := range ss {
		m := api.Obj(v)
		n := api.S(m, "name")
		g := c.probe(m, "selector")
		opts := []string{}
		for _, o := range c.list(m, "options", true) {
			s := norm(api.Str(o))
			if !known[s] && !manualNodes[s] {
				c.bad("场景 %s 的选项 %s 不存在", n, s)
			}
			used[s] = true
			opts = append(opts, s)
		}
		if len(opts) == 0 {
			c.bad("场景 %s 的 options 不能为空", n)
		}
		graph[n] = opts
		g["children"] = opts
		if g["type"] != "selector" {
			if raw, exists := m["interval"]; exists && raw != nil {
				if str, ok := raw.(string); !ok {
					c.bad("场景 %s interval 无效，须在 10s 到 1h 之间", n)
				} else if strings.TrimSpace(str) != "" {
					if iv, ok := parseBoundedDuration(str, 10*time.Second, time.Hour); ok {
						g["interval"] = iv
					} else {
						c.bad("场景 %s interval 无效，须在 10s 到 1h 之间", n)
					}
				} else if g["type"] == "fallback" {
					g["interval"] = api.Default(reg["probe_interval"], "60s")
				}
			} else if g["type"] == "fallback" {
				g["interval"] = api.Default(reg["probe_interval"], "60s")
			}
		}
		groups = append(groups, g)
	}
	if Cycle(graph) {
		c.bad("场景存在循环引用")
	}
	defs := api.M{}
	register := func(tag string, d api.M) {
		if tag == "" || d == nil {
			c.bad("rule_set 缺少有效定义：%s", tag)
		} else if defs[tag] != nil && !reflect.DeepEqual(defs[tag], d) {
			c.bad("rule_set 定义冲突：%s", tag)
		} else {
			defs[tag] = d
		}
	}
	constraints := 0
	for i, v := range c.list(p, "routes", true) {
		m := api.Obj(v)
		k := kind(m)
		t := norm(api.S(m, "to"))
		if !known[t] {
			c.bad("路由 %s 的目标 %s 不存在", ident(m, i), t)
		}
		used[t] = true
		if region[t] {
			constraints++
		}
		r := api.M{"type": k}
		tag := api.S(m, "tag")
		switch k {
		case "custom":
			maps.Copy(r, c.object(m, k))
			// Only validated route-level fields may constrain a remote rule set.
			for _, key := range conditions {
				delete(r, key)
			}
			r["tag"] = tag
			r["type"] = k
			uObj := c.object(r, "urls")
			r["urls"] = uObj
			if sbRaw, sbPresent, sbIsStr := optionalStringField(uObj, "singbox"); sbPresent && !sbIsStr {
				c.bad("routes[%d] custom.urls.singbox 必须是字符串", i)
			} else if strings.TrimSpace(sbRaw) == "" {
				c.bad("rule_set 缺少有效定义：%s", tag)
			} else if cleanSB, ok := validCustomRulesetURL(sbRaw); !ok {
				c.bad("routes[%d] custom.urls.singbox 必须是有效的 HTTP(S) URL", i)
			} else {
				uObj["singbox"] = cleanSB
			}
			for _, cli := range []string{"clash", "surge"} {
				rawVal, present, isStr := optionalStringField(uObj, cli)
				if !present {
					continue
				}
				if !isStr {
					c.bad("routes[%d] custom.urls.%s 必须是字符串", i, cli)
					continue
				}
				if trimmedVal := strings.TrimSpace(rawVal); trimmedVal != "" {
					if cleanVal, ok := validCustomRulesetURL(trimmedVal); !ok {
						c.bad("routes[%d] custom.urls.%s 必须是有效的 HTTP(S) URL", i, cli)
					} else {
						uObj[cli] = cleanVal
					}
				} else {
					delete(uObj, cli)
				}
			}
			if rawFmt, present, isStr := optionalStringField(r, "format"); present {
				if !isStr {
					c.bad("routes[%d] custom.format 必须是字符串", i)
				} else if lowerFmt := strings.ToLower(strings.TrimSpace(rawFmt)); lowerFmt != "" {
					if !validCustomFormat(lowerFmt) {
						c.bad("routes[%d] custom.format 仅支持 yaml、mrs 或 text", i)
					} else {
						r["format"] = lowerFmt
					}
				} else {
					delete(r, "format")
				}
			}
			if rawBeh, present, isStr := optionalStringField(r, "behavior"); present {
				if !isStr {
					c.bad("routes[%d] custom.behavior 必须是字符串", i)
				} else if lowerBeh := strings.ToLower(strings.TrimSpace(rawBeh)); lowerBeh != "" {
					if !validCustomBehavior(lowerBeh) {
						c.bad("routes[%d] custom.behavior 仅支持 domain、ipcidr 或 classical", i)
					} else {
						r["behavior"] = lowerBeh
					}
				} else {
					delete(r, "behavior")
				}
			}
		case "inline":
			r["tag"] = tag
			for _, f := range fields {
				if m[f] != nil {
					a := c.list(m, f, false)
					if len(api.Strings(a)) != len(a) {
						c.bad("routes[%d].%s 必须是字符串列表", i, f)
					}
					r[f] = a
				}
			}
		case "advanced":
			// Native conditions need no rule set.
		case "unknown":
			c.bad("routes[%d] 无法识别", i)
			continue
		default:
			cat := api.S(m, k)
			if cat == "" {
				c.bad("routes[%d] 分类无效", i)
			}
			r["category"] = cat
			tag = k + "-" + cat
		}
		def := maps.Clone(r)
		if k == "inline" {
			payload := api.M{}
			for _, f := range fields {
				if len(api.Arr(r[f])) > 0 {
					payload[f] = r[f]
				}
			}
			def = api.M{"type": k, "tag": tag, "rules": []any{payload}}
		}
		if k != "advanced" {
			register(tag, def)
		}
		c.conditions(m, r, fmt.Sprintf("routes[%d]", i))
		r["outbound"] = t
		if m["surge"] != nil {
			r["surge"] = c.object(m, "surge")
		}
		rules = append(rules, r)
	}
	final := norm(api.S(p, "final"))
	if !known[final] {
		c.bad("final %s 不存在", final)
	}
	used[final] = true
	clients := c.clients(p, known, used)
	for _, client := range clients {
		if client["enabled"] != false {
			for _, cat := range api.Strings(api.Obj(client["match"])["geosite"]) {
				register("geosite-"+cat, api.M{"type": "geosite", "category": cat})
			}
		}
	}
	dns, route := c.object(p, "dns"), c.object(p, "route")
	c.dns(dns, route, defs, register)
	// Resolve references after registering all client, DNS and native sets.
	for _, client := range clients {
		for _, ref := range api.Strings(api.Obj(client["match"])["rule_set"]) {
			if defs[ref] == nil {
				c.bad("设备分流 %s 引用未定义的 rule_set：%s", client["tag"], ref)
			}
		}
	}
	c.Rules = api.M{
		"settings":      maps.Clone(c.object(p, "settings")),
		"dns":           dns,
		"regions":       regions,
		"groups":        groups,
		"rules":         rules,
		"client_routes": clients,
		"final":         final,
	}
	if len(icons) > 0 {
		c.Rules["group_icons"] = icons
	}
	if len(fallbackCfg) > 0 {
		c.Rules["fallback"] = fallbackCfg
	}
	settings := api.Obj(c.Rules["settings"])
	for _, key := range []string{"bittorrent_direct", "block_quic"} {
		if value, exists := settings[key]; exists {
			if _, ok := value.(bool); !ok {
				c.bad("settings.%s 必须是布尔值", key)
			}
		}
	}
	const key = "ruleset_download_detour"
	d := api.S(settings, key)
	if raw, exists := settings[key]; exists {
		if _, ok := raw.(string); !ok {
			c.bad("settings.%s 必须是字符串", key)
		}
	}
	settings[key] = d
	if snapshot != nil {
		nodes := snapshot.Nodes
		if slices.ContainsFunc(nodes, func(n api.M) bool {
			_, ok := n["detour"]
			return ok
		}) {
			report := render.AnalyzeDetours(c.Rules, nodes, targetCompat...)
			c.downloadOptions = report.Targets
			skipped := 0
			for _, n := range nodes {
				tag := api.S(n, "tag")
				if issue := report.Problems[tag]; issue != "" {
					if snapshot.Subscribed[tag] {
						skipped++
						continue
					}
					c.Errors = append(c.Errors, issue)
				}
				if via := api.S(n, "detour"); via != "" {
					used[via] = true
				}
			}
			if skipped > 0 {
				c.Warnings = append(c.Warnings, fmt.Sprintf("外部订阅中有 %d 个节点的前置中转不可用或形成循环依赖，已在渲染时跳过", skipped))
			}
			c.Warnings = append(c.Warnings, report.Warnings...)
		} else {
			c.downloadOptions = render.ResolveDownloadTargets(c.Rules, nodes, targetCompat...)
		}
	}
	if d != "" && norm(d) != direct {
		valid, single := known[d] || d == "GLOBAL" || d == helper, false
		if snapshot != nil {
			valid, single = c.downloadOptions.DownloadTarget(d)
		}
		if !valid || d == "REJECT" {
			c.bad("settings.%s 必须指向可用策略组或已启用节点，不能使用 REJECT、空组或不存在的出口", key)
		} else if single {
			c.Warnings = append(c.Warnings, "settings.ruleset_download_detour 指向单个节点，节点不可用时可能阻塞冷启动，建议选择 ♻️ 自动选择 或 🚀 默认代理")
		}
		used[d] = true
	}
	for _, g := range groups {
		if n := api.S(g, "id"); !used[n] {
			c.Warnings = append(c.Warnings, "场景 "+n+" 没有被任何规则或场景引用")
		}
	}
	if len(route) > 0 {
		c.Rules["route"] = api.Copy(route, "dhcp_lease_files", "default_domain_resolver", "rule_set", "rules")
	}
	c.Stats = api.M{"regions": len(rs), "scenes": len(groups), "rules": len(rules), "constraints": constraints, "client_routes": len(clients)}
	c.OK = len(c.Errors) == 0
	return c
}

func Cycle(graph map[string][]string) bool {
	state := map[string]int{}
	var dfs func(string) bool
	dfs = func(n string) bool {
		if state[n] != 0 {
			return state[n] == 1
		}
		state[n] = 1
		for _, child := range graph[n] {
			if dfs(child) {
				return true
			}
		}
		state[n] = 2
		return false
	}
	for n := range graph {
		if dfs(n) {
			return true
		}
	}
	return false
}

func (c *Result) clients(p api.M, known, used map[string]bool) []api.M {
	out := []api.M{}
	seen := map[string]bool{}
	for _, v := range c.list(p, "client_routes", false) {
		m := api.Obj(v)
		tag := api.S(m, "tag")
		t := api.S(m, "to")
		if strings.EqualFold(t, "direct") || strings.EqualFold(t, "reject") {
			t = norm(strings.ToUpper(t))
		}
		if tag == "" || seen[tag] || !known[t] {
			c.bad("设备分流 %s 标签重复或目标无效", tag)
		}
		seen[tag] = true
		used[t] = true
		c.bools(m, "enabled", "strict")
		scope, present := m["scope"]
		if present && scope != "" && scope != "all" && scope != "non_direct" {
			c.bad("设备分流 %s 的 scope 仅支持 all、non_direct 或省略", tag)
		}
		rawMatch := api.Obj(m["match"])
		match := api.M{}
		for _, f := range []string{"source_ip_cidr", "source_mac_address", "source_hostname"} {
			a := []string{}
			for _, raw := range c.list(rawMatch, f, false) {
				x := api.Str(raw)
				valid := true
				switch f {
				case "source_ip_cidr":
					if addr, e := netip.ParseAddr(x); e == nil {
						x = netip.PrefixFrom(addr, addr.BitLen()).String()
					} else if pr, e := netip.ParsePrefix(x); e == nil {
						x = pr.Masked().String()
					} else {
						valid = false
					}
				case "source_mac_address":
					valid = mac.MatchString(x)
					x = strings.ToLower(x)
				default:
					valid = hostname.MatchString(x)
				}
				if !valid {
					c.bad("设备分流 %s 的 %s 无效", tag, f)
				} else {
					a = append(a, x)
				}
			}
			if len(a) > 0 {
				match[f] = api.Unique(a)
			}
		}
		if len(match) == 0 {
			c.bad("设备分流 %s 缺少有效匹配条件", tag)
			continue
		}
		entry := api.M{"tag": tag, "match": match, "enabled": api.Default(m["enabled"], true), "strict": api.Default(m["strict"], false), "outbound": t}
		target := c.clientTarget(rawMatch, tag)
		if scope == "non_direct" && len(target) > 0 {
			c.Warnings = append(c.Warnings, "设备分流 "+tag+" 已配置目标条件，已忽略 scope 字段")
		} else if scope == "all" || scope == "non_direct" {
			entry["scope"] = scope
		}
		maps.Copy(match, target)
		if why := api.S(m, "why"); why != "" {
			entry["why"] = why
		}
		out = append(out, entry)
	}
	return out
}

func (c *Result) clientTarget(match api.M, tag string) api.M {
	label := "设备分流 " + tag + " 的 match"
	target := api.M{}
	for _, key := range []string{"domain", "domain_suffix", "geosite", "rule_set"} {
		if raw, exists := match[key]; exists {
			a := api.Arr(raw)
			items := api.Strings(a)
			if a == nil || len(a) != len(items) {
				c.bad("%s.%s 应为非空字符串列表", label, key)
			} else if len(items) > 0 {
				target[key] = api.Unique(items)
			}
		}
	}
	if (target["domain"] != nil || target["domain_suffix"] != nil) && (target["geosite"] != nil || target["rule_set"] != nil) {
		c.bad("%s 不能同时填写 domain/domain_suffix 与 geosite/rule_set，请拆成两条规则", label)
	}
	for _, v := range api.Strings(match["port_range"]) {
		if strings.Contains(v, "-") {
			c.bad("%s.port_range 请使用 起始:结束 格式（如 6881:6889）", label)
			break
		}
	}
	c.conditions(api.Copy(match, "ip_cidr", "port", "port_range", "network"), target, label)
	return target
}

func deriveCompilerDNSFinal(servers, d, r api.M) string {
	if final := api.S(d, "final"); final != "" {
		return final
	}
	if x := api.Default(r["default_domain_resolver"], d["default_domain_resolver"]); x != nil {
		if tag := api.Or(api.Str(x), api.S(api.Obj(x), "server")); tag != "" && servers[tag] != nil {
			return tag
		}
	}
	bootstrap := func(tag string) bool {
		seen := map[string]bool{}
		for tag != "" && !seen[tag] {
			seen[tag] = true
			s := api.Obj(servers[tag])
			if s == nil {
				return false
			}
			if detour := api.S(s, "detour"); detour != "" && detour != direct {
				return false
			}
			if typ := api.S(s, "type"); typ == "fakeip" || typ == "rcode" {
				return false
			}
			dr := s["domain_resolver"]
			drTag := api.Or(api.Str(dr), api.S(api.Obj(dr), "server"))
			if drTag == "" {
				host := api.S(s, "server")
				if host == "" || strings.Contains(host, ":") {
					return true
				}
				_, err := netip.ParseAddr(host)
				return err == nil
			}
			tag = drTag
		}
		return false
	}
	candidates := make([]string, 0, len(servers)+2)
	candidates = append(candidates, "public", "local")
	extra := make([]string, 0, len(servers))
	for k := range servers {
		if k != "public" && k != "local" {
			extra = append(extra, k)
		}
	}
	slices.Sort(extra)
	candidates = append(candidates, extra...)
	for _, candidate := range candidates {
		if bootstrap(candidate) {
			return candidate
		}
	}
	if len(servers) == 1 {
		for k := range servers {
			return k
		}
	}
	return ""
}

func (c *Result) dns(d, r, defs api.M, register func(string, api.M)) {
	timeout := func(m api.M) {
		if x, ok := m["timeout"]; ok && (!duration.MatchString(api.Str(x)) || !positive.MatchString(api.Str(x))) {
			c.bad("dns.timeout 必须是正时长")
		}
	}
	timeout(d)
	opt := d["optimistic"]
	enabled := opt == true
	if opt != nil {
		if _, ok := opt.(bool); !ok {
			m := api.Obj(opt)
			if _, ok := m["enabled"].(bool); !ok {
				c.bad("dns.optimistic.enabled 必须是布尔值")
			}
			enabled = m["enabled"] == true
			timeout(m)
		}
	}
	if enabled && (d["disable_cache"] == true || d["disable_expire"] == true) {
		c.Warnings = append(c.Warnings, "dns.optimistic 与 dns.disable_cache / dns.disable_expire 冲突，渲染 sing-box 时将自动安全跳过 optimistic")
	}
	ev := c.object(d, "evaluate_cn_fallback")
	c.bools(ev, "enabled", "speculative", "race")
	if _, hasSpec := ev["speculative"]; hasSpec {
		c.Warnings = append(c.Warnings, "dns.evaluate_cn_fallback.speculative 已弃用（deprecated）且不会生效，保留兼容读取，建议移除")
	}
	servers := c.object(d, "servers")
	if ev["enabled"] == true {
		if len(servers) == 0 {
			c.bad("evaluate_cn_fallback 缺少 DNS 服务器")
		}
		missingRef := false
		for _, f := range []string{"server", "fallback_server"} {
			if s := api.S(ev, f); s != "" && servers[s] == nil {
				c.bad("DNS 服务器不存在：%s", s)
				missingRef = true
			}
		}
		if len(servers) > 0 && !missingRef {
			evalServer := api.S(ev, "server")
			if evalServer == "" {
				if servers["local"] != nil {
					evalServer = "local"
				} else if len(servers) == 1 {
					for k := range servers {
						evalServer = k
					}
				}
			}
			fb := api.S(ev, "fallback_server")
			dnsFinal := api.S(d, "final")
			if fb != "" && evalServer != "" && fb == evalServer {
				c.bad("evaluate_cn_fallback.fallback_server 不能与 server 相同（%s），否则非国内域名回退至同一服务器将导致 DNS 泄露", evalServer)
			} else if fb == "" {
				derivedFinal := deriveCompilerDNSFinal(servers, d, r)
				if evalServer != "" && derivedFinal != "" && derivedFinal == evalServer {
					c.bad("evaluate_cn_fallback 省略 fallback_server 时，最终回退服务器（dns.final = %s）不能与评估服务器 server 相同，请显式指定不同的 fallback_server 或 dns.final", evalServer)
				} else if dnsFinal == "" {
					c.Warnings = append(c.Warnings, "evaluate_cn_fallback.fallback_server 与 dns.final 同时省略，非国内域名将依赖自动推导的默认 DNS 服务器回退，建议显式指定 fallback_server 或 dns.final 以防 DNS 泄露")
				}
			}
		}
	}
	if x := api.Default(r["default_domain_resolver"], d["default_domain_resolver"]); x != nil && servers[api.Or(api.Str(x), api.S(api.Obj(x), "server"))] == nil {
		c.bad("default_domain_resolver 指向不存在的 DNS 服务器")
	}
	for _, a := range []api.M{d, r} {
		for _, x := range c.list(a, "rule_set", false) {
			register(api.S(api.Obj(x), "tag"), api.Obj(x))
		}
	}
	evalTags := map[string]bool{}
	warnedRuleSpeculative := false
	var check func(api.M, bool, bool)
	check = func(m api.M, isDNS bool, inheritedMatchResp bool) {
		for _, x := range c.list(m, "rules", false) {
			a := api.Obj(x)
			if a == nil {
				c.bad("rules 条目必须是映射对象")
				continue
			}
			ruleMatchResp := inheritedMatchResp
			if isDNS {
				timeout(a)
				c.bools(a, "disable_optimistic_cache")
				if _, hasSpec := a["speculative"]; hasSpec && !warnedRuleSpeculative {
					warnedRuleSpeculative = true
					c.Warnings = append(c.Warnings, "dns.rules[].speculative 已弃用（deprecated），保留兼容读取，建议移除")
				}
				if rawMR, hasMR := a["match_response"]; hasMR {
					if s, ok := rawMR.(string); ok && strings.TrimSpace(s) != "" {
						mrTag := strings.TrimSpace(s)
						ruleMatchResp = true
						if !evalTags[mrTag] {
							c.bad("dns.rules 中的 match_response 引用了未在前置 evaluate 规则中声明的 tag：%s", mrTag)
						}
					} else {
						c.bad("dns.rules 中的 match_response 必须是非空字符串")
					}
				}
				if ev["enabled"] == true {
					for _, f := range []string{"strategy", "ip_is_private", "ip_cidr", "geoip", "ip_accept_any"} {
						if a[f] != nil && (f == "strategy" || !ruleMatchResp) {
							c.bad("%s 与 evaluate_cn_fallback 冲突", f)
						}
					}
				}
				if api.S(a, "action") == "evaluate" {
					if tag := api.S(a, "tag"); tag != "" {
						evalTags[tag] = true
					}
				}
			}
			if val := a["rule_set"]; val != nil && api.Str(val) == "" && (api.Arr(val) == nil || len(api.Arr(val)) != len(api.Strings(val))) {
				c.bad("rule_set 引用无效")
			}
			for _, ref := range api.Strings(a["rule_set"]) {
				if defs[ref] == nil {
					c.bad("未定义的 rule_set：%s", ref)
				}
			}
			check(a, isDNS, ruleMatchResp)
		}
	}
	check(d, true, false)
	check(r, false, false)
	for _, x := range c.list(r, "dhcp_lease_files", false) {
		s := api.Str(x)
		if !lease.MatchString(s) || path.Clean(s) != s {
			c.bad("route.dhcp_lease_files 路径无效")
		}
	}
}
