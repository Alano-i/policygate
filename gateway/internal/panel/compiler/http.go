package compiler

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func coverage(r api.M) (bool, string) {
	if r == nil {
		return false, "invalid"
	}
	if r["scope"] == "gateway" || api.Obj(r["match"]) != nil {
		return true, "gateway-only"
	}
	k := kind(r)
	switch k {
	case "inline", "advanced":
		return true, k
	case "custom":
		u := api.Obj(api.Obj(r["custom"])["urls"])
		if api.S(u, "clash") != "" || api.S(u, "surge") != "" {
			return true, k
		}
		return false, "custom 缺少 surge/clash URL"
	case "unknown":
		return false, "未知规则类型"
	}
	s := api.Obj(r["surge"])
	if xs := api.Strings(s["list"]); len(xs) > 0 {
		return true, "surge.list:" + strings.Join(xs, ", ")
	}
	if kind(s) == "inline" {
		return true, "surge.inline"
	}
	cat := api.S(r, k)
	if cat == "category-ai-!cn" {
		return true, "surge-ai-multi"
	}
	if x := rulesets.Sources[cat]; x != "" {
		return true, "blackmatrix7:" + x
	}
	return false, "Surge 无默认映射（需配置 surge.list 或 surge.domain_suffix）"
}

func catch(c string) bool { return c == "cn" || c == "geolocation-!cn" }

func matches(f, v, h string) bool {
	v = strings.Trim(strings.ToLower(strings.TrimSpace(v)), ".")
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), ".")
	if v == "" || h == "" {
		return false
	}
	return f == "domain" && v == h || f == "domain_suffix" && strings.HasSuffix("."+h, "."+v) || f == "domain_keyword" && strings.Contains(h, v)
}

func analyze(p api.M) ([]api.M, []api.M) {
	meta, findings := []api.M{}, []api.M{}
	seen := map[string]int{}
	ca := -1
	type match struct {
		i    int
		f, v string
	}
	var earlier []match
	for i, x := range api.Arr(p["routes"]) {
		r := api.Obj(x)
		ok, source := coverage(r)
		entry := api.M{"index": i, "surge_ok": ok, "surge_source": source}
		only := len(api.Arr(r["protocol"])) > 0
		if only {
			entry["singbox_only"] = true
			entry["surge_ok"] = false
			entry["surge_source"] = "嗅探协议仅适用于 sing-box"
		}
		meta = append(meta, entry)
		add := func(code string, j any, msg string) {
			level := "warning"
			if code == "duplicate_tag" || code == "missing_surge_source" {
				level = "error"
			}
			findings = append(findings, api.M{"rule_index": i, "related_index": j, "severity": level, "code": code, "message": ident(r, i) + ": " + msg})
		}
		dup := func(key, code string) {
			if j, exists := seen[key]; exists {
				add(code, j, fmt.Sprintf("与第 %d 条规则重复", j+1))
			} else {
				seen[key] = i
			}
		}
		if t := api.S(r, "tag"); t != "" {
			dup("tag:"+t, "duplicate_tag")
		}
		if !ok && !only {
			add("missing_surge_source", nil, source)
		}
		if conditional(r) {
			continue
		}
		k := kind(r)
		c := api.S(r, k)
		switch k {
		case "geosite":
			dup(k+c, "duplicate_geosite")
			if j, ok := seen[k+rulesets.Parent(c)]; ok {
				add("shadowed_geosite", j, "被上方宽泛分类覆盖")
			}
			if catch(c) {
				if ca < 0 {
					ca = i
				}
			} else if ca >= 0 {
				add("after_catch_all", ca, "排在兜底规则之后")
			}
		case "geoip", "geoip-lite":
			dup(k+c, "duplicate_geoip")
		case "inline":
			if ca >= 0 {
				add("inline_after_catch_all", ca, "排在兜底规则之后")
			}
			for _, f := range fields {
				for _, v := range api.Strings(r[f]) {
					for _, e := range earlier {
						if (f == "domain" || e.f == f || e.f == "domain_keyword") && matches(e.f, e.v, v) {
							add("shadowed_inline", e.i, v+" 已被 "+e.v+" 覆盖")
						}
					}
					earlier = append(earlier, match{i, f, v})
				}
			}
		}
	}
	return meta, findings
}

// Keep the policy sections in editor order. The YAML encoder still
// provides deterministic ordering for unknown keys and nested mappings.
func marshalPolicy(p api.M) ([]byte, error) {
	var root yaml.Node
	if err := root.Encode(p); err != nil {
		return nil, err
	}
	ordered := make([]*yaml.Node, 0, len(root.Content))
	for _, name := range strings.Fields("version settings group_icons regions scenes routes final dns devices client_routes") {
		for i := 0; i < len(root.Content); i += 2 {
			if root.Content[i].Value == name {
				ordered = append(ordered, root.Content[i:i+2]...)
				root.Content = slices.Delete(root.Content, i, i+2)
				break
			}
		}
	}
	root.Content = append(ordered, root.Content...)
	return yaml.Marshal(&root)
}

// Edit only icon fields in the YAML tree so a raw draft keeps comments,
// ordering and quoting. Leave anchors and merged mappings intact: deleting
// an explicit false or empty value there could expose an inherited URL.
func normalizeDraftIcons(root *yaml.Node) bool {
	changed := false
	var clean func(*yaml.Node, string)
	clean = func(n *yaml.Node, path string) {
		if n.Anchor != "" {
			return
		}
		if n.Kind == yaml.SequenceNode && (path == "scenes" || path == "regions.list") {
			for _, item := range n.Content {
				clean(item, "group")
			}
		}
		if n.Kind != yaml.MappingNode || slices.ContainsFunc(n.Content, func(c *yaml.Node) bool {
			return c.Tag == "!!merge"
		}) {
			return
		}
		for i := len(n.Content) - 2; i >= 0; i -= 2 {
			key, value := n.Content[i].Value, n.Content[i+1]
			if value.Anchor != "" || n.Content[i].Anchor != "" {
				continue
			}
			remove := false
			switch {
			case path == "group" && key == "icon", path == "group_icons.system_overrides":
				if value.Kind == yaml.ScalarNode {
					remove = value.Value == ""
					if normalized := normalizedIcon(value.Value); normalized != value.Value {
						value.Value = normalized
						changed = true
					}
				}
			case path == "" && (key == "scenes" || key == "regions" || key == "group_icons"):
				clean(value, key)
				remove = key == "group_icons" && value.Kind == yaml.MappingNode && len(value.Content) == 0
			case path == "regions" && key == "list":
				clean(value, "regions.list")
			case path == "group_icons" && key == "system_overrides":
				clean(value, "group_icons.system_overrides")
				remove = value.Kind == yaml.MappingNode && len(value.Content) == 0
			case path == "group_icons" && value.Kind == yaml.ScalarNode:
				remove = (key == "preset" || key == "base_url") && value.Value == "" ||
					(key == "auto_match" || key == "clash_b1_icons") && value.Tag == "!!bool" && strings.EqualFold(value.Value, "false")
			}
			if remove {
				n.Content = slices.Delete(n.Content, i, i+2)
				changed = true
			}
		}
	}
	clean(root, "")
	return changed
}

// normalizePolicySystemView 在不改动磁盘 raw_yaml 字节与 dirty 判定的前提下，将返回给前端视图中的历史带 Emoji 内置系统组引用归一化。
func normalizePolicySystemView(p api.M) {
	if p == nil {
		return
	}
	if v := api.S(p, "final"); v != "" {
		p["final"] = render.NormalizeSystemGroupName(v)
	}
	if settings := api.Obj(p["settings"]); settings != nil {
		if d := api.S(settings, "ruleset_download_detour"); d != "" {
			settings["ruleset_download_detour"] = render.NormalizeSystemGroupName(d)
		}
	}
	for _, item := range api.Arr(p["scenes"]) {
		sc := api.Obj(item)
		if sc == nil {
			continue
		}
		if opts := api.Arr(sc["options"]); opts != nil {
			seen := map[string]bool{}
			next := make([]any, 0, len(opts))
			for _, raw := range opts {
				if s, ok := raw.(string); ok {
					n := render.NormalizeSystemGroupName(s)
					if seen[n] {
						continue
					}
					seen[n] = true
					next = append(next, n)
				} else {
					next = append(next, raw)
				}
			}
			sc["options"] = next
		}
	}
	for _, key := range []string{"routes", "client_routes"} {
		for _, item := range api.Arr(p[key]) {
			if r := api.Obj(item); r != nil {
				if to := api.S(r, "to"); to != "" {
					r["to"] = render.NormalizeSystemGroupName(to)
				}
			}
		}
	}
	// 同步归一化高级 DNS、路由规则集与 HTTP 客户端中的旧系统组别名，与渲染器覆盖范围保持一致。
	if dns := api.Obj(p["dns"]); dns != nil {
		if servers := api.Obj(dns["servers"]); servers != nil {
			for _, raw := range servers {
				if srv := api.Obj(raw); srv != nil {
					if d := api.S(srv, "detour"); d != "" {
						srv["detour"] = render.NormalizeSystemGroupName(d)
					}
				}
			}
		}
	}
	for _, sec := range []string{"route", "dns"} {
		block := api.Obj(p[sec])
		if block == nil {
			continue
		}
		for _, raw := range api.Arr(block["rule_set"]) {
			if rs := api.Obj(raw); rs != nil {
				if d := api.S(rs, "download_detour"); d != "" {
					rs["download_detour"] = render.NormalizeSystemGroupName(d)
				}
			}
		}
		for _, raw := range api.Arr(block["rules"]) {
			if rr := api.Obj(raw); rr != nil {
				if ob := api.S(rr, "outbound"); ob != "" {
					rr["outbound"] = render.NormalizeSystemGroupName(ob)
				}
			}
		}
	}
	for _, raw := range api.Arr(p["http_clients"]) {
		if hc := api.Obj(raw); hc != nil {
			if d := api.S(hc, "detour"); d != "" {
				hc["detour"] = render.NormalizeSystemGroupName(d)
			}
		}
	}
	if gi := api.Obj(p["group_icons"]); gi != nil {
		if ov := api.Obj(gi["system_overrides"]); ov != nil {
			normalized := api.M{}
			for k, v := range ov {
				canon := render.NormalizeSystemGroupName(k)
				if canon != k {
					if _, exists := ov[canon]; exists {
						continue
					}
				}
				normalized[canon] = v
			}
			gi["system_overrides"] = normalized
		}
	}
}

func Register(m *http.ServeMux, s *api.State, idx *rulesets.Service, draftChanged func() bool) {
	api.Bind(m, "POST /api/policy/probe-ruleset", func(r *http.Request, b api.M) (api.M, *api.Failure) {
		return probe(r, b, rulesets.NewFetcher(s))
	})
	api.Bind(m, "POST /api/policy/test-domain", func(r *http.Request, b api.M) (api.M, *api.Failure) {
		return TestDomain(s, idx, api.S(b, "query"))
	})
	for _, route := range []string{"GET /api/policy", "PUT /api/policy", "POST /api/policy/reset-draft", "POST /api/policy/quick-add", "POST /api/policy/rename-group"} {
		api.Bind(m, route, func(r *http.Request, b api.M) (api.M, *api.Failure) {
			if r.Method != "GET" {
				if strings.HasSuffix(route, "rename-group") {
					// 与 backup 包保持全仓统一锁序：ConfigWrite -> Draft -> Nodes。
					s.ConfigWrite.Lock()
					defer s.ConfigWrite.Unlock()
				}
				s.Draft.Lock()
				defer s.Draft.Unlock()
			}
			s.Live.RLock()
			live, err := store.ReadFile(s.DataDir, "live/policy.yaml")
			manifest := s.Manifest()
			remoteChanged := draftChanged != nil && draftChanged()
			s.Live.RUnlock()
			res := api.M{}
			if r.Method != "GET" {
				if strings.HasSuffix(route, "rename-group") {
					summary, fail := executeRenameGroup(s, b)
					if fail != nil {
						return nil, fail
					}
					res["rename"] = summary
				} else {
					var raw []byte
					var e error
					switch {
					case r.Method == "PUT":
						if v, ok := b["raw_yaml"].(string); ok {
							raw = []byte(v)
						} else if api.Obj(b["policy"]) != nil {
							raw, e = marshalPolicy(api.Obj(b["policy"]))
						} else {
							return api.Bad("请提供 policy 或 raw_yaml")
						}
					case strings.HasSuffix(route, "reset-draft"):
						if err != nil {
							return api.Bad("尚无已发布版本，无法重置草稿")
						}
						raw = live
					default:
						p, _, err := s.Policy()
						if err != nil || p == nil {
							return api.Bad("草稿无效")
						}
						q, fail := quick(p, b)
						if fail != nil {
							return nil, fail
						}
						res["quick_add"] = q
						raw, e = marshalPolicy(p)
					}
					var doc yaml.Node
					var valid api.M
					dec := yaml.NewDecoder(bytes.NewReader(raw))
					if e != nil || dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF ||
						doc.Decode(&valid) != nil || valid == nil {
						return api.Bad("YAML 解析或写入失败")
					}
					if r.Method == "PUT" {
						if err := ValidateGroupIcons(valid); err != nil {
							return api.Fail(http.StatusUnprocessableEntity, err.Error())
						}
						if normalizeDraftIcons(doc.Content[0]) {
							raw, e = yaml.Marshal(&doc)
						}
					}
					if e != nil || s.WritePolicy(raw) != nil {
						return api.Bad("YAML 解析或写入失败")
					}
				}
			}
			p, raw, e := s.Policy()
			if e != nil {
				return api.Bad("读取草稿失败")
			}
			normalizePolicySystemView(p)
			res["policy"] = p
			res["raw_yaml"] = raw
			inventory, errNodes := nodeparser.SnapshotWithSources(s)
			compiled := compile(p, &inventory)
			if errNodes != nil {
				compiled.bad("节点读取失败")
				compiled.OK = false
			}
			res["compile"] = compiled
			res["download_detour_options"] = compiled.downloadOptions
			res["has_live"] = err == nil
			fp := api.S(manifest, "nodes_fingerprint")
			res["dirty"] = remoteChanged || raw != string(live) || fp != "" && fp != nodeparser.Fingerprint(inventory.Nodes)
			res["route_meta"], res["conflicts"] = analyze(p)
			return res, nil
		})
	}
}

func domains(a []string) []string {
	out := []string{}
	for _, v := range a {
		if h := rulesets.Host(v); h != "" {
			out = append(out, h)
		}
	}
	return api.Unique(out)
}

func quick(p, b api.M) (api.M, *api.Failure) {
	mode := api.S(b, "mode")
	routes := api.Arr(p["routes"])
	f := api.Or(api.S(b, "match_type"), "domain_suffix")
	if !slices.Contains(fields, f) {
		return api.Bad("无效匹配类型")
	}
	ds := domains(append(api.Strings(b["domains"]), strings.Fields(strings.ReplaceAll(api.S(b, "domain"), ",", " "))...))
	if mode != "new_geosite" && len(ds) == 0 {
		return api.Bad("请提供至少一个域名")
	}
	if mode == "merge_group" {
		tag := api.S(b, "group_tag")
		for i, x := range routes {
			r := api.Obj(x)
			if tag != "" && api.S(r, "tag") == tag && !conditional(r) {
				old := api.Strings(r[f])
				added, skip := []string{}, []string{}
				for _, d := range ds {
					if slices.Contains(old, d) {
						skip = append(skip, d)
					} else {
						added = append(added, d)
					}
				}
				r[f] = append(old, added...)
				return api.M{"action": mode, "group_tag": tag, "rule_index": i, "added": added, "skipped": skip}, nil
			}
		}
		return api.Bad("未找到自定义规则组")
	}
	to := api.S(b, "to")
	if to == "" {
		return api.Bad("必须指定目标出口 to")
	}
	r := api.M{"to": to}
	if why := api.S(b, "why"); why != "" {
		r["why"] = why
	}
	res := api.M{"action": mode, "rule": r}
	idx := 0
	switch mode {
	case "new_inline":
		tag := api.S(b, "tag")
		if tag == "" {
			slug := strings.Trim(regexp.MustCompile("[^a-z0-9-]+").ReplaceAllString(ds[0], "-"), "-")
			tag = "user-" + slug[:min(32, len(slug))]
		}
		base := tag
		for i := 2; slices.ContainsFunc(routes, func(x any) bool { return api.S(api.Obj(x), "tag") == tag }); i++ {
			tag = fmt.Sprintf("%s-%d", base, i)
		}
		r["tag"] = tag
		r[f] = ds
		res["tag"] = tag
		for idx < len(routes) && kind(api.Obj(routes[idx])) == "inline" {
			idx++
		}
	case "new_geosite":
		cat := api.S(b, "geosite")
		if cat != "" {
			r["geosite"] = cat
		} else if api.S(b, "geoip") != "" {
			r["geoip"] = b["geoip"]
		} else {
			return api.Bad("必须指定 geosite 或 geoip 名称")
		}
		if len(api.Strings(b["surge_list"])) > 0 {
			r["surge"] = api.M{"list": b["surge_list"]}
		} else if a := domains(api.Strings(b["surge_domain_suffix"])); len(a) > 0 {
			r["surge"] = api.M{"domain_suffix": a}
		}
		idx = len(routes)
		for i, x := range routes {
			c := api.S(api.Obj(x), "geosite")
			if c != "" && c == rulesets.Parent(cat) {
				idx = i
				break
			}
			if catch(c) && idx == len(routes) {
				idx = i
			}
		}
	default:
		return api.Bad("无效模式")
	}
	if b["insert_index"] != nil {
		idx = max(0, min(len(routes), api.Int(b["insert_index"])))
	}
	p["routes"] = slices.Insert(routes, idx, any(r))
	res["rule_index"] = idx
	return res, nil
}

func resolve(p api.M, t string, nodes []api.M, client string) api.M {
	regions, scenes := map[string]api.M{}, map[string]api.M{}
	for _, x := range api.Arr(api.Obj(p["regions"])["list"]) {
		regions[api.S(api.Obj(x), "name")] = api.Obj(x)
	}
	for _, x := range api.Arr(p["scenes"]) {
		scenes[api.S(api.Obj(x), "name")] = api.Obj(x)
	}
	chain := []string{}
	res := api.M{"status": "ok", "note": ""}
	for {
		t = norm(t)
		chain = append(chain, t)
		res["exit"] = t
		if len(chain) > 7 {
			res["status"] = "error"
			res["exit"] = "循环引用"
			break
		}
		if s := scenes[t]; s != nil {
			t = ""
			for _, o := range api.Strings(s["options"]) {
				if regions[o] == nil || len(nodeparser.Match(regions[o], nodes, client)) > 0 {
					t = o
					break
				}
			}
			if t != "" {
				continue
			}
			res["status"] = "error"
			res["exit"] = "无可用出口"
			break
		}
		if regions[t] != nil || t == manual || t == auto {
			a := nodeparser.Match(regions[t], nodes, client)
			if len(a) == 0 && regions[t] == nil {
				a = []string{"DIRECT"}
			}
			if len(a) > 0 {
				chain = append(chain, a[0])
				res["exit"] = a[0]
				if len(a) > 1 {
					res["note"] = "备用: " + strings.Join(a[1:], ", ")
				}
			} else {
				res["status"] = "warn"
				res["exit"] = "无可用节点"
				res["note"] = client + " 下 " + t + " 没有兼容节点"
			}
		}
		break
	}
	res["chain"] = chain
	return res
}

// TestDomain is shared by the quick test and runtime diagnostics.
func TestDomain(s *api.State, idx *rulesets.Service, query string) (api.M, *api.Failure) {
	p, _, _ := s.Policy()
	return simulate(p, query, nodeparser.All(s), idx.Index())
}

func simulate(p api.M, q string, nodes []api.M, idx *rulesets.Index) (api.M, *api.Failure) {
	h := rulesets.Host(q)
	if h == "" {
		return api.Bad("请输入有效的域名或 URL")
	}
	match := idx.Matcher(h)
	routes := api.Arr(p["routes"])
	groups := []api.M{}
	target := api.Or(api.S(p, "final"), "🐠 漏网之鱼")
	confidence, detail := "final", "未命中具体规则，落入兜底 "+target
	hit, fallback := -1, -1
	for i, x := range routes {
		r := api.Obj(x)
		// Domain-only tests cannot establish transport or destination constraints.
		if conditional(r) {
			continue
		}
		k := kind(r)
		if k == "inline" && api.S(r, "tag") != "" {
			n := 0
			for _, f := range fields {
				n += len(api.Strings(r[f]))
			}
			groups = append(groups, api.M{"tag": r["tag"], "why": api.S(r, "why"), "to": r["to"], "count": n})
		}
		if hit >= 0 {
			continue
		}
		switch k {
		case "inline":
			for _, f := range fields {
				for _, d := range api.Strings(r[f]) {
					if matches(f, d, h) {
						hit = i
						confidence = "exact"
						detail = f + ":" + d
						break
					}
				}
				if hit >= 0 {
					break
				}
			}
		case "geosite":
			c := api.S(r, k)
			if ok, d := match(c); ok {
				if d != "" {
					hit = i
					confidence = "geosite_exact"
					detail = "geosite:" + c + "（geosite.dat 实测命中 " + d + "）"
				}
				continue
			}
			if c == "geolocation-!cn" && !strings.HasSuffix(h, ".cn") && fallback < 0 {
				fallback = i
			}
			for _, v := range rulesets.Hints[c] {
				if matches("domain_suffix", v, h) {
					hit = i
					confidence = "geosite_known"
					detail = "geosite:" + c + "（启发式特征后缀 " + v + "）"
					break
				}
			}
		}
	}
	if hit < 0 && fallback >= 0 {
		hit = fallback
		confidence = "geosite_heuristic"
		detail = "内置启发式匹配"
	}
	var matched api.M
	if hit >= 0 {
		r := api.Obj(routes[hit])
		target = api.S(r, "to")
		id := ident(r, hit)
		if kind(r) == "geosite" {
			id = "geosite:" + id
		}
		matched = api.M{"index": hit, "kind": kind(r), "ident": id, "to": target, "why": api.S(r, "why")}
	}
	clients := api.M{}
	for _, c := range []string{"singbox", "clash", "surge"} {
		clients[c] = resolve(p, target, nodes, c)
	}
	singbox := api.Obj(clients["singbox"])
	return api.M{
		"query":                   q,
		"domain":                  h,
		"index_backed":            idx.Ready(),
		"is_final_fallback":       hit < 0,
		"match_confidence":        confidence,
		"match_detail":            detail,
		"matched_rule":            matched,
		"target":                  target,
		"chain":                   singbox["chain"],
		"default_exit":            singbox["exit"],
		"per_client":              clients,
		"available_inline_groups": groups,
		"matching_rulesets":       idx.Lookup(h, p, 1<<30),
	}, nil
}

func probe(r *http.Request, b api.M, f rulesets.Fetcher) (api.M, *api.Failure) {
	k, c := api.Or(api.S(b, "kind"), "geosite"), api.S(b, "category")
	path := map[string]string{"geosite": "geo/geosite", "geoip": "geo/geoip", "geoip-lite": "geo-lite/geoip"}[k]
	if path == "" || !rulesets.Safe.MatchString(c) || strings.Contains(c, "..") {
		return api.Bad("无效分类")
	}
	names := api.Strings(b["surge_list"])
	guess := strings.ToUpper(c[:1]) + c[1:]
	if len(names) == 0 {
		names = strings.Split(api.Or(rulesets.Sources[c], guess), ", ")
	}
	const base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
	targets := map[string][]string{"singbox": {base + "sing/" + path + "/" + c + ".srs"}, "clash": {base + "meta/" + path + "/" + c + ".yaml"}}
	if len(names) > 20 {
		return api.Bad("列表过长")
	}
	for _, n := range names {
		if !rulesets.Safe.MatchString(n) || strings.Contains(n, "..") {
			return api.Bad("无效名称")
		}
		targets["surge"] = append(targets["surge"], rulesets.B7+"/"+n+"/"+n+".list")
	}
	var wg sync.WaitGroup
	results := api.M{}
	for t, list := range targets {
		checks := make([]api.M, len(list))
		results[t] = api.M{"checks": checks}
		for j, u := range list {
			wg.Add(1)
			go func() {
				defer wg.Done()
				code, _ := f.Probe(r.Context(), u)
				checks[j] = api.M{"ok": code == 200, "url": u, "status": code}
			}()
		}
	}
	wg.Wait()
	for _, v := range results {
		m := api.Obj(v)
		m["ok"] = !slices.ContainsFunc(m["checks"].([]api.M), func(x api.M) bool { return x["ok"] != true })
	}
	var suggestion any
	if rulesets.Sources[c] == "" && len(api.Strings(b["surge_list"])) == 0 && api.Obj(results["surge"])["ok"] == true {
		suggestion = guess
	}
	return api.M{"kind": k, "category": c, "results": results, "suggested_surge_list": suggestion}, nil
}

// ForPublish promotes blocking conflicts while preserving draft diagnostics.
func ForPublish(p api.M, nodes []api.M) Result {
	return ForPublishInventory(p, nodeparser.Inventory{Nodes: nodes})
}

// ForPublishInventory preserves final tag provenance throughout preflight.
func ForPublishInventory(p api.M, inventory nodeparser.Inventory) Result {
	c := compile(p, &inventory)
	_, issues := analyze(p)
	for _, m := range issues {
		if m["severity"] == "error" {
			c.Errors = append(c.Errors, api.S(m, "message"))
		} else {
			c.Warnings = append(c.Warnings, api.S(m, "message"))
		}
	}
	c.OK = len(c.Errors) == 0
	return c
}

// CheckRemote verifies only fixed repository paths, never user-provided URLs.
func CheckRemote(ctx context.Context, p api.M, f rulesets.Fetcher) (failures []string, notice string) {
	checks := map[string]bool{}
	for _, v := range api.Arr(p["routes"]) {
		r := api.Obj(v)
		k := kind(r)
		if slices.Contains(geo, k) {
			c := api.S(r, k)
			if !rulesets.Safe.MatchString(c) || strings.Contains(c, "..") {
				return []string{"分类名无效"}, ""
			}
			path := map[string]string{"geosite": "geo/geosite", "geoip": "geo/geoip", "geoip-lite": "geo-lite/geoip"}[k]
			const base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
			checks[base+"sing/"+path+"/"+c+".srs"] = true
			if len(api.Arr(r["protocol"])) == 0 {
				checks[base+"meta/"+path+"/"+c+".yaml"] = true
			}
		}
		if len(api.Arr(r["protocol"])) > 0 {
			continue
		}
		for _, n := range api.Strings(api.Obj(r["surge"])["list"]) {
			if !rulesets.Safe.MatchString(n) || strings.Contains(n, "..") {
				return []string{"Surge 名称无效"}, ""
			}
			checks[rulesets.B7+"/"+n+"/"+n+".list"] = true
		}
	}
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	type result struct {
		url   string
		code  int
		route rulesets.ProbeRoute
	}
	results := make(chan result, len(checks))
	for u := range checks {
		limit <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-limit; wg.Done() }()
			code, route := f.Probe(ctx, u)
			results <- result{u, code, route}
		}()
	}
	wg.Wait()
	close(results)
	var routes rulesets.ProbeRoute
	for r := range results {
		routes |= r.route
		if r.code == http.StatusOK {
			continue
		}
		reason := "连接失败或超时"
		if r.code != 0 {
			reason = fmt.Sprintf("HTTP %d", r.code)
		}
		if r.route == rulesets.ProbeMirror {
			reason = "gh_proxy 镜像" + reason
		}
		failures = append(failures, "规则集检查失败 "+r.url+"（"+reason+"）")
	}
	return failures, f.ProbeNotice(routes)
}
