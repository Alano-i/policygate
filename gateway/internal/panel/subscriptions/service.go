package subscriptions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

const exclude = "(剩余|流量|到期|过期|官网|群组|频道|通知|重置|维护|客服|套餐|失效|失联|地址|Expire|Traffic|Reset|Website)"

type Publish func(context.Context, string) api.M
type service struct {
	*api.State
	publish       Publish
	Compat        func() any
	NotifyFailure func(id string, publish bool)
	inflight      sync.Map // subscription ID -> completion channel
}

func userinfo(header string) api.M {
	var m api.M
	for _, v := range strings.Split(header, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(v), "=")
		k = strings.TrimSpace(strings.ToLower(k))
		switch k {
		case "upload", "download", "total", "expire":
			if n, e := strconv.ParseFloat(strings.TrimSpace(v), 64); e == nil && n >= 0 && n < 1<<63 {
				if m == nil {
					m = api.M{}
				}
				m[k] = int64(n)
			}
		}
	}
	return m
}

func filter(s string, empty bool) (func(string) bool, bool) {
	if s == "" {
		return func(string) bool { return empty }, true
	}
	return render.Filter("(?i)" + strings.TrimPrefix(s, "(?i)"))
}

func parse(body string, sub api.M) ([]api.M, api.M, error) {
	body = strings.TrimPrefix(strings.TrimSpace(body), "\ufeff")
	var doc api.M
	format := "uri_list"
	a := []api.M{}
	skipped := 0
	if yaml.Unmarshal([]byte(body), &doc) == nil && doc != nil && (doc["proxies"] != nil || doc["outbounds"] != nil) {
		if doc["proxies"] != nil {
			format = "clash_yaml"
			for _, x := range api.Arr(doc["proxies"]) {
				if o := nodeparser.Clash(api.Obj(x)); o != nil {
					a = append(a, o)
				} else {
					skipped++
				}
			}
		} else {
			format = "singbox_json"
			outbounds := api.Arr(doc["outbounds"])
			shadowtlsByTag := map[string]api.M{}
			for _, x := range outbounds {
				o := api.Obj(x)
				if strings.EqualFold(api.S(o, "type"), "shadowtls") {
					if tag := api.S(o, "tag"); tag != "" {
						shadowtlsByTag[tag] = o
					}
				}
			}
			consumedShadowTLS := map[string]bool{}
			for _, x := range outbounds {
				o := api.Obj(x)
				switch strings.ToLower(api.S(o, "type")) {
				case "direct", "block", "dns", "selector", "urltest", "shadowtls":
					continue
				}
				candidate := o
				if strings.EqualFold(api.S(o, "type"), "snell") {
					candidate = nodeparser.NormalizeSingboxSnellOutbound(o)
				}
				stlsTag := ""
				if strings.EqualFold(api.S(o, "type"), "shadowsocks") && api.S(o, "plugin") == "" {
					if via := api.S(o, "detour"); via != "" {
						if st := shadowtlsByTag[via]; st != nil {
							stVia := api.S(st, "detour")
							if stVia != "" && shadowtlsByTag[stVia] != nil {
								// Nested shadowtls carriers cannot be represented by a single plugin node.
								skipped++
								continue
							}
							merged := maps.Clone(o)
							merged["server"] = st["server"]
							merged["server_port"] = st["server_port"]
							merged["plugin"] = "shadow-tls"
							merged["plugin_opts"] = nodeparser.ShadowTLSPluginOptsFromOutbound(st)
							for _, k := range render.DirectDialOptionKeys() {
								delete(merged, k)
							}
							if stVia != "" {
								merged["detour"] = stVia
							} else {
								delete(merged, "detour")
								for _, k := range render.DirectDialOptionKeys() {
									if v, exists := st[k]; exists {
										merged[k] = v
									}
								}
							}
							candidate = merged
							stlsTag = via
						}
					}
				}
				if nodeparser.Compat(candidate)["singbox"] == true && api.S(candidate, "server") != "" && api.Int(candidate["server_port"]) > 0 {
					nodeparser.NormalizeSubscriptionDetour(candidate)
					a = append(a, candidate)
					if stlsTag != "" {
						consumedShadowTLS[stlsTag] = true
					}
				} else {
					skipped++
				}
			}
			for tag := range shadowtlsByTag {
				if !consumedShadowTLS[tag] {
					skipped++
				}
			}
		}
	} else {
		if !nodeparser.IsPlainProxyInput(body) {
			body = strings.TrimPrefix(nodeparser.Decode(body), "\ufeff")
		}
		for _, l := range strings.Split(body, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") || strings.EqualFold(l, "[Proxy]") {
				continue
			}
			if o := nodeparser.Parse(l); o != nil {
				a = append(a, o)
			} else {
				skipped++
			}
		}
	}
	include, ok := filter(api.S(sub, "include_regex"), true)
	ex, ok2 := filter(api.S(sub, "exclude_regex"), false)
	if !ok || !ok2 || len(a) == 0 {
		return nil, nil, errors.New("订阅内容或过滤表达式无效")
	}
	kept := []api.M{}
	dropped := map[string]bool{}
	for _, o := range a {
		tag := api.S(o, "tag")
		if include(tag) && !ex(tag) {
			kept = append(kept, o)
		} else if tag != "" {
			dropped[tag] = true
		}
	}
	for {
		n := len(kept)
		kept = slices.DeleteFunc(kept, func(o api.M) bool {
			if dropped[api.S(o, "detour")] {
				dropped[api.S(o, "tag")] = true
				return true
			}
			return false
		})
		if len(kept) == n {
			break
		}
	}
	seen := map[string]bool{}
	mapping := map[string]string{}
	counts := map[string]int{}
	prefix, _ := sub["name_prefix"].(string)
	for _, o := range kept {
		original := api.Or(api.S(o, "tag"), api.S(o, "type")+"-"+api.S(o, "server"))
		base := prefix + original
		tag := base
		for j := 2; seen[tag]; j++ {
			tag = fmt.Sprintf("%s #%d", base, j)
		}
		seen[tag] = true
		if mapping[original] == "" {
			mapping[original] = tag
		}
		o["tag"] = tag
		counts[api.S(o, "type")]++
	}
	for _, o := range kept {
		if d := mapping[api.S(o, "detour")]; d != "" {
			o["detour"] = d
		}
	}
	reasons := api.M{}
	if skipped > 0 {
		reasons["unsupported"] = skipped
	}
	return kept, api.M{
		"format":                    format,
		"protocol_counts":           counts,
		"total_parsed":              len(a),
		"enabled_count":             len(kept),
		"filtered_out_count":        len(a) - len(kept),
		"skipped_unsupported_count": skipped,
		"skipped_reasons":           reasons,
	}, nil
}

var keys = strings.Fields("name enabled user_agent use_proxy exclude_regex include_regex name_prefix tier tags refresh_interval_hours auto_publish")

func view(sub, meta api.M) api.M {
	m := api.Copy(sub, keys...)
	maps.Copy(m, api.Copy(sub, "id", "created_at", "updated_at"))
	m["slug"] = nodeparser.SubscriptionSlug(api.S(sub, "name"), api.S(sub, "id"))
	m["has_url"] = api.S(sub, "url") != ""
	m["url_masked"] = "***"
	if u, e := valid(api.S(sub, "url")); e == nil {
		m["url_masked"] = u.Scheme + "://" + u.Host + "/**"
	}
	for _, k := range strings.Fields("total_parsed enabled_count filtered_out_count skipped_unsupported_count") {
		m[k] = api.Int(meta[k])
	}
	for _, k := range strings.Fields("userinfo format last_sync_at last_error") {
		m[k] = meta[k]
	}
	m["last_status"] = api.Or(api.S(meta, "last_status"), "pending")
	for _, k := range []string{"skipped_reasons", "protocol_counts"} {
		m[k] = api.Default(meta[k], api.M{})
	}
	return m
}

const metaFile = "cache/subscriptions_meta.json"

func (s *service) loadMeta() (api.M, error) {
	var doc api.M
	if err := store.ReadJSON(s.DataDir, metaFile, &doc); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return api.M{}, nil
		}
		return nil, err
	}
	// Python writes a wrapper. Only early Go caches used the flat map.
	if v, ok := doc["items"]; ok {
		doc = api.Obj(v)
	}
	if doc == nil {
		return nil, errors.New("元数据格式无效")
	}
	return doc, nil
}

func (s *service) saveMeta(metas api.M) error {
	return store.WriteJSON(filepath.Join(s.DataDir, metaFile), api.M{"items": metas})
}

func (s *service) load() ([]api.M, api.M, *api.Failure) {
	a, e := nodeparser.ReadList(s.SecretsDir, "subscriptions.json", "subscriptions")
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, nil, &api.Failure{Status: 500, Detail: "订阅读取失败"}
	}
	metas, err := s.loadMeta()
	if err != nil {
		return nil, nil, &api.Failure{Status: 500, Detail: "元数据读取失败"}
	}
	return a, metas, nil
}

func (s *service) sync(ctx context.Context, sub api.M) api.M {
	id := api.S(sub, "id")
	// Serialize duplicate refreshes without holding a mutex during network I/O.
	done := make(chan struct{})
	for {
		prior, loaded := s.inflight.LoadOrStore(id, done)
		if !loaded {
			break
		}
		select {
		case <-prior.(chan struct{}):
		case <-ctx.Done():
			return api.M{"ok": false, "changed": false, "error": "请求已取消"}
		}
	}
	result := func() api.M {
		defer close(done)
		defer s.inflight.CompareAndDelete(id, done)
		return s.fetchAndSave(ctx, sub)
	}()
	if result["ok"] == true && result["changed"] == true && sub["auto_publish"] == true && sub["enabled"] != false && s.publish != nil {
		res := s.publish(ctx, "同步外部订阅: "+api.S(sub, "name"))
		result["auto_published"] = res["applied"] == true
		if res["passed"] != true {
			result["auto_publish_error"] = "发布校验失败"
			if details := api.Strings(res["errors"]); len(details) > 0 && details[0] != "" {
				result["auto_publish_error"] = details[0]
			}
		}
	}
	if s.NotifyFailure != nil && ctx.Err() == nil && (result["ok"] != true || result["auto_publish_error"] != nil) {
		s.NotifyFailure(id, result["auto_publish_error"] != nil)
	}
	return result
}

// RefreshDue uses the same sync path as a manual refresh, including validation
// and failure notifications. Zero hours means manual only.
func (s *service) RefreshDue(ctx context.Context) {
	if s.AdminLocked() {
		return
	}
	s.Subs.RLock()
	subs, metas, err := s.load()
	s.Subs.RUnlock()
	if err != nil {
		return
	}
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		id, hours := api.S(sub, "id"), api.Int(sub["refresh_interval_hours"])
		if sub["enabled"] == false || hours <= 0 || hours > 720 {
			continue
		}
		last, _ := time.Parse(time.RFC3339, api.Or(api.S(api.Obj(metas[id]), "last_sync_at"), api.S(sub, "created_at")))
		if _, busy := s.inflight.Load(id); !busy && time.Since(last) >= time.Duration(hours)*time.Hour {
			s.sync(ctx, sub)
		}
	}
}

func (s *service) fetchAndSave(ctx context.Context, sub api.M) api.M {
	id := api.S(sub, "id")
	result := api.M{"ok": false, "changed": false, "auto_published": false, "auto_publish_error": nil}
	raw, header, e := fetch(ctx, sub, s.Runtime().SubFetchProxy, s.Config.SubscriptionAllowPrivateCIDRs)
	var nodes []api.M
	var next api.M
	if e == nil {
		nodes, next, e = parse(raw, sub)
	}

	// Merge with fresh metadata after I/O. A concurrent edit or deletion
	// invalidates the response, even if the original URL still works.
	s.Subs.Lock()
	defer s.Subs.Unlock()
	subs, metas, err := s.load()
	if err != nil {
		result["error"] = err.Detail
		return result
	}
	if !slices.ContainsFunc(subs, func(x api.M) bool {
		return api.S(x, "id") == id && api.S(x, "updated_at") == api.S(sub, "updated_at") && api.S(x, "url") == api.S(sub, "url")
	}) {
		result["error"] = "订阅已删除或修改"
		return result
	}
	m := api.Obj(metas[id])
	if m == nil {
		m = api.M{}
	}
	if e == nil {
		path := nodeparser.Cache(id)
		prev, _ := nodeparser.ReadList(s.SecretsDir, path, "outbounds")
		a, _ := json.Marshal(prev)
		b, _ := json.Marshal(nodes)
		if store.WriteJSON(filepath.Join(s.SecretsDir, path), api.M{"outbounds": nodes}) != nil {
			e = errors.New("写入节点缓存失败")
		} else {
			result["changed"] = string(a) != string(b)
			next["userinfo"] = m["userinfo"]
			if u := userinfo(header); u != nil {
				next["userinfo"] = u
			}
			m = next
			m["last_status"] = "ok"
			m["last_error"] = nil
			result["ok"] = true
		}
	}
	if e != nil {
		m["last_status"] = "error"
		m["last_error"] = e.Error()
		result["error"] = e.Error()
	}
	m["last_sync_at"] = api.Now()
	metas[id] = m
	if s.saveMeta(metas) != nil {
		result["ok"] = false
		result["error"] = "元数据写入失败"
	}
	result["subscription"] = view(sub, m)
	return result
}

func Register(m *http.ServeMux, state *api.State, fn Publish) *service {
	s := &service{State: state, publish: fn}
	for _, route := range []string{
		"GET /api/subscriptions",
		"POST /api/subscriptions",
		"PUT /api/subscriptions/{id}",
		"DELETE /api/subscriptions/{id}",
		"POST /api/subscriptions/sync-all",
		"POST /api/subscriptions/{id}/sync",
		"GET /api/subscriptions/{id}/nodes",
	} {
		api.Bind(m, route, s.handle)
	}
	return s
}

type syncPlan struct {
	all, pending, nodes []api.M
	metas               api.M
}

func (s *service) handle(r *http.Request, b api.M) (api.M, *api.Failure) {
	var plan syncPlan
	res, err := s.prepare(r, b, &plan)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(r.Pattern, "/nodes") {
		p, _, _ := s.Policy()
		// Get both names from one merged snapshot, even during feed refresh.
		original := map[string]string{}
		if api.Obj(res["subscription"])["enabled"] != false {
			for _, rec := range nodeparser.Records(s.State) {
				if rec["subscription_id"] == r.PathValue("id") {
					o := api.Obj(rec["outbound"])
					plan.nodes = append(plan.nodes, o)
					original[api.S(o, "tag")] = api.S(rec, "source_tag")
				}
			}
		}
		var targetCompat []any
		if s.Compat != nil {
			targetCompat = []any{s.Compat()}
		}
		_, by := nodeparser.Regions(p, plan.nodes, targetCompat...)
		nodes := make([]api.M, 0, len(plan.nodes))
		for _, o := range plan.nodes {
			row := api.Copy(nodeparser.Mask(o, by[api.S(o, "tag")], targetCompat...), "tag", "type", "proto_label", "server", "server_port", "transport_type", "has_obfs", "client_compat", "matched_regions")
			if tag := original[api.S(o, "tag")]; tag != "" && tag != row["tag"] {
				row["effective_tag"], row["tag"] = row["tag"], tag
			}
			if via := api.S(o, "detour"); via != "" {
				row["detour"] = via
			}
			nodes = append(nodes, row)
		}
		res["nodes"], res["total"] = nodes, len(nodes)
		return res, nil
	}
	res["fetch_proxy_configured"] = s.Runtime().SubFetchProxy != ""
	if len(plan.pending) > 0 {
		results := make([]api.M, 0, len(plan.pending))
		for _, sub := range plan.pending {
			results = append(results, s.sync(r.Context(), sub))
		}
		s.Subs.RLock()
		plan.all, plan.metas, err = s.load()
		s.Subs.RUnlock()
		if err != nil {
			return nil, err
		}
		switch {
		case strings.HasSuffix(r.Pattern, "/sync-all"):
			res["results"] = results
		case strings.HasSuffix(r.Pattern, "/sync"):
			maps.Copy(res, results[0])
		default:
			res["sync_result"] = results[0]
			if sub := results[0]["subscription"]; sub != nil {
				res["subscription"] = sub
			}
		}
	}
	res["subscriptions"] = views(plan.all, plan.metas)
	return res, nil
}

// Snapshot configuration and apply CRUD edits atomically. No fetch,
// publication, or region evaluation may run under the shared file lock.
func (s *service) prepare(r *http.Request, b api.M, plan *syncPlan) (api.M, *api.Failure) {
	if r.Method == "GET" || strings.HasSuffix(r.Pattern, "/sync") || strings.HasSuffix(r.Pattern, "/sync-all") {
		s.Subs.RLock()
		defer s.Subs.RUnlock()
	} else {
		s.Subs.Lock()
		defer s.Subs.Unlock()
	}
	a, metas, err := s.load()
	if err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	var sub api.M
	idx := slices.IndexFunc(a, func(x api.M) bool { return api.S(x, "id") == id })
	if id != "" {
		if idx < 0 {
			return api.Fail(404, "订阅不存在")
		}
		sub = a[idx]
	}
	res := api.M{}
	save := func() error {
		return store.WriteJSON(filepath.Join(s.SecretsDir, "subscriptions.json"), api.M{"subscriptions": a})
	}
	switch {
	case strings.HasSuffix(r.Pattern, "/nodes"):
		if sub["enabled"] == false {
			plan.nodes, _ = nodeparser.ReadList(s.SecretsDir, nodeparser.Cache(id), "outbounds")
		}
		res["subscription"] = view(sub, api.Obj(metas[id]))
	case strings.HasSuffix(r.Pattern, "/sync-all"):
		res["results"] = []api.M{}
		for _, x := range a {
			if x["enabled"] != false {
				plan.pending = append(plan.pending, x)
			}
		}
	case strings.HasSuffix(r.Pattern, "/sync"):
		plan.pending = append(plan.pending, sub)
	case r.Method == "DELETE":
		a = slices.Delete(a, idx, idx+1)
		if save() != nil {
			return api.Fail(500, "订阅写入失败")
		}
		delete(metas, id)

		if s.saveMeta(metas) != nil {
			return api.Fail(500, "元数据写入失败")
		}
		if e := os.Remove(filepath.Join(s.SecretsDir, nodeparser.Cache(id))); e != nil && !errors.Is(e, os.ErrNotExist) {
			return api.Fail(500, "删除节点缓存失败")
		}
		res["ok"] = true
	case r.Method != "GET":
		if id == "" {
			id = api.ID()
			sub = api.M{
				"id":                     id,
				"enabled":                true,
				"user_agent":             "clash-verge",
				"use_proxy":              false,
				"exclude_regex":          exclude,
				"include_regex":          "",
				"name_prefix":            "",
				"tier":                   "bulk",
				"tags":                   []string{},
				"refresh_interval_hours": 12,
				"auto_publish":           false,
				"created_at":             api.Now(),
			}
			a = append(a, sub)
		}
		for _, k := range []string{"sync_now", "auto_publish", "enabled", "use_proxy"} {
			if _, ok := b[k].(bool); !ok && b[k] != nil {
				return api.Fail(422, "布尔字段无效")
			}
		}
		for _, k := range []string{"name", "url", "user_agent", "include_regex", "exclude_regex", "name_prefix", "tier"} {
			if _, ok := b[k].(string); !ok && b[k] != nil {
				return api.Fail(422, "文本字段无效")
			}
		}
		if v := b["refresh_interval_hours"]; v != nil {
			if n, ok := v.(float64); !ok || n < 0 || n > 720 || float64(int(n)) != n {
				return api.Fail(422, "刷新间隔无效")
			}
		}
		if b["tier"] != nil && !slices.Contains([]string{"bulk", "standard", "premium"}, api.S(b, "tier")) {
			return api.Fail(422, "订阅等级无效")
		}
		for _, k := range keys {
			if b[k] != nil {
				sub[k] = b[k]
			}
		}
		if u := api.S(b, "url"); u != "" {
			sub["url"] = u
		}
		if _, e := valid(api.S(sub, "url")); e != nil || api.S(sub, "name") == "" {
			return api.Bad("订阅名称或 URL 无效")
		}
		for _, k := range []string{"include_regex", "exclude_regex"} {
			if _, ok := filter(api.S(sub, k), false); !ok {
				return api.Bad("正则表达式无效")
			}
		}
		sub["tags"] = api.Unique(api.Strings(sub["tags"]))
		sub["updated_at"] = api.Now()
		if save() != nil {
			return api.Fail(500, "订阅写入失败")
		}
		res["sync_result"] = nil
		if b["sync_now"] == true {
			plan.pending = append(plan.pending, sub)
		}
		res["subscription"] = view(sub, api.Obj(metas[id]))
	}
	plan.all, plan.metas = a, metas
	return res, nil
}

func views(a []api.M, metas api.M) []api.M {
	list := make([]api.M, 0, len(a))
	for _, sub := range a {
		list = append(list, view(sub, api.Obj(metas[api.S(sub, "id")])))
	}
	return list
}
