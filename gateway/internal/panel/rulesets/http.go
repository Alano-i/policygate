package rulesets

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

const B7 = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge"

var Safe = regexp.MustCompile("^[a-zA-Z0-9_!@.+-]{1,128}$")

type cached struct {
	body  string
	until time.Time
}
type Service struct {
	s       *api.State
	drivers *gwdriver.Manager
	mu      sync.Mutex
	index   *Index
	meta    api.M
	lists   map[string]cached
}

func (s *Service) Index() *Index { s.mu.Lock(); defer s.mu.Unlock(); return s.index }

func Register(m *http.ServeMux, state *api.State, drivers *gwdriver.Manager) *Service {
	root := state.DataDir
	b, _ := store.ReadFile(root, "cache/geosite.dat")
	idx, e := decode(b)
	if e != nil {
		idx = &Index{}
	}
	var cat, meta api.M
	store.ReadJSON(root, "cache/surge_catalog.json", &cat)
	store.ReadJSON(root, "cache/index_meta.json", &meta)
	if meta == nil {
		meta = api.M{}
	}
	idx.names = api.Strings(cat["names"])
	meta["geosite_size_bytes"] = len(b)
	meta["surge_updated_at"] = api.Default(meta["surge_updated_at"], cat["updated_at"])
	meta["refreshing"] = false
	s := &Service{s: state, drivers: drivers, index: idx, meta: meta, lists: map[string]cached{}}
	api.Bind(m, "GET /api/rulesets/status", func(r *http.Request, _ api.M) (api.M, *api.Failure) {
		id := r.URL.Query().Get("gateway_id")
		if id != "" {
			if _, ok := drivers.Select(id); !ok {
				return api.Bad("未找到指定网关")
			}
		}
		return s.status(r.Context(), id), nil
	})
	api.Bind(m, "POST /api/rulesets/refresh", func(r *http.Request, b api.M) (api.M, *api.Failure) {
		s.refresh(r.Context(), NewFetcher(s.s))
		return s.status(r.Context()), nil
	})
	api.Bind(m, "POST /api/rulesets/verify-surge", s.verify)
	for _, route := range []string{"GET /api/rulesets/search", "GET /api/rulesets/geosite/{category}"} {
		api.Bind(m, route, func(r *http.Request, b api.M) (api.M, *api.Failure) {
			q := r.URL.Query()
			cat := strings.ToLower(r.PathValue("category"))
			limit := 25
			if cat != "" {
				limit = 50
			}
			if q.Has("limit") {
				n := api.Int(q.Get("limit"))
				if n < 1 || n > 4*limit {
					return api.Fail(422, "limit 无效")
				}
				limit = n
			}
			p, _, _ := state.Policy()
			if cat != "" {
				return s.Index().preview(cat, q.Get("q"), p, limit)
			}
			return s.Index().search(strings.TrimSpace(q.Get("q")), p, limit), nil
		})
	}
	return s
}

func (s *Service) status(ctx context.Context, ids ...string) api.M {
	s.mu.Lock()
	i := s.index
	m := maps.Clone(s.meta)
	s.mu.Unlock()
	rt := s.s.Runtime()
	m["fetch_proxy_configured"] = rt.SubFetchProxy != ""
	m["last_refresh_via_proxy"] = m["last_refresh_via_proxy"] == true
	if s.drivers != nil {
		id := ""
		if len(ids) > 0 {
			id = ids[0]
		}
		rt, _ = s.drivers.Select(id)
	}
	m["gateway_rulesets"] = s.gatewayStatus(ctx, rt)
	cfg := s.s.Config
	m["geosite_ready"] = i.Ready()
	m["geosite_domains"] = i.count
	m["geosite_categories"] = len(i.cats)
	m["surge_ready"] = len(i.names) > 0
	m["surge_lists"] = len(i.names)
	m["auto_refresh_enabled"] = cfg.RulesetAutoRefresh
	m["auto_refresh_time"] = cfg.RulesetRefreshTime
	m["next_auto_refresh_at"] = nil
	if t, ok := s.nextRefresh(time.Now()); ok {
		m["next_auto_refresh_at"] = t
	}
	for _, k := range []string{"geosite_updated_at", "last_error"} {
		if m[k] == nil {
			m[k] = nil
		}
	}
	return m
}

func redirectAllowed(u *url.URL, prefix string) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "github.com" || h == "api.github.com" || strings.HasSuffix(h, ".githubusercontent.com") {
		return true
	}
	proxy, err := url.Parse(prefix)
	return err == nil && h != "" && strings.EqualFold(h, proxy.Hostname())
}

const repoAPI = "https://api.github.com/repos/blackmatrix7/ios_rule_script"

var treeSHA = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)

// Contents is capped at 1000 entries. Walk the three non-recursive trees
// when that limit is reached, constructing URLs only from validated SHAs.
func surgeCatalog(get func(string) []byte) []string {
	var items []api.M
	names := []string{}
	if json.Unmarshal(get(repoAPI+"/contents/rule/Surge"), &items) == nil && len(items) < 1000 {
		for _, item := range items {
			if name := api.S(item, "name"); item["type"] == "dir" && name != "" {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			return names
		}
	}
	ref := "master"
	for _, dir := range []string{"rule", "Surge", ""} {
		var tree struct {
			Tree      []api.M
			Truncated bool
		}
		if json.Unmarshal(get(repoAPI+"/git/trees/"+ref), &tree) != nil || tree.Truncated {
			return nil
		}
		ref = ""
		for _, entry := range tree.Tree {
			path := api.S(entry, "path")
			if entry["type"] != "tree" || path == "" {
				continue
			}
			if dir == "" {
				names = append(names, path)
			} else if path == dir {
				ref = api.S(entry, "sha")
			}
		}
		if dir != "" && !treeSHA.MatchString(ref) {
			return nil
		}
	}
	slices.Sort(names)
	return names
}

func (s *Service) refresh(ctx context.Context, f Fetcher) {
	s.mu.Lock()
	if s.meta["refreshing"] == true {
		s.mu.Unlock()
		return
	}
	s.meta["refreshing"] = true
	s.mu.Unlock()
	dir := filepath.Join(s.s.DataDir, "cache")
	var i *Index
	b, _, via := f.fetch(ctx, http.MethodGet, geositeURL, func(b []byte) bool {
		var err error
		i, err = decode(b)
		return err == nil
	})
	var e error
	if !via {
		i, e = decode(b)
	}
	names := surgeCatalog(func(url string) []byte {
		body, _, proxied := f.fetch(ctx, http.MethodGet, url, json.Valid)
		via = via || proxied
		return body
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	now := api.Now()
	meta := s.meta
	meta["refreshing"] = false
	meta["last_error"] = nil
	if e == nil && store.AtomicWrite(filepath.Join(dir, "geosite.dat"), b) == nil {
		meta["geosite_updated_at"] = now
		meta["geosite_size_bytes"] = len(b)
		i.names = s.index.names
	} else {
		i = s.index
		meta["last_error"] = "geosite.dat 更新失败"
	}
	if len(names) > 0 && store.WriteJSON(filepath.Join(dir, "surge_catalog.json"), api.M{"updated_at": now, "names": names}) == nil {
		next := *i
		next.names = names
		i = &next
		meta["surge_updated_at"] = now
	} else {
		meta["last_error"] = "Surge 更新失败"
	}
	if meta["last_error"] == nil {
		meta["last_refresh_via_proxy"] = via
	}
	s.index = i
	meta["geosite_categories"] = len(i.cats)
	meta["surge_lists"] = len(i.names)
	if store.WriteJSON(filepath.Join(dir, "index_meta.json"), meta) != nil {
		meta["last_error"] = "缓存写入失败"
	}
}

func (s *Service) verify(r *http.Request, b api.M) (api.M, *api.Failure) {
	n := api.S(b, "surge_list")
	if !Safe.MatchString(n) || strings.Contains(n, "..") {
		return api.Bad("无效 surge_list")
	}
	u := B7 + "/" + n + "/" + n + ".list"
	s.mu.Lock()
	c := s.lists[n]
	s.mu.Unlock()
	code := 200
	if time.Now().After(c.until) {
		raw, status, _ := NewFetcher(s.s).fetch(r.Context(), http.MethodGet, u, nil)
		code = status
		c = cached{string(raw), time.Now().Add(10 * time.Minute)}
		if code == 200 {
			s.mu.Lock()
			if len(s.lists) >= 32 {
				clear(s.lists)
			}
			s.lists[n] = c
			s.mu.Unlock()
		}
	}
	host := Host(api.S(b, "domain"))
	a := []string{}
	m := api.M{"surge_list": n, "url": u, "exists": code == 200, "status": code, "domain": nil, "domain_matched": nil, "matched_line": nil}
	if host != "" {
		m["domain"] = host
		m["domain_matched"] = false
	}
	for _, l := range strings.Split(c.body, "\n") {
		l = strings.TrimSpace(l)
		p := strings.Split(l, ",")
		if len(p) < 2 || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, ";") {
			continue
		}
		a = append(a, l)
		p[0] = strings.ToUpper(strings.TrimSpace(p[0]))
		v := strings.Trim(strings.ToLower(strings.TrimSpace(p[1])), ".")
		if host != "" && v != "" && m["matched_line"] == nil && (p[0] == "DOMAIN" && host == v || p[0] == "DOMAIN-SUFFIX" && strings.HasSuffix("."+host, "."+v) || p[0] == "DOMAIN-KEYWORD" && strings.Contains(host, v)) {
			m["domain_matched"] = true
			m["matched_line"] = l
		}
	}
	m["sample_rules"] = a[:min(len(a), 20)]
	m["rule_count"] = len(a)
	return m, nil
}

func (s *Service) nextRefresh(now time.Time) (time.Time, bool) {
	cfg := s.s.Config
	if !cfg.RulesetAutoRefresh {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04", now.Format("2006-01-02 ")+cfg.RulesetRefreshTime, now.Location())
	if err != nil {
		return time.Time{}, false
	}
	if !t.After(now) {
		t = t.AddDate(0, 0, 1)
	}
	return t, true
}

// Run warms missing caches once, then follows the configured local clock.
func (s *Service) Run(ctx context.Context) {
	if idx := s.Index(); s.s.Config.AutoWarmupRulesets && (!idx.Ready() || len(idx.names) == 0) {
		s.refresh(ctx, NewFetcher(s.s))
	}
	for ctx.Err() == nil {
		next, ok := s.nextRefresh(time.Now())
		if !ok {
			return
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			s.refresh(ctx, NewFetcher(s.s))
		}
	}
}
