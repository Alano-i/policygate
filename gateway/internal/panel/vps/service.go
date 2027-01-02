package vps

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/store"
)

const monitorsFile = "vps_monitors.json"
const cacheFile = "cache/vps_usage_cache.json"

type Service struct {
	*api.State
	Alerts *notify.Engine
	mu     sync.Mutex
	fuseMu sync.Mutex // serialize cloud writes with edits; always taken before mu
}

func (s *Service) Register(m *http.ServeMux) {
	for _, p := range []string{
		"GET /api/vps/monitors",
		"POST /api/vps/monitors",
		"PUT /api/vps/monitors/{monitor_id}",
		"DELETE /api/vps/monitors/{monitor_id}",
		"POST /api/vps/monitors/{monitor_id}/fuse-drill",
		"POST /api/vps/monitors/{monitor_id}/fuse-clear",
		"POST /api/vps/test",
		"POST /api/vps/refresh",
		"POST /api/vps/reorder",
	} {
		api.Bind(m, p, s.handle)
	}
}

func (s *Service) load() ([]M, M, error) {
	var raw any
	err := store.ReadJSON(s.SecretsDir, monitorsFile, &raw)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	rows := api.Arr(raw)
	if raw != nil && rows == nil {
		rows = api.Arr(api.Obj(raw)["monitors"])
		if rows == nil {
			err = errors.New("invalid monitors")
		}
	}
	out := []M{}
	for _, v := range rows {
		if m := api.Obj(v); m != nil {
			out = append(out, m)
		}
	}
	var cache M
	if store.ReadJSON(s.DataDir, cacheFile, &cache) != nil || cache == nil {
		cache = M{}
	}
	return out, cache, err
}

func find(rows []M, id string) M {
	for _, m := range rows {
		if m["id"] == id {
			return m
		}
	}
	return nil
}

func mask(key string) string {
	if key == "" {
		return ""
	}
	r := []rune(key)
	if len(r) <= 4 {
		return "****"
	}
	return "****" + string(r[len(r)-4:])
}

const (
	refreshCooldownSec = 15 * 60
	staleAfterSec      = 70 * 60 // Allow two 30-minute polling intervals plus scheduling slack.
)

func cacheOlderThan(c M, seconds float64) bool {
	fetched := number(c["fetched_at_ts"])
	return fetched <= 0 || float64(time.Now().UnixMicro())/1e6-fetched > seconds
}

func needsRefresh(c M) bool { return cacheOlderThan(c, refreshCooldownSec) }
func stale(c M) bool        { return cacheOlderThan(c, staleAfterSec) }

func view(m, c M) M {
	out := M{
		"enabled":            m["enabled"] != false,
		"warn_threshold_pct": api.Default(m["warn_threshold_pct"], 80.0),
		"created_at":         m["created_at"],
		"updated_at":         m["updated_at"],
		"stale":              stale(c),
		"last_error":         nil,
	}
	for _, k := range []string{"name", "node_name", "id", "veid", "api_host", "provider"} {
		out[k] = clean(m, api.S(m, k))
	}
	out["provider"] = api.Or(api.S(m, "provider"), "kiwivm")
	if out["provider"] == cdtProvider {
		out["cdt_scope"], out["quota_gb"] = m["cdt_scope"], m["quota_gb"]
	}
	for _, k := range []string{"api_key", "api_hash"} {
		key := api.S(m, k)
		out["has_"+k] = key != ""
		out[k+"_masked"] = mask(key)
	}
	if msg := api.S(c, "error"); msg != "" {
		out["last_error"] = clean(m, msg)
	}
	u := api.Obj(c["usage"])
	out["usage"] = nil
	if u != nil {
		safe := M{}
		for _, k := range []string{"provider", "plan_bytes", "raw_used_bytes", "used_bytes", "remaining_bytes", "used_pct", "multiplier",
			"next_reset_ts", "next_reset_iso", "days_until_reset", "datacenter", "location", "plan", "hostname", "suspended", "fetched_at"} {
			if _, ok := u[k]; !ok {
				continue
			}
			switch v := u[k].(type) {
			case string:
				safe[k] = clean(m, v)
			case float64, bool, nil:
				safe[k] = v
			}
		}
		out["usage"] = safe
	}
	status := "pending"
	switch {
	case out["enabled"] == false:
		status = "disabled"
	case u != nil:
		pct := number(u["used_pct"])
		switch {
		case u["suspended"] == true:
			status = "suspended"
		case pct >= 95:
			status = "critical"
		case pct >= number(out["warn_threshold_pct"]):
			status = "warn"
		default:
			status = "ok"
		}
	case out["last_error"] != nil:
		status = "error"
	}
	out["status"] = status
	return out
}

func (s *Service) List() []M {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, cache, _ := s.load()
	states, err := s.fuseLoad()
	for i, m := range rows {
		rows[i] = view(m, api.Obj(cache[api.S(m, "id")]))
		if rows[i]["provider"] == cdtProvider {
			rows[i]["fuse"] = fuseView(m, states, err)
		}
	}
	return rows
}

// Fetch outside the lock. Only merge a result if the saved monitor is unchanged.
func (s *Service) Refresh(ctx context.Context, id string, force bool) error {
	s.mu.Lock()
	rows, cache, err := s.load()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	results := make([]M, len(rows))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, m := range rows {
		mid := api.S(m, "id")
		if id != "" && mid != id || id == "" && m["enabled"] == false {
			continue
		}
		if !force && !needsRefresh(api.Obj(cache[mid])) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			u, e := fetch(ctx, m)
			if e != nil {
				results[i] = M{"error": e.Error()}
				return
			}
			results[i] = M{"usage": u, "error": nil, "fetched_at_ts": float64(time.Now().UnixMicro()) / 1e6}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, latest, err := s.load()
	if err != nil {
		return err
	}
	changed := false
	for i, res := range results {
		if res == nil {
			continue
		}
		mid := api.S(rows[i], "id")
		if !reflect.DeepEqual(rows[i], find(current, mid)) {
			continue
		}
		prev := api.Obj(latest[mid])
		if res["error"] != nil {
			res["usage"] = prev["usage"]
			res["fetched_at_ts"] = api.Default(prev["fetched_at_ts"], 0)
		}
		latest[mid] = res
		changed = true
	}
	if changed {
		return store.WriteJSON(filepath.Join(s.DataDir, cacheFile), latest)
	}
	return nil
}

var invalidSlug = regexp.MustCompile("[^a-z0-9_-]+")

func slug(b M, rows []M) string {
	source, n := api.S(b, "id"), 32
	if source == "" {
		source, n = api.S(b, "name"), 24
	}
	base := strings.Trim(invalidSlug.ReplaceAllString(strings.ToLower(source), "-"), "-")
	base = base[:min(n, len(base))]
	if base == "" {
		base = "vps-" + api.ID()[:8]
	}
	id := base
	for find(rows, id) != nil {
		id = base[:min(20, len(base))] + "-" + api.ID()[:4]
	}
	return id
}

func validate(m M) string {
	if m["provider"] == "solusvm" {
		if host(api.S(m, "api_host")) == "" {
			return "SolusVM api_host 格式无效"
		}
		if api.S(m, "api_key") == "" {
			return "SolusVM 监控必须填写 API Key"
		}
		if api.S(m, "api_hash") == "" {
			return "SolusVM 监控必须填写 API Hash"
		}
	} else if m["provider"] == cdtProvider {
		if api.S(m, "api_key") == "" || api.S(m, "api_hash") == "" {
			return "阿里云 CDT 监控必须填写 AccessKey ID 与 AccessKey Secret"
		}
		return validateFuse(m)
	} else if m["provider"] == nezhaProvider {
		if host(api.S(m, "api_host")) == "" {
			return "哪吒面板地址格式无效"
		}
		if !nezhaID.MatchString(api.S(m, "veid")) {
			return "哪吒监控必须填写服务器 ID（数字）"
		}
	} else if m["provider"] == dstatusProvider {
		if host(api.S(m, "api_host")) == "" {
			return "DStatus 面板地址格式无效"
		}
		if !dstatusID.MatchString(api.S(m, "veid")) {
			return "DStatus 监控必须填写有效的节点 ID"
		}
	} else {
		if api.S(m, "veid") == "" {
			return "BandwagonHost KiwiVM 监控必须填写 VEID"
		}
		if api.S(m, "api_key") == "" {
			return "BandwagonHost KiwiVM 监控必须填写 API Key"
		}
	}
	return ""
}

func (s *Service) handle(r *http.Request, b M) (M, *api.Failure) {
	if r.Method == "GET" {
		return M{"monitors": s.List()}, nil
	}
	id := r.PathValue("monitor_id")
	if r.URL.Path == "/api/vps/refresh" {
		var invalid api.Validation
		if b["monitor_id"] != nil {
			invalid.String(b, "monitor_id", false, 0, 0)
		}
		if len(invalid) > 0 {
			return api.Fail(422, invalid)
		}
		id = api.S(b, "monitor_id")
		if b["monitor_id"] != nil && find(s.List(), id) == nil {
			return api.Fail(404, "VPS 监控项不存在")
		}
		if s.Refresh(r.Context(), id, true) != nil {
			return api.Fail(500, "刷新失败")
		}
		return M{"monitors": s.List()}, nil
	}
	if r.URL.Path == "/api/vps/reorder" {
		if failure := s.reorder(b); failure != nil {
			return nil, failure
		}
		return M{"monitors": s.List()}, nil
	}
	if strings.HasSuffix(r.URL.Path, "/fuse-drill") {
		if find(s.List(), id) == nil {
			return api.Fail(404, "VPS 监控项不存在")
		}
		if err := s.fuseDrill(r.Context(), id); err != nil {
			return M{"ok": false, "error": err.Error()}, nil
		}
		return M{"ok": true}, nil
	}
	if strings.HasSuffix(r.URL.Path, "/fuse-clear") {
		if _, failure := s.fuseClear(id); failure != nil {
			return nil, failure
		}
		return M{"ok": true, "monitors": s.List()}, nil
	}
	test := r.URL.Path == "/api/vps/test"
	create := r.Method == "POST" && !test
	var invalid api.Validation
	if b["id"] != nil && (create || test) {
		invalid.String(b, "id", false, 0, 0)
	}
	if !test && (create || b["name"] != nil) {
		invalid.String(b, "name", create, 1, 100)
	}
	if !test && (create || b["node_name"] != nil) {
		invalid.String(b, "node_name", false, 0, 0)
	}
	if value, present := b["provider"]; present && (create || test || value != nil) && value != "kiwivm" && value != "solusvm" && value != cdtProvider && value != nezhaProvider && value != dstatusProvider {
		invalid.Add("literal_error", "Input should be 'kiwivm', 'solusvm', 'aliyun_cdt', 'nezha' or 'dstatus'", "body", "provider")
	}
	if value := b["cdt_scope"]; value != nil && value != cdtOverseas && value != cdtMainland {
		invalid.Add("literal_error", "Input should be 'overseas' or 'mainland'", "body", "cdt_scope")
	}
	if value := b["quota_gb"]; value != nil {
		n, e := strconv.ParseFloat(fmt.Sprint(value), 64)
		switch {
		case e != nil:
			invalid.Add("float_parsing", "Input should be a valid number, unable to parse string as a number", "body", "quota_gb")
		case !(n >= 1 && n <= cdtMaxGB):
			invalid.Add("value_error", "月额度应在 1 到 1048576 GB 之间", "body", "quota_gb")
		default:
			b["quota_gb"] = n
		}
	}
	for _, k := range []string{"fuse_region", "fuse_instance_id"} {
		if b[k] != nil {
			invalid.String(b, k, false, 0, 100)
		}
	}
	if value := b["fuse_enabled"]; value != nil {
		if _, ok := value.(bool); !ok {
			invalid.Add("bool_type", "Input should be a valid boolean", "body", "fuse_enabled")
		}
	}
	if value := b["fuse_threshold_pct"]; value != nil {
		n, e := strconv.ParseFloat(fmt.Sprint(value), 64)
		if e != nil || !(n >= 1 && n <= 100) {
			invalid.Add("value_error", "熔断阈值应在 1 到 100 之间", "body", "fuse_threshold_pct")
		} else {
			b["fuse_threshold_pct"] = n
		}
	}
	for _, k := range []string{"veid", "api_key", "api_hash", "api_host"} {
		if create && k == "api_key" && b["provider"] != nezhaProvider && b["provider"] != dstatusProvider {
			invalid.String(b, k, true, 1, 0)
		} else if create || test || b[k] != nil {
			invalid.String(b, k, false, 0, 0)
		}
	}
	if value, ok := b["warn_threshold_pct"]; !test && ok && (value != nil || create) {
		n, e := strconv.ParseFloat(fmt.Sprint(value), 64)
		switch {
		case e != nil:
			invalid.Add("float_parsing", "Input should be a valid number, unable to parse string as a number", "body", "warn_threshold_pct")
		case !(n <= 100):
			invalid.Add("less_than_equal", "Input should be less than or equal to 100", "body", "warn_threshold_pct")
		case n < 1:
			invalid.Add("greater_than_equal", "Input should be greater than or equal to 1", "body", "warn_threshold_pct")
		default:
			b["warn_threshold_pct"] = n
		}
	}
	if value, ok := b["enabled"]; !test && ok && (value != nil || create) {
		switch strings.ToLower(fmt.Sprint(value)) {
		case "true", "1", "t", "on", "yes", "y":
			b["enabled"] = true
		case "false", "0", "f", "off", "no", "n":
			b["enabled"] = false
		default:
			invalid.Add("bool_parsing", "Input should be a valid boolean, unable to interpret input", "body", "enabled")
		}
	}
	if len(invalid) > 0 {
		return api.Fail(422, invalid)
	}
	if test {
		id = api.S(b, "id")
	}
	if !test {
		s.fuseMu.Lock()
		defer s.fuseMu.Unlock()
	}
	rec, failure := s.edit(r.Context(), id, b, create, test, r.Method == "DELETE")
	if failure != nil {
		return nil, failure
	}
	if test {
		u, err := fetch(r.Context(), rec)
		if err != nil {
			return M{"ok": false, "error": err.Error()}, nil
		}
		return M{"ok": true, "usage": u}, nil
	}
	if rec == nil {
		return M{"ok": true, "monitors": s.List()}, nil
	}
	id = api.S(rec, "id")
	// Editing a CDT scope, a Nezha server, or a DStatus node drops the cached usage; fetch it again.
	if (create || rec["provider"] == cdtProvider || rec["provider"] == nezhaProvider || rec["provider"] == dstatusProvider) && rec["enabled"] != false {
		if s.Refresh(r.Context(), id, true) != nil {
			return api.Fail(500, "刷新失败")
		}
	}
	list := s.List()
	return M{"monitor": find(list, id), "monitors": list}, nil
}

// reorder saves the display order. The list must name every monitor exactly
// once, so a stale page can neither drop nor resurrect one.
func (s *Service) reorder(b M) *api.Failure {
	s.fuseMu.Lock() // edits write back rows they loaded before a cloud call
	defer s.fuseMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, _, err := s.load()
	if err != nil {
		_, f := api.Fail(500, "读取失败")
		return f
	}
	ids := api.Arr(b["ids"])
	next, seen := make([]M, 0, len(rows)), map[string]bool{}
	for _, v := range ids {
		id, _ := v.(string)
		if m := find(rows, id); m != nil && !seen[id] {
			next, seen[id] = append(next, m), true
		}
	}
	if len(next) != len(rows) || len(ids) != len(rows) {
		_, f := api.Fail(409, "监控列表已变化，请重新排序")
		return f
	}
	if store.WriteJSON(filepath.Join(s.SecretsDir, monitorsFile), M{"monitors": next}) != nil {
		_, f := api.Fail(500, "写入失败")
		return f
	}
	return nil
}

func providerUsesAPIKey(provider string) bool {
	return provider != dstatusProvider
}

func providerUsesAPIHash(provider string) bool {
	return provider == "solusvm" || provider == cdtProvider
}

func providerUsesHost(provider string) bool {
	return provider == "solusvm" || provider == nezhaProvider || provider == dstatusProvider
}

func providerUsesVEID(provider string) bool {
	return provider == "kiwivm" || provider == nezhaProvider || provider == dstatusProvider
}

var cdtOnlyFields = []string{
	"cdt_scope",
	"quota_gb",
	"fuse_enabled",
	"fuse_region",
	"fuse_instance_id",
	"fuse_threshold_pct",
}

func scrubProviderCredentials(m M) {
	p := api.S(m, "provider")
	if !providerUsesAPIKey(p) {
		m["api_key"] = ""
	}
	if !providerUsesAPIHash(p) {
		m["api_hash"] = ""
	}
	if !providerUsesHost(p) {
		m["api_host"] = ""
	}
	if !providerUsesVEID(p) {
		m["veid"] = ""
	}
	if p != cdtProvider {
		for _, k := range cdtOnlyFields {
			delete(m, k)
		}
	}
}

func (s *Service) edit(ctx context.Context, id string, b M, create, test, remove bool) (M, *api.Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, cache, err := s.load()
	if err != nil {
		return api.Fail(500, "读取失败")
	}
	old := find(rows, id)
	if create {
		old = nil
		id = slug(b, rows)
	}
	if old == nil && !test && !create {
		if remove {
			return api.Fail(404, "VPS 监控项不存在")
		}
		return api.Fail(404, fmt.Sprintf("'监控项 %s 不存在'", id))
	}
	save := func() error { return store.WriteJSON(filepath.Join(s.SecretsDir, monitorsFile), M{"monitors": rows}) }
	// Cloud calls must not block readers. The caller's fuseMu keeps other edits
	// out, so only the cache can have moved on.
	lift := func(next M) *api.Failure {
		s.mu.Unlock()
		f := s.fuseBeforeEdit(ctx, old, next)
		s.mu.Lock()
		if f == nil {
			if _, cache, err = s.load(); err != nil {
				_, f = api.Fail(500, "读取失败")
			}
		}
		return f
	}
	if remove {
		if f := lift(nil); f != nil {
			return nil, f
		}
		rows = slices.DeleteFunc(rows, func(v M) bool { return v["id"] == id })
		delete(cache, id)
		if save() != nil || store.WriteJSON(filepath.Join(s.DataDir, cacheFile), cache) != nil {
			return api.Fail(500, "写入失败")
		}
		return nil, nil
	}
	now := api.Now()
	m := M{
		"id":                 id,
		"provider":           "kiwivm",
		"veid":               "",
		"node_name":          "",
		"api_host":           "",
		"api_hash":           "",
		"warn_threshold_pct": 80.0,
		"enabled":            true,
		"created_at":         now,
	}
	maps.Copy(m, old)
	for _, k := range []string{"name", "node_name", "provider", "veid", "api_host"} {
		if b[k] != nil && (!test || api.S(b, k) != "") {
			m[k] = api.S(b, k)
		}
	}
	oldProvider := api.Or(api.S(old, "provider"), "kiwivm")
	newProvider := api.S(m, "provider")
	// KiwiVM always uses its fixed endpoint, regardless of a stale api_host.
	changed := old != nil && (oldProvider != newProvider ||
		(newProvider == "solusvm" || newProvider == nezhaProvider || newProvider == dstatusProvider) && !strings.EqualFold(host(api.S(old, "api_host")), host(api.S(m, "api_host"))))
	if old != nil && oldProvider != newProvider {
		if !providerUsesHost(newProvider) || api.S(b, "api_host") == "" {
			m["api_host"] = ""
		}
		if !providerUsesVEID(newProvider) || api.S(b, "veid") == "" {
			m["veid"] = ""
		}
	}
	for _, k := range []string{"api_key", "api_hash"} {
		used := (k == "api_key" && providerUsesAPIKey(newProvider)) || (k == "api_hash" && providerUsesAPIHash(newProvider))
		if !used {
			m[k] = ""
			continue
		}
		if value := api.S(b, k); value != "" {
			m[k] = value
		} else if changed {
			// Nezha tokens are optional: drop the old one instead of forwarding it.
			if newProvider != nezhaProvider {
				return api.Bad("更换提供商或 API Host 需显式输入密钥")
			}
			m[k] = ""
		}
	}
	scrubProviderCredentials(m)
	if newProvider == cdtProvider {
		for _, k := range cdtOnlyFields {
			if b[k] != nil {
				m[k] = b[k]
			}
		}
		m["cdt_scope"] = api.Or(api.S(m, "cdt_scope"), cdtOverseas)
		if number(m["quota_gb"]) <= 0 {
			m["quota_gb"] = cdtDefaultGB(api.S(m, "cdt_scope"))
		}
	}
	if test {
		return m, nil
	}
	for _, k := range []string{"enabled", "warn_threshold_pct"} {
		if b[k] != nil {
			m[k] = b[k]
		}
	}
	m["updated_at"] = now
	if msg := validate(m); msg != "" {
		return api.Bad(msg)
	}
	if old != nil {
		if f := lift(m); f != nil {
			return nil, f
		}
	}
	// A previous account's fresh cache must not drive a new account's guard.
	// Invalidate before saving the replacement so a crash also fails closed.
	if cache[id] != nil && (create || changed || m["veid"] != old["veid"] || m["api_key"] != old["api_key"] || m["api_hash"] != old["api_hash"] || m["cdt_scope"] != old["cdt_scope"] || m["quota_gb"] != old["quota_gb"]) {
		delete(cache, id)
		if store.WriteJSON(filepath.Join(s.DataDir, cacheFile), cache) != nil {
			return api.Fail(500, "用量缓存清理失败")
		}
	}
	if create {
		rows = append(rows, m)
	} else {
		clear(old)
		maps.Copy(old, m)
	}
	if save() != nil {
		return api.Fail(500, "写入失败")
	}
	return m, nil
}
