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
	"policygate/gateway/internal/panel/store"
)

const monitorsFile = "vps_monitors.json"
const cacheFile = "cache/vps_usage_cache.json"

type Service struct {
	*api.State
	mu sync.Mutex
}

func (s *Service) Register(m *http.ServeMux) {
	for _, p := range []string{
		"GET /api/vps/monitors",
		"POST /api/vps/monitors",
		"PUT /api/vps/monitors/{monitor_id}",
		"DELETE /api/vps/monitors/{monitor_id}",
		"POST /api/vps/test",
		"POST /api/vps/refresh",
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

func stale(c M) bool { return float64(time.Now().UnixMicro())/1e6-number(c["fetched_at_ts"]) > 900 }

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
	for i, m := range rows {
		rows[i] = view(m, api.Obj(cache[api.S(m, "id")]))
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
		if id != "" && mid != id || id == "" && (m["enabled"] == false || !force && !stale(api.Obj(cache[mid]))) {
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
	if value, present := b["provider"]; present && (create || test || value != nil) && value != "kiwivm" && value != "solusvm" {
		invalid.Add("literal_error", "Input should be 'kiwivm' or 'solusvm'", "body", "provider")
	}
	for _, k := range []string{"veid", "api_key", "api_hash", "api_host"} {
		if create && k == "api_key" {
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
	rec, failure := s.edit(id, b, create, test, r.Method == "DELETE")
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
	if create && rec["enabled"] != false {
		if s.Refresh(r.Context(), id, true) != nil {
			return api.Fail(500, "刷新失败")
		}
	}
	list := s.List()
	return M{"monitor": find(list, id), "monitors": list}, nil
}

func (s *Service) edit(id string, b M, create, test, remove bool) (M, *api.Failure) {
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
	if remove {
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
		newProvider == "solusvm" && !strings.EqualFold(host(api.S(old, "api_host")), host(api.S(m, "api_host"))))
	for _, k := range []string{"api_key", "api_hash"} {
		if value := api.S(b, k); value != "" {
			m[k] = value
		} else if changed {
			if k == "api_key" || newProvider == "solusvm" {
				return api.Bad("更换提供商或 API Host 需显式输入密钥")
			}
			m[k] = ""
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
	// A previous account's fresh cache must not drive a new account's guard.
	// Invalidate before saving the replacement so a crash also fails closed.
	if cache[id] != nil && (create || changed || m["veid"] != old["veid"] || m["api_key"] != old["api_key"] || m["api_hash"] != old["api_hash"]) {
		delete(cache, id)
		if store.WriteJSON(filepath.Join(s.DataDir, cacheFile), cache) != nil {
			return api.Fail(500, "用量缓存清理失败")
		}
	}
	if create {
		rows = append(rows, m)
	} else {
		maps.Copy(old, m)
	}
	if save() != nil {
		return api.Fail(500, "写入失败")
	}
	return m, nil
}
