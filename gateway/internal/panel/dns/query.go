package dns

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"policygate/gateway/internal/panel/api"
)

func number(v any) float64 { n, _ := strconv.ParseFloat(fmt.Sprint(v), 64); return n }
func (m *Manager) stats(ctx context.Context, a agh, out api.M) {
	var data [5]api.M
	var wg sync.WaitGroup
	for i, path := range []string{"status", "stats", "dns_info", "filtering/status", "querylog?limit=500"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, _, e := a.call(ctx, "GET", path, nil)
			if e == nil {
				data[i] = api.Obj(v)
			}
		}()
	}
	wg.Wait()
	out["configured"] = true
	status, stats, d := data[0], data[1], data[2]
	if status == nil {
		out["error"] = "无法连接到 AdGuard Home"
		return
	}
	out["reachable"] = true
	out["version"] = api.S(status, "version")
	out["running"] = status["running"] == true
	out["protection_enabled"] = status["protection_enabled"] == true
	out["filtering_enabled"] = data[3]["enabled"] == true
	out["cache_enabled"] = api.Default(d["cache_enabled"], api.Int(d["cache_size"]) > 0)
	out["cache_optimistic"] = d["cache_optimistic"] == true
	out["aaaa_disabled"] = api.Default(d["disable_ipv6"], d["aaaa_disabled"]) == true
	for _, key := range []string{"upstream_dns", "fallback_dns"} {
		out[key] = api.Strings(d[key])
	}
	for _, key := range []string{"num_dns_queries", "num_blocked_filtering"} {
		out[key] = api.Int(stats[key])
	}
	out["avg_processing_time_ms"] = math.Round(number(stats["avg_processing_time"])*100000) / 100
	if rows := api.Arr(data[4]["data"]); len(rows) > 0 {
		hits := 0
		for _, row := range rows {
			if api.Obj(row)["cached"] == true {
				hits++
			}
		}
		out["cache_hit_ratio"] = math.Round(1000*float64(hits)/float64(len(rows))) / 10
		out["cache_hit_sample_size"] = len(rows)
		out["cache_hit_source"] = "recent_querylog_sample"
	}
	resolve, resolveIcon := m.deviceResolvers()
	for key, field := range map[string]string{"top_clients": "client", "top_queried_domains": "domain"} {
		items := []api.M{}
		for _, v := range api.Arr(stats[key]) {
			for name, count := range api.Obj(v) {
				row := api.M{field: name, "count": api.Int(count)}
				if field == "client" {
					row["device_name"], row["device_source"] = resolve(name)
					row["device_icon_url"] = resolveIcon(name)
				}
				items = append(items, row)
			}
		}
		out[key] = items
	}
}

func (m *Manager) query(r *http.Request, p provider, disabled bool) (api.M, *api.Failure) {
	q := r.URL.Query()
	limit := 100
	if q.Has("limit") {
		limit = api.Int(q.Get("limit"))
	}
	mode := api.Or(q.Get("mode"), "fast")
	if limit < 1 || limit > 1000 || mode != "fast" && mode != "deep" {
		return api.Fail(422, "查询参数无效")
	}
	out := api.M{"configured": !disabled, "mode": mode, "items": []any{}, "scanned_count": 0, "oldest": ""}
	if disabled {
		return out, nil
	}
	search := strings.TrimSpace(q.Get("search"))
	client := strings.ToLower(strings.TrimSpace(q.Get("client")))
	status := strings.ToLower(api.Or(q.Get("response_status"), q.Get("status")))
	builtin := p.effective == "builtin"
	args := url.Values{}
	if q.Get("older_than") != "" {
		args.Set("older_than", q.Get("older_than"))
	}
	resolve, resolveIcon := m.deviceResolvers()
	var rows []any
	if builtin {
		if p.status["enabled"] != true {
			return api.Fail(503, "内置 DNS 未启用或无法连接，请检查原生网关设置")
		}
		args.Set("limit", strconv.Itoa(limit))
		if client != "" {
			args.Set("limit", "1000")
		}
		args.Set("search", search)
		args.Set("status", status)
		data, e := p.driver.Call(r.Context(), "GET", "/v1/dns/querylog?"+args.Encode(), nil)
		if e != nil {
			return api.Fail(502, "内置 DNS 接口不可用")
		}
		rows = api.Arr(data["items"])
		out["total"] = api.Int(api.Default(data["total"], len(rows)))
	} else {
		limit = min(limit, 500)
		fetch := limit
		if mode == "fast" {
			if search != "" || client != "" || status != "" && status != "all" {
				fetch = min(max(limit*5, 500), 1000)
			}
		} else {
			if term := api.Or(search, client); term != "" {
				args.Set("search", term)
			}
			if status != "" && status != "all" && status != "cached" {
				args.Set("response_status", status)
			}
			p.agh.timeout = max(p.agh.timeout, 25)
		}
		args.Set("limit", strconv.Itoa(fetch))
		raw, _, e := p.agh.call(r.Context(), "GET", "querylog?"+args.Encode(), nil)
		if e != nil {
			return api.Fail(502, "AdGuard Home 接口调用失败")
		}
		data := api.Obj(raw)
		rows = api.Arr(data["data"])
		out["oldest"] = api.S(data, "oldest")
		out["scanned_count"] = len(rows)
	}
	items := []api.M{}
	for i, v := range rows {
		row := api.Obj(v)
		if builtin {
			out["scanned_count"] = i + 1
			out["oldest"] = ""
			if i+1 < api.Int(out["total"]) {
				out["oldest"] = api.S(row, "time")
			}
		}
		ip := api.S(row, "client")
		name, source := resolve(ip)
		if client != "" && !strings.Contains(strings.ToLower(ip+" "+name), client) {
			continue
		}
		question := api.Obj(row["question"])
		domain := strings.TrimRight(api.S(question, "name"), ".")
		answers := []string{}
		for _, a := range api.Arr(row["answer"]) {
			if value := api.Or(api.S(api.Obj(a), "value"), api.Str(a)); value != "" {
				answers = append(answers, value)
			}
		}
		reason := strings.ToLower(api.S(row, "reason"))
		cached := row["cached"] == true
		rewritten := strings.HasPrefix(reason, "rewrite")
		allow := strings.HasPrefix(reason, "notfiltered")
		blocked := !builtin && !allow && !rewritten && (strings.HasPrefix(reason, "filtered") || strings.Contains(reason, "blocked"))
		if !builtin {
			if mode == "fast" || status == "processed" || status == "cached" {
				switch status {
				case "blocked", "filtered":
					if !blocked {
						continue
					}
				case "rewritten":
					if !rewritten {
						continue
					}
				case "whitelisted":
					if !allow || !strings.Contains(reason, "whitelist") {
						continue
					}
				case "cached":
					if !cached {
						continue
					}
				case "processed":
					if blocked || rewritten || cached || allow && (strings.Contains(reason, "whitelist") || strings.Contains(reason, "error")) {
						continue
					}
				}
			}
			if mode == "fast" && !strings.Contains(strings.ToLower(strings.Join([]string{domain, ip, name, api.S(row, "upstream"), api.S(row, "rule"), strings.Join(answers, " ")}, " ")), strings.ToLower(search)) {
				continue
			}
			row = api.M{
				"time":       api.S(row, "time"),
				"client":     ip,
				"elapsed_ms": math.Round(number(row["elapsedMs"])*100) / 100,
				"upstream":   api.S(row, "upstream"),
				"status":     api.S(row, "status"),
				"reason":     api.S(row, "reason"),
				"rule":       api.S(row, "rule"),
			}
		} else {
			row["rule"] = ""
		}
		row["cached"] = cached
		row["blocked"] = blocked
		row["device_name"] = name
		row["device_source"] = source
		row["device_icon_url"] = resolveIcon(ip)
		row["domain"] = domain
		row["query_type"] = api.S(question, "type")
		row["answers"] = answers
		items = append(items, row)
		if len(items) == limit {
			break
		}
	}
	out["items"] = items
	return out, nil
}
