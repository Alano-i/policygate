package traffic

import (
	"cmp"
	"maps"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/nodeparser"
)

func num(v any) int64 {
	if n, ok := v.(int64); ok {
		return n
	}
	return int64(api.Int(v))
}

func round(v float64) float64 { return math.RoundToEven(v*10) / 10 }

func pct(a, b int64) float64 {
	if b <= 0 {
		return 0
	}
	return round(float64(a) / float64(b) * 100)
}

func names(set map[string]bool) []string {
	a := slices.Sorted(maps.Keys(set))
	if a == nil {
		return []string{}
	}
	return a
}

func display(d devices.Snapshot, m M) (string, string, string) {
	name, source := d.Resolve(api.S(m, "source_ip"))
	v := container{host: api.S(m, "container_host"), name: api.S(m, "container_name")}
	if v.host != "" && v.name != "" {
		source = "container"
	}
	return v.label(name), name, source
}

const totals = "SUM(upload_bytes) upload_bytes,SUM(download_bytes) download_bytes,SUM(upload_bytes+download_bytes) total_bytes,SUM(conn_count) conn_count"
const proxy = "SUM(CASE WHEN is_proxy=1 THEN upload_bytes+download_bytes ELSE 0 END) proxy_bytes"
const clientFields = "client_key,MAX(source_ip) source_ip,MAX(container_host) container_host,MAX(container_name) container_name"
const domainFields = "domain_root,MAX(sample_host) sample_host"

type filter struct {
	where string
	args  []any
	empty bool
}

func (f *filter) include(list []string) {
	if len(list) == 0 {
		f.empty = true
		return
	}
	f.where += " AND outbound IN (" + strings.Repeat("?,", len(list)-1) + "?)"
	for _, v := range list {
		f.args = append(f.args, v)
	}
}

func (f filter) withIn(col string, values []string) filter {
	out := filter{
		where: f.where,
		args:  append([]any(nil), f.args...),
		empty: f.empty,
	}
	if len(values) == 0 {
		out.empty = true
		return out
	}
	out.where += " AND " + col + " IN (" + strings.Repeat("?,", len(values)-1) + "?)"
	for _, v := range values {
		out.args = append(out.args, v)
	}
	return out
}

func (f filter) group(q *report, fields, group, limit string) []M {
	return q.rows("SELECT "+fields+" FROM traffic_hourly WHERE "+f.where+" GROUP BY "+group+" ORDER BY total_bytes DESC"+limit, f.args...)
}

func (c *TrafficCollector) summary(q *report, params url.Values, d devices.Snapshot, metered map[string]bool, period, scope string, now, start int64) M {
	nodes := map[string]M{}
	tags := map[string]bool{}
	for _, n := range nodeparser.Records(c.State) {
		name := api.S(api.Obj(n["outbound"]), "tag")
		if name == "" {
			continue
		}
		tier := strings.ToLower(api.S(n, "tier"))
		if tier != "premium" && tier != "bulk" {
			tier = "standard"
		}
		list := api.Strings(n["tags"])
		for _, t := range list {
			tags[t] = true
		}
		nodes[name] = M{"tier": tier, "tags": list}
	}
	filters := M{}
	for _, k := range []string{"tier", "tag", "outbound", "client_key", "scene"} {
		filters[k] = strings.TrimSpace(params.Get(k))
	}
	f := filter{where: "hour_ts>=?", args: []any{start}}
	switch scope {
	case "proxy":
		f.where += " AND is_proxy=1"
	case "direct":
		f.where += " AND is_proxy=0"
	case "metered":
		f.include(names(metered))
	}
	for _, k := range []string{"tier", "tag"} {
		value := api.S(filters, k)
		if value == "" {
			continue
		}
		var matches []string
		for name, n := range nodes {
			if k == "tier" && n["tier"] == strings.ToLower(value) || k == "tag" && slices.Contains(api.Strings(n["tags"]), value) {
				matches = append(matches, name)
			}
		}
		f.include(matches)
	}
	for _, k := range []string{"outbound", "client_key", "scene"} {
		if filters[k] != "" {
			f.where += " AND " + k + "=?"
			f.args = append(f.args, filters[k])
		}
	}
	available := []string{}
	for _, r := range q.rows("SELECT DISTINCT outbound FROM traffic_hourly WHERE hour_ts>=? ORDER BY outbound", start) {
		if v := api.S(r, "outbound"); v != "" {
			available = append(available, v)
		}
	}
	step := map[string]int64{"24h": 3600, "7d": 21600, "30d": 86400}[period]
	kpi := M{
		"total_bytes":       0,
		"upload_bytes":      0,
		"download_bytes":    0,
		"conn_count":        0,
		"proxy_bytes":       0,
		"direct_bytes":      0,
		"proxy_ratio_pct":   0,
		"metered_bytes":     0,
		"metered_ratio_pct": 0,
		"top_client":        nil,
		"top_domain":        nil,
	}
	out := M{
		"range":               period,
		"scope":               scope,
		"filters":             filters,
		"metered_nodes":       names(metered),
		"available_tags":      names(tags),
		"available_outbounds": available,
		"bucket_sec":          step,
		"kpis":                kpi,
		"trend":               []M{},
		"clients":             []M{},
		"domains":             []M{},
		"outbounds":           []M{},
		"scenes":              []M{},
		"collector":           c.status(),
	}
	if f.empty {
		return out
	}
	sums := q.one("SELECT "+totals+","+proxy+",SUM(CASE WHEN is_proxy=0 THEN upload_bytes+download_bytes ELSE 0 END) direct_bytes FROM traffic_hourly WHERE "+f.where, f.args...)
	for k, v := range sums {
		kpi[k] = num(v)
	}
	total := num(kpi["total_bytes"])
	kpi["proxy_ratio_pct"] = pct(num(kpi["proxy_bytes"]), total)
	share := func(m M) { m["share_pct"] = pct(num(m["total_bytes"]), total) }
	obs := f.group(q, "outbound,MAX(is_proxy) is_proxy,"+totals, "outbound", "")
	var billed int64
	for _, r := range obs {
		name := api.S(r, "outbound")
		n := nodes[name]
		isProxy := num(r["is_proxy"]) != 0
		r["is_proxy"] = isProxy
		r["is_metered"] = metered[name]
		r["tier"] = "direct"
		if isProxy {
			r["tier"] = api.Or(api.S(n, "tier"), "standard")
		}
		r["tags"] = api.Strings(n["tags"])
		share(r)
		if metered[name] {
			billed += num(r["total_bytes"])
		}
	}
	kpi["metered_bytes"] = billed
	kpi["metered_ratio_pct"] = pct(billed, total)
	out["outbounds"] = obs
	scenes := f.group(q, "scene,"+totals, "scene", "")
	for _, r := range scenes {
		share(r)
	}
	out["scenes"] = scenes
	clients := f.group(q, clientFields+","+totals+","+proxy, "client_key", " LIMIT 25")
	top := map[string]string{}
	bill := map[string]int64{}
	if len(clients) > 0 {
		keys := make([]string, 0, len(clients))
		for _, r := range clients {
			keys = append(keys, api.S(r, "client_key"))
		}
		cf := f.withIn("client_key", keys)
		for _, r := range cf.group(q, "client_key,outbound,SUM(upload_bytes+download_bytes) total_bytes", "client_key,outbound", "") {
			k, ob := api.S(r, "client_key"), api.S(r, "outbound")
			if _, ok := top[k]; !ok {
				top[k] = ob
			}
			if metered[ob] {
				bill[k] += num(r["total_bytes"])
			}
		}
	}
	for _, r := range clients {
		k := api.S(r, "client_key")
		r["display_name"], r["device_name"], r["device_source"] = display(d, r)
		r["device_icon_url"] = d.EffectiveIconURL(api.S(r, "source_ip"), api.S(r, "container_host"), api.S(r, "container_name"))
		r["metered_bytes"] = bill[k]
		r["top_outbound"] = top[k]
		share(r)
	}
	out["clients"] = clients
	if len(clients) > 0 {
		kpi["top_client"] = api.Copy(clients[0], "client_key", "display_name", "source_ip", "device_icon_url", "container_host", "container_name", "total_bytes")
	}
	domains := f.group(q, domainFields+","+totals, "domain_root", " LIMIT 30")
	primary := map[string]M{}
	if len(domains) > 0 {
		keys := make([]string, 0, len(domains))
		for _, r := range domains {
			keys = append(keys, api.S(r, "domain_root"))
		}
		df := f.withIn("domain_root", keys)
		for _, r := range q.rows(
			"SELECT domain_root,scene,outbound,rule FROM ("+
				"SELECT domain_root,scene,outbound,rule,"+
				"ROW_NUMBER() OVER (PARTITION BY domain_root ORDER BY SUM(upload_bytes+download_bytes) DESC, scene ASC, outbound ASC, rule ASC) rn "+
				"FROM traffic_hourly WHERE "+df.where+" GROUP BY domain_root,scene,outbound,rule"+
				") WHERE rn=1",
			df.args...,
		) {
			primary[api.S(r, "domain_root")] = r
		}
	}
	for _, r := range domains {
		k := api.S(r, "domain_root")
		p := primary[k]
		r["sample_host"] = api.Or(api.S(r, "sample_host"), k)
		for _, field := range []string{"scene", "outbound", "rule"} {
			r["primary_"+field] = p[field]
		}
		rule := strings.ToLower(api.S(p, "rule"))
		r["is_leak"] = rule == "" || rule == "match" || strings.HasPrefix(rule, "final") || strings.Contains(api.S(p, "scene"), "漏网之鱼")
		r["is_metered"] = metered[api.S(p, "outbound")]
		share(r)
	}
	out["domains"] = domains
	if len(domains) > 0 {
		kpi["top_domain"] = api.Copy(domains[0], "domain_root", "sample_host", "total_bytes", "primary_scene", "primary_outbound")
	}
	if step == 3600 && filters["client_key"] == "" && filters["scene"] == "" {
		span := q.one("SELECT MAX(bucket_ts)-MIN(bucket_ts) span FROM traffic_5m WHERE bucket_ts>=?", now-86400)
		if span["span"] != nil && num(span["span"]) <= 10800 {
			step = 300
		}
	}
	out["trend"] = q.trend(f, metered, step, now)
	out["bucket_sec"] = step
	return out
}

func (q *report) trend(f filter, metered map[string]bool, step, now int64) []M {
	table, col := "traffic_hourly", "hour_ts"
	if step == 300 {
		table, col = "traffic_5m", "bucket_ts"
		f.where = strings.Replace(f.where, "hour_ts", col, 1)
		f.args[0] = (now - 86400) / 300 * 300
	}
	rows := q.rows("SELECT ("+col+"/?)*? ts,outbound,MAX(is_proxy) is_proxy,SUM(upload_bytes) up,SUM(download_bytes) down FROM "+table+" WHERE "+f.where+" GROUP BY ts,outbound ORDER BY ts ASC", append([]any{step, step}, f.args...)...)
	points := []M{}
	if len(rows) == 0 {
		return points
	}
	end := now / step * step
	slots := map[int64]int64{3600: 24, 21600: 28, 86400: 30}[step]
	if step == 300 {
		slots = max(12, min(48, 1+(end-num(rows[0]["ts"]))/300))
	}
	groups := map[int64][]M{}
	for _, r := range rows {
		ts := num(r["ts"])
		groups[ts] = append(groups[ts], r)
	}
	layout := "15:04"
	if step == 21600 {
		layout = "01-02 15:00"
	} else if step == 86400 {
		layout = "01-02"
	}
	for ts := end - (slots-1)*step; ts <= end; ts += step {
		by := map[string]int64{}
		var up, down, meter, direct int64
		for _, r := range groups[ts] {
			ob := api.S(r, "outbound")
			u, v := num(r["up"]), num(r["down"])
			up += u
			down += v
			by[ob] += u + v
			if num(r["is_proxy"]) == 0 {
				direct += u + v
			} else if metered[ob] {
				meter += u + v
			}
		}
		if len(by) > 5 {
			sorted := slices.SortedFunc(maps.Keys(by), func(a, b string) int { return cmp.Or(cmp.Compare(by[b], by[a]), strings.Compare(a, b)) })
			for _, k := range sorted[5:] {
				delete(by, k)
			}
		}
		points = append(points, M{
			"ts":                ts,
			"label":             time.Unix(ts, 0).Format(layout),
			"upload_bytes":      up,
			"download_bytes":    down,
			"total_bytes":       up + down,
			"metered_bytes":     meter,
			"other_proxy_bytes": up + down - meter - direct,
			"direct_bytes":      direct,
			"by_outbound":       by,
		})
	}
	return points
}
