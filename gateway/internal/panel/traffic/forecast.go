package traffic

import (
	"fmt"
	"math"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
)

const leaked = "(LOWER(rule) IN ('final','match','') OR LOWER(rule) LIKE 'final%' OR scene LIKE '%漏网之鱼%')"

func (c *TrafficCollector) leaks(q *report, d devices.Snapshot, metered map[string]bool, period string, start int64) M {
	totalsRow := q.one("SELECT "+proxy+",SUM(CASE WHEN "+leaked+" THEN upload_bytes+download_bytes ELSE 0 END) leak FROM traffic_hourly WHERE hour_ts>=?", start)
	leak, all := num(totalsRow["leak"]), num(totalsRow["proxy_bytes"])
	f := filter{where: "hour_ts>=? AND " + leaked, args: []any{start}}
	items := f.group(q, domainFields+","+totals, "domain_root", " LIMIT 25")
	top := map[string]M{}
	if len(items) > 0 {
		keys := make([]string, 0, len(items))
		for _, r := range items {
			keys = append(keys, api.S(r, "domain_root"))
		}
		df := f.withIn("domain_root", keys)
		for _, r := range q.rows(
			"SELECT domain_root,client_key,source_ip,container_host,container_name,outbound FROM ("+
				"SELECT domain_root,"+clientFields+",outbound,"+
				"ROW_NUMBER() OVER (PARTITION BY domain_root ORDER BY SUM(upload_bytes+download_bytes) DESC, client_key ASC, outbound ASC) rn "+
				"FROM traffic_hourly WHERE "+df.where+" GROUP BY domain_root,client_key,outbound"+
				") WHERE rn=1",
			df.args...,
		) {
			top[api.S(r, "domain_root")] = r
		}
	}
	idx := c.index.Index()
	policy, _, _ := c.Policy()
	for _, r := range items {
		k := api.S(r, "domain_root")
		v := top[k]
		sample := api.Or(api.S(r, "sample_host"), k)
		r["sample_host"] = sample
		r["is_ip"] = isIP(k)
		r["top_outbound"] = v["outbound"]
		r["top_client"], _, _ = display(d, v)
		r["is_metered"] = metered[api.S(v, "outbound")]
		specific, broad := []M{}, []string{}
		if idx.Ready() && !isIP(k) {
			hits := idx.Lookup(sample, policy, 3)
			for _, row := range hits["specific"].([]M) {
				specific = append(specific, api.Copy(row, "category", "surge_list", "domain_count", "in_policy"))
			}
			for _, row := range hits["broad"].([]M) {
				broad = append(broad, api.S(row, "category"))
			}
		}
		r["suggested_geosites"] = specific
		r["broad_geosites"] = broad
	}
	return M{
		"range":             period,
		"total_leak_bytes":  leak,
		"total_proxy_bytes": all,
		"leak_ratio_pct":    pct(leak, all),
		"geosite_ready":     idx.Ready(),
		"items":             items,
	}
}

func (q *report) forecast(d devices.Snapshot, monitors []M, now time.Time) M {
	start := (now.Unix() - 7*86400) / 3600 * 3600
	earliest := q.one("SELECT MIN(hour_ts) first FROM traffic_hourly WHERE hour_ts>=?", start)
	hours := 0.0
	if earliest["first"] != nil {
		hours = max(1, min(168, now.Sub(time.Unix(num(earliest["first"]), 0)).Hours()))
	}
	forecasts := []M{}
	for _, m := range monitors {
		u := api.Obj(m["usage"])
		plan, used, remaining := num(u["plan_bytes"]), num(u["used_bytes"]), num(u["remaining_bytes"])
		if m["enabled"] != true || plan <= 0 {
			continue
		}
		if remaining == 0 {
			remaining = max(0, plan-used)
		}
		mult, _ := u["multiplier"].(float64)
		if mult <= 0 {
			mult = 1
		}
		r := api.Copy(m, "name", "node_name", "provider", "status", "warn_threshold_pct")
		r["monitor_id"] = m["id"]
		r["plan_bytes"] = plan
		r["used_bytes"] = used
		r["remaining_bytes"] = remaining
		r["used_pct"] = api.Default(u["used_pct"], 0)
		r["multiplier"] = mult
		r["days_until_reset"] = u["days_until_reset"]
		r["next_reset_iso"] = u["next_reset_iso"]
		var observed int64
		clients, domains := []M{}, []M{}
		if name := api.S(m, "node_name"); name != "" {
			f := filter{where: "hour_ts>=? AND outbound=?", args: []any{start, name}}
			observed = num(q.one("SELECT SUM(upload_bytes+download_bytes) total_bytes FROM traffic_hourly WHERE "+f.where, f.args...)["total_bytes"])
			const sum = ",SUM(upload_bytes+download_bytes) total_bytes"
			for _, v := range f.group(q, clientFields+sum, "client_key", " LIMIT 5") {
				title, _, _ := display(d, v)
				clients = append(clients, M{
					"client_key":   v["client_key"],
					"display_name": title,
					"total_bytes":  v["total_bytes"],
					"billed_bytes": int64(math.RoundToEven(float64(num(v["total_bytes"])) * mult)),
				})
			}
			domains = f.group(q, domainFields+sum, "domain_root", " LIMIT 5")
			for _, v := range domains {
				v["sample_host"] = api.Or(api.S(v, "sample_host"), api.S(v, "domain_root"))
				v["billed_bytes"] = int64(math.RoundToEven(float64(num(v["total_bytes"])) * mult))
			}
		}
		r["top_clients"] = clients
		r["top_domains"] = domains
		r["observed_7d_bytes"] = observed
		var daily int64
		days := num(u["days_until_reset"])
		hasReset := u["days_until_reset"] != nil
		r["low_confidence"] = true
		switch {
		case observed > 0 && hours > 0:
			daily = int64(math.RoundToEven(float64(observed) / (hours / 24) * mult))
			r["rate_source"] = "observed"
			r["low_confidence"] = hours < 24
			r["sample_window_hours"] = round(hours)
			if hours < 24 {
				r["sample_window_label"] = fmt.Sprintf("基于近 %.1f 小时实测样本（积累中）", hours)
			} else {
				r["sample_window_label"] = fmt.Sprintf("基于近 %.1f 天实测日均", hours/24)
			}
		case hasReset && days >= 0 && days < 30 && used > 0:
			elapsed := 30 - days
			daily = int64(math.RoundToEven(float64(used) / float64(elapsed)))
			r["rate_source"] = "cycle_average"
			r["sample_window_hours"] = elapsed * 24
			r["sample_window_label"] = fmt.Sprintf("尚无本地节点流量样本，按本周期已过 %d 天均值估算", elapsed)
		default:
			r["rate_source"] = "none"
			r["sample_window_hours"] = 0
			r["sample_window_label"] = "暂无近期流量消耗样本"
		}
		r["daily_avg_bytes"] = daily
		r["days_to_exhaust"] = nil
		if daily > 0 {
			r["days_to_exhaust"] = round(float64(remaining) / float64(daily))
		}
		r["projected_used_bytes"] = used
		r["projected_pct"] = r["used_pct"]
		r["will_exceed"] = used >= plan
		if hasReset {
			projected := used + daily*max(0, days)
			r["projected_used_bytes"] = projected
			r["projected_pct"] = pct(projected, plan)
			r["will_exceed"] = projected > plan
		}
		forecasts = append(forecasts, r)
	}
	return M{"monitors": forecasts}
}
