package traffic

import (
	"database/sql"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
)

func (c *TrafficCollector) Register(m *http.ServeMux) {
	api.Bind(m, "GET /api/runtime/connections/closed", c.closedConnections)
	api.Bind(m, "DELETE /api/runtime/connections/closed", c.closedConnections)
	for _, p := range []string{"GET /api/traffic/summary", "GET /api/traffic/leaks", "GET /api/traffic/quota-forecast"} {
		api.Bind(m, p, c.reports)
	}
	for _, p := range []string{
		"GET /api/traffic/devices",
		"PUT /api/traffic/devices/{ip}",
		"DELETE /api/traffic/devices/{ip}",
		"POST /api/traffic/devices/sync-unifi",
		"POST /api/traffic/devices/sync-ikuai",
		"POST /api/traffic/devices/sync-openwrt",
		"POST /api/traffic/devices/sync-asus",
		"GET /api/traffic/agents",
		"POST /api/traffic/enrich-connections",
	} {
		api.Bind(m, p, c.handle)
	}
}

func (c *TrafficCollector) handle(r *http.Request, b M) (M, *api.Failure) {
	switch r.URL.Path {
	case "/api/traffic/agents":
		return M{"agents": Health(r.Context(), c.Runtime().ConnAgents, false), "collector": c.status()}, nil
	case "/api/traffic/enrich-connections":
		var invalid api.Validation
		if _, ok := b["connections"]; ok && api.Arr(b["connections"]) == nil {
			invalid.Add("list_type", "Input should be a valid list", "body", "connections")
		}
		items := map[string]M{}
		for i, v := range api.Arr(b["connections"]) {
			m := api.Obj(v)
			index := strconv.Itoa(i)
			if m == nil {
				invalid.Add("model_attributes_type", "Input should be a valid dictionary or object to extract fields from", "body", "connections", index)
				continue
			}
			for _, k := range []string{"id", "network", "sourceIP", "sourcePort", "destinationIP", "destinationPort"} {
				value, ok := m[k]
				if !ok {
					if k == "id" {
						invalid.Add("missing", "Field required", "body", "connections", index, k)
					}
					continue
				}
				if _, ok := value.(string); ok {
					continue
				}
				if x, ok := value.(float64); ok && strings.HasSuffix(k, "Port") && math.Trunc(x) == x {
					continue
				}
				invalid.Add("string_type", "Input should be a valid string", "body", "connections", index, k)
			}
			if id := api.S(m, "id"); id != "" {
				items[id] = m
			}
		}
		if len(invalid) > 0 {
			return api.Fail(422, invalid)
		}
		return c.Enrich(r.Context(), items), nil
	case "/api/traffic/devices/sync-unifi":
		if r.Method != "POST" {
			return api.Fail(405, "Method Not Allowed")
		}
		return c.devices.Sync(r.Context(), true), nil
	case "/api/traffic/devices/sync-ikuai":
		if r.Method != "POST" {
			return api.Fail(405, "Method Not Allowed")
		}
		return c.devices.SyncIkuai(r.Context(), true), nil
	case "/api/traffic/devices/sync-openwrt":
		if r.Method != "POST" {
			return api.Fail(405, "Method Not Allowed")
		}
		return c.devices.SyncOpenWrt(r.Context(), true), nil
	case "/api/traffic/devices/sync-asus":
		if r.Method != "POST" {
			return api.Fail(405, "Method Not Allowed")
		}
		return c.devices.SyncASUS(r.Context(), true), nil
	}
	ip := r.PathValue("ip")
	if r.Method != "GET" {
		if r.Method == "PUT" {
			var invalid api.Validation
			invalid.String(b, "alias", true, 1, 100)
			invalid.String(b, "note", false, 0, 200)
			if len(invalid) > 0 {
				return api.Fail(422, invalid)
			}
		}
		if e := c.devices.Set(ip, api.S(b, "alias"), api.S(b, "note"), r.Method == "DELETE"); e != nil {
			return nil, e
		}
	}
	rows, e := c.reader().QueryContext(r.Context(), "SELECT DISTINCT source_ip FROM traffic_hourly WHERE source_ip != '' LIMIT 500")
	if e != nil {
		return api.Fail(500, "流量查询失败")
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var s string
		if rows.Scan(&s) != nil {
			return api.Fail(500, "流量查询失败")
		}
		ips = append(ips, s)
	}
	if rows.Err() != nil {
		return api.Fail(500, "流量查询失败")
	}
	if r.Method == "DELETE" {
		ip = ""
	}
	out := c.devices.List(ips, ip)
	if r.Method == "DELETE" {
		out["ok"] = true
	}
	return out, nil
}

func (c *TrafficCollector) reports(r *http.Request, _ M) (M, *api.Failure) {
	params := r.URL.Query()
	period, scope := "24h", "all"
	if params.Has("range") {
		period = params.Get("range")
	}
	if params.Has("scope") {
		scope = params.Get("scope")
	}
	summary := r.URL.Path == "/api/traffic/summary"
	var invalid api.Validation
	if summary {
		if !slices.Contains([]string{"24h", "7d", "30d"}, period) {
			invalid.Add("literal_error", "Input should be '24h', '7d' or '30d'", "query", "range")
		}
		if !slices.Contains([]string{"all", "proxy", "direct", "metered"}, scope) {
			invalid.Add("literal_error", "Input should be 'all', 'proxy', 'direct' or 'metered'", "query", "scope")
		}
	} else if r.URL.Path == "/api/traffic/leaks" && period != "24h" && period != "7d" {
		invalid.Add("literal_error", "Input should be '24h' or '7d'", "query", "range")
	}
	if len(invalid) > 0 {
		return api.Fail(422, invalid)
	}
	now := time.Now()
	start := (now.Unix() - 86400*map[string]int64{"24h": 1, "7d": 7, "30d": 30}[period]) / 3600 * 3600
	monitors := c.monitors.List()
	devices := c.devices.Snapshot()
	metered := map[string]bool{}
	for _, m := range monitors {
		if n := api.S(m, "node_name"); n != "" && m["enabled"] == true {
			metered[n] = true
		}
	}
	tx, e := c.reader().BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return api.Fail(500, "流量查询失败")
	}
	defer tx.Rollback()
	q := &report{ctx: r.Context(), tx: tx}
	var out M
	switch r.URL.Path {
	case "/api/traffic/summary":
		out = c.summary(q, params, devices, metered, period, scope, now.Unix(), start)
	case "/api/traffic/leaks":
		out = c.leaks(q, devices, metered, period, start)
	default:
		out = q.forecast(devices, monitors, now)
	}
	if q.err != nil {
		return api.Fail(500, "流量查询失败")
	}
	return out, nil
}
