package dashboard

import (
	"context"
	"database/sql"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/exitprobe"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/diagnostics"
	"policygate/gateway/internal/panel/dns"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/traffic"
	"policygate/gateway/internal/panel/vps"
	"policygate/gateway/internal/routetrace"
)

type Service struct {
	*runtime.Service
	db            *sql.DB
	collector     *traffic.TrafficCollector
	dns           *dns.Manager
	monitors      *vps.Service
	checks        *diagnostics.Cache
	remoteChanged func() bool

	calibrationMu sync.Mutex
	calibrating   chan struct{}
	lastAttempt   time.Time
}

func New(live *runtime.Service, collector *traffic.TrafficCollector, resolver *dns.Manager, monitors *vps.Service, checks *diagnostics.Cache, remoteChanged func() bool) (*Service, error) {
	db, err := openDB(live.DataDir)
	// The local cache is optional. Keep the rest of the panel available.
	return &Service{Service: live, db: db, collector: collector, dns: resolver, monitors: monitors, checks: checks, remoteChanged: remoteChanged}, err
}

func (s *Service) Register(ctx context.Context, m *http.ServeMux) {
	api.Bind(m, "PUT /api/dashboard/origin", s.setOrigin)
	api.Bind(m, "DELETE /api/dashboard/origin", func(r *http.Request, _ api.M) (api.M, *api.Failure) {
		return s.clearOrigin(r.Context(), ctx)
	})
	api.Bind(m, "GET /api/dashboard/summary", func(r *http.Request, _ api.M) (api.M, *api.Failure) {
		id := api.Or(r.URL.Query().Get("gateway_id"), s.ActiveID())
		if _, ok := s.Select(id); !ok {
			return api.Bad("未找到指定网关")
		}
		return s.summary(r.Context(), ctx, id), nil
	})
	api.Bind(m, "GET /api/dashboard/latency-history", func(r *http.Request, _ api.M) (api.M, *api.Failure) {
		hours := 24
		if v, ok := r.URL.Query()["hours"]; ok {
			if len(v) != 1 || v[0] != "12" && v[0] != "24" {
				return api.Fail(422, "hours 仅支持 12 或 24")
			}
			hours = api.Int(v[0])
		}
		return api.M{"hours": hours, "interval_minutes": 15, "series": s.history(r.Context(), hours)}, nil
	})
}

func (s *Service) RecordDelaySamples(samples map[string]*int) {
	if len(samples) > 0 {
		s.write(context.Background(), samples, nil)
	}
}

// Keep the same special-use exclusions as routetrace, without resolving hosts.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func public(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && ip.As16()[0]&0xe0 != 0x20) {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

const origin = "__gateway_origin__"

// Tags and provider strings can themselves contain an address. Do not
// persist those free-form values, even though we never copy IP fields.
var ipv4Text = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`)
var ipv6Text = regexp.MustCompile(`[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*`)

func containsAddress(value string) bool {
	// Check dotted tails independently, including IPv4-mapped IPv6.
	for _, candidate := range ipv4Text.FindAllString(value, -1) {
		if _, err := netip.ParseAddr(candidate); err == nil {
			return true
		}
	}
	for _, token := range ipv6Text.FindAllString(value, -1) {
		// A colon may also separate an address from a label or port.
		// At most eight groups of four hex digits plus seven separators.
		for start := 0; start < len(token); start++ {
			if start > 0 && token[start-1] != ':' {
				continue
			}
			for end := min(len(token), start+39); end >= start+2; end-- {
				if end < len(token) && token[end] != ':' {
					continue
				}
				if _, err := netip.ParseAddr(token[start:end]); err == nil {
					return true
				}
			}
		}
	}
	return false
}

func safeGeo(g entry) bool {
	for _, v := range append([]string{strings.TrimPrefix(g.key, "node:"), g.code, g.country, g.province, g.city, g.isp, g.asn}, g.tags...) {
		if containsAddress(v) {
			return false
		}
	}
	return true
}

// Trace locations may be localized, while some identity providers
// report only an ISO code. Normalize common POP regions for comparison.
var traceCountries = map[string]string{
	"china": "CN", "中国": "CN",
	"japan": "JP", "日本": "JP",
	"hong kong": "HK", "香港": "HK",
	"macao": "MO", "澳门": "MO",
	"south korea": "KR", "韩国": "KR",
	"taiwan": "TW", "台湾": "TW",
	"singapore": "SG", "新加坡": "SG",
	"united states": "US", "美国": "US",
	"united kingdom": "GB", "英国": "GB",
	"canada": "CA", "加拿大": "CA",
	"germany": "DE", "德国": "DE",
	"netherlands": "NL", "荷兰": "NL",
	"france": "FR", "法国": "FR",
	"italy": "IT", "意大利": "IT",
	"switzerland": "CH", "瑞士": "CH",
	"spain": "ES", "西班牙": "ES",
	"portugal": "PT", "葡萄牙": "PT",
	"sweden": "SE", "瑞典": "SE",
	"norway": "NO", "挪威": "NO",
	"finland": "FI", "芬兰": "FI",
	"denmark": "DK", "丹麦": "DK",
	"ireland": "IE", "爱尔兰": "IE",
	"austria": "AT", "奥地利": "AT",
	"belgium": "BE", "比利时": "BE",
	"poland": "PL", "波兰": "PL",
	"ukraine": "UA", "乌克兰": "UA",
	"russia": "RU", "俄罗斯": "RU",
	"türkiye": "TR", "土耳其": "TR",
	"israel": "IL", "以色列": "IL",
	"united arab emirates": "AE", "阿拉伯联合酋长国": "AE",
	"india": "IN", "印度": "IN",
	"thailand": "TH", "泰国": "TH",
	"malaysia": "MY", "马来西亚": "MY",
	"philippines": "PH", "菲律宾": "PH",
	"indonesia": "ID", "印度尼西亚": "ID",
	"vietnam": "VN", "越南": "VN",
	"australia": "AU", "澳大利亚": "AU",
	"new zealand": "NZ", "新西兰": "NZ",
	"brazil": "BR", "巴西": "BR",
	"mexico": "MX", "墨西哥": "MX",
	"argentina": "AR", "阿根廷": "AR",
	"south africa": "ZA", "南非": "ZA",
	"egypt": "EG", "埃及": "EG",
	"中国香港": "HK", "中国台湾": "TW", "中国澳门": "MO", "taiwan, china": "TW", "usa": "US", "uk": "GB", "turkey": "TR",
}

func traceCode(country string) string {
	country = strings.TrimSpace(country)
	if len(country) == 2 {
		return strings.ToUpper(country)
	}
	return traceCountries[strings.ToLower(country)]
}

func (s *Service) RecordRouteTrace(tag string, r routetrace.RouteTraceResult) {
	s.recordTrace(context.Background(), tag, r)
}

func validCoords(lat, lng *float64) bool {
	return lat != nil && lng != nil && math.Abs(*lat) <= 90 && math.Abs(*lng) <= 180 && (*lat != 0 || *lng != 0)
}

func (s *Service) recordTrace(ctx context.Context, tag string, r routetrace.RouteTraceResult) bool {
	entries := []entry{}
	dest, _ := netip.ParseAddr(r.ResolvedIP)
	for i, h := range r.Hops {
		ip, _ := netip.ParseAddr(h.IP)
		if !public(ip.Unmap()) || !validCoords(h.Lat, h.Lng) {
			continue
		}
		g := entry{key: origin, code: traceCode(h.Country), country: h.Country, province: h.Province, city: h.City, lat: h.Lat, lng: h.Lng, asn: h.ASN, isp: h.ISP, source: "route_trace"}
		if !safeGeo(g) {
			continue
		}
		if len(entries) == 0 {
			entries = append(entries, g)
		}
		if tag != "" && r.Reached && (ip.Unmap() == dest.Unmap() || r.ResolvedIP == "" && i == len(r.Hops)-1) {
			g.key = "node:" + tag
			g.tags = r.BackboneTags
			if safeGeo(g) {
				entries = append(entries, g)
			}
			break
		}
	}
	if len(entries) == 0 {
		return false
	}
	_, err := s.write(ctx, nil, entries)
	return err == nil
}

func (s *Service) RecordExitProbe(name string, r exitprobe.Result) {
	if !r.OK || name == "" || (r.CountryCode == "" && r.Country == "" && r.City == "") {
		return
	}
	g := entry{key: "node:" + name, code: api.Or(strings.ToUpper(r.CountryCode), traceCode(r.Country)), country: r.Country, province: r.Region, city: r.City, isp: api.Or(r.ISP, r.Org), source: "exit_probe"}
	if r.ASN > 0 {
		g.asn = strconv.Itoa(r.ASN)
	}
	if safeGeo(g) {
		s.write(context.Background(), nil, []entry{g})
	}
}

type snapshot struct {
	groups  []api.M
	leaves  api.M
	primary api.M
}

func topology(raw, policy api.M, mode, target string) snapshot {
	groups, leaves := runtime.Topology(raw, policy)
	for name := range leaves {
		if !runtime.Sampleable(name, api.Obj(raw[name])) {
			delete(leaves, name)
		}
	}
	snap := snapshot{groups: groups, leaves: leaves}
	choose := func(g api.M, node string) bool {
		leaf := api.Obj(leaves[node])
		if leaf == nil {
			return false
		}
		via := api.S(g, "now")
		if via == node {
			via = ""
		}
		snap.primary = api.M{"group": api.S(g, "name"), "via": via, "node": node, "delay_ms": api.Default(leaf["delay"], g["delay"]), "alive": leaf["alive"], "test_url": target}
		return true
	}
	if mode == "global" && raw["GLOBAL"] != nil {
		for _, g := range groups {
			if g["name"] == "GLOBAL" {
				choose(g, api.S(g, "resolved_node"))
				return snap
			}
		}
	}
	final := api.S(policy, "final")
	if choose(nil, final) {
		return snap
	}
	for _, kind := range []string{"final", "scene", "region"} {
		for _, g := range groups {
			if (kind == "final" && g["name"] == final || g["category"] == kind) && choose(g, api.S(g, "resolved_node")) {
				return snap
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(leaves)) {
		if api.Obj(leaves[name])["alive"] == true && choose(nil, name) {
			break
		}
	}
	return snap
}

func (s *Service) SampleLatency(ctx context.Context) {
	if s.db == nil || ctx.Err() != nil {
		return
	}
	// Expire old observations even while offline.
	var samples map[string]*int
	defer func() {
		if ctx.Err() == nil {
			s.write(ctx, samples, nil)
		}
	}()
	rt, _ := s.Select("")
	if rt.DeploymentMode == "client_only" || !gwdriver.ValidURL(rt.GatewayAPIURL) || !config.ValidDelayURL(rt.DelayTestURL) {
		return
	}
	data, e := runtime.Clash(ctx, rt, "proxies", 3*time.Second)
	raw := api.Obj(data["proxies"])
	if e != nil || len(raw) == 0 {
		return
	}
	mode, _ := runtime.Clash(ctx, rt, "configs", 900*time.Millisecond)
	policy, _, _ := s.Policy()
	snap := topology(raw, policy, strings.ToLower(api.S(mode, "mode")), rt.DelayTestURL)
	var names []string
	add := func(name string) {
		if len(names) < 5 && snap.leaves[name] != nil && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	add(api.S(snap.primary, "node"))
	for _, g := range snap.groups {
		if g["category"] == "region" {
			add(api.S(g, "resolved_node"))
		}
	}
	if len(names) == 0 {
		return
	}
	results := make([]*int, len(names))
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i, name := range names {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			path := "proxies/" + strings.ReplaceAll(url.QueryEscape(name), "+", "%20") + "/delay?url=" + url.QueryEscape(rt.DelayTestURL) + "&timeout=5000"
			resp, err := runtime.Clash(ctx, rt, path, 5*time.Second)
			if d := api.Int(resp["delay"]); err == nil && d > 0 {
				results[i] = &d
			}
		}()
	}
	wg.Wait()
	samples = map[string]*int{}
	for i, name := range names {
		samples[name] = results[i]
	}
}

func throughput(c, live api.M) api.M {
	out := api.M{"today_bytes": nil, "today_upload_bytes": nil, "today_download_bytes": nil, "today_source": nil, "active_connections": nil, "active_devices": nil}
	if c["uploadTotal"] != nil && c["downloadTotal"] != nil {
		up, down := api.Int(c["uploadTotal"]), api.Int(c["downloadTotal"])
		out["today_source"] = "runtime_total"
		out["today_bytes"], out["today_upload_bytes"], out["today_download_bytes"] = up+down, up, down
	}
	if _, ok := c["connections"]; ok {
		rows := api.Arr(c["connections"])
		devices := map[string]bool{}
		for _, row := range rows {
			if ip := api.S(api.Obj(api.Obj(row)["metadata"]), "sourceIP"); ip != "" {
				devices[ip] = true
			}
		}
		out["active_connections"], out["active_devices"] = len(rows), len(devices)
	}
	maps.Copy(out, live)
	return out
}

// Each reader owns its result until delivery. A slow subsystem cannot
// hold up other cards or mutate a response after the request deadline.
func (s *Service) summary(parent, panel context.Context, ids ...string) api.M {
	id := s.ActiveID()
	if len(ids) > 0 {
		id = ids[0]
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	gen := s.Settings.Generation()
	epoch := s.Kernel.ProbeEpoch()
	rt, _ := s.Select(id)
	configured := gwdriver.ValidURL(rt.GatewayAPIURL)
	active := configured && rt.DeploymentMode != "client_only"
	gateway := api.M{"online": false, "driver": rt.GatewayDriver, "deployment_mode": rt.DeploymentMode, "embedded_gateway": s.Config.Embedded, "gateway_configured": configured,
		"has_live": nil, "dirty": nil, "live_short_sha": nil,
		"core_name": nil, "version": nil, "network_mode": nil, "proxy_engine": nil, "dataplane_ready": nil, "memory_bytes": nil, "uptime_sec": nil, "restarts": nil, "delay_test_url": rt.DelayTestURL, "error": nil}
	readers := map[string]func() api.M{
		"geo": func() api.M { return s.geo(ctx) },
		"vps": func() api.M { return api.M{"monitors": s.monitors.List()} },
		"publication": func() api.M {
			s.Live.RLock()
			m := s.Manifest()
			live, _ := store.ReadFile(s.DataDir, "live/policy.yaml")
			changed := s.remoteChanged != nil && s.remoteChanged()
			s.Live.RUnlock()
			draft, _ := s.ReadPolicy()
			return api.M{"has_live": m != nil, "dirty": changed || string(live) != string(draft) || nodeparser.Dirty(s.State, m), "live_short_sha": m["short_sha"]}
		},
		"dns": func() api.M {
			status := s.dns.StatusFor(ctx, id)
			out := api.Copy(status, "configured", "reachable", "running", "listen", "version", "num_dns_queries", "num_rewritten", "num_blocked_filtering", "avg_processing_time_ms", "rewrites_count", "cache_entries", "cache_hit_ratio", "protection_enabled", "primary_degraded", "error")
			out["effective_provider"] = api.Or(s.dns.EffectiveProvider(ctx), "disabled")
			return out
		},
	}
	if active {
		readers["collector"] = func() api.M { return s.collector.LiveSummary(ctx) }
		readers["policy"] = func() api.M { p, _, _ := s.Policy(); return p }
		for _, path := range []string{"version", "proxies", "connections", "configs"} {
			readers[path] = func() api.M {
				v, e := runtime.Clash(ctx, rt, path, 3*time.Second)
				if e != nil {
					return nil
				}
				return v
			}
		}
		if rt.GatewayDriver == "native_agent" {
			driver := s.ForCurrent(rt)
			if driver.Metadata()["control_available"] == true {
				for _, path := range []string{"healthz", "info"} {
					readers[path] = func() api.M {
						child, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
						defer stop()
						v, _ := driver.Call(child, "GET", "/v1/"+path, nil)
						// Seed a cold capability cache from the existing info read.
						if id == gwdriver.PrimaryID && path == "info" && s.Kernel != nil && v["nexttrace"] != nil {
							available := api.Obj(v["nexttrace"])["available"] == true
							if s.Kernel.Network() == nil || s.Kernel.NextTraceAvailable() != available {
								s.Kernel.RecordInfoAt(gen, epoch, v, rt.GatewayDriver)
							}
						}
						return v
					}
				}
			}
		}
	}
	type result struct {
		key   string
		value api.M
	}
	results := make(chan result, len(readers))
	for key, read := range readers {
		go func() { results <- result{key, read()} }()
	}
	data := map[string]api.M{"geo": {}, "dns": {"effective_provider": "disabled", "error": "DNS 状态不可用"}, "vps": {"monitors": []api.M{}}}
collect:
	for range readers {
		select {
		case <-ctx.Done():
			break collect
		case item := <-results:
			data[item.key] = item.value
		}
	}
	available := s.traceAvailable(rt)
	gateway["nexttrace_available"] = available
	if id == s.ActiveID() && available && data["geo"][origin] == nil {
		s.startCalibration(panel, rt)
	}
	maps.Copy(gateway, data["publication"])
	info, health := data["info"], data["healthz"]
	maps.Copy(gateway, api.Copy(info, "proxy_engine", "network_mode"))
	maps.Copy(gateway, api.Copy(api.Obj(health["singbox"]), "uptime_sec", "restarts"))
	gateway["dataplane_ready"] = health["dataplane_ready"]
	version := api.S(data["version"], "version")
	if version != "" {
		gateway["version"] = version
		for _, name := range []string{"sing-box", "Mihomo", "Clash"} {
			if strings.HasPrefix(strings.ToLower(version), strings.ToLower(name)+" ") {
				gateway["core_name"] = name
				gateway["version"] = strings.TrimPrefix(version[len(name)+1:], "version ")
				break
			}
		}
	} else if v := api.S(api.Obj(info["singbox"]), "version"); v != "" {
		gateway["core_name"], gateway["version"] = "sing-box", v
	}
	raw := api.Obj(data["proxies"]["proxies"])
	online := data["version"] != nil || raw != nil
	gateway["online"] = online
	if active && !online {
		gateway["error"] = "无法连接到网关 Clash API"
	}
	mode := strings.ToLower(api.S(data["configs"], "mode"))
	gateway["clash_mode"] = mode
	snap := topology(raw, data["policy"], mode, rt.DelayTestURL)
	alive := 0
	for _, v := range snap.leaves {
		if api.Obj(v)["alive"] == true {
			alive++
		}
	}
	if online {
		gateway["memory_bytes"] = data["connections"]["memory"]
	} else {
		delete(data, "connections")
		delete(data, "collector")
	}
	return api.M{"gateway_pool": s.Manager.Summary(), "generated_at": api.Now(), "gateway": gateway, "throughput": throughput(data["connections"], data["collector"]), "primary_exit": snap.primary,
		"nodes": api.M{"total_count": len(snap.leaves), "online_count": alive, "groups": snap.groups, "proxies": snap.leaves, "geo_cache": data["geo"]},
		"dns":   data["dns"], "vps": data["vps"], "diagnostics": s.checks.LatestFor(id)}
}
