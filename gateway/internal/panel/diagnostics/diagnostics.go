// Package diagnostics runs independent, bounded, read-only health checks.
package diagnostics

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/dns"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/traffic"
)

type probe func() (string, string, api.M)

type observation struct {
	generation uint64
	result     api.M
}

type Cache struct {
	settings *config.RuntimeSettingsStore
	last     sync.Map
	active   func() string
}

// Latest returns the immutable response of a manual run for this configuration.
func (c *Cache) Latest() api.M {
	id := gwdriver.PrimaryID
	if c.active != nil {
		id = c.active()
	}
	return c.LatestFor(id)
}
func (c *Cache) LatestFor(id string) api.M {
	raw, _ := c.last.Load(id)
	if v, _ := raw.(*observation); v != nil && v.generation == c.settings.Generation() {
		return v.result
	}
	return nil
}

func Register(m *http.ServeMux, d *dns.Manager, cached func() api.M) *Cache {
	cache := &Cache{settings: d.Settings, active: d.ActiveID}
	api.Bind(m, "POST /api/diagnostics/run", func(r *http.Request, b api.M) (api.M, *api.Failure) {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		generation := d.Settings.Generation()
		start := time.Now()
		id := api.Or(r.URL.Query().Get("gateway_id"), api.S(b, "gateway_id"), d.ActiveID())
		rt, ok := d.Select(id)
		if !ok {
			return api.Bad("未找到指定网关")
		}
		if id != gwdriver.PrimaryID {
			u, _ := url.Parse(rt.GatewayCtlURL)
			rt.DiagDNSServer = net.JoinHostPort(u.Hostname(), "53")
		}
		driver := d.ForCurrent(rt)
		checks := make([]api.M, 5)
		var wg sync.WaitGroup
		launch := func(i int, id, title string, f probe) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				t := time.Now()
				status, msg, details := f()
				checks[i] = api.M{"id": id, "title": title, "status": status, "summary": msg, "details": details, "latency_ms": time.Since(t).Milliseconds()}
			}()
		}
		launch(0, "agh", "AdGuard Home DNS 服务", func() (string, string, api.M) {
			status := d.StatusFor(ctx, id)
			if status["configured"] != true {
				return "skipped", "尚未配置 DNS 服务", status
			}
			if status["reachable"] != true || status["running"] != true {
				return "error", "DNS 服务不可用", status
			}
			if len(api.Strings(status["upstream_dns"])) == 0 {
				return "warn", "未配置上游 DNS", status
			}
			return "ok", "DNS 服务运行正常", status
		})
		launch(1, "dns_realip", "RealIP DNS 纯净度校验", func() (string, string, api.M) { return realIP(ctx, rt, d.URL()) })
		launch(2, "gateway_proxy", "网关代理核心与链路延迟", func() (string, string, api.M) {
			policy, _, _ := d.Policy()
			return clash(ctx, rt, policy)
		})
		launch(3, "pbr_return", "网关对称回程与数据面", func() (string, string, api.M) {
			details := api.M{"driver": rt.GatewayDriver, "deployment_mode": rt.DeploymentMode}
			if driver.Metadata()["control_available"] != true || rt.GatewayDriver == "legacy_ssh" && !rt.DiagPBRProbeEnabled {
				return "skipped", "未启用回程探测", details
			}
			data, e := driver.Call(ctx, "GET", "/v1/diagnostics", nil)
			if e != nil {
				return "error", "网关诊断接口不可用", details
			}
			if rt.GatewayDriver == "legacy_ssh" {
				maps.Copy(details, api.Obj(data["details"]))
				return api.S(data, "status"), api.S(data, "summary"), details
			}
			return nativePBR(data, details)
		})
		launch(4, "conn_agents", "容器归因代理 (conn-agent)", func() (string, string, api.M) { return agents(ctx, rt.ConnAgents) })
		wg.Wait()
		overall := "ok"
		for _, item := range checks {
			if item["status"] == "error" {
				overall = "error"
				break
			}
			if item["status"] == "warn" {
				overall = "warn"
			}
		}
		var remote api.M
		if cached != nil && id == gwdriver.PrimaryID {
			remote = cached()
		}
		out := api.M{
			"status":           overall,
			"checked_at":       api.Now(),
			"total_latency_ms": time.Since(start).Milliseconds(),
			"driver":           rt.GatewayDriver,
			"deployment_mode":  rt.DeploymentMode,
			"checks":           checks,
			"remote_access":    remote,
		}
		out["gateway_id"] = id
		cache.last.Store(id, &observation{generation, out})
		return out, nil
	})
	return cache
}

func redirectsDisabled(dp, sysctls api.M) any {
	if disabled, ok := dp["send_redirects_disabled"].(bool); ok {
		return disabled
	}
	all, lan := sysctls["send_redirects_all"], sysctls["send_redirects_lan"]
	if all == nil && lan == nil {
		return nil
	}
	return api.Int(all) == 0 && api.Int(lan) == 0
}

var (
	rePlatformUnavailable    = regexp.MustCompile(`(?i)probe unavailable on\s+([^\s,;]+)`)
	rePBRReady               = regexp.MustCompile(`(?i)detected nftables\s+([^\s]+)\s+table and symmetric PBR routing rule\s*\(table\s+(\d+)\)`)
	rePBRMissingRule         = regexp.MustCompile(`(?i)detected nftables\s+([^\s]+)\s+table,\s*but symmetric PBR ip rule\s*\(([^)]+)\)\s*not found`)
	rePBRMissingTable        = regexp.MustCompile(`(?i)detected symmetric PBR ip rule\s*\(table\s+(\d+)\),\s*but\s+([^\s]+)\s+nftables table not found`)
	rePBRMissingBoth         = regexp.MustCompile(`(?i)([^\s]+)\s+table and symmetric PBR routing rules?\s*\(table\s+(\d+)\)\s*not detected`)
	rePBRMissingRoute        = regexp.MustCompile(`(?i)missing PBR default route in table\s+(\d+)`)
	reTunNotUp               = regexp.MustCompile(`(?i)TUN interface\s*\(([^)]+)\)\s*is not up`)
	reTunMissingRoute        = regexp.MustCompile(`(?i)missing default route via\s+([^\s]+)\s+in table\s+(\d+)`)
	reTunMissingRule         = regexp.MustCompile(`(?i)TUN interface is up,\s*but\s+([^\s]+)\s+table or policy routing rule\s*\(table\s+(\d+)\)\s*is missing`)
	reTunActive              = regexp.MustCompile(`(?i)TUN dataplane\s*\(([^)]+)\)\s*and policy routing rule\s*\(table\s+(\d+)\)\s*active`)
	reTProxyMissingRoute     = regexp.MustCompile(`(?i)missing local default route via\s+([^\s]+)\s+in table\s+(\d+)`)
	reTProxyActiveSideRouter = regexp.MustCompile(`(?i)TProxy table\s*\(([^)]+)\),\s*ip rule\s*\(table\s+(\d+)\),\s*and send_redirects=0 active`)
	reTProxyActive           = regexp.MustCompile(`(?i)TProxy table\s*\(([^)]+)\)\s*and ip rule\s*\(table\s+(\d+)\)\s*active`)
	reTProxyIncomplete       = regexp.MustCompile(`(?i)TProxy dataplane incomplete\s*\(table_present=(true|false),\s*rule_present=(true|false)\)`)
)

func containsCJK(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

func formatPBRSummary(pbr api.M, status, fallback string) string {
	raw := strings.TrimSpace(api.Or(api.S(pbr, "summary"), fallback))
	if containsCJK(raw) {
		return raw
	}
	lower := strings.ToLower(raw)
	switch {
	case rePlatformUnavailable.MatchString(raw):
		m := rePlatformUnavailable.FindStringSubmatch(raw)
		return fmt.Sprintf("当前平台（%s）不支持 Linux nftables / ip rule 只读探测", m[1])
	case rePBRReady.MatchString(raw):
		m := rePBRReady.FindStringSubmatch(raw)
		return fmt.Sprintf("PBR 对称回程已就绪（%s / 路由表 %s）", m[1], m[2])
	case rePBRMissingRule.MatchString(raw):
		m := rePBRMissingRule.FindStringSubmatch(raw)
		ruleHint := strings.ReplaceAll(m[2], "table ", "路由表 ")
		return fmt.Sprintf("PBR 对称回程已检测到 %s 表，但缺少对称回程路由规则（%s）", m[1], ruleHint)
	case rePBRMissingTable.MatchString(raw):
		m := rePBRMissingTable.FindStringSubmatch(raw)
		return fmt.Sprintf("PBR 对称回程已检测到路由规则（路由表 %s），但缺少 %s 表", m[1], m[2])
	case rePBRMissingBoth.MatchString(raw):
		m := rePBRMissingBoth.FindStringSubmatch(raw)
		return fmt.Sprintf("PBR 对称回程未检测到 %s 表与对称回程路由规则（路由表 %s）", m[1], m[2])
	case rePBRMissingRoute.MatchString(raw):
		m := rePBRMissingRoute.FindStringSubmatch(raw)
		return fmt.Sprintf("PBR 对称回程缺少默认回程路由（路由表 %s）", m[1])
	case strings.Contains(lower, "nft/ip probe unavailable"):
		return "PBR 对称回程无法执行 nft / ip 探测"
	case strings.Contains(lower, "side_router mode does not use symmetric"):
		return "旁路由模式（side_router）已跳过 PBR 对称回程"
	case strings.Contains(lower, "does not require pbr_return") || strings.Contains(lower, "skips pbr_return"):
		return "已跳过 PBR 对称回程检查"
	case strings.Contains(lower, "missing rule"):
		return "PBR 对称回程缺少策略路由规则"
	case strings.Contains(lower, "missing table"):
		return "PBR 对称回程缺少 nftables 表"
	case strings.Contains(lower, "missing route"):
		return "PBR 对称回程缺少默认回程路由"
	}

	if status == "ok" || status == "healthy" || lower == "active" {
		return "PBR 对称回程已就绪"
	}
	if status == "skipped" {
		return "已跳过 PBR 对称回程检查"
	}
	tablePresent, hasTableFlag := pbr["table_present"].(bool)
	rulePresent, hasRuleFlag := pbr["rule_present"].(bool)
	if hasTableFlag && hasRuleFlag {
		switch {
		case !tablePresent && !rulePresent:
			return "PBR 对称回程未检测到 nftables 表与路由规则"
		case !tablePresent:
			return "PBR 对称回程缺少 nftables 表"
		case !rulePresent:
			return "PBR 对称回程缺少策略路由规则"
		}
	}
	if status == "error" {
		return "PBR 对称回程检测异常"
	}
	return "PBR 对称回程存在告警"
}

func formatDataplaneSummary(dp api.M, engine, status string) string {
	engineLabel := "TProxy"
	if strings.EqualFold(strings.TrimSpace(engine), "tun") {
		engineLabel = "TUN"
	}
	raw := strings.TrimSpace(api.S(dp, "summary"))
	if containsCJK(raw) {
		return raw
	}
	lower := strings.ToLower(raw)
	switch {
	case rePlatformUnavailable.MatchString(raw):
		m := rePlatformUnavailable.FindStringSubmatch(raw)
		return fmt.Sprintf("当前平台（%s）不支持 Linux nftables / ip rule 只读探测", m[1])
	case reTProxyActiveSideRouter.MatchString(raw):
		m := reTProxyActiveSideRouter.FindStringSubmatch(raw)
		return fmt.Sprintf("TProxy 数据面已激活（%s / 路由表 %s，send_redirects 已关闭）", m[1], m[2])
	case reTProxyActive.MatchString(raw):
		m := reTProxyActive.FindStringSubmatch(raw)
		return fmt.Sprintf("TProxy 数据面已激活（%s / 路由表 %s）", m[1], m[2])
	case reTProxyMissingRoute.MatchString(raw):
		m := reTProxyMissingRoute.FindStringSubmatch(raw)
		return fmt.Sprintf("TProxy 数据面缺少本地回环默认路由（%s / 路由表 %s）", m[1], m[2])
	case strings.Contains(lower, "send_redirects is not 0"):
		return "TProxy 数据面已激活，但旁路由模式下 send_redirects 未关闭"
	case reTProxyIncomplete.MatchString(raw):
		m := reTProxyIncomplete.FindStringSubmatch(raw)
		tbl, rule := m[1] == "true", m[2] == "true"
		switch {
		case !tbl && !rule:
			return "TProxy 数据面未完整启用（缺少 policygate_tproxy 表与路由规则）"
		case !tbl:
			return "TProxy 数据面未完整启用（缺少 policygate_tproxy 表）"
		case !rule:
			return "TProxy 数据面未完整启用（缺少策略路由规则）"
		default:
			return "TProxy 数据面未完整启用"
		}
	case reTunActive.MatchString(raw):
		m := reTunActive.FindStringSubmatch(raw)
		return fmt.Sprintf("TUN 数据面已激活（%s / 路由表 %s）", m[1], m[2])
	case reTunNotUp.MatchString(raw):
		m := reTunNotUp.FindStringSubmatch(raw)
		return fmt.Sprintf("TUN 网卡（%s）未启动", m[1])
	case reTunMissingRoute.MatchString(raw):
		m := reTunMissingRoute.FindStringSubmatch(raw)
		return fmt.Sprintf("TUN 数据面缺少默认路由（%s / 路由表 %s）", m[1], m[2])
	case reTunMissingRule.MatchString(raw):
		m := reTunMissingRule.FindStringSubmatch(raw)
		return fmt.Sprintf("TUN 网卡已启动，但缺少 %s 表或策略路由规则（路由表 %s）", m[1], m[2])
	case strings.Contains(lower, "send_redirects is not disabled"):
		return "TUN 数据面已激活，但 send_redirects 未关闭（存在 ICMP 重定向环路风险）"
	case strings.Contains(lower, "hook script not installed"):
		return engineLabel + " 数据面未安装 hook 脚本"
	case strings.Contains(lower, "nft/ip probe unavailable"):
		return engineLabel + " 数据面无法执行 nft / ip 探测"
	case strings.Contains(lower, "dataplane probe skipped") || strings.Contains(lower, "skips dataplane"):
		return "透明代理数据面检查已跳过"
	}

	switch {
	case status == "ok" || status == "healthy" || lower == "active":
		return engineLabel + " 数据面已激活"
	case status == "skipped":
		return engineLabel + " 数据面检查已跳过"
	case status == "error":
		return engineLabel + " 数据面检测异常"
	case status == "warn":
		return engineLabel + " 数据面存在告警"
	default:
		return engineLabel + " 数据面状态未知"
	}
}

func nativePBR(data, details api.M) (string, string, api.M) {
	maps.Copy(details, api.Copy(data, "network_mode", "proxy_engine", "dataplane", "pbr_return", "sysctls", "dns_inbound"))
	dp, pbr := api.Obj(data["dataplane"]), api.Obj(data["pbr_return"])
	disabled := redirectsDisabled(dp, api.Obj(data["sysctls"]))
	dpStatus := strings.ToLower(api.S(dp, "status"))
	pbrStatus := strings.ToLower(api.Or(api.S(pbr, "status"), api.S(data, "status"), "warn"))
	if pbrStatus == "healthy" {
		pbrStatus = "ok"
	}
	details["send_redirects_disabled"] = disabled
	details["pbr_return_status"] = pbrStatus
	details["pbr_return_table_present"] = pbr["table_present"] == true
	details["pbr_return_rule_present"] = pbr["rule_present"] == true
	details["policy_ip_rules"] = api.Default(pbr["policy_ip_rules"], []any{})
	details["pbr_table_preview"] = api.Default(pbr["table_preview"], []any{})
	details["packet_counters"] = api.Default(pbr["packet_counters"], api.M{})

	engine := api.Or(api.S(data, "proxy_engine"), "tproxy")
	dpSummary := formatDataplaneSummary(dp, engine, dpStatus)
	switch strings.ToLower(api.S(data, "network_mode")) {
	case "none":
		return "skipped", "原生网关处于仅代理模式（none），已跳过 PBR 对称回程与透明代理数据面检查", details
	case "side_router":
		status := "skipped"
		if dpStatus == "error" {
			status = "error"
		} else if dpStatus == "warn" || disabled == false {
			status = "warn"
		}
		if disabled == false && !strings.Contains(dpSummary, "send_redirects") {
			dpSummary += "，send_redirects 未关闭"
		}
		return status, "旁路由模式（side_router）已跳过 PBR 对称回程，" + dpSummary, details
	}
	status := pbrStatus
	if dpStatus == "error" || dpStatus == "warn" && pbrStatus != "error" {
		status = dpStatus
	}
	pbrSummary := formatPBRSummary(pbr, pbrStatus, api.S(data, "summary"))
	if pbrSummary == dpSummary {
		return status, pbrSummary, details
	}
	return status, pbrSummary + "，" + dpSummary, details
}

func realIP(parent context.Context, v config.Runtime, base string) (string, string, api.M) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	addr := v.DiagDNSServer
	if u, e := url.Parse(base); addr == "" && e == nil && net.ParseIP(u.Hostname()).To4() != nil {
		addr = u.Hostname()
	}
	if v.DeploymentMode == "client_only" && addr == "" && base == "" {
		return "skipped", "未配置 DNS 探针", api.M{"dns_server": ""}
	}
	details := api.M{"dns_server": api.Or(addr, "system-resolver")}
	resolver := net.DefaultResolver
	if addr != "" {
		if _, _, e := net.SplitHostPort(addr); e != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
		}
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", addr)
		}}
	}
	results := make([]api.M, 2)
	var wg sync.WaitGroup
	for i, domain := range []string{v.DiagDomesticDomain, v.DiagOverseasDomain} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			ips, _ := resolver.LookupIP(ctx, "ip4", domain)
			all, real, fake := []string{}, []string{}, []string{}
			for _, ip := range ips {
				a := ip.To4()
				if a == nil {
					continue
				}
				all = append(all, a.String())
				if a[0] == 28 || a[0] == 198 && a[1]&254 == 18 {
					fake = append(fake, a.String())
				} else {
					real = append(real, a.String())
				}
			}
			row := api.M{
				"kind":       []string{"domestic", "overseas"}[i],
				"domain":     domain,
				"ips":        all,
				"real_ips":   real,
				"fake_ips":   fake,
				"latency_ms": time.Since(start).Milliseconds(),
				"error":      nil,
			}
			if len(all) == 0 {
				row["error"] = "未返回 A 记录"
			}
			results[i] = row
		}()
	}
	wg.Wait()
	details["results"] = results
	good := 0
	for _, row := range results {
		if len(api.Strings(row["fake_ips"])) > 0 {
			return "error", "检测到 FakeIP 地址", details
		}
		if len(api.Strings(row["real_ips"])) > 0 {
			good++
		}
	}
	if good == 2 {
		return "ok", "样本域名均返回真实 IPv4 地址", details
	}
	if good == 1 {
		return "warn", "部分样本解析失败", details
	}
	return "error", "样本域名均无法解析出 IPv4 地址", details
}

func clash(ctx context.Context, v config.Runtime, policy api.M) (string, string, api.M) {
	details := api.M{"driver": v.GatewayDriver, "deployment_mode": v.DeploymentMode}
	if v.DeploymentMode == "client_only" || v.GatewayAPIURL == "" {
		return "skipped", "未配置代理网关", details
	}
	version, e := runtime.Clash(ctx, v, "version", 4*time.Second)
	proxies, err := runtime.Clash(ctx, v, "proxies", 4*time.Second)
	if e != nil || err != nil {
		return "error", "无法连接网关 Clash API", details
	}
	details["version"] = api.S(version, "version")
	details["core"] = "sing-box"
	if strings.Contains(strings.ToLower(api.S(version, "version")), "mihomo") {
		details["core"] = "Mihomo"
	}
	raw := api.Obj(proxies["proxies"])
	groups, _ := runtime.Topology(raw, policy)
	seen := map[string]bool{}
	probes := []api.M{}
	for _, g := range groups {
		leaf := api.S(g, "resolved_node")
		kind := strings.ToLower(api.S(api.Obj(raw[leaf]), "type"))
		if seen[leaf] || kind == "direct" || kind == "block" || kind == "reject" {
			continue
		}
		seen[leaf] = true
		probes = append(probes, api.M{"group": g["name"], "target": leaf, "delay_ms": nil, "error": nil})
		if len(probes) == 3 {
			break
		}
	}
	var wg sync.WaitGroup
	for _, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, e := runtime.Clash(ctx, v, "proxies/"+url.PathEscape(api.S(p, "target"))+"/delay?timeout=3500&url="+url.QueryEscape(v.DelayTestURL), 4500*time.Millisecond)
			if e == nil && api.Int(data["delay"]) > 0 {
				p["delay_ms"] = data["delay"]
			} else {
				p["error"] = "timeout"
			}
		}()
	}
	wg.Wait()
	details["probes"] = probes
	details["groups_checked"] = len(probes)
	passed := 0
	for _, p := range probes {
		if p["error"] == nil {
			passed++
		}
	}
	if len(probes) == 0 {
		return "warn", "网关在线，未发现可测速节点", details
	}
	if passed == 0 {
		return "error", "全部节点测速失败", details
	}
	if passed < len(probes) {
		return "warn", "部分节点测速失败", details
	}
	return "ok", "网关在线，测速通过", details
}

func agents(ctx context.Context, list []config.Agent) (string, string, api.M) {
	hosts := traffic.Health(ctx, list, true)
	online := 0
	for _, h := range hosts {
		if h["online"] == true {
			online++
		}
	}
	details := api.M{"hosts": hosts, "online": online, "configured": len(list)}
	status := "ok"
	switch {
	case len(list) == 0:
		return "skipped", "未配置 conn-agent 容器归因节点，已跳过", details
	case online == 0:
		status = "error"
	case online < len(list):
		status = "warn"
	}
	return status, fmt.Sprintf("%d/%d 台 conn-agent 节点在线", online, len(list)), details
}
