package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/internal/panel/fetchproxy"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/runtime"
)

const probeTimeout = 4 * time.Second

type routeObserver interface {
	RecentRoute(host, port string, now time.Time) (string, []string)
}

type probeResult struct {
	Available bool     `json:"available"`
	OK        bool     `json:"ok"`
	Status    int      `json:"status_code"`
	TLS       bool     `json:"tls_ok"`
	Latency   int64    `json:"latency_ms"`
	Rule      string   `json:"observed_rule"`
	Chains    []string `json:"observed_chains"`
	Error     string   `json:"error,omitempty"`
	Skipped   string   `json:"skipped_reason,omitempty"`
}

var (
	zeroRange   = netip.MustParsePrefix("0.0.0.0/8")
	sharedRange = netip.MustParsePrefix("100.64.0.0/10")
	fakeRange   = netip.MustParsePrefix("198.18.0.0/15")
)

func unsafeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
		zeroRange.Contains(ip) || sharedRange.Contains(ip) || fakeRange.Contains(ip)
}

var numericHost = regexp.MustCompile(`^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+))*$`)

func destination(b api.M) (string, string) {
	port := "443"
	if value, exists := b["port"]; exists {
		switch value {
		case 443, float64(443):
		case 80, float64(80):
			port = "80"
		default:
			return "", ""
		}
	}
	host := rulesets.Host(api.S(b, "domain"))
	if ip, e := netip.ParseAddr(host); e == nil {
		if unsafeIP(ip) {
			return "", ""
		}
		return ip.String(), port
	}
	host, e := api.ASCIIHost(host)
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if e != nil || len(host) > 253 || !strings.Contains(host, ".") || strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".localhost") || numericHost.MatchString(host) {
		return "", ""
	}
	return host, port
}

const (
	probeDNSWait  = 1500 * time.Millisecond
	skipFake      = "检测到 FakeIP 地址，已跳过外部代理探测"
	skipRewrite   = "命中自定义内网重写，已跳过外部代理探测"
	skipNoAddress = "网关 DNS 未返回可用公网地址，已跳过外部代理探测"
)

// Authorize the whole answer set. A failed or empty gateway answer must
// never trigger another lookup via the panel's system resolver.
func (d dnsResult) probeSkipReason() string {
	if d.Fake {
		return skipFake
	}
	if len(d.V4)+len(d.V6) == 0 {
		return skipNoAddress
	}
	for _, list := range [][]string{d.V4, d.V6} {
		for _, v := range list {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return skipNoAddress
			}
			if fakeRange.Contains(ip.Unmap()) {
				return skipFake
			}
			if unsafeIP(ip) {
				if d.Rewrite {
					return skipRewrite
				}
				return "解析结果包含非公网地址，已跳过外部代理探测"
			}
		}
	}
	return ""
}

func timedOut(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// CONNECT must carry the domain so that gateway domain rules and connection
// evidence work even without a sniffer. The gateway owns final resolution.
func probeExit(ctx context.Context, host, port string, d dnsResult, mixed *url.URL, observer routeObserver) probeResult {
	if ip, err := netip.ParseAddr(host); err == nil {
		// Literal destinations bypass DNS, but still follow the same address policy.
		if unsafeIP(ip) {
			return probeResult{Skipped: skipNoAddress}
		}
	} else if reason := d.probeSkipReason(); reason != "" {
		return probeResult{Skipped: reason}
	}
	if mixed == nil || port != "80" && port != "443" {
		return probeResult{Skipped: "无法安全连接目标"}
	}
	scheme := "https"
	if port == "80" {
		scheme = "http"
	}
	name := host
	if strings.Contains(host, ":") {
		name = "[" + host + "]"
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodHead, scheme+"://"+name+"/", nil)
	if e != nil {
		return probeResult{Skipped: "无法安全连接目标"}
	}
	client := gwdriver.Client(probeTimeout)
	transport := client.Transport.(*http.Transport)
	transport.MaxResponseHeaderBytes = 64 << 10
	transport.DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		return fetchproxy.Dial(ctx, net.JoinHostPort(host, port), mixed.String())
	}
	start := time.Now()
	resp, err := client.Do(req)
	result := probeResult{Available: true, Latency: time.Since(start).Milliseconds()}
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || timedOut(ctx):
			result.Error = "代理节点或目标站点连接超时"
		case errors.As(err, new(*net.OpError)):
			result.Available = false
			result.Skipped = "网关混合代理不可用"
		default:
			result.Error = "代理连接失败或 TLS 验证未通过"
		}
	} else {
		resp.Body.Close()
		result.Status = resp.StatusCode
		result.TLS = resp.TLS != nil && resp.TLS.HandshakeComplete
		result.OK = resp.StatusCode < 500
		if !result.OK {
			result.Error = fmt.Sprintf("目标站点返回 HTTP %d", resp.StatusCode)
		}
	}
	if observer != nil {
		result.Rule, result.Chains = observer.RecentRoute(host, port, time.Now())
	}
	return result
}

func verdict(d dnsResult, p probeResult) api.M {
	status, summary := "warn", "已完成静态分析，实时诊断暂不可用"
	switch {
	case d.Fake:
		summary = skipFake
	case d.Rewrite && d.probeSkipReason() == skipRewrite:
		summary = skipRewrite
	case d.Error != "":
		status, summary = "error", d.Error
	case p.Error != "":
		status, summary = "error", p.Error
	case d.Rewrite:
		summary = "命中自定义 DNS 重写，请核对解析地址"
	case p.Skipped != "":
		summary = p.Skipped
	case p.OK && !d.Available:
		summary = fmt.Sprintf("出口可达（%d ms），未检测到实时 DNS", p.Latency)
	case p.OK:
		status, summary = "ok", fmt.Sprintf("解析和出口正常，连接耗时 %d ms", p.Latency)
	}
	return api.M{"status": status, "summary": summary}
}

func RegisterDomain(m *http.ServeMux, drivers *gwdriver.Manager, idx *rulesets.Service, observer routeObserver) {
	api.Bind(m, "POST /api/diagnostics/domain", func(r *http.Request, b api.M) (api.M, *api.Failure) {
		host, port := destination(b)
		if host == "" {
			return api.Bad("请输入有效的非本地域名或 URL，端口仅支持 443 或 80")
		}
		id := api.Or(r.URL.Query().Get("gateway_id"), api.S(b, "gateway_id"), drivers.ActiveID())
		rt, ok := drivers.Select(id)
		if !ok {
			return api.Bad("未找到指定网关")
		}
		embedded := drivers.Config.Embedded && id == gwdriver.PrimaryID
		local, mixed, inbound := rulesets.DiagnosticInbounds(drivers.State, rt, id != gwdriver.PrimaryID)
		if id != gwdriver.PrimaryID {
			u, _ := url.Parse(rt.GatewayCtlURL)
			rt.DiagDNSServer = net.JoinHostPort(u.Hostname(), "53")
		}
		ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
		defer cancel()
		var policy, proxies api.M
		var d dnsResult
		var p probeResult
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			policy, _ = compiler.TestDomain(drivers.State, idx, host)
		}()
		online := make(chan struct{})
		go func() {
			defer wg.Done()
			defer close(online)
			if rt.DeploymentMode != "client_only" {
				data, _ := runtime.Clash(ctx, rt, "proxies", 1200*time.Millisecond)
				proxies = api.Obj(data["proxies"])
				if proxies == nil && mixed != nil {
					if _, err := runtime.Clash(ctx, rt, "version", 500*time.Millisecond); err == nil {
						proxies = api.M{}
					}
				}
			}
		}()
		resolved := make(chan struct{})
		go func() {
			defer wg.Done()
			defer close(resolved)
			switch {
			case rt.DeploymentMode == "client_only":
				d.Skipped = "仅客户端模式，没有本机网关 DNS"
			case local:
				d = gatewayDNS(ctx, drivers.ForCurrent(rt), host, inbound, embedded, rt)
			case !embedded && rt.DiagDNSServer != "":
				d = gatewayDNS(ctx, nil, host, "", false, rt)
			default:
				d.Skipped = "未检测到可用的网关 DNS"
			}
		}()
		switch {
		case rt.DeploymentMode == "client_only":
			p.Skipped = "仅客户端模式，已跳过网关探测"
		case mixed == nil:
			p.Skipped = "未配置可用的网关混合代理"
			if !embedded && local {
				p.Skipped = "面板与网关分离部署，未发现可跨容器访问的混合入站，已跳过探测"
			}
		default:
			<-online
			if proxies == nil {
				p.Skipped = "网关运行态离线，已跳过探测"
				break
			}
			select {
			case <-resolved:
				p = probeExit(ctx, host, port, d, mixed, observer)
			case <-time.After(probeDNSWait):
				p.Skipped = skipNoAddress
			case <-ctx.Done():
				p.Error = "网关探测超时"
			}
		}
		wg.Wait()
		if p.Skipped != "" && (d.Fake || d.Rewrite) {
			if reason := d.probeSkipReason(); reason == skipFake || reason == skipRewrite {
				p.Skipped = reason
			}
		}
		if policy == nil {
			policy = api.M{"error": "静态策略暂不可用"}
		}
		target := api.S(policy, "target")
		if target == "DIRECT" && proxies[target] == nil {
			target = "🎯 全球直连"
		}
		var now, node string
		var delay any
		if target != "" {
			now, node, delay = runtime.LiveExit(proxies, target)
		}
		policy["live_group_now"], policy["live_exit_node"], policy["live_exit_delay_ms"] = now, node, delay
		return api.M{"domain": host, "port": api.Int(port), "policy": policy, "dns": d, "probe": p, "verdict": verdict(d, p)}, nil
	})
}
