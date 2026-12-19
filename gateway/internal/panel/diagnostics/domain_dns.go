package diagnostics

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/rulesets"
)

const dnsTimeout = 2500 * time.Millisecond

type dnsResult struct {
	Available bool     `json:"available"`
	Resolver  string   `json:"resolver"`
	RCode     string   `json:"rcode"`
	V4        []string `json:"ips_v4"`
	V6        []string `json:"ips_v6"`
	Latency   int64    `json:"latency_ms"`
	Fake      bool     `json:"is_fakeip"`
	Rewrite   bool     `json:"rewrite_matched"`
	Error     string   `json:"error,omitempty"`
	Skipped   string   `json:"skipped_reason,omitempty"`
}

// Use a configured diagnostic resolver directly in a split deployment.
// A reported wildcard listener is reached through the gateway host.
func resolverAddress(addr string, listener, embedded bool, rt config.Runtime) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	host, port, e := net.SplitHostPort(addr)
	if e != nil {
		host, port = strings.Trim(addr, "[]"), "53"
		if strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return ""
		}
	}
	n, e := strconv.ParseUint(port, 10, 16)
	if e != nil || n == 0 {
		return ""
	}
	if listener || embedded {
		host = rulesets.GatewayListenHost(embedded, rt, host)
	}
	if host == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func rewriteMatches(ctx context.Context, driver gwdriver.GatewayController, host string) bool {
	data, err := driver.Call(ctx, "GET", "/v1/dns/rewrites", nil)
	if err != nil {
		return false
	}
	for _, entry := range api.Arr(data["items"]) {
		pattern := strings.ToLower(api.S(api.Obj(entry), "domain"))
		if pattern == host || strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:]) {
			return true
		}
	}
	return false
}

// The address families publish independently. Once A succeeds, allow a
// brief window for an in-flight AAAA reply, then cancel and drain it before
// releasing the checked address set. A late reply cannot change the verdict
// after CONNECT starts.
func queryPair(parent context.Context, addr, host string) dnsResult {
	start := time.Now()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type answer struct {
		v6   bool
		code string
		ips  []string
	}
	replies := make(chan answer, 2)
	for _, v6 := range []bool{false, true} {
		go func() {
			code, ips, _ := gateway.LookupDNS(ctx, addr, host, v6)
			replies <- answer{v6, code, ips}
		}()
	}
	d := dnsResult{V4: []string{}, V6: []string{}}
	for i := range 2 {
		reply := <-replies
		if reply.code == "" {
			continue
		}
		d.Available = true
		// Prefer a specific DNS failure over an empty successful response.
		if d.RCode == "" || d.RCode == "NOERROR" || (!reply.v6 && reply.code != "NOERROR") {
			d.RCode = reply.code
		}
		if reply.v6 {
			d.V6 = api.Unique(reply.ips)
		} else {
			d.V4 = api.Unique(reply.ips)
		}
		if i == 0 && len(reply.ips) > 0 {
			grace := 75 * time.Millisecond
			if reply.v6 {
				grace = time.Second
			} // Prefer A while keeping IPv6-only targets usable.
			timer := time.AfterFunc(min(grace, probeDNSWait-time.Since(start)-10*time.Millisecond), cancel)
			defer timer.Stop()
		}
		for _, v := range reply.ips {
			if ip, e := netip.ParseAddr(v); e == nil && fakeRange.Contains(ip.Unmap()) {
				d.Fake = true
			}
		}
	}
	d.Latency = time.Since(start).Milliseconds()
	switch {
	case len(d.V4)+len(d.V6) > 0:
		d.RCode = "NOERROR"
	case !d.Available:
		d.Error = "DNS 查询超时或响应无效"
	case d.RCode != "NOERROR":
		d.Error = "DNS 返回 " + d.RCode
	default:
		d.Error = "没有可用的 A 或 AAAA 记录"
	}
	return d
}

func gatewayDNS(parent context.Context, driver gwdriver.GatewayController, host, inbound string, embedded bool, rt config.Runtime) dnsResult {
	ctx, cancel := context.WithTimeout(parent, dnsTimeout)
	defer cancel()
	if _, err := netip.ParseAddr(host); err == nil {
		return dnsResult{Skipped: "目标为 IP 地址，无需解析"}
	}
	var builtin string
	if driver != nil {
		check, stop := context.WithTimeout(ctx, 500*time.Millisecond)
		status, _ := driver.Call(check, "GET", "/v1/dns/status", nil)
		stop()
		if status["running"] == true {
			builtin = resolverAddress(api.Or(api.S(status, "listen"), ":53"), true, embedded, rt)
		}
	}
	configured := resolverAddress(rt.DiagDNSServer, false, embedded, rt)
	candidates := slices.DeleteFunc(api.Unique([]string{builtin, configured, inbound}), func(v string) bool { return v == "" })
	for i, addr := range candidates {
		budget := dnsTimeout
		if i+1 < len(candidates) {
			budget = probeDNSWait
		}
		query, release := context.WithTimeout(ctx, budget)
		var rewritten chan bool
		if addr == builtin {
			rewritten = make(chan bool, 1)
			go func() {
				check, stop := context.WithTimeout(query, 500*time.Millisecond)
				defer stop()
				rewritten <- rewriteMatches(check, driver, host)
			}()
		}
		result := queryPair(query, addr, host)
		if rewritten != nil && result.Available {
			result.Rewrite = <-rewritten
		}
		release()
		if !result.Available {
			continue
		}
		_, port, _ := net.SplitHostPort(addr)
		label := "sing-box DNS"
		switch addr {
		case builtin:
			label = "内置 DNS"
		case configured:
			label = "指定 DNS"
		}
		result.Resolver = fmt.Sprintf("%s (:%s)", label, port)
		return result
	}
	return dnsResult{Skipped: "未检测到可用的网关 DNS"}
}
