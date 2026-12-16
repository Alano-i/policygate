// Package subscriptions manages external node sources and their private caches.
package subscriptions

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/fetchproxy"
)

var special = func() []netip.Prefix {
	var a []netip.Prefix
	for _, v := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		a = append(a, netip.MustParsePrefix(v))
	}
	return a
}()

func allowed(ip netip.Addr, allow []netip.Prefix) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	for _, p := range allow {
		if p.Contains(ip) {
			return true
		}
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var rejected = errors.New("订阅地址非公网或无效")

func valid(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || strings.ContainsAny(raw, " \r\n\t") {
		return nil, rejected
	}
	if _, e := netip.ParseAddr(u.Hostname()); e != nil {
		if _, e = idna.Lookup.ToASCII(u.Hostname()); e != nil {
			return nil, rejected
		}
	}
	return u, nil
}

func fetch(ctx context.Context, sub api.M, via string, allow []netip.Prefix) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if sub["use_proxy"] != true {
		via = ""
	} else if via == "" {
		return "", "", errors.New("未配置订阅代理")
	}
	raw := api.S(sub, "url")
	ua := api.Or(api.S(sub, "user_agent"), "clash-verge")
	ua = api.Or(map[string]string{"clash-verge": "ClashMeta/1.19.0 clash-verge", "mihomo": "mihomo/1.19.0", "sing-box": "sing-box/1.12.25"}[strings.ToLower(ua)], ua)
	for hop := 0; hop <= 5; hop++ {
		u, e := valid(raw)
		if e != nil {
			return "", "", rejected
		}
		h := u.Hostname()
		if x, err := idna.Lookup.ToASCII(h); err == nil {
			h = x
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil || len(ips) == 0 {
			return "", "", rejected
		}
		for _, ip := range ips {
			if !allowed(ip, allow) {
				return "", "", rejected
			}
		}
		port := api.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
		tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 1 << 20, DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			for _, ip := range ips {
				c, err := fetchproxy.Dial(ctx, net.JoinHostPort(ip.Unmap().String(), port), via)
				if err == nil {
					return c, nil
				}
			}
			return nil, rejected
		}}
		req, e := http.NewRequestWithContext(ctx, "GET", raw, nil)
		if e != nil {
			return "", "", rejected
		}
		req.Header.Set("User-Agent", ua)
		resp, e := tr.RoundTrip(req)
		if e != nil {
			return "", "", errors.New("订阅获取失败")
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			resp.Body.Close()
			next, e := resp.Location()
			if e != nil || u.Scheme == "https" && next.Scheme != "https" {
				return "", "", rejected
			}
			raw = next.String()
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return "", "", errors.New("订阅源响应异常")
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 10<<20+1))
		resp.Body.Close()
		if e != nil || len(b) > 10<<20 {
			return "", "", errors.New("订阅响应无效或超过 10 MiB")
		}
		return string(b), resp.Header.Get("Subscription-Userinfo"), nil
	}
	return "", "", rejected
}
