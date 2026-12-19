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
			if !fetchproxy.Allowed(ip, allow) {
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
