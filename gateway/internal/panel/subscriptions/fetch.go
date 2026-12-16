// Package subscriptions manages external node sources and their private caches.
package subscriptions

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/proxy"

	"policygate/gateway/internal/panel/api"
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

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.br.Read(p) }

// Use CONNECT with a literal address for both HTTP and HTTPS targets.
// Never delegate target resolution to a proxy. Transport still owns origin TLS.
func dial(ctx context.Context, addr, via string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if via == "" {
		return d.DialContext(ctx, "tcp", addr)
	}
	u, e := url.Parse(via)
	if e != nil || u.Hostname() == "" {
		return nil, rejected
	}
	port := api.Or(u.Port(), map[string]string{"socks5": "1080", "socks5h": "1080", "http": "80", "https": "443"}[u.Scheme])
	host := net.JoinHostPort(u.Hostname(), port)
	switch u.Scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u.User != nil {
			pwd, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pwd}
		}
		p, e := proxy.SOCKS5("tcp", host, auth, d)
		if e != nil {
			return nil, e
		}
		return p.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
	case "http", "https":
	default:
		return nil, rejected
	}
	var c net.Conn
	if u.Scheme == "https" {
		c, e = (&tls.Dialer{NetDialer: d}).DialContext(ctx, "tcp", host)
	} else {
		c, e = d.DialContext(ctx, "tcp", host)
	}
	if e != nil {
		return nil, e
	}
	if t, ok := ctx.Deadline(); ok {
		c.SetDeadline(t)
	} else {
		c.SetDeadline(time.Now().Add(15 * time.Second))
	}
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		p, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+p)))
	}
	if req.Write(c) != nil {
		c.Close()
		return nil, rejected
	}
	br := bufio.NewReader(c)
	resp, e := http.ReadResponse(br, req)
	if e != nil || resp.StatusCode != 200 {
		c.Close()
		return nil, rejected
	}
	c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{c, br}, nil
	}
	return c, nil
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
				c, err := dial(ctx, net.JoinHostPort(ip.Unmap().String(), port), via)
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
