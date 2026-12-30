// Package fetchproxy establishes authenticated tunnels for panel downloads.
package fetchproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

var rejected = errors.New("proxy connection failed")

// ProxyStatusError reports a non-200 HTTP CONNECT response from a proxy
// without exposing the proxy URL or credentials.
type ProxyStatusError struct {
	StatusCode int
}

func (e *ProxyStatusError) Error() string { return rejected.Error() }
func (e *ProxyStatusError) Unwrap() error { return rejected }

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.br.Read(p) }

// Dial opens a TCP tunnel. Callers must supply either a validated literal
// address (subscriptions) or a trusted upstream (ruleset repositories).
func Dial(ctx context.Context, addr, via string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if via == "" {
		return d.DialContext(ctx, "tcp", addr)
	}
	u, e := url.Parse(via)
	if e != nil || u.Hostname() == "" {
		return nil, rejected
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"socks5": "1080", "socks5h": "1080", "http": "80", "https": "443"}[u.Scheme]
	}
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
	if e != nil {
		c.Close()
		return nil, rejected
	}
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, &ProxyStatusError{StatusCode: resp.StatusCode}
	}
	c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{c, br}, nil
	}
	return c, nil
}
