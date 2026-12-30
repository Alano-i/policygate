package fetchproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestDialProxyStatusErrorAndZeroCredentialLeak(t *testing.T) {
	const (
		secretUser = "proxy-user-secret"
		secretPass = "proxy-pass-secret"
	)

	cases := []struct {
		name       string
		statusCode int
	}{
		{"forbidden_403", http.StatusForbidden},
		{"proxy_auth_407", http.StatusProxyAuthRequired},
		{"too_many_requests_429", http.StatusTooManyRequests},
		{"bad_gateway_502", http.StatusBadGateway},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = fmt.Fprintf(c, "HTTP/1.1 %d Rejected\r\nContent-Length: 0\r\n\r\n", tc.statusCode)
			}()

			via := fmt.Sprintf("http://%s:%s@%s", secretUser, secretPass, ln.Addr().String())
			conn, err := Dial(context.Background(), "192.0.2.10:443", via)
			if conn != nil {
				_ = conn.Close()
			}
			if err == nil {
				t.Fatalf("expected error for CONNECT HTTP %d", tc.statusCode)
			}
			var statusErr *ProxyStatusError
			if !errors.As(err, &statusErr) {
				t.Fatalf("expected *ProxyStatusError, got %T (%v)", err, err)
			}
			if statusErr.StatusCode != tc.statusCode {
				t.Fatalf("got StatusCode=%d, want %d", statusErr.StatusCode, tc.statusCode)
			}
			if !errors.Is(err, rejected) {
				t.Fatalf("ProxyStatusError must unwrap to rejected error")
			}
			msg := err.Error()
			if msg != "proxy connection failed" {
				t.Fatalf("unexpected error text: %q", msg)
			}
			if strings.Contains(msg, secretUser) || strings.Contains(msg, secretPass) || strings.Contains(msg, ln.Addr().String()) {
				t.Fatalf("error leaked proxy details: %q", msg)
			}
		})
	}
}

func TestDialConnectDropReturnsGenericRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}()

	via := "http://user-secret:pass-secret@" + ln.Addr().String()
	conn, err := Dial(context.Background(), "192.0.2.10:443", via)
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, rejected) {
		t.Fatalf("expected rejected error on CONNECT drop, got %v", err)
	}
	var statusErr *ProxyStatusError
	if errors.As(err, &statusErr) {
		t.Fatalf("CONNECT drop must not return *ProxyStatusError, got %+v", statusErr)
	}
}
