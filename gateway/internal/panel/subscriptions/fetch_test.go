package subscriptions

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/fetchproxy"
)

func TestAddressPolicy(t *testing.T) {
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		ip := netip.MustParsePrefix(cidr).Addr().Next()
		if fetchproxy.Allowed(ip, nil) || fetchproxy.Allowed(netip.AddrFrom16(ip.As16()), nil) {
			t.Error("accepted private host", cidr)
		}
	}
	for _, x := range strings.Fields("127.0.0.1 0.0.0.0 :: ::1 ::ffff:127.0.0.1 169.254.10.4 100.64.0.1 198.18.2.1 224.0.0.1 fc00::1 fe80::2 2001:db8::1 64:ff9b::1 240.0.0.2") {
		if fetchproxy.Allowed(netip.MustParseAddr(x), nil) {
			t.Errorf("accepted %s", x)
		}
	}
	for _, x := range strings.Fields("8.8.8.8 2606:4700:4700::1111") {
		if !fetchproxy.Allowed(netip.MustParseAddr(x), nil) {
			t.Error("rejected public address")
		}
	}
}

func TestRedirectAndSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://192.0.2.3/hidden", 302)
			return
		}
		io.WriteString(w, strings.Repeat("x", 10<<20+1))
	}))
	defer srv.Close()
	for _, path := range []string{"/redirect", "/large"} {
		_, _, e := fetch(context.Background(), api.M{"url": srv.URL + path}, "", []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		if e == nil || path == "/redirect" && e != rejected || path == "/large" && !strings.Contains(e.Error(), "10 MiB") {
			t.Fatalf("%s: %v", path, e)
		}
	}
}

func TestFormats(t *testing.T) {
	lines := "trojan://fixture@a.example:443#hk\ntrojan://fixture@b.example:443#jp"
	for _, raw := range []string{
		lines,
		base64.StdEncoding.EncodeToString([]byte(lines)),
		`{"outbounds":[{"tag":"hk","server":"a.example","server_port":443,"type":"trojan","password":"fixture"}]}`,
	} {
		a, _, e := parse(raw, api.M{"include_regex": "^(?=.*hk)(?!.*jp).*", "name_prefix": "A-"})
		if e != nil || len(a) != 1 || a[0]["tag"] != "A-hk" {
			t.Fatal("format/filter mismatch")
		}
	}
}

func TestAgentAndParsing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.UserAgent()) }))
	defer srv.Close()
	for input, want := range map[string]string{"": "ClashMeta/1.19.0 clash-verge", "MiHoMo": "mihomo/1.19.0", "MyAgent": "MyAgent"} {
		got, _, err := fetch(context.Background(), api.M{"url": srv.URL, "user_agent": input}, "", []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
		if err != nil || got != want {
			t.Errorf("agent %q got %q %v", input, got, err)
		}
	}
	if a, _, err := parse("\ufefftrojan://fixture@a.example:443#hk", nil); err != nil || len(a) != 1 {
		t.Fatal("BOM", err)
	}
	_, stats, err := parse(`{"outbounds":[{"type":"selector"},{"type":"dns"},{"type":"urltest"},{"type":"direct"},{"type":"block"},{"type":"unsupported"},{"type":"trojan","tag":"hk","server":"a.example","server_port":443,"password":"fixture"}]}`, nil)
	if err != nil || stats["skipped_unsupported_count"] != 1 {
		t.Fatal("builtin count", err)
	}
}

func TestConnectPreservesReadAhead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\nfirst")
	}))
	defer srv.Close()
	conn, err := fetchproxy.Dial(context.Background(), "192.0.2.1:443", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	b, err := io.ReadAll(conn)
	if err != nil || string(b) != "first" {
		t.Fatal("CONNECT lost buffered bytes", err)
	}
}
