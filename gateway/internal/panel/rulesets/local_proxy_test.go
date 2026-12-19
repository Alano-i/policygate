package rulesets

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestExplicitFetchProxyPrecedence(t *testing.T) {
	var explicitCalls, localCalls, mirrorCalls atomic.Int32
	explicit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		explicitCalls.Add(1)
		http.Error(w, "explicit-failure", http.StatusBadGateway)
	}))
	defer explicit.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localCalls.Add(1)
		http.Error(w, "automatic-failure", http.StatusBadGateway)
	}))
	defer local.Close()
	prefix := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorCalls.Add(1)
		w.WriteHeader(200)
	}))
	defer prefix.Close()
	s := fixture(t, config.Settings{Embedded: true, GithubProxyPrefix: prefix.URL, Runtime: config.Runtime{SubFetchProxy: explicit.URL}}).s
	if err := s.SaveOverlay(api.M{"inbounds": []any{api.M{"type": "mixed", "listen_port": local.Listener.Addr().(*net.TCPAddr).Port}}}); err != nil {
		t.Fatal(err)
	}
	p := api.M{"settings": api.M{"ruleset_download_detour": "GLOBAL", "gh_proxy": local.URL}}
	for _, rt := range []api.M{{}, {"sub_fetch_proxy": explicit.URL}} {
		if err := s.Settings.SavePanelData(rt); err != nil {
			t.Fatal(err)
		}
		f := ForPolicy(s, p)
		code, route := f.Probe(context.Background(), geositeURL)
		if code != 200 || route != 0 || f.ProbeNotice(route) != "" {
			t.Fatal("explicit settings did not take precedence")
		}
	}
	if explicitCalls.Load() != 2 || mirrorCalls.Load() != 2 || localCalls.Load() != 0 {
		t.Fatal("unexpected proxy selection")
	}
}

func TestClientOnlyDisablesProxy(t *testing.T) {
	for _, embedded := range []bool{false, true} {
		s := fixture(t, config.Settings{Embedded: embedded, Runtime: config.Runtime{GatewayDriver: "native_agent"}}).s
		if err := s.Settings.SavePanelData(api.M{"deployment_mode": "client_only"}); err != nil {
			t.Fatal(err)
		}
		rt := s.Runtime()
		if rt.GatewayCtlSocket == "" || localGateway(embedded, rt) {
			t.Errorf("client_only with default socket, embedded=%v", embedded)
		}
	}
}

func TestLocalGateway(t *testing.T) {
	for _, tc := range []struct {
		embedded                 bool
		driver, endpoint, socket string
		want                     bool
	}{
		{true, "native_agent", "", "", true},
		{false, "native_agent", "", "/run/ctl.sock", true},
		{false, "native_agent", "unix:///run/ctl.sock", "", true},
		{false, "native_agent", "http://127.0.0.1:9876", "", true},
		{false, "native_agent", "http://[::1]:9876", "", true},
		{false, "native_agent", "http://localhost:9876", "", true},
		{false, "native_agent", "", "", false},
		{true, "legacy_ssh", "http://localhost:9876", "/run/ctl.sock", false},
		{false, "native_agent", "http://192.0.2.1:9876", "", false},
		{true, "native_agent", "http://192.0.2.1:9876", "/run/ctl.sock", false},
		{false, "native_agent", "http://localhost.example", "", false},
		{false, "native_agent", "http://127.0.0.1@other.example", "", false},
		{false, "native_agent", "unix://other.example/ctl.sock", "", false},
	} {
		rt := config.Runtime{GatewayDriver: tc.driver, GatewayCtlURL: tc.endpoint, GatewayCtlSocket: tc.socket}
		if localGateway(tc.embedded, rt) != tc.want {
			t.Errorf("unexpected locality for %+v", tc)
		}
	}
}

func TestLoopbackProxy(t *testing.T) {
	plain := api.M{"type": "http", "listen_port": float64(7890), "tls": api.M{"enabled": false}}
	for _, kind := range []string{"mixed", "http"} {
		secure := api.M{"type": kind, "listen_port": float64(8443), "tls": api.M{"enabled": true}}
		if u := loopbackProxy([]any{secure, plain}); u == nil || u.Host != "127.0.0.1:7890" {
			t.Errorf("failed to skip TLS %s inbound", kind)
		}
	}
	for _, host := range []string{"", "127.0.0.1", "localhost", "::", "0.0.0.0", "::1"} {
		in := api.M{"type": "http", "listen": host, "listen_port": float64(65535)}
		u := loopbackProxy([]any{in})
		want := "127.0.0.1:65535"
		if host == "::1" {
			want = "[::1]:65535"
		}
		if u == nil || u.Host != want || u.Scheme != "http" {
			t.Errorf("incorrect loopback for %q", host)
		}
	}
	for _, bad := range []api.M{
		{"listen": "192.0.2.1"}, {"listen": "::2"}, {"listen": "127.0.0.1.example"}, {"listen": "[::1]"},
		{"listen_port": float64(0)}, {"listen_port": float64(65536)}, {"listen_port": 1.5}, {"listen_port": "7890"},
		{"type": "socks"}, {"users": "bad"}, {"users": []any{api.M{"username": "missing-password"}}},
	} {
		in := api.M{"type": "mixed", "listen_port": float64(7890)}
		for k, v := range bad {
			in[k] = v
		}
		if loopbackProxy([]any{in}) != nil {
			t.Errorf("accepted invalid inbound %v", bad)
		}
	}
}

func TestLoopbackProxyDiscovery(t *testing.T) {
	s := fixture(t, config.Settings{Embedded: true}).s
	settings := api.M{"ruleset_download_detour": "🚀 默认代理", "gh_proxy": "https://mirror.example"}
	p := api.M{"settings": settings}
	check := func(want string) {
		t.Helper()
		f := ForPolicy(s, p)
		if f.local != want || (f.proxy == nil) != (want == "") {
			t.Fatalf("local endpoint = %q, want %q", f.local, want)
		}
	}
	write := func(name, data string) {
		t.Helper()
		if err := store.AtomicWrite(filepath.Join(s.DataDir, name), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	write("singbox-overlay.json", `{"inbounds":[{"type":"mixed","listen_port":7890}]}`)
	write("live/sing-box.json", `{"inbounds":`)
	check("127.0.0.1:7890")
	write("live/sing-box.json", `{"inbounds":[{"type":"http","listen_port":7891},{"type":"mixed","listen":"192.0.2.1","listen_port":7892},{"type":"mixed","listen":"::1","listen_port":7893},{"type":"mixed","listen_port":7894}]}`)
	check("[::1]:7893")
	for _, tag := range []string{"", "DIRECT", direct} {
		settings["ruleset_download_detour"] = tag
		check("")
		if ForPolicy(s, p).mirror != "" {
			t.Fatal("direct selection enabled mirror fallback")
		}
	}
	settings["ruleset_download_detour"] = "GLOBAL"
	for _, rt := range []api.M{
		{"gateway_driver": "legacy_ssh"},
		{"gateway_driver": "native_agent", "gateway_ctl_url": "http://192.0.2.20:9000"},
	} {
		if err := s.Settings.SavePanelData(rt); err != nil {
			t.Fatal(err)
		}
		check("")
	}
	if err := s.Settings.SavePanelData(api.M{}); err != nil {
		t.Fatal(err)
	}
	check("[::1]:7893")
	for _, prefix := range []string{"", "file:///tmp/invalid", "https://name:password@mirror.example", "http://mirror.example/?key=invalid"} {
		settings["gh_proxy"] = prefix
		f := ForPolicy(s, p)
		if f.mirror != "" || strings.Contains(f.ProbeNotice(ProbeLocal), "password") {
			t.Fatal("accepted unsafe mirror")
		}
	}
	write("live/sing-box.json", `{"inbounds":[{"type":"mixed","listen":"192.0.2.1","listen_port":7892}]}`)
	check("")
}

func TestDiagnosticStackListeners(t *testing.T) {
	rt := config.Runtime{GatewayDriver: "native_agent", GatewayAPIURL: "http://host.docker.internal:9095", GatewayCtlSocket: "/run/gateway.sock"}
	s := fixture(t, config.Settings{Runtime: rt}).s
	for _, listen := range []string{"0.0.0.0", "::", "127.0.0.1", "::1"} {
		if err := s.SaveOverlay(api.M{"inbounds": []any{
			api.M{"type": "mixed", "tag": "mixed-in", "listen": listen, "listen_port": 7890},
			api.M{"type": "direct", "tag": "dns-in", "listen": listen, "listen_port": 1053},
		}}); err != nil {
			t.Fatal(err)
		}
		local, mixed, dns := LocalInbounds(s, rt)
		if !local {
			t.Fatal("socket was not recognized")
		}
		if listen == "127.0.0.1" || listen == "::1" {
			if mixed != nil || dns != "" {
				t.Fatal("attempted cross-container loopback")
			}
		} else if mixed == nil || mixed.Host != "host.docker.internal:7890" || dns != "host.docker.internal:1053" {
			t.Fatal(mixed, dns)
		}
	}
}

func TestGatewayInboundPriority(t *testing.T) {
	s := fixture(t, config.Settings{Embedded: true}).s
	doc := func(port int) string {
		return fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen_port":%d}]}`, port)
	}
	write := func(name, data string) {
		t.Helper()
		if err := store.AtomicWrite(filepath.Join(s.DataDir, name), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		u := loopbackProxy(gatewayInbounds(s))
		got := ""
		if u != nil {
			got = u.Host
		}
		if got != want {
			t.Errorf("selected %q, want %q", got, want)
		}
	}
	write("singbox-overlay.json", doc(7890))
	check("127.0.0.1:7890") // The bootstrap overlay is {}.
	if err := s.SaveOverlay(api.M{"inbounds": []any{api.M{"type": "mixed", "listen_port": 7891}}}); err != nil {
		t.Fatal(err)
	}
	check("127.0.0.1:7891")
	write("live/sing-box.json", "null")
	check("127.0.0.1:7891")
	write("live/sing-box.json", `{"outbounds":[]}`)
	check("")
	write("live/sing-box.json", doc(7892))
	check("127.0.0.1:7892")
	if err := os.MkdirAll(filepath.Join(s.DataDir, "live/rendered"), 0700); err != nil {
		t.Fatal(err)
	}
	publish := func(raw string) {
		t.Helper()
		write("live/rendered/singbox.json", raw)
		write("live/manifest.json", fmt.Sprintf(`{"digests":{"singbox":"%x"}}`, sha256.Sum256([]byte(raw))))
	}
	publish(doc(7893))
	check("127.0.0.1:7893")
	write("live/rendered/singbox.json", doc(7894)) // Digest no longer matches.
	check("127.0.0.1:7892")
	publish(`{"inbounds":`)
	check("127.0.0.1:7892")
	publish(`{}`)
	check("")
}
