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

func TestCanUseLocalGatewayLoopback(t *testing.T) {
	cases := []struct {
		name     string
		embedded bool
		apiURL   string
		want     bool
	}{
		// Case 1: embedded AIO always shares loopback regardless of API URL.
		{"embedded_empty", true, "", true},
		{"embedded_loopback", true, "http://127.0.0.1:9095", true},
		{"embedded_remote_url", true, "http://192.168.1.2:9095", true},
		{"embedded_unix_url", true, "unix:///run/policygate/gateway-ctl.sock", true},

		// Case 2: split + loopback HTTP/HTTPS IPv4 / 127.0.0.0/8 / IPv6 / localhost.
		{"split_http_ipv4_loopback", false, "http://127.0.0.1:9095", true},
		{"split_https_ipv4_loopback", false, "https://127.0.0.1:9095", true},
		{"split_http_127_subnet", false, "http://127.0.0.2:9095", true},
		{"split_http_ipv6_loopback", false, "http://[::1]:9095", true},
		{"split_https_ipv6_loopback", false, "https://[::1]:9095", true},
		{"split_http_localhost", false, "http://localhost:9095", true},
		{"split_https_localhost_upper", false, "HTTPS://LOCALHOST:9095", true},

		// Case 3: split + unix:// must NEVER assume shared host loopback (bridge container).
		{"split_unix_scheme", false, "unix:///run/policygate/gateway-ctl.sock", false},
		{"split_unix_rel", false, "unix://gateway-ctl.sock", false},
		{"split_empty", false, "", false},

		// Case 4: split + non-loopback LAN / remote / docker bridge hostnames.
		{"split_lan_ipv4", false, "http://192.168.1.2:9095", false},
		{"split_doc_remote_ipv4", false, "http://192.0.2.10:9095", false},
		{"split_docker_host_alias", false, "http://host.docker.internal:9095", false},
		{"split_localhost_subdomain", false, "http://localhost.example:9095", false},
		{"split_userinfo_spoof", false, "http://127.0.0.1@192.0.2.10:9095", false},
		{"split_ipv6_non_loopback", false, "http://[2001:db8::1]:9095", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := canUseLocalGatewayLoopback(tc.embedded, tc.apiURL); got != tc.want {
				t.Fatalf("canUseLocalGatewayLoopback(%v, %q) = %v, want %v", tc.embedded, tc.apiURL, got, tc.want)
			}
		})
	}
}

func TestHostNetworkSplitLocalInbounds(t *testing.T) {
	for _, apiURL := range []string{"http://127.0.0.1:9095", "https://localhost:9095", "http://[::1]:9095"} {
		rt := config.Runtime{
			GatewayDriver:    "native_agent",
			GatewayAPIURL:    apiURL,
			GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
		}
		s := fixture(t, config.Settings{Embedded: false, Runtime: rt}).s
		// Bootstrap fallback (no overlay yet) exposes default local mixed-in.
		local, mixed, dns := LocalInbounds(s, rt)
		if !local || mixed == nil || mixed.Host != "127.0.0.1:7890" || dns != "" {
			t.Fatalf("%s bootstrap: got local=%v mixed=%v dns=%q", apiURL, local, mixed, dns)
		}
		// Explicit loopback mixed-in & dns-in listeners become reachable in host-network split.
		if err := s.SaveOverlay(api.M{"inbounds": []any{
			api.M{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
			api.M{"type": "direct", "tag": "dns-in", "listen": "::1", "listen_port": 1053},
		}}); err != nil {
			t.Fatal(err)
		}
		local, mixed, dns = LocalInbounds(s, rt)
		if !local || mixed == nil || mixed.Host != "127.0.0.1:7890" || dns != "[::1]:1053" {
			t.Fatalf("%s explicit loopback: got local=%v mixed=%v dns=%q", apiURL, local, mixed, dns)
		}
		// Wildcard listeners map to 127.0.0.1 just like embedded mode.
		if got := GatewayListenHost(false, rt, "0.0.0.0"); got != "127.0.0.1" {
			t.Fatalf("%s wildcard: got %q, want 127.0.0.1", apiURL, got)
		}
	}

	// Non-loopback split (bridge container with UDS + LAN/remote API URL) keeps loopback blocked.
	for _, apiURL := range []string{"http://192.168.1.2:9095", "unix:///run/policygate/gateway-ctl.sock", ""} {
		rt := config.Runtime{
			GatewayDriver:    "native_agent",
			GatewayAPIURL:    apiURL,
			GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
		}
		s := fixture(t, config.Settings{Embedded: false, Runtime: rt}).s
		if err := s.SaveOverlay(api.M{"inbounds": []any{
			api.M{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
			api.M{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 1053},
		}}); err != nil {
			t.Fatal(err)
		}
		local, mixed, dns := LocalInbounds(s, rt)
		if !local || mixed != nil || dns != "" {
			t.Fatalf("%s non-loopback split must not probe loopback: local=%v mixed=%v dns=%q", apiURL, local, mixed, dns)
		}
	}
}

func TestForPolicySplitLocalityGuard(t *testing.T) {
	policy := api.M{"settings": api.M{"ruleset_download_detour": "🚀 默认代理"}}
	cases := []struct {
		name      string
		apiURL    string
		listen    string
		wantLocal string
	}{
		{"bridge_split_skips_loopback", "http://host.docker.internal:9095", "127.0.0.1", ""},
		{"lan_split_skips_loopback", "http://192.168.1.2:9095", "127.0.0.1", ""},
		{"empty_api_url_skips_loopback", "", "127.0.0.1", ""},
		{"host_split_uses_loopback", "http://127.0.0.1:9095", "127.0.0.1", "127.0.0.1:7890"},
		{"host_split_ipv6_loopback", "http://[::1]:9095", "::1", "[::1]:7890"},
		{"bridge_split_maps_wildcard", "http://host.docker.internal:9095", "0.0.0.0", "host.docker.internal:7890"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := config.Runtime{
				GatewayDriver:    "native_agent",
				GatewayAPIURL:    tc.apiURL,
				GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
			}
			s := fixture(t, config.Settings{Embedded: false, Runtime: rt}).s
			if err := s.SaveOverlay(api.M{"inbounds": []any{
				api.M{"type": "mixed", "listen": tc.listen, "listen_port": 7890},
			}}); err != nil {
				t.Fatal(err)
			}
			f := ForPolicy(s, policy)
			if f.local != tc.wantLocal || (f.proxy != nil) != (tc.wantLocal != "") {
				t.Fatalf("ForPolicy(%s) local=%q proxy=%v, want %q", tc.name, f.local, f.proxy != nil, tc.wantLocal)
			}
		})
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

func TestLocalFetchProxy(t *testing.T) {
	if u := LocalFetchProxy(nil, config.Runtime{GatewayDriver: "native_agent"}); u != nil {
		t.Fatalf("nil state must return nil, got %v", u)
	}

	// Empty DataDir (no live/overlay inbounds) must return nil and never synthesize 127.0.0.1:7890.
	embeddedRT := config.Runtime{GatewayDriver: "native_agent"}
	emptyEmbedded := fixture(t, config.Settings{Embedded: true, Runtime: embeddedRT}).s
	if u := LocalFetchProxy(emptyEmbedded, embeddedRT); u != nil {
		t.Fatalf("empty embedded state must return nil, got %v", u)
	}
	hostSplitRT := config.Runtime{
		GatewayDriver:    "native_agent",
		GatewayAPIURL:    "http://127.0.0.1:9095",
		GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
	}
	emptySplit := fixture(t, config.Settings{Embedded: false, Runtime: hostSplitRT}).s
	if u := LocalFetchProxy(emptySplit, hostSplitRT); u != nil {
		t.Fatalf("empty host-network split state must return nil, got %v", u)
	}

	// Embedded mode: http fallback, mixed precedence over http, TLS skip, and optional Basic Auth.
	if err := emptyEmbedded.SaveOverlay(api.M{"inbounds": []any{
		api.M{"type": "mixed", "listen": "127.0.0.1", "listen_port": 8443, "tls": api.M{"enabled": true}},
		api.M{"type": "http", "listen": "127.0.0.1", "listen_port": 7891, "users": []any{
			api.M{"username": "u1", "password": "p1"},
		}},
	}}); err != nil {
		t.Fatal(err)
	}
	u := LocalFetchProxy(emptyEmbedded, embeddedRT)
	if u == nil || u.Scheme != "http" || u.Host != "127.0.0.1:7891" {
		t.Fatalf("embedded http fallback mismatch: %v", u)
	}
	if pw, ok := u.User.Password(); !ok || u.User.Username() != "u1" || pw != "p1" {
		t.Fatalf("embedded basic auth mismatch: %v", u.User)
	}
	if err := emptyEmbedded.SaveOverlay(api.M{"inbounds": []any{
		api.M{"type": "http", "listen": "127.0.0.1", "listen_port": 7891},
		api.M{"type": "mixed", "listen": "127.0.0.1", "listen_port": 7890},
	}}); err != nil {
		t.Fatal(err)
	}
	if u := LocalFetchProxy(emptyEmbedded, embeddedRT); u == nil || u.Host != "127.0.0.1:7890" {
		t.Fatalf("embedded should prefer mixed over http, got %v", u)
	}

	// Host-network split returns mixed (preferred) and falls back to http.
	if err := emptySplit.SaveOverlay(api.M{"inbounds": []any{
		api.M{"type": "http", "listen": "127.0.0.1", "listen_port": 7891},
		api.M{"type": "mixed", "listen": "127.0.0.1", "listen_port": 7890},
	}}); err != nil {
		t.Fatal(err)
	}
	if u := LocalFetchProxy(emptySplit, hostSplitRT); u == nil || u.Host != "127.0.0.1:7890" {
		t.Fatalf("host-network split mixed mismatch: %v", u)
	}
	if err := emptySplit.SaveOverlay(api.M{"inbounds": []any{
		api.M{"type": "http", "listen": "::1", "listen_port": 7892},
	}}); err != nil {
		t.Fatal(err)
	}
	if u := LocalFetchProxy(emptySplit, hostSplitRT); u == nil || u.Host != "[::1]:7892" {
		t.Fatalf("host-network split http mismatch: %v", u)
	}

	// client_only, legacy_ssh, and remote GatewayCtlURL overriding old UDS must return nil.
	for _, tc := range []struct {
		name     string
		embedded bool
		rt       config.Runtime
	}{
		{
			name:     "client_only",
			embedded: true,
			rt: config.Runtime{
				DeploymentMode:   "client_only",
				GatewayDriver:    "native_agent",
				GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
			},
		},
		{
			name:     "legacy_ssh",
			embedded: true,
			rt: config.Runtime{
				GatewayDriver:    "legacy_ssh",
				GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
			},
		},
		{
			name:     "remote_ctl_url_overrides_uds",
			embedded: false,
			rt: config.Runtime{
				GatewayDriver:    "native_agent",
				GatewayAPIURL:    "http://127.0.0.1:9095",
				GatewayCtlURL:    "http://192.0.2.20:9876",
				GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t, config.Settings{Embedded: tc.embedded, Runtime: tc.rt}).s
			if err := s.SaveOverlay(api.M{"inbounds": []any{
				api.M{"type": "mixed", "listen": "127.0.0.1", "listen_port": 7890},
			}}); err != nil {
				t.Fatal(err)
			}
			if u := LocalFetchProxy(s, tc.rt); u != nil {
				t.Fatalf("%s must return nil, got %v", tc.name, u)
			}
		})
	}

	// Bridge split (UDS + non-loopback GatewayAPIURL) skips 127.0.0.1/::1 and maps 0.0.0.0/:: to GatewayAPIURL host.
	for _, apiURL := range []string{"http://192.0.2.10:9095", "http://gateway.example:9095"} {
		wantHost := "192.0.2.10"
		if strings.Contains(apiURL, "gateway.example") {
			wantHost = "gateway.example"
		}
		bridgeRT := config.Runtime{
			GatewayDriver:    "native_agent",
			GatewayAPIURL:    apiURL,
			GatewayCtlSocket: "/run/policygate/gateway-ctl.sock",
		}
		s := fixture(t, config.Settings{Embedded: false, Runtime: bridgeRT}).s
		for _, listen := range []string{"127.0.0.1", "::1"} {
			if err := s.SaveOverlay(api.M{"inbounds": []any{
				api.M{"type": "mixed", "listen": listen, "listen_port": 7890},
			}}); err != nil {
				t.Fatal(err)
			}
			if u := LocalFetchProxy(s, bridgeRT); u != nil {
				t.Fatalf("bridge split (%s) must skip %s loopback, got %v", apiURL, listen, u)
			}
		}
		for _, listen := range []string{"0.0.0.0", "::"} {
			if err := s.SaveOverlay(api.M{"inbounds": []any{
				api.M{"type": "mixed", "listen": listen, "listen_port": 7890},
			}}); err != nil {
				t.Fatal(err)
			}
			if u := LocalFetchProxy(s, bridgeRT); u == nil || u.Host != net.JoinHostPort(wantHost, "7890") {
				t.Fatalf("bridge split (%s) listen=%s got %v, want %s:7890", apiURL, listen, u, wantHost)
			}
		}
	}
}
