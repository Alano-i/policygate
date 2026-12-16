package rulesets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func fixture(t *testing.T, cfg config.Settings) *Service {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir, cfg.SecretsDir, cfg.DNSProvider = st.DataDir, st.SecretsDir, "auto"
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	return Register(http.NewServeMux(), state, &gwdriver.Manager{State: state})
}

func TestRefreshThroughTunnel(t *testing.T) {
	const data = "\x0a\x08\x0a\x06SAMPLE"
	var calls, mirrored atomic.Int32
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrored.Add(1)
		if r.URL.Path == "/"+repoAPI+"/contents/rule/Surge" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/"+geositeURL {
			t.Error("incorrect mirror path")
		}
		io.WriteString(w, data)
	}))
	defer mirror.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials forwarded")
		}
		switch "https://" + r.Host + r.URL.Path {
		case geositeURL:
			io.WriteString(w, data)
		case repoAPI + "/contents/rule/Surge":
			io.WriteString(w, `[{"type":"dir","name":"Sample"}]`)
		case B7 + "/Missing/Missing.list":
			w.WriteHeader(http.StatusNotFound)
		case B7 + "/Gone/Gone.list":
			w.WriteHeader(http.StatusGone)
		case B7 + "/Unavailable/Unavailable.list":
			w.WriteHeader(http.StatusServiceUnavailable)
		case B7 + "/Sample/Sample.list":
			io.WriteString(w, "DOMAIN,fixture.example")
		default:
			t.Error("unexpected upstream")
			w.WriteHeader(404)
		}
	}))
	defer origin.Close()
	var fail atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "CONNECT" || r.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("fixture-name:fixture-pass")) {
			t.Error("missing authenticated tunnel")
		}
		if fail.Load() {
			http.Error(w, "fixture-name:fixture-pass", 502)
			return
		}
		upstream, err := net.DialTimeout("tcp", origin.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		defer upstream.Close()
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(upstream, c)
		io.Copy(c, upstream)
	}))
	defer proxy.Close()
	s := fixture(t, config.Settings{GithubProxyPrefix: mirror.URL, Runtime: config.Runtime{GatewayDriver: "legacy_ssh"}})
	ctx := context.Background()
	if s.status(ctx)["fetch_proxy_configured"] != false {
		t.Fatal("unexpected default")
	}
	if err := s.s.Settings.SavePanelData(api.M{"sub_fetch_proxy": strings.Replace(proxy.URL, "://", "://fixture-name:fixture-pass@", 1)}); err != nil {
		t.Fatal(err)
	}
	f := NewFetcher(s.s)
	f.proxy.TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	f.proxy.TLSClientConfig.ServerName = "example.com"
	s.refresh(ctx, f)
	status := s.status(ctx)
	raw, _ := json.Marshal(status)
	if status["geosite_ready"] != true || status["surge_ready"] != true || status["last_refresh_via_proxy"] != true || status["fetch_proxy_configured"] != true || status["last_error"] != nil || strings.Contains(string(raw), "fixture-") {
		t.Fatal("invalid refresh status")
	}
	if f.Head(ctx, B7+"/Sample/Sample.list") != 200 || calls.Load() != 3 || mirrored.Load() != 0 {
		t.Fatal("proxy-first requests missed")
	}
	for _, bad := range []string{"https://localhost/", "http://github.com/file", "https://user@github.com/", "https://github.com.invalid/"} {
		if f.Head(ctx, bad) != 0 {
			t.Error("invalid upstream accepted")
		}
	}
	t.Run("authenticated origin 404", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			b, code, via := f.fetch(ctx, method, B7+"/Missing/Missing.list", nil)
			if b != nil || code != http.StatusNotFound || via || mirrored.Load() != 0 {
				t.Fatalf("%s returned %d with %d mirror requests", method, code, mirrored.Load())
			}
		}
	})
	fail.Store(true)
	b, code, via := f.fetch(ctx, http.MethodGet, geositeURL, nil)
	if via || string(b) != data || code != 200 || calls.Load() != 6 || mirrored.Load() != 1 {
		t.Fatal("failed tunnel did not fall back")
	}
	if err := s.s.Settings.SavePanelData(api.M{"sub_fetch_proxy": ""}); err != nil {
		t.Fatal(err)
	}
	b, code, via = NewFetcher(s.s).fetch(ctx, http.MethodGet, geositeURL, nil)
	if via || code != 200 || string(b) != data || calls.Load() != 6 || mirrored.Load() != 2 {
		t.Fatal("legacy mirror behavior changed")
	}
	t.Run("catalog bypasses unsupported mirror", func(t *testing.T) {
		// Route only the direct GitHub API retry to our TLS origin.
		previous := http.DefaultTransport
		defer func() { http.DefaultTransport = previous }()
		tr := origin.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.ServerName = "example.com"
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "api.github.com:443" {
				addr = origin.Listener.Addr().String()
			} else if addr != mirror.Listener.Addr().String() {
				return nil, fmt.Errorf("unexpected request")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		defer tr.CloseIdleConnections()
		http.DefaultTransport = tr
		b, code, via := f.fetch(ctx, http.MethodGet, repoAPI+"/contents/rule/Surge", json.Valid)
		if via || code != http.StatusOK || !json.Valid(b) || mirrored.Load() != 3 || calls.Load() != 7 {
			t.Fatal("catalog did not retry the origin after mirror rejection")
		}
	})
	t.Run("automatic gateway proxy", func(t *testing.T) {
		fail.Store(false)
		base, mirrors := calls.Load(), mirrored.Load()
		local := fixture(t, config.Settings{Embedded: true})
		port := proxy.Listener.Addr().(*net.TCPAddr).Port
		if err := local.s.SaveOverlay(api.M{"inbounds": []any{api.M{
			"type": "mixed", "listen": "0.0.0.0", "listen_port": port,
			"users": []any{api.M{"username": "fixture-name", "password": "fixture-pass"}, api.M{"username": "unused", "password": "unused"}},
		}}}); err != nil {
			t.Fatal(err)
		}
		if err := local.s.WritePolicy([]byte("settings:\n  ruleset_download_detour: GLOBAL\n  gh_proxy: " + mirror.URL)); err != nil {
			t.Fatal(err)
		}
		auto := NewFetcher(local.s)
		if auto.local != proxy.Listener.Addr().String() || auto.proxy == nil {
			t.Fatal("missing loopback proxy")
		}
		auto.proxy.TLSClientConfig = f.proxy.TLSClientConfig.Clone()
		local.refresh(ctx, auto)
		status := local.status(ctx)
		raw, _ := json.Marshal(status)
		if status["last_refresh_via_proxy"] != true || status["last_error"] != nil || status["fetch_proxy_configured"] != false || strings.Contains(string(raw)+auto.ProbeNotice(ProbeLocal), "fixture-") {
			t.Fatal("unexpected automatic refresh status")
		}
		for name, want := range map[string]int{"Sample": 200, "Missing": 404, "Gone": 410, "Unavailable": 503} {
			target := B7 + "/" + name + "/" + name + ".list"
			if code, route := auto.Probe(ctx, target); code != want || route != ProbeLocal {
				t.Errorf("probe %s: %d, route %v", name, code, route)
			}
			if _, code, _ := auto.fetch(ctx, http.MethodGet, target, nil); code != want {
				t.Errorf("get %s: %d", name, code)
			}
		}
		if calls.Load()-base != 10 || mirrored.Load() != mirrors {
			t.Fatal("origin response was retried")
		}
		fail.Store(true)
		if code, route := auto.Probe(ctx, "https://custom.example/path"); code != 0 || route != 0 || mirrored.Load() != mirrors {
			t.Fatal("unrelated domain used a mirror")
		}
		if code, route := auto.Probe(ctx, geositeURL); code != 200 || route != ProbeMirror || mirrored.Load() != mirrors+1 {
			t.Fatal("failed probe did not use policy mirror")
		}
		var prefixed, directCalls atomic.Int32
		prefix := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/"+geositeURL || r.Header.Get("Proxy-Authorization") != "" {
				t.Error("unexpected index mirror request")
			}
			prefixed.Add(1)
			io.WriteString(w, data)
		}))
		defer prefix.Close()
		previous := http.DefaultTransport
		defer func() { http.DefaultTransport = previous }()
		tr := origin.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.ServerName = "example.com"
		tr.DisableKeepAlives = true // Count one dial for each direct request.
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case "github.com:443", "api.github.com:443":
				directCalls.Add(1)
				addr = origin.Listener.Addr().String()
			case prefix.Listener.Addr().String():
			default:
				return nil, fmt.Errorf("unexpected direct request")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		defer tr.CloseIdleConnections()
		http.DefaultTransport = tr
		body, code, via := auto.fetch(ctx, http.MethodGet, geositeURL, nil)
		if via || code != 200 || string(body) != data || mirrored.Load() != mirrors+1 {
			t.Fatal("index download did not retry the origin directly")
		}
		auto.prefix = prefix.URL
		body, code, via = auto.fetch(ctx, http.MethodGet, geositeURL, nil)
		if via || code != 200 || string(body) != data || prefixed.Load() != 1 || mirrored.Load() != mirrors+1 {
			t.Fatal("index download bypassed the process mirror")
		}
		catalog := repoAPI + "/contents/rule/Surge"
		if _, code, via := auto.fetch(ctx, http.MethodGet, catalog, nil); via || code != 200 || prefixed.Load() != 1 {
			t.Fatal("catalog should bypass the process mirror")
		}
		if code, route := auto.Probe(ctx, catalog); code != 200 || route != ProbeDirectFallback {
			t.Fatal("non-mirrorable repository probe did not retry directly")
		}
		auto.mirror = ""
		if code, route := auto.Probe(ctx, geositeURL); code != 200 || route != ProbeDirectFallback || strings.Contains(auto.ProbeNotice(route), "自动复用") {
			t.Fatal("missing direct retry or incorrect probe notice")
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if code, route := auto.Probe(cancelled, geositeURL); code != 0 || route != 0 {
			t.Fatal("cancelled probe triggered a retry")
		}
		if directCalls.Load() != 4 || prefixed.Load() != 1 || mirrored.Load() != mirrors+1 {
			t.Fatalf("unexpected fallback counts: direct=%d prefix=%d policy=%d", directCalls.Load(), prefixed.Load(), mirrored.Load()-mirrors)
		}
	})
}

func TestGatewayDeadlineAndLocks(t *testing.T) {
	entered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	defer srv.Close()
	s := fixture(t, config.Settings{Runtime: config.Runtime{GatewayDriver: "native_agent", GatewayCtlURL: srv.URL, GatewayCtlToken: "test-control"}})
	done := make(chan api.M, 1)
	go func() { done <- s.status(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no gateway call")
	}
	if !s.mu.TryLock() {
		t.Fatal("index locked during call")
	}
	s.mu.Unlock()
	if !s.s.Live.TryLock() {
		t.Fatal("live locked during call")
	}
	s.s.Live.Unlock()
	select {
	case m := <-done:
		if api.Obj(m["gateway_rulesets"])["available"] != false {
			t.Error("timeout not reported")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("gateway call exceeded deadline")
	}
}

func TestRuleLogActivity(t *testing.T) {
	var entries []any
	for i := 0; i < 23; i++ {
		for _, pattern := range []string{"updated rule-set[set-%d]", "download rule-set set-%d failed"} {
			entries = append(entries, api.M{"message": fmt.Sprintf(pattern, i), "timestamp": fmt.Sprintf("2026-05-01T11:00:%02dZ", i)})
		}
	}
	entries = append(entries, api.M{"message": "initialize rule-set[geosite-google]"}, api.M{"message": "WARN update rule-set[geoip-cn]: timeout"}, api.M{"message": "matched rule-set[ignore]"})
	out := api.M{}
	parseLogs(out, entries, func(s string) string { return s })
	updates, errors := out["recent_updates"].([]api.M), out["recent_errors"].([]api.M)
	if len(updates) != 20 || len(errors) != 20 || updates[0]["tag"] != "geosite-google" || errors[0]["tag"] != "geoip-cn" || errors[1]["tag"] != "set-22" || out["last_activity_at"] != "2026-05-01T11:00:22Z" {
		t.Fatal("incorrect excerpt")
	}
}

func TestGatewayShortProxyUsername(t *testing.T) {
	const via = "http://u:long-secret-pass@proxy.example"
	const msg = "router: updated rule-set[geosite-youtube]"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.M{"entries": []api.M{{"message": msg + " long-secret-pass " + via + " https://test.example/private"}}})
	}))
	defer srv.Close()
	s := fixture(t, config.Settings{AdminToken: "long-secret", Runtime: config.Runtime{GatewayDriver: "native_agent", GatewayCtlURL: srv.URL, GatewayCtlToken: "test-control", SubFetchProxy: via}})
	if err := store.WriteJSON(filepath.Join(s.s.DataDir, "live/rules.json"), api.M{"settings": api.M{"ruleset_download_detour": "us-node-1"}}); err != nil {
		t.Fatal(err)
	}
	out := s.gatewayStatus(context.Background(), s.s.Runtime())
	updates := out["recent_updates"].([]api.M)
	if out["download_detour"] != "us-node-1" || len(updates) != 1 || updates[0]["tag"] != "geosite-youtube" || updates[0]["message"] != msg+" [redacted] [url] [url]" {
		t.Fatal("short username corrupted a public field or a longer credential was only partially removed")
	}
	s.drivers = nil
	unavailable := s.gatewayStatus(context.Background(), s.s.Runtime())
	if unavailable["available"] != false || unavailable["source"] != "unavailable" || unavailable["download_detour"] != "us-node-1" {
		t.Error("missing driver lost live state")
	}
}
