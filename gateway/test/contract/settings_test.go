package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	wirefmt "encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const password = "test-password-01234"

func localControl(t *testing.T, degraded *atomic.Bool) string {
	t.Helper()
	dir, e := os.MkdirTemp("", "ctl-")
	must(t, e)
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "ctl")
	ln, e := net.Listen("unix", path)
	must(t, e)
	var upMu sync.Mutex
	curUpstream := "127.0.0.1:1053"
	curFallbacks := []string{"223.5.5.5:53", "119.29.29.29:53"}
	curSource := "env"
	curDegraded := true
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A close after a partial Unix socket write can otherwise race the
		// response when the rendered config is larger than the send buffer.
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading %s payload: %v", r.URL.Path, err)
			w.WriteHeader(400)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+password {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/healthz":
			if degraded.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, `{"ok":false,"status":"degraded","dataplane_ready":false,"singbox":{"running":false,"pid":0,"clash_api_ready":false},"last_apply":{"ok":false},"error":"stopped"}`)
				return
			}
			fmt.Fprint(w, `{"ok":true,"status":"ready","dataplane_ready":true,"singbox":{"running":true,"pid":123,"uptime_sec":10,"restarts":0,"clash_api_ready":true},"last_apply":{"ok":true,"commit_sha":"abc"}}`)
		case "/v1/info":
			version := "1.14.1"
			if degraded.Load() {
				version = "1.14.2"
			}
			fmt.Fprintf(w, `{"singbox":{"version":%q,"tags":["with_quic"]},"network_mode":"pbr_return","active_config":{"path":"/unit/config.json","overlay":{"mixed_port":7766}}}`, version)
		case "/v1/dns/status":
			upMu.Lock()
			st := map[string]any{
				"enabled":                true,
				"running":                true,
				"listen":                 ":53",
				"upstream":               curUpstream,
				"fallback_upstreams":     curFallbacks,
				"upstreams_source":       curSource,
				"max_fallback_upstreams": 5,
				"primary_degraded":       curDegraded,
				"unlisted":               "hidden",
			}
			upMu.Unlock()
			_ = json.NewEncoder(w).Encode(st)
		case "/v1/dns/upstreams":
			if r.Method == http.MethodPut {
				var req struct {
					Upstream          string   `json:"upstream"`
					FallbackUpstreams []string `json:"fallback_upstreams"`
				}
				if err := json.Unmarshal(rawBody, &req); err != nil {
					w.WriteHeader(400)
					fmt.Fprint(w, `{"ok":false,"error":"invalid DNS upstream"}`)
					return
				}
				normalizeUpstream := func(raw string) (string, string) {
					s := strings.TrimSpace(raw)
					if s == "" {
						return "", "DNS upstream cannot be empty"
					}
					if strings.Contains(s, "://") || strings.Contains(s, "/") {
						return "", fmt.Sprintf("invalid DNS upstream %q: scheme or path is not allowed", raw)
					}
					host, port, err := net.SplitHostPort(s)
					if err != nil {
						if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
							host, port = s[1:len(s)-1], "53"
						} else if ip := net.ParseIP(s); ip != nil {
							host, port = ip.String(), "53"
						} else if !strings.Contains(s, ":") {
							host, port = strings.TrimSuffix(strings.ToLower(s), "."), "53"
						} else {
							return "", fmt.Sprintf("invalid DNS upstream %q", raw)
						}
					} else {
						if ip := net.ParseIP(host); ip != nil {
							host = ip.String()
						} else {
							host = strings.TrimSuffix(strings.ToLower(host), ".")
						}
					}
					canon := net.JoinHostPort(host, port)
					if port == "53" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
						return "", fmt.Sprintf("invalid DNS upstream %q: points to built-in DNS listen address (self-loop)", canon)
					}
					return canon, ""
				}
				primary, errMsg := normalizeUpstream(req.Upstream)
				if errMsg != "" {
					w.WriteHeader(400)
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": errMsg})
					return
				}
				seen := map[string]struct{}{primary: {}}
				fbs := make([]string, 0, len(req.FallbackUpstreams))
				for _, raw := range req.FallbackUpstreams {
					addr, fbErr := normalizeUpstream(raw)
					if fbErr != "" {
						w.WriteHeader(400)
						_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": fbErr})
						return
					}
					if _, dup := seen[addr]; dup {
						continue
					}
					seen[addr] = struct{}{}
					fbs = append(fbs, addr)
				}
				if len(fbs) > 5 {
					w.WriteHeader(400)
					fmt.Fprint(w, `{"ok":false,"error":"too many fallback upstreams: maximum is 5"}`)
					return
				}
				upMu.Lock()
				curUpstream = primary
				curFallbacks = append([]string(nil), fbs...)
				curSource = "file"
				curDegraded = false
				upMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":                 true,
					"upstream":           curUpstream,
					"fallback_upstreams": curFallbacks,
					"upstreams_source":   "file",
				})
				return
			}
			if r.Method == http.MethodDelete {
				upMu.Lock()
				curUpstream = "127.0.0.1:1053"
				curFallbacks = []string{"223.5.5.5:53", "119.29.29.29:53"}
				curSource = "env"
				curDegraded = false
				upMu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":                 true,
					"upstream":           curUpstream,
					"fallback_upstreams": curFallbacks,
					"upstreams_source":   "env",
				})
				return
			}
			w.WriteHeader(405)
		case "/v1/dns/rewrites":
			fmt.Fprint(w, `{"ok":true,"items":[{"domain":"unit.example","answer":"203.0.113.4"}]}`)
		case "/v1/dns/querylog":
			fmt.Fprint(w, `{"items":[{"client":"127.0.0.1","question":{"name":"unit.example.","type":"A"}}]}`)
		case "/v1/diagnostics":
			fmt.Fprint(w, `{"network_mode":"pbr_return","dataplane":{"status":"ok","summary":"active"},"pbr_return":{"status":"warn","summary":"missing rule"}}`)
		case "/v1/dns/cache/clear", "/v1/validate", "/v1/apply":
			fmt.Fprint(w, `{"ok":true,"applied":true}`)
		default:
			w.WriteHeader(404)
		}
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return path
}
func localDNS(t *testing.T) string {
	c, e := net.ListenPacket("udp", "127.0.0.1:0")
	must(t, e)
	t.Cleanup(func() { c.Close() })
	go func() {
		for {
			b := make([]byte, 2048)
			n, addr, e := c.ReadFrom(b)
			if e != nil {
				return
			}
			i := 12
			for i < n && b[i] != 0 {
				i += int(b[i]) + 1
			}
			if i+5 > n {
				continue
			}
			wirefmt.BigEndian.PutUint16(b[2:], 0x8180)
			wirefmt.BigEndian.PutUint16(b[6:], 1)
			clear(b[8:12])
			ans := append(b[:i+5], 192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 203, 0, 113, 5)
			c.WriteTo(ans, addr)
		}
	}()
	return c.LocalAddr().String()
}
func localServices(t *testing.T) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/control/") {
			if _, pass, ok := r.BasicAuth(); !ok || pass != password {
				w.WriteHeader(401)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/proxy/") && r.Header.Get("X-API-KEY") != password {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/control/status":
			fmt.Fprint(w, `{"version":"1.2","running":true,"protection_enabled":true}`)
		case "/control/dns_info":
			fmt.Fprint(w, `{"upstream_dns":["127.0.0.1"]}`)
		case "/control/querylog":
			fmt.Fprint(w, `{"data":[{"client":"127.0.0.1","question":{"name":"unit.example.","type":"A"}}]}`)
		case "/control/rewrite/list":
			fmt.Fprint(w, `[{"domain":"unit.example","answer":"203.0.113.4"}]`)
		case "/proxy/network/api/s/default/stat/sta":
			fmt.Fprint(w, `{"data":[{"ip":"203.0.113.4","name":"unit"}]}`)
		case "/health":
			fmt.Fprint(w, `{"host_label":"unit","ctnetlink_ok":true}`)
		case "/version":
			fmt.Fprint(w, `{"version":"sing-box 1.14.1"}`)
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{}}`)
		default:
			fmt.Fprint(w, "{}")
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}
func TestExistingSetupSignals(t *testing.T) {
	for _, env := range []string{"ROUTER_SSH=root@router.example", "AGH_URL=http://dns.example", "GATEWAY_API_URL=http://router.example:9095"} {
		s := start(t, seed(t), "GATEWAY_DRIVER=legacy_ssh", env)
		check(t, call(t, s, "GET", "setup/status", nil), "needs_setup", false)
	}
}

func TestNativeSetupDetection(t *testing.T) {
	v := seed(t)
	s := start(t, v, "GATEWAY_DRIVER=native_agent", "GATEWAY_API_URL=http://host.docker.internal:9095")
	status := func() object { return call(t, s, "GET", "setup/status", nil) }
	cold := status()
	check(t, cold, "gateway_configured", true)
	check(t, cold, "auto_detected_existing", false)
	check(t, cold, "needs_setup", true)
	nodes := filepath.Join(v.secrets, "nodes.json")
	write(t, nodes, `{"nodes":[{"enabled":true}]}`)
	check(t, status(), "needs_setup", false)
	must(t, os.Remove(nodes))
	check(t, status(), "needs_setup", true)
	call(t, s, "POST", "setup/complete", object{"gateway_driver": "native_agent"})
	check(t, status(), "needs_setup", false)
}

func TestCT06SettingsDNS(t *testing.T) {
	v := seed(t)
	var degraded atomic.Bool
	socket := localControl(t, &degraded)
	base := localServices(t)
	write(t, filepath.Join(v.secrets, "singbox-overlay.json"), `{"inbounds":[{"type":"direct","tag":"unit","listen_port":7777}]}`)
	s := start(t, v, "GATEWAY_CTL_SOCKET="+socket, "GATEWAY_CTL_TOKEN="+password, "GATEWAY_DRIVER=native_agent", "DIAG_DNS_SERVER="+localDNS(t), "DIAG_DOMESTIC_DOMAIN=one.example", "DIAG_OVERSEAS_DOMAIN=two.example")
	req := func(method, path string, b object) object {
		t.Helper()
		raw := ""
		if b != nil {
			raw = body(b)
		}
		res := s.expect(t, 200, method, "/api/"+path, raw)
		if strings.Contains(res.body, password) || strings.Contains(res.body, "PRIVATE KEY") {
			t.Fatal("credential disclosure", path)
		}
		return res.json(t)
	}
	get := func(p string) object { t.Helper(); return req("GET", p, nil) }
	post := func(p string, b object) object { t.Helper(); return req("POST", p, b) }
	put := func(p string, b object) object { t.Helper(); return req("PUT", p, b) }
	mode := func(p string, perm os.FileMode) {
		t.Helper()
		info, e := os.Stat(filepath.Join(v.secrets, p))
		must(t, e)
		if info.Mode().Perm() != perm {
			t.Fatal("mode", p, info.Mode())
		}
	}
	check(t, get("setup/status"), "setup_completed", false)
	check(t, get("status")["gateway_kernel"].(object), "source", "native_agent_live")
	res := s.expect(t, 200, "POST", "/api/publish/apply", `{"check_remote":false,"check_router":true,"reload_gateway":true}`)
	if !strings.Contains(res.body, `"gateway_reloaded":true`) {
		t.Fatal("control activation failed")
	}
	check(t, get("setup/status"), "needs_setup", false)
	sha := get("status")["live"].(object)["commit_sha"].(string)
	check(t, post("publish/reapply?sha="+sha, object{}), "ok", true)
	s.expect(t, 409, "POST", "/api/publish/reapply?sha=old", "{}")
	check(t, post("setup/complete", object{"gateway_driver": "native_agent"}), "setup_completed", true)
	check(t, put("settings", object{"gateway_api_secret": password, "gateway_api_url": base, "conn_agents": []object{{"name": "node", "url": base}}}), "gateway_api_secret_set", true)
	check(t, get("settings/runtime")["sources"].(object), "gateway_api_url", "panel")
	paths := []string{"settings/gateway/test", "settings/gateway/overlay/detect"}
	for _, path := range paths {
		result := post(path, object{})
		check(t, result, "singbox_version", "1.14.1")
		if strings.HasSuffix(path, "/detect") {
			check(t, result, "mixed_port", 7766)
		}
		health := result["health"].(object)
		check(t, health, "dataplane_ready", true)
		check(t, health["singbox"].(object), "running", true)
		check(t, health["singbox"].(object), "pid", 123)
		check(t, health["singbox"].(object), "uptime_sec", 10)
		check(t, health["singbox"].(object), "clash_api_ready", true)
		check(t, health["last_apply"].(object), "commit_sha", "abc")
	}
	check(t, get("gateway/capabilities?refresh=true"), "source", "native_agent_live")
	degraded.Store(true)
	check(t, get("gateway/capabilities"), "detected_version", "1.14.1")
	check(t, get("gateway/capabilities?refresh=1"), "detected_version", "1.14.2")
	for _, path := range paths {
		health := post(path, object{})["health"].(object)
		check(t, health, "status", "degraded")
		check(t, health, "ok", false)
		check(t, health, "dataplane_ready", false)
		check(t, health["singbox"].(object), "running", false)
		check(t, health["last_apply"].(object), "ok", false)
		check(t, health, "error", "stopped")
	}
	s.expect(t, 400, "POST", "/api/settings/gateway/test", `{"url":"http://127.0.0.1:1"}`)
	s.expect(t, 400, "POST", "/api/settings/gateway/overlay/detect", `{"gateway_ctl_url":"http://127.0.0.1:1"}`)
	s.expect(t, 422, "PUT", "/api/settings/gateway/overlay", `{"clash_api_listen":"0.0.0.0:9095"}`)
	check(t, put("settings/gateway/overlay", object{"clash_api_secret": password, "mixed_port": 7788}), "client_overlay_exists", true)
	check(t, get("settings/gateway/overlay"), "mixed_port", 7788)
	raw, e := os.ReadFile(filepath.Join(v.secrets, "singbox-overlay.json"))
	must(t, e)
	if !bytes.Contains(raw, []byte("7777")) {
		t.Fatal("custom inbound lost")
	}
	mode("singbox-overlay.json", 0600)
	mode("runtime_settings.json", 0600)
	for _, features := range []object{get("features"), get("status")["features"].(object)} {
		check(t, features, "dns_provider", "auto")
		check(t, features, "effective_dns_provider", "builtin")
	}
	cfg := get("dns/config")
	check(t, cfg, "effective_provider", "builtin")
	builtinStatus := cfg["builtin_status"].(object)
	if _, ok := builtinStatus["unlisted"]; ok {
		t.Fatal("status whitelist")
	}
	check(t, builtinStatus, "primary_degraded", true)
	if fbs, ok := builtinStatus["fallback_upstreams"].([]any); !ok || len(fbs) != 2 || fbs[0] != "223.5.5.5:53" || fbs[1] != "119.29.29.29:53" {
		t.Fatalf("builtin_status fallback_upstreams mismatch: %#v", builtinStatus["fallback_upstreams"])
	}
	check(t, put("dns/config", object{"dns_provider": "disabled"}), "effective_provider", "disabled")
	check(t, get("dns/status"), "configured", false)
	s.expect(t, 503, "POST", "/api/dns/cache/clear", "{}")
	check(t, post("dns/config/test", object{"url": base, "username": "user", "password": password}), "ok", true)
	check(t, get("dns/config"), "configured", false)
	check(t, put("dns/config", object{"url": base, "username": "user", "password": password, "dns_provider": "auto"}), "effective_provider", "adguard")
	mode("agh.env", 0600)
	for _, provider := range []string{"builtin", "adguard"} {
		check(t, put("dns/config", object{"dns_provider": provider}), "effective_provider", provider)
		dnsStatus := get("dns/status")
		check(t, dnsStatus, "reachable", true)
		if provider == "builtin" {
			check(t, dnsStatus, "primary_degraded", true)
			check(t, dnsStatus, "upstreams_source", "env")
			check(t, dnsStatus, "max_fallback_upstreams", 5)
			if fbs, ok := dnsStatus["fallback_dns"].([]any); !ok || len(fbs) != 2 || fbs[0] != "223.5.5.5:53" || fbs[1] != "119.29.29.29:53" {
				t.Fatalf("builtin /api/dns/status fallback_dns mismatch: %#v", dnsStatus["fallback_dns"])
			}
			if fbs, ok := dnsStatus["fallback_upstreams"].([]any); !ok || len(fbs) != 2 || fbs[0] != "223.5.5.5:53" || fbs[1] != "119.29.29.29:53" {
				t.Fatalf("builtin /api/dns/status fallback_upstreams mismatch: %#v", dnsStatus["fallback_upstreams"])
			}
			// Builtin DNS upstreams online edit validation & hot update + reset
			s.expect(t, 400, "PUT", "/api/dns/upstreams", `{"upstream":"","fallback_upstreams":[]}`)
			schemeRes := s.expect(t, 400, "PUT", "/api/dns/upstreams", `{"upstream":"http://1.1.1.1","fallback_upstreams":[]}`)
			if detail, _ := schemeRes.json(t)["detail"].(string); detail != "上游地址不能包含协议前缀或路径" || strings.Contains(detail, "http://") {
				t.Fatalf("unexpected scheme error detail: %q", detail)
			}
			loopRes := s.expect(t, 400, "PUT", "/api/dns/upstreams", `{"upstream":"127.0.0.1","fallback_upstreams":[]}`)
			if detail, _ := loopRes.json(t)["detail"].(string); detail != "上游地址不能指向内置 DNS 自身监听端口，请避免形成解析环路" || strings.Contains(detail, "self-loop") {
				t.Fatalf("unexpected self-loop error detail: %q", detail)
			}
			tooManyRes := s.expect(t, 400, "PUT", "/api/dns/upstreams", `{"upstream":"127.0.0.1:1053","fallback_upstreams":["1.1.1.1","2.2.2.2","3.3.3.3","4.4.4.4","5.5.5.5","6.6.6.6"]}`)
			if detail, _ := tooManyRes.json(t)["detail"].(string); detail != "备用上游数量超出上限" || strings.Contains(detail, "5") {
				t.Fatalf("unexpected too-many error detail: %q", detail)
			}
			s.expect(t, 422, "PUT", "/api/dns/upstreams", `{"upstream":"127.0.0.1:1053","fallback_upstreams":"not-an-array"}`)
			// Duplicates and primary-matching fallbacks are deduplicated after canonicalization before enforcing limit.
			deduped := put("dns/upstreams", object{
				"upstream":           "10.0.0.22",
				"fallback_upstreams": []string{"10.0.0.22:53", "1.1.1.1", "1.1.1.1:53", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"},
			})
			check(t, deduped, "ok", true)
			check(t, deduped, "upstream", "10.0.0.22:53")
			if fbs, ok := deduped["fallback_upstreams"].([]any); !ok || len(fbs) != 5 {
				t.Fatalf("expected 5 deduplicated fallback_upstreams, got %#v", deduped["fallback_upstreams"])
			}
			saved := put("dns/upstreams", object{"upstream": "10.0.0.22:53", "fallback_upstreams": []string{"1.1.1.1:53"}})
			check(t, saved, "ok", true)
			check(t, saved, "upstream", "10.0.0.22:53")
			check(t, saved, "upstreams_source", "file")
			afterStatus := get("dns/status")
			check(t, afterStatus, "upstream", "10.0.0.22:53")
			check(t, afterStatus, "upstreams_source", "file")
			check(t, afterStatus, "primary_degraded", false)
			afterCfg := get("dns/config")["builtin_status"].(object)
			check(t, afterCfg, "upstream", "10.0.0.22:53")
			check(t, afterCfg, "upstreams_source", "file")
			reset := req("DELETE", "dns/upstreams", nil)
			check(t, reset, "ok", true)
			check(t, reset, "upstream", "127.0.0.1:1053")
			check(t, reset, "upstreams_source", "env")
			check(t, get("dns/status"), "upstreams_source", "env")
		}
		check(t, get("dns/querylog?limit=2")["items"].([]any)[0].(object), "domain", "unit.example")
		check(t, get("dns/rewrites"), "configured", true)
		rule := object{"domain": "unit.example", "answer": "203.0.113.4"}
		check(t, post("dns/rewrites", rule), "ok", true)
		check(t, put("dns/rewrites", object{"target": rule, "update": rule}), "fallback_used", false)
		check(t, req("DELETE", "dns/rewrites", rule), "ok", true)
		check(t, post("dns/cache/clear", object{}), "ok", true)
		if provider == "builtin" {
			s.expect(t, 400, "POST", "/api/dns/protection", `{"enabled":false}`)
		} else {
			check(t, post("dns/protection", object{"enabled": true}), "enabled", true)
			s.expect(t, 400, "PUT", "/api/dns/upstreams", `{"upstream":"127.0.0.1:1053","fallback_upstreams":[]}`)
			s.expect(t, 400, "DELETE", "/api/dns/upstreams", "")
		}
	}
	check(t, put("settings/unifi", object{"url": base, "api_key": password}), "configured", true)
	mode("unifi.env", 0600)
	check(t, get("settings/unifi"), "has_api_key", true)
	check(t, post("settings/unifi/test", object{}), "device_count", 1)
	s.expect(t, 400, "POST", "/api/settings/unifi/test", `{"url":"http://127.0.0.1:1"}`)
	s.expect(t, 400, "POST", "/api/dns/config/test", `{"url":"http://127.0.0.1:1","use_saved_password":true}`)
	checks := post("diagnostics/run", object{})["checks"].([]any)
	if len(checks) != 5 {
		t.Fatal("diagnostic count")
	}
	for i, id := range []string{"agh", "dns_realip", "gateway_proxy", "pbr_return", "conn_agents"} {
		check(t, checks[i].(object), "id", id)
	}
	check(t, checks[1].(object), "status", "ok")
	check(t, checks[3].(object), "status", "warn")
	check(t, checks[4].(object), "status", "ok")
	check(t, req("DELETE", "settings/unifi", nil), "configured", false)
	check(t, req("DELETE", "dns/config", nil), "configured", false)
	check(t, put("settings/runtime", object{"gateway_api_url": "", "gateway_driver": "legacy_ssh"}), "gateway_api_secret_set", false)
	check(t, get("settings"), "gateway_driver", "legacy_ssh")
	key := post("settings/ssh/generate", object{})
	check(t, key, "has_managed_key", true)
	mode("ssh/id_ed25519", 0600)
	mode("ssh/id_ed25519.pub", 0644)
	put("settings/runtime", object{"router_ssh": "root@previous.example"})
	addr := sshServer(t, key["public_key"].(string), func(cmd string, input []byte) string {
		if strings.Contains(cmd, "POLICYGATE_CFG_PATH") {
			return "POLICYGATE_CFG_PATH=/etc/momo/run/config.json\n" + `{"inbounds":[{"type":"mixed","listen_port":7788}]}`
		}
		if !strings.Contains(cmd, "command -v sing-box") || !strings.Contains(cmd, "/usr/local/bin/sing-box") {
			t.Error("missing remote binary lookup")
		}
		return "SSH_OK\nsing-box version 1.13.4\nTags: with_quic,with_utls\n"
	})
	check(t, post("settings/ssh/test", object{"router_ssh": addr}), "singbox_semver", "1.13.4")
	mode("ssh/known_hosts", 0644)
	check(t, post("settings/ssh/test", object{"router_ssh": addr, "scan_host_key": false}), "tags_known", true)
	check(t, post("settings/gateway/overlay/detect", object{"router_ssh": addr}), "preset", "openwrt_momo")
	check(t, get("settings"), "router_ssh", "root@previous.example")
	write(t, filepath.Join(v.secrets, "ssh/known_hosts"), "[127.0.0.1]:"+strings.Split(addr, ":")[1]+" "+key["public_key"].(string)+"\n")
	check(t, post("settings/ssh/test", object{"router_ssh": addr}), "ok", false)
}
func sshServer(t *testing.T, pub string, respond func(string, []byte) string) string {
	expected, _, _, _, e := ssh.ParseAuthorizedKey([]byte(pub))
	must(t, e)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(key.Marshal(), expected.Marshal()) {
			return nil, fmt.Errorf("unexpected public key")
		}
		return nil, nil
	}}
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	must(t, e)
	host, e := ssh.NewSignerFromKey(priv)
	must(t, e)
	cfg.AddHostKey(host)
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	must(t, e)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				server, channels, requests, e := ssh.NewServerConn(conn, cfg)
				if e != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for ch := range channels {
					c, reqs, e := ch.Accept()
					if e != nil {
						return
					}
					for req := range reqs {
						if req.Type != "exec" {
							req.Reply(false, nil)
							continue
						}
						req.Reply(true, nil)
						var exec struct{ Command string }
						if ssh.Unmarshal(req.Payload, &exec) != nil {
							t.Error("invalid SSH command")
							return
						}
						var input []byte
						if strings.Contains(exec.Command, "read -r url") {
							input, _ = io.ReadAll(c)
						}
						io.WriteString(c, respond(exec.Command, input))
						c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						c.Close()
						return
					}
				}
			}()
		}
	}()
	return "root@" + ln.Addr().String()
}
