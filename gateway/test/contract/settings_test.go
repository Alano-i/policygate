package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	wirefmt "encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A close after a partial Unix socket write can otherwise race the
		// response when the rendered config is larger than the send buffer.
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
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
			fmt.Fprint(w, `{"enabled":true,"running":true,"listen":":53","unlisted":"hidden"}`)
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
	cfg := get("dns/config")
	check(t, cfg, "effective_provider", "builtin")
	if _, ok := cfg["builtin_status"].(object)["unlisted"]; ok {
		t.Fatal("status whitelist")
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
		check(t, get("dns/status"), "reachable", true)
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
