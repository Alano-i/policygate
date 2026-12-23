package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/routetrace"
)

func TestRouteTracePanel(t *testing.T) {
	const node = "/api/nodes/trace"
	const diagnostics = "/api/diagnostics/trace"
	const manual = `{"source":"manual","tag":"fixture"}`
	const target = `{"target":"1.1.1.1","protocol":"udp","port":53,"disable_geoip":true}`
	for _, mode := range []string{"aio", "uds", "legacy_ssh", "client_only", "old", "no-admin"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "nexttrace")
			script := `#!/bin/sh
case "$*" in *--version*) echo 'NextTrace v1.7.7'; exit 0;; esac
echo "$*" >> "$0.args"
for ip in "$@"; do :; done
printf '{"Hops":[[{"Success":true,"Address":{"IP":"%s"},"TTL":1,"RTT":17000000,"Geo":{"asnumber":"2914"}}]]}\n' "$ip"
`
			if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			st, err := store.New(t.TempDir(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "unit-admin", Embedded: mode == "aio", Runtime: config.Runtime{GatewayDriver: "native_agent", DeploymentMode: "pbr_router", GatewayCtlToken: "unit-control"}}
			g := gateway.Config{Token: "unit-control", ConfigPath: filepath.Join(dir, "unused.json")}
			core := gateway.NewServer(g, gateway.NewSupervisor(g, nil, nil), nil, nil, "test")
			switch mode {
			case "uds", "old":
				socketDir, err := os.MkdirTemp("/tmp", "pg-ctl-")
				if err != nil {
					t.Fatal(err)
				}
				defer os.RemoveAll(socketDir)
				cfg.Runtime.GatewayCtlSocket = socketDir + "/ctl.sock"
				ln, err := net.Listen("unix", cfg.Runtime.GatewayCtlSocket)
				if err != nil {
					t.Fatal(err)
				}
				srv := &http.Server{Handler: core.Handler("uds")}
				if mode == "old" {
					srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/v1/info" {
							w.Write([]byte(`{"singbox":{"version":"1.14.9"}}`))
							return
						}
						http.NotFound(w, r)
					})
				}
				go srv.Serve(ln)
				defer srv.Close()
				core = nil
			case "legacy_ssh":
				cfg.Runtime.GatewayDriver = mode
			case "client_only":
				cfg.Runtime.DeploymentMode = mode
			case "no-admin":
				cfg.AdminToken = ""
			}
			write := func(file string, value any) {
				t.Helper()
				if err := store.WriteJSON(filepath.Join(st.SecretsDir, file), value); err != nil {
					t.Fatal(err)
				}
			}
			write("nodes.json", []api.M{{"id": "one", "outbound": api.M{"type": "socks", "tag": "fixture", "server": "8.8.8.8", "server_port": 8443, "password": "sensitive-fixture"}}})
			write("subscriptions.json", []api.M{{"id": "feed", "enabled": true}})
			write(nodeparser.Cache("feed"), []api.M{{"type": "socks", "tag": "fixture", "server": "1.1.1.1", "server_port": 1080}})
			h, err := Open(cfg, st, config.NewRuntimeSettingsStore(cfg, st), core)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			send := func(path, body string, want int) api.M {
				t.Helper()
				method := "POST"
				if body == "" {
					method = "GET"
				}
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				if want != 401 {
					r.Header.Set("X-Admin-Token", cfg.AdminToken)
				}
				if want == 403 {
					r.Header.Set("Origin", "https://example.org")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var result api.M
				if w.Code != want || strings.Contains(w.Body.String(), "sensitive-fixture") || json.Unmarshal(w.Body.Bytes(), &result) != nil {
					t.Fatalf("%s got %d want %d %s", path, w.Code, want, w.Body.String())
				}
				return result
			}
			send(node, manual, 401)
			send(diagnostics, target, 401)
			if mode == "no-admin" {
				if send("/api/features", "", 200)["nexttrace_available"] != false {
					t.Fatal("trace advertised without admin authentication")
				}
				return
			}
			send(node, manual, 403)
			send(diagnostics, target, 403)
			supported := mode == "aio" || mode == "uds"
			if send("/api/features", "", 200)["nexttrace_available"] != supported {
				t.Fatal("wrong feature flag")
			}
			if !supported {
				send(node, manual, 501)
				send(diagnostics, target, 501)
				return
			}
			send(node, `{"source":"manual","tag":"fixture","target":"1.1.1.1"}`, 400)
			send(node, `{"source":"subscription","tag":"fixture"}`, 400)
			send(diagnostics, `{"target":"::1"}`, 400)
			send(diagnostics, `{"target":"1.1.1.1","port":0}`, 400)
			check := func(out api.M, ip string, port int, protocol string) {
				t.Helper()
				if out["resolved_ip"] != ip || api.Int(out["port"]) != port || out["protocol"] != protocol || out["reached"] != true {
					t.Fatal(out)
				}
			}
			check(send(node, manual, 200), "8.8.8.8", 8443, "tcp")
			send(node, manual, 200)
			send(node, `{"source":"manual","tag":"fixture","refresh":true}`, 200)
			check(send(node, `{"source":"subscription","tag":"fixture #2"}`, 200), "1.1.1.1", 1080, "tcp")
			check(send(node, `{"source":"manual","tag":"fixture","protocol":"icmp"}`, 200), "8.8.8.8", 0, "icmp")
			check(send(diagnostics, target, 200), "1.1.1.1", 53, "udp")
			send(diagnostics, target, 200)
			args, _ := os.ReadFile(bin + ".args")
			if strings.Count(string(args), "\n") != 6 || strings.Count(string(args), "-T -p 8443") != 2 || !strings.Contains(string(args), "-T -p 1080") {
				t.Fatalf("incorrect arguments/cache %s", args)
			}
		})
	}
}

func TestTraceCacheExpiry(t *testing.T) {
	c := traceCache{entries: map[traceKey]cachedTrace{}}
	now := time.Now()
	key := traceKey{tag: "fixture"}
	c.put(key, routetrace.RouteTraceResult{}, now)
	if _, ok := c.get(key, now.Add(299*time.Second)); !ok {
		t.Fatal("early expiration")
	}
	if _, ok := c.get(key, now.Add(5*time.Minute)); ok {
		t.Fatal("expired trace retained")
	}
}
