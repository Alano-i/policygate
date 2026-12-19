package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/exitprobe"
	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
)

func TestExitProbeInProcess(t *testing.T) {
	bin, err := exec.LookPath("false")
	if err != nil {
		t.Skip("requires a failing executable")
	}
	cfg := gateway.Config{SingBoxBin: bin, ConfigPath: filepath.Join(t.TempDir(), "unused.json")}
	core := gateway.NewServer(cfg, gateway.NewSupervisor(cfg, nil, nil), nil, nil, "test")
	d := gwdriver.InProcessDriver{Core: core}
	ctx := context.Background()
	info, err := d.Call(ctx, "GET", "/v1/info", nil)
	if err != nil || info["exit_probe_supported"] != true {
		t.Fatal("missing embedded support")
	}
	_, err = d.Call(ctx, "POST", "/v1/probe/exit", api.M{"target_tag": "test", "outbounds": []api.M{{"tag": "test", "type": "socks", "server": "example.test", "server_port": 1080}}})
	if err != exitprobe.ErrProbe {
		t.Fatalf("embedded startup failure not propagated: %v", err)
	}
}

func TestExitCache(t *testing.T) {
	c := exitCache{entries: map[string]cachedExit{}}
	now := time.Now()
	for i := 0; i <= 200; i++ {
		c.put(fmt.Sprint(i), exitprobe.Result{OK: true}, now.Add(time.Duration(i)*time.Second))
	}
	if m := c.snapshot(now); len(m) != 200 || m["0"].OK || !m["200"].OK {
		t.Fatal("wrong eviction")
	}
	if m := c.snapshot(now.Add(30*time.Minute + 200*time.Second)); len(m) != 0 {
		t.Fatal("expired entries")
	}
}

func TestExitProbePanel(t *testing.T) {
	const path = "/api/nodes/probe-exit"
	const body = `{"node_name":"test #3","include_speedtest":true}`
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-control" {
			t.Error("missing control token")
		}
		switch r.URL.Path {
		case "/v1/info":
			fmt.Fprint(w, `{"singbox":{"version":"1.14.9"},"exit_probe_supported":true}`)
		case "/v1/probe/exit":
			var q exitprobe.Request
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&q) != nil {
				t.Error("bad control call")
				return
			}
			switch q.TargetTag {
			case "test #3":
				if len(q.Outbounds) != 2 || q.Outbounds[1]["tag"] != "test" || q.Outbounds[0]["password"] != "private-fixture" || !q.IncludeSpeedtest {
					t.Error("wrong draft chain")
				}
			case "test #2":
				if len(q.Outbounds) != 1 || q.Outbounds[0]["type"] != "socks" || q.IncludeSpeedtest {
					t.Error("wrong subscription")
				}
			case "test":
				w.WriteHeader(429)
				return
			default:
				t.Error("unexpected node")
			}
			fmt.Fprint(w, `{"ok":true,"ip":"203.0.113.1","asn":64500,"path":["relay"],"services":[{"id":"youtube","status":"available"}],"outbounds":[{"secret":"private-fixture"}],"unknown":"private-fixture"}`)
		default:
			t.Error("unexpected control operation")
		}
	}))
	defer control.Close()
	for _, mode := range []string{"client_only", "pbr_router"} {
		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "fixture-admin", Runtime: config.Runtime{GatewayDriver: "native_agent", GatewayCtlToken: "fixture-control", GatewayCtlURL: control.URL, DeploymentMode: mode}}
		h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
		write := func(file string, value any) {
			if err := store.WriteJSON(filepath.Join(st.SecretsDir, file), value); err != nil {
				t.Fatal(err)
			}
		}
		write("nodes.json", []api.M{
			{"id": "one", "outbound": api.M{"type": "http", "tag": "test", "server": "relay.test", "server_port": 443}},
			{"id": "two", "enabled": false, "outbound": api.M{"type": "trojan", "tag": "test", "server": "node.test", "server_port": 443, "password": "private-fixture", "detour": "test"}},
		})
		write("subscriptions.json", []api.M{{"id": "feed", "enabled": true}})
		write(nodeparser.Cache("feed"), []api.M{{"type": "socks", "tag": "test", "server": "node.test", "server_port": 1080}})
		send := func(url, body string, want int) api.M {
			t.Helper()
			method := "GET"
			if body != "" {
				method = "POST"
			}
			r := httptest.NewRequest(method, url, strings.NewReader(body))
			if want != 401 {
				r.Header.Set("X-Admin-Token", cfg.AdminToken)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out api.M
			if w.Code != want || strings.Contains(w.Body.String(), "private-fixture") || json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatalf("%s got %d, expected %d or invalid body", url, w.Code, want)
			}
			return out
		}
		send(path, body, 401)
		send(path+"/cache", "", 401)
		send(path, `{"node_name":"test","url":"https://example.test"}`, 400)
		if mode == "client_only" {
			if send(path, body, 501)["supported"] != false || send(path+"/cache", "", 200)["supported"] != false {
				t.Error("unsupported mode")
			}
			continue
		}
		if rows := api.Arr(send("/api/nodes", "", 200)["nodes"]); api.Obj(rows[1])["probe_tag"] != "test #3" {
			t.Error("disabled name collision")
		}
		if rows := api.Arr(send("/api/subscriptions/feed/nodes", "", 200)["nodes"]); api.Obj(rows[0])["effective_tag"] != "test #2" {
			t.Error("subscription name collision")
		}
		send(path, body, 200)
		send(path, `{"node_name":"test #2"}`, 200)
		send(path, `{"node_name":"test"}`, 429)
		cache := send(path+"/cache", "", 200)
		if cache["supported"] != true || len(api.Obj(cache["results"])) != 2 {
			t.Error("wrong cache")
		}
	}
}
