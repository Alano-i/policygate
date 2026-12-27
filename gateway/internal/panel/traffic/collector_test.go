package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/vps"
)

func fixture(t *testing.T) *TrafficCollector {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	c, err := New(&api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRollbackCountersAndRetention(t *testing.T) {
	c := fixture(t)
	check := func(query string, want any) {
		t.Helper()
		var got any
		if e := c.db.QueryRow(query).Scan(&got); e != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s got %v %v", query, got, e)
		}
	}
	for k, v := range map[string]string{"journal_mode": "wal", "synchronous": "1", "temp_store": "2", "busy_timeout": "10000"} {
		check("PRAGMA "+k, v)
	}
	check("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name LIKE 'idx_traffic_%'", 5)
	now := time.Now()
	apply := func(up, down int) {
		c.process(context.Background(), []any{M{"id": "first", "metadata": M{"host": "cdn.demo.co.uk", "sourceIP": "192.0.2.4"}, "upload": up, "download": down, "chains": []any{"Edge", "Scene"}}, M{"id": "old", "start": now.Add(-time.Hour).Format(time.RFC3339), "download": 100000 + up}}, now)
	}
	apply(10, 30)
	if _, e := c.db.Exec("CREATE TRIGGER unavailable BEFORE INSERT ON traffic_hourly BEGIN SELECT RAISE(ABORT,'fixture'); END"); e != nil {
		t.Fatal(e)
	}
	if e := c.flush(now); e == nil {
		t.Fatal("expected failure")
	}
	check("SELECT COUNT(*) FROM traffic_5m", 0)
	if _, e := c.db.Exec("DROP TRIGGER unavailable"); e != nil {
		t.Fatal(e)
	}
	apply(20, 50)
	if e := c.flush(now); e != nil {
		t.Fatal(e)
	}
	check("SELECT SUM(upload_bytes+download_bytes) FROM traffic_5m", 80)
	check("SELECT SUM(conn_count) FROM traffic_hourly", 1)
	check("SELECT domain_root FROM traffic_hourly WHERE is_proxy=1", "demo.co.uk")
	apply(1, 1)
	apply(5, 9)
	if e := c.flush(now); e != nil {
		t.Fatal(e)
	}
	check("SELECT SUM(upload_bytes+download_bytes) FROM traffic_hourly", 96)
	if e := c.flush(now.Add(8 * 24 * time.Hour)); e != nil {
		t.Fatal(e)
	}
	check("SELECT COUNT(*) FROM traffic_5m", 0)
	check("SELECT COUNT(*) FROM traffic_hourly", 2)
	if e := c.flush(now.Add(91 * 24 * time.Hour)); e != nil {
		t.Fatal(e)
	}
	check("SELECT COUNT(*) FROM traffic_hourly", 0)
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
}

func TestAgentSecrets(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer header-fixture" || r.URL.Query().Get("token") != "query-fixture" {
			t.Error("agent authentication")
		}
		fmt.Fprint(w, `{"host_label":"header-fixture query-fixture"}`)
	}))
	defer srv.Close()
	if e := c.Settings.SavePanelData(M{"conn_agents": []M{{"name": "unit", "url": srv.URL + "?token=query-fixture", "token": "header-fixture"}}}); e != nil {
		t.Fatal(e)
	}
	if e := store.WriteJSON(filepath.Join(c.SecretsDir, "vps_monitors.json"), M{"monitors": []M{{"api_key": "key-fixture", "api_hash": "hash-fixture"}}}); e != nil {
		t.Fatal(e)
	}
	clean := c.Config.CollectSecrets()("header-fixture query-fixture key-fixture hash-fixture")
	if strings.Contains(clean, "fixture") {
		t.Fatal("log leak")
	}
	for _, diag := range []bool{true, false} {
		row := Health(context.Background(), c.Runtime().ConnAgents, diag)[0]
		if row["online"] != true || strings.Contains(fmt.Sprint(row), "fixture") {
			t.Fatal("agent health")
		}
	}
}

func TestTrafficEndpointsIncludeDeviceIconURL(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(st.DataDir, "cache/unifi_clients.json"), M{
		"updated_at":    "2026-12-27T00:00:00Z",
		"updated_at_ts": float64(time.Now().Unix()),
		"clients": M{
			"10.0.0.81": M{"name": "Sonos", "icon_id": "4456", "icon_engine": "0"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := devices.New(state)
	if fail := reg.Set("10.0.0.81", "Sonos Arc Ultra", "", false); fail != nil {
		t.Fatal(fail)
	}
	c, err := New(state, reg, &vps.Service{State: state}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	now := time.Now()
	c.process(context.Background(), []any{
		M{
			"id":       "conn-1",
			"metadata": M{"host": "sonos.com", "sourceIP": "10.0.0.81"},
			"upload":   120,
			"download": 480,
			"chains":   []any{"DIRECT"},
		},
	}, now)
	if err := c.flush(now); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	c.Register(mux)

	// 1. /api/traffic/devices
	wDev := httptest.NewRecorder()
	mux.ServeHTTP(wDev, httptest.NewRequest("GET", "/api/traffic/devices", nil))
	var devOut M
	if wDev.Code != 200 || json.Unmarshal(wDev.Body.Bytes(), &devOut) != nil {
		t.Fatalf("devices: %d %s", wDev.Code, wDev.Body.String())
	}
	devs := api.Arr(devOut["devices"])
	if len(devs) != 1 || api.S(api.Obj(devs[0]), "display_name") != "Sonos Arc Ultra" || api.S(api.Obj(devs[0]), "device_icon_url") != "/api/devices/icon/4456" {
		t.Fatalf("unexpected traffic devices: %v", devs)
	}

	// 2. /api/traffic/summary
	wSum := httptest.NewRecorder()
	mux.ServeHTTP(wSum, httptest.NewRequest("GET", "/api/traffic/summary?range=24h&scope=all", nil))
	var sumOut M
	if wSum.Code != 200 || json.Unmarshal(wSum.Body.Bytes(), &sumOut) != nil {
		t.Fatalf("summary: %d %s", wSum.Code, wSum.Body.String())
	}
	clients := api.Arr(sumOut["clients"])
	if len(clients) != 1 || api.S(api.Obj(clients[0]), "device_icon_url") != "/api/devices/icon/4456" {
		t.Fatalf("unexpected summary clients: %v", clients)
	}
	topClient := api.Obj(api.Obj(sumOut["kpis"])["top_client"])
	if api.S(topClient, "device_icon_url") != "/api/devices/icon/4456" {
		t.Fatalf("unexpected top_client: %v", topClient)
	}

	// 3. /api/traffic/enrich-connections
	wEnrich := httptest.NewRecorder()
	mux.ServeHTTP(wEnrich, httptest.NewRequest("POST", "/api/traffic/enrich-connections", strings.NewReader(`{"connections":[{"id":"conn-1","sourceIP":"10.0.0.81","sourcePort":"50000"}]}`)))
	var enriched M
	if wEnrich.Code != 200 || json.Unmarshal(wEnrich.Body.Bytes(), &enriched) != nil {
		t.Fatalf("enrich: %d %s", wEnrich.Code, wEnrich.Body.String())
	}
	item := api.Obj(api.Obj(enriched["results"])["conn-1"])
	if api.S(item, "device_name") != "Sonos Arc Ultra" || api.S(item, "device_source") != "manual" || api.S(item, "device_icon_url") != "/api/devices/icon/4456" {
		t.Fatalf("unexpected enrich item: %v", item)
	}

	// 4. Container custom icons propagate to /api/traffic/summary (clients + top_client)
	// and /api/traffic/enrich-connections without leaking host device icon to unconfigured containers.
	if _, _, fail := reg.SetIconOverride("container", "", "docker-host", "flaresolverr", "/api/devices/icon/app/flaresolverr"); fail != nil {
		t.Fatalf("set container icon override failed: %v", fail)
	}
	const hostIcon = "/api/devices/icon/app/proxmox"
	if _, _, fail := reg.SetIconOverride("device", "192.168.1.31", "", "", hostIcon); fail != nil {
		t.Fatalf("set device icon override failed: %v", fail)
	}
	c.mu.Lock()
	if c.direct == nil {
		c.direct = map[string]container{}
	}
	c.direct["192.168.1.30"] = container{host: "docker-host", name: "flaresolverr", mode: "macvlan"}
	c.direct["192.168.1.31"] = container{host: "docker-host", name: "plain-container", mode: "macvlan"}
	c.mu.Unlock()
	c.process(context.Background(), []any{
		M{
			"id":       "conn-container-1",
			"metadata": M{"host": "example.org", "sourceIP": "192.168.1.30"},
			"upload":   2000,
			"download": 8000,
			"chains":   []any{"DIRECT"},
		},
		M{
			"id":       "conn-container-2",
			"metadata": M{"host": "example.net", "sourceIP": "192.168.1.31"},
			"upload":   100,
			"download": 200,
			"chains":   []any{"DIRECT"},
		},
	}, now)
	if err := c.flush(now); err != nil {
		t.Fatal(err)
	}

	wSum2 := httptest.NewRecorder()
	mux.ServeHTTP(wSum2, httptest.NewRequest("GET", "/api/traffic/summary?range=24h&scope=all", nil))
	var sumOut2 M
	if wSum2.Code != 200 || json.Unmarshal(wSum2.Body.Bytes(), &sumOut2) != nil {
		t.Fatalf("summary2: %d %s", wSum2.Code, wSum2.Body.String())
	}
	topClient2 := api.Obj(api.Obj(sumOut2["kpis"])["top_client"])
	if api.S(topClient2, "container_name") != "flaresolverr" || api.S(topClient2, "device_icon_url") != "/api/devices/icon/app/flaresolverr" {
		t.Fatalf("expected top_client container icon, got %v", topClient2)
	}
	plainRows := 0
	for _, raw := range api.Arr(sumOut2["clients"]) {
		row := api.Obj(raw)
		if api.S(row, "container_name") != "plain-container" {
			continue
		}
		plainRows++
		if api.S(row, "device_icon_url") != "" {
			t.Fatalf("unconfigured container should not have icon: %v", row)
		}
	}
	if plainRows != 1 {
		t.Fatalf("expected one plain-container row, got %d", plainRows)
	}

	enriched2 := c.Enrich(context.Background(), map[string]M{
		"conn-container-1": {"id": "conn-container-1", "sourceIP": "192.168.1.30"},
		"conn-container-2": {"id": "conn-container-2", "sourceIP": "192.168.1.31"},
	})
	enr1 := api.Obj(api.Obj(enriched2["results"])["conn-container-1"])
	if api.S(enr1, "container_icon_url") != "/api/devices/icon/app/flaresolverr" {
		t.Fatalf("expected flaresolverr container_icon_url, got %v", enr1)
	}
	enr2 := api.Obj(api.Obj(enriched2["results"])["conn-container-2"])
	if api.S(enr2, "container_name") != "plain-container" || api.S(enr2, "container_icon_url") != "" {
		t.Fatalf("expected empty container_icon_url for plain-container, got %v", enr2)
	}
	if api.S(enr2, "device_icon_url") != hostIcon {
		t.Fatalf("expected the device icon of the same IP to be set, got %v", enr2)
	}
}

func TestTrafficDevicesInferDefaultIcons(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Obviously fake; the cached OpenWrt clients load only when it is configured.
	if err := config.WriteEnv(filepath.Join(st.SecretsDir, "openwrt.env"),
		"OPENWRT_HOST=192.168.1.1", "OPENWRT_AUTH_MODE=password", "OPENWRT_USERNAME=root", "OPENWRT_PASSWORD=fixture-only"); err != nil {
		t.Fatal(err)
	}
	for file, clients := range map[string]M{
		"cache/ikuai_clients.json": {
			"192.168.1.20": M{"name": "iPhone-15-Pro"},
			"192.168.1.21": M{"name": "network-switch"},
			"192.168.1.30": M{"name": "Synology"},
		},
		"cache/openwrt_clients.json": {"192.168.1.22": M{"name": "AppleTV"}},
	} {
		if err := store.WriteJSON(filepath.Join(st.DataDir, file), M{"updated_at_ts": float64(time.Now().Unix()), "clients": clients}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	c, err := New(state, devices.New(state), &vps.Service{State: state}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	mux := http.NewServeMux()
	c.Register(mux)

	get := func(path string) M {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		var out M
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		return out
	}
	want := map[string]string{
		"192.168.1.20": "/api/devices/icon/5665",
		"192.168.1.21": "",
		"192.168.1.22": "/api/devices/icon/4405",
		"192.168.1.30": "/api/devices/icon/2295",
	}
	rows := api.Arr(get("/api/traffic/devices")["devices"])
	if len(rows) != len(want) {
		t.Fatalf("got %d devices: %v", len(rows), rows)
	}
	for _, raw := range rows {
		d := api.Obj(raw)
		ip := api.S(d, "ip")
		icon, expected := want[ip]
		if !expected || api.S(d, "device_icon_url") != icon || d["icon_custom"] != false {
			t.Errorf("%s = %v, want icon %q and icon_custom false", ip, d, icon)
		}
		delete(want, ip) // each address must appear exactly once
	}

	// A container on an IP whose device name is recognizable keeps no icon.
	c.mu.Lock()
	c.direct = map[string]container{"192.168.1.30": {host: "docker-host", name: "plain", mode: "macvlan"}}
	c.mu.Unlock()
	now := time.Now()
	c.process(context.Background(), []any{M{
		"id": "conn-1", "metadata": M{"host": "example.org", "sourceIP": "192.168.1.30"},
		"upload": 10, "download": 20, "chains": []any{"DIRECT"},
	}}, now)
	if err := c.flush(now); err != nil {
		t.Fatal(err)
	}
	clients := api.Arr(get("/api/traffic/summary?range=24h&scope=all")["clients"])
	if len(clients) != 1 || api.S(api.Obj(clients[0]), "container_name") != "plain" || api.S(api.Obj(clients[0]), "device_icon_url") != "" {
		t.Fatalf("container inherited a device icon: %v", clients)
	}
}
