package traffic

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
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
