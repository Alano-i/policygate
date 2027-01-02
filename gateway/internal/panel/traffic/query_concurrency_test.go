package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/vps"
)

func fullTrafficFixture(t *testing.T, meteredNodes []string) (*TrafficCollector, *devices.DeviceRegistry) {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(meteredNodes) > 0 {
		monitors := make([]M, 0, len(meteredNodes))
		for i, name := range meteredNodes {
			monitors = append(monitors, M{
				"id":        fmt.Sprintf("mon-%d", i),
				"node_name": name,
				"enabled":   true,
			})
		}
		if err := store.WriteJSON(filepath.Join(st.SecretsDir, "vps_monitors.json"), M{"monitors": monitors}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := devices.New(state)
	idxSvc := rulesets.Register(http.NewServeMux(), state, nil)
	c, err := New(state, reg, &vps.Service{State: state}, idxSvc)
	if err != nil {
		t.Fatal(err)
	}
	return c, reg
}

func TestSummaryAndLeaksTopNPrunedAccuracy(t *testing.T) {
	meteredNodes := make([]string, 0, 36)
	for i := 1; i <= 35; i++ {
		meteredNodes = append(meteredNodes, fmt.Sprintf("Node-%02d", i))
	}
	meteredNodes = append(meteredNodes, "Fallback-A")

	c, reg := fullTrafficFixture(t, meteredNodes)
	defer c.Close()

	if fail := reg.Set("198.51.100.1", "leak-winner", "", false); fail != nil {
		t.Fatal(fail)
	}
	if fail := reg.Set("198.51.100.2", "leak-runner", "", false); fail != nil {
		t.Fatal(fail)
	}

	baseHour := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour).Unix()
	tx, err := c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT INTO traffic_hourly
		(hour_ts, client_key, source_ip, container_host, container_name, domain_root, sample_host, rule, scene, outbound, is_proxy, upload_bytes, download_bytes, conn_count)
		VALUES (?, ?, ?, '', '', ?, ?, ?, ?, ?, ?, ?, ?, 1)`)
	if err != nil {
		t.Fatal(err)
	}

	// Seed 35 distinct clients across RFC 5737 TEST-NET-1 (192.0.2.1..35) with
	// two outbounds each: one metered primary outbound and one unmetered secondary.
	var wantTotalMetered int64
	for i := 1; i <= 35; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		dom := fmt.Sprintf("c%02d.example", i)
		primaryBytes := int64(i) * 1000
		secondaryBytes := int64(i) * 200
		if _, err := stmt.Exec(baseHour, ip, ip, dom, "www."+dom, "DOMAIN", "Web", fmt.Sprintf("Node-%02d", i), 1, primaryBytes/2, primaryBytes/2); err != nil {
			t.Fatal(err)
		}
		wantTotalMetered += primaryBytes
		if _, err := stmt.Exec(baseHour+3600, ip, ip, dom, "www."+dom, "GEOIP", "Direct", "DIRECT", 0, secondaryBytes/2, secondaryBytes/2); err != nil {
			t.Fatal(err)
		}
	}

	// Seed 40 distinct domains (d01.example..d40.example) with competing (scene, outbound, rule)
	// and competing clients on leak traffic (rule='MATCH') so SQL ROW_NUMBER() pruning is verified.
	for i := 1; i <= 40; i++ {
		dom := fmt.Sprintf("d%02d.example", i)
		winBytes := int64(i) * 5000
		loseBytes := int64(i) * 1500
		if _, err := stmt.Exec(baseHour, "198.51.100.1", "198.51.100.1", dom, "api."+dom, "MATCH", "LeakScene", "Fallback-A", 1, winBytes/2, winBytes/2); err != nil {
			t.Fatal(err)
		}
		wantTotalMetered += winBytes
		if _, err := stmt.Exec(baseHour+3600, "198.51.100.2", "198.51.100.2", dom, "api."+dom, "FINAL", "OtherScene", "Fallback-B", 1, loseBytes/2, loseBytes/2); err != nil {
			t.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	c.Register(mux)

	// 1. /api/traffic/summary
	wSum := httptest.NewRecorder()
	mux.ServeHTTP(wSum, httptest.NewRequest("GET", "/api/traffic/summary?range=30d&scope=all", nil))
	var sumOut M
	if wSum.Code != 200 || json.Unmarshal(wSum.Body.Bytes(), &sumOut) != nil {
		t.Fatalf("summary failed: %d %s", wSum.Code, wSum.Body.String())
	}

	clients := api.Arr(sumOut["clients"])
	if len(clients) != 25 {
		t.Fatalf("expected top 25 clients, got %d", len(clients))
	}
	firstClient := api.Obj(clients[0])
	if api.S(firstClient, "client_key") != "198.51.100.1" || api.S(firstClient, "top_outbound") != "Fallback-A" {
		t.Fatalf("unexpected #1 client: %v", firstClient)
	}
	var foundClient35 bool
	for _, raw := range clients {
		row := api.Obj(raw)
		if api.S(row, "client_key") == "192.0.2.35" {
			foundClient35 = true
			if api.S(row, "top_outbound") != "Node-35" || int64(api.Int(row["metered_bytes"])) != 35000 {
				t.Fatalf("client 192.0.2.35 top_outbound/metered mismatch: %v", row)
			}
		}
	}
	if !foundClient35 {
		t.Fatalf("expected 192.0.2.35 in top 25 clients")
	}

	domains := api.Arr(sumOut["domains"])
	if len(domains) != 30 {
		t.Fatalf("expected top 30 domains, got %d", len(domains))
	}
	topDomain := api.Obj(domains[0])
	if api.S(topDomain, "domain_root") != "d40.example" ||
		api.S(topDomain, "primary_scene") != "LeakScene" ||
		api.S(topDomain, "primary_outbound") != "Fallback-A" ||
		api.S(topDomain, "primary_rule") != "MATCH" {
		t.Fatalf("unexpected #1 domain primary attribution: %v", topDomain)
	}
	lastDomain := api.Obj(domains[29])
	if api.S(lastDomain, "domain_root") != "d11.example" || api.S(lastDomain, "primary_outbound") != "Fallback-A" {
		t.Fatalf("unexpected #30 domain: %v", lastDomain)
	}

	kpis := api.Obj(sumOut["kpis"])
	if int64(api.Int(kpis["metered_bytes"])) != wantTotalMetered {
		t.Fatalf("kpis.metered_bytes = %v, want %d (must not truncate outbounds)", kpis["metered_bytes"], wantTotalMetered)
	}

	// 2. /api/traffic/leaks (valid range: 24h or 7d)
	wLeaks := httptest.NewRecorder()
	mux.ServeHTTP(wLeaks, httptest.NewRequest("GET", "/api/traffic/leaks?range=7d", nil))
	var leakOut M
	if wLeaks.Code != 200 || json.Unmarshal(wLeaks.Body.Bytes(), &leakOut) != nil {
		t.Fatalf("leaks failed: %d %s", wLeaks.Code, wLeaks.Body.String())
	}
	items := api.Arr(leakOut["items"])
	if len(items) != 25 {
		t.Fatalf("expected top 25 leak items, got %d", len(items))
	}
	topLeak := api.Obj(items[0])
	if api.S(topLeak, "domain_root") != "d40.example" ||
		api.S(topLeak, "top_client") != "leak-winner" ||
		api.S(topLeak, "top_outbound") != "Fallback-A" ||
		topLeak["is_metered"] != true {
		t.Fatalf("unexpected #1 leak attribution: %v", topLeak)
	}
	lastLeak := api.Obj(items[24])
	if api.S(lastLeak, "domain_root") != "d16.example" || api.S(lastLeak, "top_client") != "leak-winner" {
		t.Fatalf("unexpected #25 leak item: %v", lastLeak)
	}
}

func TestWALReadWriteConcurrencyAndReadOnlyPool(t *testing.T) {
	c, _ := fullTrafficFixture(t, nil)
	defer c.Close()

	// Verify readDB enforces query_only=ON.
	if _, err := c.reader().Exec(`INSERT INTO traffic_5m (bucket_ts, outbound, is_proxy, upload_bytes, download_bytes, conn_count) VALUES (1, 'DIRECT', 0, 1, 1, 1)`); err == nil {
		t.Fatal("expected read-only pool to reject write statements")
	}

	// Seed an initial row so the WAL read transaction has a live snapshot.
	now := time.Now().UTC()
	c.process(context.Background(), []any{
		M{"id": "seed", "metadata": M{"host": "seed.example", "sourceIP": "192.0.2.10"}, "upload": 100, "download": 200, "chains": []any{"DIRECT"}},
	}, now)
	if err := c.flush(now); err != nil {
		t.Fatal(err)
	}

	// Hold an open read-only transaction on the reader pool (simulating a heavy 30d report)
	// while flushing live samples and serving concurrent HTTP summary/leaks queries.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rtx, err := c.reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("begin read tx: %v", err)
	}
	defer rtx.Rollback()

	var initialSum int64
	if err := rtx.QueryRowContext(ctx, `SELECT COALESCE(SUM(upload_bytes+download_bytes),0) FROM traffic_hourly`).Scan(&initialSum); err != nil {
		t.Fatalf("read tx snapshot query: %v", err)
	}
	if initialSum != 300 {
		t.Fatalf("initialSum = %d, want 300", initialSum)
	}

	mux := http.NewServeMux()
	c.Register(mux)

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			path := "/api/traffic/summary?range=30d&scope=all"
			if idx%2 == 1 {
				path = "/api/traffic/leaks?range=7d"
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != 200 {
				errCh <- fmt.Errorf("%s returned %d: %s", path, w.Code, w.Body.String())
			}
		}(i)
	}

	// Concurrently flush new samples while read tx + HTTP readers are active.
	c.process(context.Background(), []any{
		M{"id": "live-1", "metadata": M{"host": "live.example", "sourceIP": "192.0.2.11"}, "upload": 400, "download": 600, "chains": []any{"ProxyA", "SceneA"}},
	}, now.Add(time.Minute))
	if err := c.flush(now.Add(time.Minute)); err != nil {
		t.Fatalf("flush blocked or failed during active read tx: %v", err)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if err := rtx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// After releasing the old snapshot, reader must observe the newly flushed bytes.
	var totalAfter int64
	if err := c.reader().QueryRow(`SELECT COALESCE(SUM(upload_bytes+download_bytes),0) FROM traffic_hourly`).Scan(&totalAfter); err != nil {
		t.Fatal(err)
	}
	if totalAfter != 1300 {
		t.Fatalf("totalAfter = %d, want 1300", totalAfter)
	}
}

func TestOpenDBFallsBackToSingleConnectionWhenReadPoolFails(t *testing.T) {
	cases := []struct {
		name     string
		failOpen bool
	}{
		{name: "readDB open error", failOpen: true},
		{name: "readDB ping error", failOpen: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origOpen := openSQLite
			defer func() { openSQLite = origOpen }()

			var logBuf bytes.Buffer
			origLog := log.Writer()
			log.SetOutput(&logBuf)
			defer log.SetOutput(origLog)

			calls := 0
			openSQLite = func(driverName, dataSourceName string) (*sql.DB, error) {
				calls++
				if calls == 2 {
					if tc.failOpen {
						return nil, errors.New("simulated read pool open error")
					}
					// Opening an uncreatable read-only path succeeds lazily in sql.Open and fails on Ping().
					return origOpen(driverName, "file:"+filepath.Join(t.TempDir(), "missing", "traffic_stats.db")+"?mode=ro")
				}
				return origOpen(driverName, dataSourceName)
			}

			c, _ := fullTrafficFixture(t, nil)
			defer c.Close()

			if c.db == nil {
				t.Fatal("expected primary writer db to stay open")
			}
			if c.readDB != nil {
				t.Fatal("expected failed readDB to be cleared to nil")
			}
			if c.reader() != c.db {
				t.Fatal("expected reader() to fall back to primary single connection c.db")
			}
			if !strings.Contains(logBuf.String(), "falling back to single connection") {
				t.Fatalf("expected warning log on read pool fallback, got %q", logBuf.String())
			}

			// Verify write flush and HTTP summary queries continue working on the single-connection fallback.
			now := time.Now().UTC()
			c.process(context.Background(), []any{
				M{"id": "fb-1", "metadata": M{"host": "fallback.example", "sourceIP": "192.0.2.25"}, "upload": 120, "download": 380, "chains": []any{"DIRECT"}},
			}, now)
			if err := c.flush(now); err != nil {
				t.Fatalf("flush failed on fallback db: %v", err)
			}

			mux := http.NewServeMux()
			c.Register(mux)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/traffic/summary?range=24h&scope=all", nil))
			var out M
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
				t.Fatalf("summary query failed on fallback db: %d %s", w.Code, w.Body.String())
			}
			if got := int64(api.Int(api.Obj(out["kpis"])["total_bytes"])); got != 500 {
				t.Fatalf("total_bytes = %d, want 500", got)
			}
		})
	}
}
