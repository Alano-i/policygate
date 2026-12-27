package devices

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func minimalPNG() []byte {
	return pngWithSize(1, 1)
}

func pngWithSize(w, h int) []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, w, h))); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func TestUniFiIconPriorityAndFallback(t *testing.T) {
	t.Run("v2_override_computed_and_dev_id_priority", func(t *testing.T) {
		const key = "secret-unifi-key"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/integration/v1/sites"):
				fmt.Fprint(w, `{"data":[{"id":"site1"}]}`)
			case strings.Contains(r.URL.Path, "/integration/v1/sites/site1/clients"):
				fmt.Fprint(w, `{"data":[{"name":"Sonos Living","ipAddress":"10.0.0.81"},{"name":"NAS","ipAddress":"10.0.0.12"}]}`)
			case strings.HasSuffix(r.URL.Path, "/v2/api/site/default/clients/active"):
				// Top-level JSON array matching UniFi Network v2 response format.
				fmt.Fprint(w, `[
					{"ip":"10.0.0.81","name":"Sonos","model_name":"Arc Ultra secret-unifi-key","dev_id_override":4456,"fingerprint":{"computed_dev_id":1111,"computed_engine":0}},
					{"ip":"10.0.0.12","name":"RS1221","model_name":"Synology RS1221+","fingerprint":{"computed_dev_id":2222,"computed_engine":2}},
					{"ip":"10.0.0.30","name":"PlayStation5","dev_id":3333}
				]`)
			case strings.HasSuffix(r.URL.Path, "/stat/sta"):
				fmt.Fprint(w, `{"data":[
					{"ip":"10.0.0.12","name":"RS1221","dev_id":9999},
					{"ip":"10.0.0.30","name":"PS5","dev_id":3333}
				]}`)
			case strings.HasSuffix(r.URL.Path, "/rest/user"):
				fmt.Fprint(w, `{"data":[
					{"fixed_ip":"10.0.0.30","name":"PS5","dev_id_override":5555,"dev_id":3333},
					{"last_ip":"10.0.0.40","name":"OfflineTV","dev_id":7777},
					{"last_ip":"10.0.0.41","name":"ZeroID","dev_id":0}
				]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(st.SecretsDir, "unifi.env")
		if err := config.WriteEnv(path, "UNIFI_HOST="+srv.URL, "UNIFI_API_KEY="+key); err != nil {
			t.Fatal(err)
		}
		state := &api.State{PolicyStore: st, Config: config.Settings{UnifiEnvPath: path}}
		reg := New(state)
		res := reg.Sync(context.Background(), true)
		if res["ok"] != true {
			t.Fatalf("sync failed: %v", res)
		}
		// Manual alias overrides name but must preserve UniFi icon URL.
		if fail := reg.Set("10.0.0.81", "Sonos Arc Ultra", "Living Room", false); fail != nil {
			t.Fatalf("set alias failed: %v", fail)
		}

		// Reload from persisted cache/unifi_clients.json to verify persistence.
		reloaded := New(state)
		snap := reloaded.Snapshot()

		if name, src := snap.Resolve("10.0.0.81"); name != "Sonos Arc Ultra" || src != "manual" {
			t.Fatalf("manual alias broken: %q %q", name, src)
		}
		if got := snap.IconURL("10.0.0.81"); got != "/api/devices/icon/4456" {
			t.Fatalf("10.0.0.81 icon url = %q, want /api/devices/icon/4456", got)
		}
		// computed_dev_id (rank 2) beats stat/sta dev_id (rank 1), preserves engine=2.
		if got := snap.IconURL("10.0.0.12"); got != "/api/devices/icon/2222?engine=2" {
			t.Fatalf("10.0.0.12 icon url = %q, want /api/devices/icon/2222?engine=2", got)
		}
		// rest/user dev_id_override (rank 3) beats v2/stat dev_id (rank 1).
		if got := snap.IconURL("10.0.0.30"); got != "/api/devices/icon/5555" {
			t.Fatalf("10.0.0.30 icon url = %q, want /api/devices/icon/5555", got)
		}
		// Offline rest/user client keeps dev_id.
		if got := snap.IconURL("10.0.0.40"); got != "/api/devices/icon/7777" {
			t.Fatalf("10.0.0.40 icon url = %q, want /api/devices/icon/7777", got)
		}
		// Zero dev_id must be ignored.
		if got := snap.IconURL("10.0.0.41"); got != "" {
			t.Fatalf("10.0.0.41 icon url = %q, want empty", got)
		}

		listed := reloaded.List(nil, "10.0.0.81")
		dev := api.Obj(listed["device"])
		if api.S(dev, "device_icon_url") != "/api/devices/icon/4456" || api.S(dev, "display_name") != "Sonos Arc Ultra" {
			t.Fatalf("selected device = %v", dev)
		}
		var found81 M
		for _, item := range listed["devices"].([]M) {
			if item["ip"] == "10.0.0.81" {
				found81 = item
			}
		}
		if found81 == nil || found81["device_icon_url"] != "/api/devices/icon/4456" || strings.Contains(api.S(found81, "unifi_model"), key) {
			t.Fatalf("list item 10.0.0.81 = %v", found81)
		}
	})

	t.Run("v2_404_graceful_fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/v2/api/site/default/clients/active"):
				w.WriteHeader(http.StatusNotFound)
			case strings.HasSuffix(r.URL.Path, "/stat/sta"):
				fmt.Fprint(w, `{"data":[{"ip":"10.0.0.50","name":"LegacyAP","dev_id":8888}]}`)
			case strings.HasSuffix(r.URL.Path, "/rest/user"):
				fmt.Fprint(w, `{"data":[]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(st.SecretsDir, "unifi.env")
		if err := config.WriteEnv(path, "UNIFI_HOST="+srv.URL, "UNIFI_API_KEY=k"); err != nil {
			t.Fatal(err)
		}
		reg := New(&api.State{PolicyStore: st, Config: config.Settings{UnifiEnvPath: path}})
		if res := reg.Sync(context.Background(), true); res["ok"] != true {
			t.Fatalf("sync should succeed when v2 returns 404: %v", res)
		}
		if got := reg.Snapshot().IconURL("10.0.0.50"); got != "/api/devices/icon/8888" {
			t.Fatalf("fallback icon url = %q, want /api/devices/icon/8888", got)
		}
	})

	t.Run("override_resets_stale_computed_engine", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/v2/api/site/default/clients/active"):
				fmt.Fprint(w, `[
					{"ip":"10.0.0.61","name":"NAS","fingerprint":{"computed_dev_id":2222,"computed_engine":2}},
					{"ip":"10.0.0.62","name":"Speaker","dev_id_override":4456,"fingerprint":{"computed_dev_id":1111,"computed_engine":2}},
					{"ip":"10.0.0.63","name":"Console","dev_id":3333}
				]`)
			case strings.HasSuffix(r.URL.Path, "/stat/sta"):
				fmt.Fprint(w, `{"data":[
					{"ip":"10.0.0.63","name":"Console","fingerprint":{"computed_engine":2}}
				]}`)
			case strings.HasSuffix(r.URL.Path, "/rest/user"):
				fmt.Fprint(w, `{"data":[
					{"fixed_ip":"10.0.0.61","name":"NAS","dev_id_override":5555}
				]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(st.SecretsDir, "unifi.env")
		if err := config.WriteEnv(path, "UNIFI_HOST="+srv.URL, "UNIFI_API_KEY=k"); err != nil {
			t.Fatal(err)
		}
		reg := New(&api.State{PolicyStore: st, Config: config.Settings{UnifiEnvPath: path}})
		if res := reg.Sync(context.Background(), true); res["ok"] != true {
			t.Fatalf("sync failed: %v", res)
		}
		snap := reg.Snapshot()
		// Cross-source: rest/user dev_id_override (rank 3, no icon_engine) must reset stale computed_engine=2.
		if got := snap.IconURL("10.0.0.61"); got != "/api/devices/icon/5555" {
			t.Fatalf("10.0.0.61 icon url = %q, want /api/devices/icon/5555", got)
		}
		// Same-record: dev_id_override must not inherit fingerprint.computed_engine=2.
		if got := snap.IconURL("10.0.0.62"); got != "/api/devices/icon/4456" {
			t.Fatalf("10.0.0.62 icon url = %q, want /api/devices/icon/4456", got)
		}
		// Rank-0 source with computed_engine must not backfill icon_engine onto an existing icon.
		if got := snap.IconURL("10.0.0.63"); got != "/api/devices/icon/3333" {
			t.Fatalf("10.0.0.63 icon url = %q, want /api/devices/icon/3333", got)
		}
	})

	t.Run("legacy_cache_without_icon_fields", func(t *testing.T) {
		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WriteJSON(filepath.Join(st.DataDir, clientsFile), M{
			"updated_at":    "2026-12-26T00:00:00Z",
			"updated_at_ts": float64(time.Now().Unix()),
			"clients": M{
				"10.0.0.99": M{"name": "OldDevice", "source": "unifi-sta"},
			},
		}); err != nil {
			t.Fatal(err)
		}
		reg := New(&api.State{PolicyStore: st, Config: config.Settings{UnifiEnvPath: filepath.Join(st.SecretsDir, "unifi.env")}})
		snap := reg.Snapshot()
		if name, src := snap.Resolve("10.0.0.99"); name != "OldDevice" || src != "unifi" {
			t.Fatalf("legacy resolve = %q %q", name, src)
		}
		if got := snap.IconURL("10.0.0.99"); got != "" {
			t.Fatalf("legacy icon url = %q, want empty", got)
		}
	})
}

func TestIconCacheServingAndCaching(t *testing.T) {
	icon := minimalPNG()
	var upstreamHits atomic.Int32
	gate := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch r.URL.Path {
		case "/0/4456_101x101.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon)
		case "/0/4457_101x101.png":
			<-gate
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon)
		case "/2/999_101x101.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon)
		case "/0/1234_101x101.png":
			// Invalid PNG magic (HTML payload).
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>not a png</html>"))
		case "/0/1235_101x101.png":
			// Oversized PNG (> 512 KB).
			big := append(append([]byte(nil), pngMagic...), bytes.Repeat([]byte("A"), maxIconBytes+64)...)
			_, _ = w.Write(big)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	cacheDir := filepath.Join(t.TempDir(), "device_icons")
	ic := NewIconCache(cacheDir)
	ic.baseURL = upstream.URL
	ic.fetcher.direct = upstream.Client()
	ic.now = func() time.Time { return now }

	mux := http.NewServeMux()
	ic.Register(mux)

	// 1. Valid fetch writes disk cache with 0700 dir / 0600 file and returns proper headers.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/devices/icon/4456", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("first fetch status = %d, body = %s", w.Code, w.Body.String())
	}
	if !bytes.Equal(w.Body.Bytes(), icon) {
		t.Fatal("returned png mismatch")
	}
	if got := w.Header().Get("Content-Type"); got != "image/png" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "private, max-age=86400" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1", upstreamHits.Load())
	}
	if dirInfo, err := os.Stat(cacheDir); err != nil || dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("cache dir perm = %v err = %v", dirInfo, err)
	}
	cachedFile := filepath.Join(cacheDir, "0_4456.png")
	if fi, err := os.Stat(cachedFile); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("cached file perm = %v err = %v", fi, err)
	}

	// 2. Second request hits disk cache without calling upstream.
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, httptest.NewRequest("GET", "/api/devices/icon/4456", nil))
	if w2.Code != http.StatusOK || !bytes.Equal(w2.Body.Bytes(), icon) || upstreamHits.Load() != 1 {
		t.Fatalf("disk cache miss: status=%d hits=%d", w2.Code, upstreamHits.Load())
	}

	// 3. Explicit engine query parameter.
	wEngine := httptest.NewRecorder()
	mux.ServeHTTP(wEngine, httptest.NewRequest("GET", "/api/devices/icon/999?engine=2", nil))
	if wEngine.Code != http.StatusOK || !bytes.Equal(wEngine.Body.Bytes(), icon) {
		t.Fatalf("engine=2 fetch failed: %d", wEngine.Code)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "2_999.png")); err != nil {
		t.Fatalf("expected 2_999.png on disk: %v", err)
	}

	// 4. Singleflight deduplication prevents thundering herd on concurrent misses.
	beforeSF := upstreamHits.Load()
	var wg sync.WaitGroup
	const callers = 6
	errs := make(chan error, callers)
	joined := make(chan struct{}, callers)
	ic.onWait = func() { joined <- struct{}{} }
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/devices/icon/4457", nil))
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), icon) {
				errs <- fmt.Errorf("status=%d len=%d", rec.Code, rec.Body.Len())
			}
		}()
	}
	// Release the upstream only once every caller waits on the same fetch.
	for i := 0; i < callers; i++ {
		<-joined
	}
	close(gate)
	wg.Wait()
	ic.onWait = nil
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if delta := upstreamHits.Load() - beforeSF; delta != 1 {
		t.Fatalf("singleflight upstream hits = %d, want 1", delta)
	}

	// 5. Invalid IDs and engines are rejected with 400 without hitting upstream.
	beforeInvalid := upstreamHits.Load()
	for _, bad := range []string{
		"/api/devices/icon/0",
		"/api/devices/icon/abc",
		"/api/devices/icon/0123",
		"/api/devices/icon/123456789",
		"/api/devices/icon/12a",
		"/api/devices/icon/4456?engine=abc",
		"/api/devices/icon/4456?engine=100",
		"/api/devices/icon/4456?engine=-1",
		"/api/devices/icon/..%2F4456",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", bad, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("path %q status = %d, want 400", bad, rec.Code)
		}
	}
	if upstreamHits.Load() != beforeInvalid {
		t.Fatalf("invalid requests hit upstream: %d -> %d", beforeInvalid, upstreamHits.Load())
	}

	// 6. Non-PNG magic bytes and oversized bodies are rejected and not written to disk.
	for _, badID := range []string{"1234", "1235"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/devices/icon/"+badID, nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("bad upstream payload %s status = %d, want 502", badID, rec.Code)
		}
		if _, err := os.Stat(filepath.Join(cacheDir, "0_"+badID+".png")); !os.IsNotExist(err) {
			t.Fatalf("invalid icon %s should not be written to disk", badID)
		}
	}

	// 7. Upstream 404 is negatively cached until TTL expires.
	before404 := upstreamHits.Load()
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, httptest.NewRequest("GET", "/api/devices/icon/7654321", nil))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest("GET", "/api/devices/icon/7654321", nil))
	if rec1.Code != http.StatusNotFound || rec2.Code != http.StatusNotFound {
		t.Fatalf("404 statuses: %d %d", rec1.Code, rec2.Code)
	}
	if delta := upstreamHits.Load() - before404; delta != 1 {
		t.Fatalf("negative cache missed: upstream hits delta = %d, want 1", delta)
	}
	// Advance clock past TTL -> retries upstream.
	now = now.Add(iconNegCacheTTL + time.Second)
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, httptest.NewRequest("GET", "/api/devices/icon/7654321", nil))
	if rec3.Code != http.StatusNotFound || upstreamHits.Load()-before404 != 2 {
		t.Fatalf("negative cache did not expire: status=%d delta=%d", rec3.Code, upstreamHits.Load()-before404)
	}
}
