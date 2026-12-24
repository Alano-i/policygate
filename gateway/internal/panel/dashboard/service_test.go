package dashboard

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/exitprobe"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/diagnostics"
	"policygate/gateway/internal/panel/dns"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/traffic"
	"policygate/gateway/internal/panel/vps"
	"policygate/gateway/internal/routetrace"
)

func setup(t *testing.T, rt config.Runtime) (*Service, http.Handler) {
	t.Helper()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if rt.DNSProvider == "" {
		rt.DNSProvider = "disabled"
	}
	cfg := config.Settings{Runtime: rt, DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	drivers := &gwdriver.Manager{State: state}
	live := &runtime.Service{Manager: drivers}
	resolver := &dns.Manager{Manager: drivers}
	mux := http.NewServeMux()
	live.Kernel = kernelcaps.Register(mux, state)
	live.Kernel.Drivers = drivers
	live.Register(mux)
	checks := diagnostics.Register(mux, resolver, nil)
	monitors := &vps.Service{State: state}
	collector, e := traffic.New(state, nil, monitors, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { collector.Close() })
	s, e := New(live, collector, resolver, monitors, checks, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	live.OnDelaySample = s.RecordDelaySamples
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.Register(ctx, mux)
	return s, mux
}

func request(t *testing.T, h http.Handler, path, body string, code int) api.M {
	t.Helper()
	method := "GET"
	if body != "" {
		method = "POST"
	}
	return call(t, h, method, path, body, code)
}

func call(t *testing.T, h http.Handler, method, path, body string, code int) api.M {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, "/api/"+path, strings.NewReader(body)))
	if w.Code != code || code == 200 && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(path, w.Code, w.Body.String())
	}
	var out api.M
	if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil {
		t.Fatal(e)
	}
	return out
}

func TestStore(t *testing.T) {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		root := t.TempDir()
		if e := os.Symlink("missing", filepath.Join(root, "dashboard.db"+suffix)); e != nil {
			t.Fatal(e)
		}
		if db, e := openDB(root); e == nil {
			db.Close()
			t.Fatal(suffix)
		}
	}
	s, m := setup(t, config.Runtime{})
	if s.db.Stats().MaxOpenConnections != 1 {
		t.Fatal("unexpected pool")
	}
	var count int
	if e := s.db.QueryRow("SELECT count(*) FROM pragma_table_info('node_geo_cache') WHERE name LIKE '%ip%'").Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
	if _, e := s.db.Exec("INSERT INTO node_latency_history(node_name,ok,sampled_at) VALUES('old',0,1); INSERT INTO node_geo_cache(cache_key,source,updated_at) VALUES('old','exit_probe',1)"); e != nil {
		t.Fatal(e)
	}
	entries := make([]entry, 501)
	for i := range entries {
		entries[i] = entry{key: fmt.Sprint(i), source: "exit_probe"}
	}
	s.write(context.Background(), nil, entries)
	s.SampleLatency(context.Background())
	if e := s.db.QueryRow("SELECT count(*) FROM node_latency_history").Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
	if e := s.db.QueryRow("SELECT count(*) FROM node_geo_cache").Scan(&count); e != nil || count != 500 {
		t.Fatal(count, e)
	}
	for _, q := range []string{"", "12", "24"} {
		path := "dashboard/latency-history"
		if q != "" {
			path += "?hours=" + q
		}
		out := request(t, m, path, "", 200)
		if api.Int(out["hours"]) != api.Int(api.Or(q, "24")) || api.Arr(out["series"]) == nil {
			t.Fatal(out)
		}
	}
	for _, q := range []string{"", "13", "024", "24&hours=12", "0", "-1", "abc"} {
		request(t, m, "dashboard/latency-history?hours="+q, "", 422)
	}
}

func TestGeoNodeNames(t *testing.T) {
	lat, lng := 35.2, 139.5
	trace := routetrace.RouteTraceResult{Reached: true, Hops: []routetrace.Hop{{IP: "8.8.8.8", Lat: &lat, Lng: &lng, ISP: "AE:Dubai"}}}
	probe := exitprobe.Result{OK: true, Identity: exitprobe.Identity{CountryCode: "JP", ISP: "CA:Toronto"}}
	for source, record := range map[string]func(*Service, string){
		"route_trace": func(s *Service, name string) { s.RecordRouteTrace(name, trace) },
		"exit_probe":  func(s *Service, name string) { s.RecordExitProbe(name, probe) },
	} {
		t.Run(source, func(t *testing.T) {
			s, _ := setup(t, config.Runtime{})
			for _, tc := range []struct {
				name string
				want bool
			}{
				{"DE:Frankfurt", true}, {"CA:Toronto", true}, {"01:Tokyo", true},
				{"192.0.2.1", false}, {"test-198.51.100.8", false}, {"192.0.2.1:443", false},
				{"2001:db8::1", false}, {"[2001:db8::1]", false}, {"test-[2001:db8::1]:443", false},
				{"::ffff:192.0.2.1", false}, {"a:b:c:d:e:f:0:1", false},
			} {
				record(s, tc.name)
				if _, ok := s.geo(context.Background())["node:"+tc.name]; ok != tc.want {
					t.Errorf("%q persisted = %v, want %v", tc.name, ok, tc.want)
				}
			}
		})
	}
}

func TestPassiveGeography(t *testing.T) {
	s, _ := setup(t, config.Runtime{})
	lat, lng, zero := 35.2, 139.5, 0.0
	var hops []routetrace.Hop
	for _, ip := range []string{netip.AddrFrom4([4]byte{10, 1, 1, 1}).String(), "100.64.0.1", "::ffff:100.127.255.255", "192.0.2.2", "198.51.100.1", "2001:db8::1", "fc00::1", "127.0.0.1"} {
		hops = append(hops, routetrace.Hop{IP: ip, Lat: &lat, Lng: &lng})
	}
	hops = append(hops, routetrace.Hop{IP: "1.1.1.1", Lat: &zero, Lng: &zero})
	s.RecordRouteTrace("", routetrace.RouteTraceResult{Hops: hops})
	if len(s.geo(context.Background())) != 0 {
		t.Fatal("invalid origin")
	}
	hops = append(hops, routetrace.Hop{IP: "1.1.1.1", City: "Original", Lat: &lat, Lng: &lng}, routetrace.Hop{IP: "8.8.8.8", Country: "日本", Lat: &lat, Lng: &lng})
	trace := routetrace.RouteTraceResult{ResolvedIP: "8.8.8.8", Reached: true, BackboneTags: []string{"carrier"}, Hops: hops}
	s.RecordRouteTrace("", trace)
	if len(s.geo(context.Background())) != 1 {
		t.Fatal("diagnostic trace generated node")
	}
	s.RecordRouteTrace("test", trace)
	probe := exitprobe.Result{OK: true, Identity: exitprobe.Identity{IP: "192.0.2.1", CountryCode: "JP", Country: "Japan", City: "Tokyo"}}
	s.RecordExitProbe("test", probe)
	probe.Country = ""
	s.RecordExitProbe("test", probe)
	s.RecordExitProbe("test-192.0.2.1", probe)
	geo := s.geo(context.Background())
	node := api.Obj(geo["node:test"])
	b, _ := json.Marshal(geo)
	if len(geo) != 2 || api.Obj(geo[origin])["city"] != "Original" || node["source"] != "route_trace" || node["country_code"] != "JP" || *node["lat"].(*float64) != lat || *node["lng"].(*float64) != lng || !strings.Contains(string(b), "carrier") || strings.Contains(string(b), probe.IP) {
		t.Fatal(string(b))
	}
	probe.Country, probe.CountryCode = "France", "FR"
	s.RecordExitProbe("test", probe)
	if api.Obj(s.geo(context.Background())["node:test"])["lat"].(*float64) != nil {
		t.Fatal("stale location")
	}
}

func TestSamplingAndSummary(t *testing.T) {
	var active, peak, total, health atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/configs":
			fmt.Fprint(w, `{"mode":"Global"}`)
		case "/version":
			fmt.Fprint(w, `{"version":"sing-box 1.14.9"}`)
		case "/connections":
			fmt.Fprint(w, `{"memory":1048576,"uploadTotal":21,"downloadTotal":30,"connections":[{"metadata":{"sourceIP":"192.0.2.3"}},{"metadata":{"sourceIP":"192.0.2.3"}}]}`)
		case "/proxies":
			proxies := api.M{"DIRECT": api.M{"type": "Direct"}, "deny": api.M{"type": "Reject"}, "GLOBAL": api.M{"type": "Selector", "all": []string{"R6"}, "now": "R6"}}
			for i := range 7 {
				n := fmt.Sprintf("N%d", i)
				proxies[n] = api.M{"type": "ss", "alive": true}
				proxies[fmt.Sprintf("R%d", i)] = api.M{"all": []string{n}, "now": n}
			}
			auth.WriteJSON(w, 200, api.M{"proxies": proxies})
		case "/v1/healthz":
			health.Add(1)
			fmt.Fprint(w, `{"singbox":{"uptime_sec":123,"restarts":2},"dataplane_ready":true}`)
		case "/v1/info":
			fmt.Fprint(w, `{"network_mode":"side_router","proxy_engine":"tun"}`)
		case "/v1/dns/status":
			fmt.Fprint(w, `{"enabled":true,"running":true,"num_dns_queries":321}`)
		default:
			if !strings.HasSuffix(r.URL.Path, "/delay") {
				t.Errorf("unexpected path %s", r.URL.Path)
				w.WriteHeader(404)
				return
			}
			total.Add(1)
			n := active.Add(1)
			for v := peak.Load(); v < n && !peak.CompareAndSwap(v, n); v = peak.Load() {
			}
			time.Sleep(30 * time.Millisecond)
			active.Add(-1)
			fmt.Fprint(w, `{"delay":13}`)
		}
	}))
	defer upstream.Close()
	rt := config.Runtime{DeploymentMode: "side_router", GatewayDriver: "native_agent", GatewayCtlURL: upstream.URL, GatewayCtlToken: "test-control", GatewayAPIURL: upstream.URL, DNSProvider: "builtin"}
	s, m := setup(t, rt)
	if e := s.WritePolicy([]byte("regions:\n  list: [{name: R0}, {name: R1}, {name: R2}, {name: R3}, {name: R4}, {name: R5}, {name: R6}]\n")); e != nil {
		t.Fatal(e)
	}
	s.SampleLatency(context.Background())
	if peak.Load() != 3 || total.Load() != 5 {
		t.Fatal(peak.Load(), total.Load())
	}
	rows := s.history(context.Background(), 24)
	if len(rows) != 5 || rows[4]["node_name"] != "N6" {
		t.Fatal(rows)
	}
	out := request(t, m, "dashboard/summary", "", 200)
	gw := api.Obj(out["gateway"])
	tp := api.Obj(out["throughput"])
	if api.Int(gw["uptime_sec"]) != 123 || gw["proxy_engine"] != "tun" || api.Obj(out["primary_exit"])["node"] != "N6" || api.Int(tp["active_devices"]) != 1 || api.Int(tp["today_bytes"]) != 51 || api.Int(api.Obj(out["dns"])["num_dns_queries"]) != 321 || out["diagnostics"] != nil {
		t.Fatal(out)
	}
	rt.GatewayDriver = "legacy_ssh"
	rt.DNSProvider = "disabled"
	_, m = setup(t, rt)
	request(t, m, "runtime/delay-test", `{"names":["N0","R1","DIRECT","deny"]}`, 200)
	records := api.Arr(request(t, m, "dashboard/latency-history", "", 200)["series"])
	if len(records) != 1 || api.Obj(records[0])["node_name"] != "N0" {
		t.Fatal(records)
	}
	out = request(t, m, "dashboard/summary", "", 200)
	if api.Obj(out["gateway"])["uptime_sec"] != nil || health.Load() != 1 {
		t.Fatal(out)
	}
	upstream.Close()
	s.SampleLatency(context.Background())
	if len(s.history(context.Background(), 24)) != 5 || api.Obj(request(t, m, "dashboard/summary", "", 200)["gateway"])["online"] != false {
		t.Fatal("offline sample")
	}
}

func TestClientOnlyAndAuth(t *testing.T) {
	s, m := setup(t, config.Runtime{DeploymentMode: "client_only", GatewayAPIURL: "http://192.0.2.1"})
	s.SampleLatency(context.Background())
	open := (&auth.Auth{Config: s.Config}).Middleware(m)
	out := request(t, open, "dashboard/summary", "", 200)
	if api.Obj(out["gateway"])["online"] != false || out["primary_exit"] != nil || api.Obj(out["throughput"])["today_bytes"] != nil || out["diagnostics"] != nil {
		t.Fatal(out)
	}
	request(t, open, "diagnostics/run", "{}", 200)
	if s.checks.Latest() == nil {
		t.Fatal("missing checks")
	}
	if e := s.Settings.SavePanelData(api.M{}); e != nil || s.checks.Latest() != nil {
		t.Fatal("cache generation", e)
	}
	cfg := s.Config
	cfg.AdminToken = "test-admin"
	protected := (&auth.Auth{Config: cfg}).Middleware(m)
	for _, path := range []string{"dashboard/summary", "dashboard/latency-history"} {
		request(t, protected, path, "", 401)
		request(t, open, path, "", 200)
	}
	for _, method := range []string{"PUT", "DELETE"} {
		call(t, protected, method, "dashboard/origin", manualOrigin, 401)
		call(t, open, method, "dashboard/origin", manualOrigin, 200)
	}
	if e := os.Mkdir(filepath.Join(s.SecretsDir, "remote-access"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := store.WriteJSON(filepath.Join(s.SecretsDir, "remote-access", "draft.json"), api.M{"enabled": true}); e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{"dashboard/summary", "dashboard/latency-history"} {
		request(t, open, path, "", 403)
	}
	for _, method := range []string{"PUT", "DELETE"} {
		call(t, open, method, "dashboard/origin", manualOrigin, 403)
	}
}

func TestSampleCancellation(t *testing.T) {
	started := make(chan struct{})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{"leaf":{"type":"ss","alive":true}}}`)
		case "/configs":
			fmt.Fprint(w, `{"mode":"rule"}`)
		case "/proxies/leaf/delay":
			close(started)
			<-r.Context().Done()
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer mock.Close()
	s, _ := setup(t, config.Runtime{GatewayAPIURL: mock.URL, DeploymentMode: "side_router"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.SampleLatency(ctx) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no sample started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sampler blocked shutdown")
	}
	if len(s.history(context.Background(), 24)) != 0 {
		t.Fatal("canceled sample persisted")
	}
}

func TestPartialSummary(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"version":"Mihomo v1"}`)
		case "/v1/healthz":
			<-r.Context().Done()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer mock.Close()
	_, m := setup(t, config.Runtime{GatewayDriver: "native_agent", GatewayCtlToken: "test-control", GatewayCtlURL: mock.URL, GatewayAPIURL: mock.URL, DeploymentMode: "pbr_router", DNSProvider: "builtin"})
	start := time.Now()
	result := request(t, m, "dashboard/summary", "", 200)
	gateway := api.Obj(result["gateway"])
	if time.Since(start) > 3*time.Second || gateway["online"] != true || gateway["core_name"] != "Mihomo" || gateway["uptime_sec"] != nil || api.Obj(result["throughput"])["active_devices"] != nil || api.Obj(result["dns"])["reachable"] != false {
		t.Fatal(result)
	}
}

func TestPrimarySelection(t *testing.T) {
	raw := api.M{"direct": api.M{"type": "Direct"}, "leaf": api.M{"type": "ss", "alive": true}, "other": api.M{"type": "ss", "alive": true}}
	group := func(node string) api.M { return api.M{"all": []any{node}, "now": node} }
	raw["S"], raw["R"], raw["F"] = group("R"), group("leaf"), group("other")
	policy := api.M{"final": "F", "scenes": []any{api.M{"name": "S"}}, "regions": api.M{"list": []any{api.M{"name": "R"}}}}
	primary := func() api.M { return topology(raw, policy, "rule", "").primary }
	if p := primary(); p["node"] != "other" || p["group"] != "F" {
		t.Fatal(p)
	}
	policy["final"] = "direct"
	if p := primary(); p["node"] != "leaf" || p["group"] != "S" || p["via"] != "R" {
		t.Fatal(p)
	}
	raw["S"] = group("direct")
	if p := primary(); p["group"] != "R" {
		t.Fatal(p)
	}
	raw["R"] = group("direct")
	if p := primary(); p["node"] != "leaf" || p["group"] != "" {
		t.Fatal(p)
	}
}

func TestCollectorToday(t *testing.T) {
	s, _ := setup(t, config.Runtime{})
	s.Config.TrafficCollectorEnabled = true
	db, e := sql.Open("sqlite", filepath.Join(s.DataDir, "traffic_stats.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local).Unix()
	for _, ts := range []int64{midnight - 3600, midnight} {
		if _, e = db.Exec("INSERT INTO traffic_hourly(hour_ts,client_key,source_ip,domain_root,rule,scene,outbound,is_proxy,upload_bytes,download_bytes) VALUES(?, '', '', '', '', '', '', 1, 12, 24)", ts); e != nil {
			t.Fatal(e)
		}
		if _, e = db.Exec("INSERT INTO traffic_5m(bucket_ts,outbound,is_proxy,upload_bytes,download_bytes) VALUES(?,'',1,12,24)", ts); e != nil {
			t.Fatal(e)
		}
	}
	live := s.collector.LiveSummary(context.Background())
	out := throughput(api.M{"uploadTotal": 123, "downloadTotal": 456}, live)
	if out["today_bytes"] != int64(36) || out["today_source"] != "collector_today" {
		t.Fatal(out)
	}
}

const manualOrigin = `{"country_code":"CN","country":"中国","city":"Example","lat":32,"lng":118}`

func awaitCalibration(t *testing.T, s *Service) {
	t.Helper()
	s.calibrationMu.Lock()
	done := s.calibrating
	s.calibrationMu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("calibration blocked")
		}
	}
}

func TestOriginCalibration(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	retry, finish := make(chan struct{}), make(chan struct{})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/info":
			fmt.Fprint(w, `{"nexttrace":{"available":true}}`)
		case "/v1/probe/trace":
			var q routetrace.Request
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&q) != nil || q.Protocol != "icmp" || q.MaxHops != 6 || q.Queries != 1 || q.Target != "223.5.5.5" || q.DisableGeoIP {
				t.Error("invalid trace request", q)
			}
			switch calls.Add(1) {
			case 1:
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			case 2:
				close(retry)
				select {
				case <-finish:
				case <-r.Context().Done():
					return
				}
			}
			fmt.Fprint(w, `{"hops":[{"ip":"192.0.2.1","lat":1,"lng":1},{"ip":"1.1.1.1","lat":0,"lng":0},{"ip":"8.8.8.8","isp":"test-8.8.8.8","lat":1,"lng":1},{"ip":"1.0.0.1","lat":34,"lng":119,"city":"First"},{"ip":"8.8.4.4","lat":45,"lng":125}]}`)
		default:
			fmt.Fprint(w, "{}")
		}
	}))
	t.Cleanup(mock.Close)
	s, m := setup(t, config.Runtime{GatewayDriver: "native_agent", GatewayCtlToken: "test-control", GatewayCtlURL: mock.URL, GatewayAPIURL: mock.URL})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := request(t, m, "dashboard/summary", "", 200)
	if api.Obj(out["gateway"])["nexttrace_available"] != true || len(api.Obj(api.Obj(out["nodes"])["geo_cache"])) != 0 {
		t.Fatal(out)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("cold summary did not schedule a trace")
	}
	for range 10 {
		s.EnsureOriginCalibrated(ctx)
	}
	close(release)
	awaitCalibration(t, s)
	geo := s.geo(ctx)
	b, _ := json.Marshal(geo)
	g := api.Obj(geo[origin])
	if len(geo) != 1 || g["source"] != "route_trace" || g["city"] != "First" || containsAddress(string(b)) {
		t.Fatal(string(b))
	}
	// An existing observation suppresses startup even without a failure cooldown.
	s.EnsureOriginCalibrated(ctx)
	awaitCalibration(t, s)
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
	// Expiring the observation permits one more trace. A manual choice
	// made while that request is in flight must survive its response.
	if _, err := s.db.Exec("UPDATE node_geo_cache SET updated_at=?", time.Now().Add(-31*24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	s.EnsureOriginCalibrated(ctx)
	select {
	case <-retry:
	case <-time.After(2 * time.Second):
		t.Fatal("expired origin did not trigger recalibration")
	}
	call(t, m, "PUT", "dashboard/origin", manualOrigin, 200)
	close(finish)
	awaitCalibration(t, s)
	s.EnsureOriginCalibrated(ctx)
	awaitCalibration(t, s)
	if calls.Load() != 2 || api.Obj(s.geo(ctx)[origin])["source"] != "manual" {
		t.Fatal(calls.Load(), s.geo(ctx))
	}
	s.lastAttempt = time.Now()
	reset := call(t, m, "DELETE", "dashboard/origin", "", 200)
	awaitCalibration(t, s)
	if reset["cleared"] != true || reset["recalibrating"] != true || calls.Load() != 3 || api.Obj(s.geo(ctx)[origin])["source"] != "route_trace" {
		t.Fatal(reset, calls.Load(), s.geo(ctx))
	}
}

func TestOriginValidationAndManualPriority(t *testing.T) {
	s, m := setup(t, config.Runtime{})
	ctx := context.Background()
	for _, body := range []string{
		`{"city":"","lat":1,"lng":1}`, `{"city":"  ","lat":1,"lng":1}`,
		`{"city":"` + strings.Repeat("城", 65) + `","lat":1,"lng":1}`,
		`{"city":"x","lat":91,"lng":1}`, `{"city":"x","lat":1,"lng":-181}`,
		`{"city":"x","lat":0,"lng":0}`, `{"city":"x","lat":"8","lng":1}`,
		`{"city":"x","lat":null,"lng":1}`, `{"city":"x","lat":1}`,
		`{"city":"edge-8.8.8.8","lat":1,"lng":1}`, `{"country":"[2001:db8::1]","city":"x","lat":1,"lng":1}`,
	} {
		call(t, m, "PUT", "dashboard/origin", body, 422)
	}
	if len(s.geo(ctx)) != 0 {
		t.Fatal(s.geo(ctx))
	}
	saved := call(t, m, "PUT", "dashboard/origin", manualOrigin, 200)
	if saved["source"] != "manual" || saved["lat"] != float64(32) {
		t.Fatal(saved)
	}
	if _, err := s.db.Exec("UPDATE node_geo_cache SET updated_at=1"); err != nil {
		t.Fatal(err)
	}
	lat, lng := 30., 120.
	s.RecordRouteTrace("leaf", routetrace.RouteTraceResult{Reached: true, Hops: []routetrace.Hop{{IP: "8.8.8.8", Lat: &lat, Lng: &lng}}})
	geo := s.geo(ctx)
	if api.Obj(geo[origin])["city"] != "Example" || api.Obj(geo["node:leaf"])["source"] != "route_trace" {
		t.Fatal(geo)
	}
	reset := call(t, m, "DELETE", "dashboard/origin", "", 200)
	if reset["recalibrating"] != false || s.geo(ctx)[origin] != nil {
		t.Fatal(reset, s.geo(ctx))
	}
}

func TestOriginUnavailableAndCooldown(t *testing.T) {
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	t.Cleanup(mock.Close)
	native := config.Runtime{GatewayDriver: "native_agent", GatewayCtlURL: mock.URL, GatewayCtlToken: "test-control"}
	for _, mode := range []string{"client_only", "legacy_ssh", "no_control", "no_trace", "failure"} {
		t.Run(mode, func(t *testing.T) {
			rt := native
			switch mode {
			case "client_only":
				rt.DeploymentMode = mode
			case "legacy_ssh":
				rt.GatewayDriver = mode
			case "no_control":
				rt.GatewayCtlURL = ""
			}
			s, _ := setup(t, rt)
			s.Kernel.RecordInfo(s.Settings.Generation(), api.M{"nexttrace": api.M{"available": mode != "no_trace"}}, rt.GatewayDriver)
			for range 3 {
				s.EnsureOriginCalibrated(context.Background())
				awaitCalibration(t, s)
			}
			var want int32
			if mode == "failure" {
				want = 1
			}
			if calls.Load() != want || len(s.geo(context.Background())) > 0 {
				t.Fatal(calls.Load())
			}
		})
	}
}

func TestOriginCancellation(t *testing.T) {
	started := make(chan struct{})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&api.M{})
		close(started)
		<-r.Context().Done()
	}))
	t.Cleanup(mock.Close)
	s, _ := setup(t, config.Runtime{GatewayDriver: "native_agent", GatewayCtlURL: mock.URL, GatewayCtlToken: "test-control"})
	s.Kernel.RecordInfo(s.Settings.Generation(), api.M{"nexttrace": api.M{"available": true}}, "native_agent")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.EnsureOriginCalibrated(ctx)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("trace never started")
	}
	cancel()
	awaitCalibration(t, s)
}
