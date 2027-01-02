package kernelcaps

import (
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
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestProbeCache(t *testing.T) {
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	bin := filepath.Join(t.TempDir(), "version")
	if e = os.WriteFile(bin, []byte("#!/bin/sh\necho 'sing-box version 1.14.0-beta.1'\necho 'Tags: with_quic,with_utls'\n"), 0700); e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock", DeploymentMode: "pbr_router"}, SecretsDir: st.SecretsDir, DataDir: st.DataDir, SingBoxBin: bin}
	k := Resolver{State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}}
	m := k.Resolve(true, true)
	if m["effective_version"] != "1.12.0" || m["source"] != "safe_baseline_112" || m["local_panel_version"] != "1.14.0-beta.1" || m["version_mismatch_with_local"] != true || m["tags_known"] != false || m["network_mode"] != "pbr_return" || len(m["capabilities"].([]api.M)) != 22 {
		t.Fatal("local version promoted to gateway")
	}
	cache := filepath.Join(st.DataDir, "cache/gateway_kernel.json")
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("local probe persisted in gateway cache")
	}
	probe := api.M{"cache_key": "native_agent::/run/fixture.sock", "source": "local_panel", "detected_version": "1.14.2", "tags_known": true, "tags": []string{"with_quic", "with_utls"}}
	write := func() {
		t.Helper()
		if err := store.WriteJSON(cache, probe); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if k.Resolve(false, false)["effective_version"] != "1.12.0" {
		t.Fatal("accepted stale local probe")
	}
	probe["source"] = "native_agent_live"
	write()
	if m = k.Resolve(false, false); m["effective_version"] != "1.14.2" || m["version_mismatch_with_local"] != false || m["tags_known"] != true {
		t.Fatalf("gateway version or patch mismatch %v", m["effective_version"])
	}
	probe["cache_key"] = "native_agent::/run/other.sock"
	write()
	if k.Resolve(false, false)["effective_version"] != "1.12.0" {
		t.Fatal("accepted unrelated gateway")
	}
	if e := k.Settings.SavePanelData(api.M{"target_singbox_version": "1.13"}); e != nil {
		t.Fatal(e)
	}
	if k.Resolve(false, false)["effective_version"] != "1.13.0" {
		t.Fatal("manual override")
	}
}

func TestTopology(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := Resolver{State: &api.State{PolicyStore: st}}
	for _, tc := range []struct {
		deployment     string
		overlay, probe api.M
		mode, engine   string
	}{
		{"client_only", api.M{}, nil, "none", "none"},
		{"pbr_router", api.M{}, nil, "pbr_return", "tproxy"},
		{"side_router", api.M{"inbounds": []any{api.M{"type": "TUN"}}}, nil, "side_router", "tun"},
		{"pbr_router", api.M{"proxy_engine": "TUN"}, api.M{"proxy_engine": "TPROXY", "network_mode": "SIDE_ROUTER"}, "side_router", "tproxy"},
	} {
		if err := st.SaveOverlay(tc.overlay); err != nil {
			t.Fatal(err)
		}
		if mode, engine := k.topology(tc.deployment, tc.probe); mode != tc.mode || engine != tc.engine {
			t.Errorf("got %s %s", mode, engine)
		}
	}
}

func TestCachedCompatDoesNotProbe(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "version")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch \"$0.called\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, SingBoxBin: bin, Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock"}}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	if got := CachedCompat(s); got["semver"] != "1.12.0" {
		t.Fatal(got)
	}
	k := Resolver{State: s, Drivers: &gwdriver.Manager{State: s}}
	cache := filepath.Join(st.DataDir, file)
	if err := store.WriteJSON(cache, api.M{"cache_key": k.key(s.Runtime()), "source": "native_agent_live", "detected_version": "1.14.1", "tags_known": true}); err != nil {
		t.Fatal(err)
	}
	if got := CachedCompat(s); got["semver"] != "1.14.1" || got["tags_known"] != true {
		t.Fatal(got)
	}
	if err := s.Settings.SavePanelData(api.M{"target_singbox_version": "1.13"}); err != nil {
		t.Fatal(err)
	}
	if got := CachedCompat(s); got["semver"] != "1.13.0" || got["source"] != "manual_override" {
		t.Fatal(got)
	}
	if _, err := os.Stat(bin + ".called"); !os.IsNotExist(err) {
		t.Fatal("unexpected local probe")
	}
}

func TestMaintenanceStandbyDoesNotCapPrimary(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock", TargetSingBoxVersion: "1.14.3"}, SecretsDir: st.SecretsDir, DataDir: st.DataDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	k := Resolver{State: state, Drivers: &gwdriver.Manager{State: state}}
	mux := http.NewServeMux()
	k.Drivers.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/gateways", strings.NewReader(`{"ctl_url":"http://10.0.0.2:9096","ctl_token":"standby-token","maintenance":true}`)))
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	targets := k.Drivers.Targets(false)
	k.RecordMember(targets[0], api.M{"singbox": api.M{"version": "1.14.1"}})
	for i := 0; i < 2; i++ {
		if got := k.Resolve(false, false)["effective_version"]; got != "1.14.3" {
			t.Fatal(got)
		}
		k.RecordMember(targets[1], api.M{"singbox": api.M{"version": "1.12.0"}})
	}
}

func TestLocalProbeRunsOutsideLockAndCoalesces(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		SingBoxBin: "/nonexistent/sing-box",
		Runtime:    config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock"},
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	k := &Resolver{
		State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)},
		probeFn: func(bin string) api.M {
			if calls.Add(1) == 1 {
				close(started)
			}
			<-release
			return api.M{"detected_version": "1.14.3", "source": "local_panel", "tags_known": false, "tags": []string{}}
		},
	}

	const workers = 8
	results := make([]api.M, workers)
	launched := make(chan struct{}, workers-1)
	followerDone := make(chan int, workers-1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0] = k.Resolve(true, false)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for probe to start")
	}

	// Launch concurrent followers while the first probe is in flight; they must
	// coalesce onto the active call rather than spawning duplicate probes.
	for i := 1; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			launched <- struct{}{}
			results[idx] = k.Resolve(false, false)
			followerDone <- idx
		}(i)
	}
	for range workers - 1 {
		<-launched
	}

	// While probeFn is blocked, lock-acquiring helpers must return immediately without stalling.
	nonBlockingDone := make(chan struct{})
	go func() {
		_ = k.ProbeEpoch()
		_ = k.CachedFeature("dns_rule_set")
		_ = k.Network()
		close(nonBlockingDone)
	}()
	select {
	case <-nonBlockingDone:
	case <-time.After(1 * time.Second):
		close(release)
		t.Fatal("lock-acquiring methods blocked while local sing-box probe was in flight")
	}

	// Followers must still be waiting on the in-flight probe (not returning empty early).
	select {
	case idx := <-followerDone:
		close(release)
		t.Fatalf("follower %d returned before in-flight local probe finished", idx)
	default:
	}

	close(release)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("expected concurrent local probes to coalesce into 1 call, got %d", calls.Load())
	}
	for i, res := range results {
		if res["local_panel_version"] != "1.14.3" {
			t.Fatalf("worker %d got local_panel_version=%v, want 1.14.3", i, res["local_panel_version"])
		}
	}
}

func TestInvalidateAndRefreshRejectsStaleInFlightLocalProbe(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		SingBoxBin: "/nonexistent/sing-box",
		Runtime:    config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock"},
	}

	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	newStarted := make(chan struct{})
	releaseNew := make(chan struct{})
	var callNum atomic.Int32
	k := &Resolver{
		State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)},
		probeFn: func(bin string) api.M {
			if callNum.Add(1) == 1 {
				close(oldStarted)
				<-releaseOld
				return api.M{"detected_version": "1.13.0", "source": "local_panel", "tags_known": false, "tags": []string{}}
			}
			close(newStarted)
			<-releaseNew
			return api.M{"detected_version": "1.14.5", "source": "local_panel", "tags_known": false, "tags": []string{}}
		},
	}

	oldDone := make(chan api.M, 1)
	go func() {
		oldDone <- k.Resolve(true, false)
	}()

	select {
	case <-oldStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for epoch-0 probe")
	}

	// InvalidateAndRefresh must advance epoch and start epoch-1 probe without waiting on epoch-0.
	refreshDone := make(chan api.M, 1)
	go func() {
		refreshDone <- k.InvalidateAndRefresh()
	}()
	select {
	case <-newStarted:
	case <-time.After(2 * time.Second):
		close(releaseOld)
		close(releaseNew)
		t.Fatal("InvalidateAndRefresh blocked on stale epoch-0 local probe")
	}

	// Release the stale epoch-0 probe while epoch-1 is still in flight (k.checked == false).
	// Stale epoch-0 must neither populate k.local nor leak its old version into the response.
	close(releaseOld)
	var staleRes api.M
	select {
	case staleRes = <-oldDone:
	case <-time.After(2 * time.Second):
		close(releaseNew)
		t.Fatal("timed out waiting for stale epoch-0 caller to finish")
	}
	if staleRes["local_panel_version"] == "1.13.0" {
		close(releaseNew)
		t.Fatalf("stale epoch-0 probe leaked old version into snapshot during refresh window: %v", staleRes["local_panel_version"])
	}

	// Now allow epoch-1 probe to complete and verify fresh epoch-1 state is committed.
	close(releaseNew)
	var refreshed api.M
	select {
	case refreshed = <-refreshDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for epoch-1 InvalidateAndRefresh")
	}
	if refreshed["local_panel_version"] != "1.14.5" || k.ProbeEpoch() != 1 {
		t.Fatalf("unexpected refreshed state: version=%v epoch=%d", refreshed["local_panel_version"], k.ProbeEpoch())
	}

	after := k.Resolve(false, false)
	if after["local_panel_version"] != "1.14.5" {
		t.Fatalf("unexpected cached local version after refresh: got %v, want 1.14.5", after["local_panel_version"])
	}
}

func TestSnellOutboundRequiresConfirmed114Gateway(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		Runtime:    config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock"},
	}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	k := Resolver{
		State:   s,
		Drivers: &gwdriver.Manager{State: s},
		probeFn: func(string) api.M { return nil },
	}

	// 1. 未探测网关版本时，即使手动将 target_singbox_version 覆盖为 1.14，也不得对未确认网关放行 snell_outbound。
	if err := s.Settings.SavePanelData(api.M{"target_singbox_version": "1.14"}); err != nil {
		t.Fatal(err)
	}
	unprobedSnap := k.Resolve(false, false)
	if api.Obj(unprobedSnap["effective_map"])["snell_outbound"] == true {
		t.Fatal("expected snell_outbound=false on unprobed gateway even with manual 1.14 override")
	}
	var snellReason string
	for _, c := range unprobedSnap["capabilities"].([]api.M) {
		if api.S(c, "id") == "snell_outbound" {
			snellReason = api.S(c, "reason_code")
		}
	}
	if snellReason != "probe_required" {
		t.Fatalf("expected snell_outbound reason_code=probe_required on unprobed gateway, got %q", snellReason)
	}

	// 2. 实际探测到网关为 1.14.13 后，snell_outbound 解锁；若用户手动降级到 1.13 则尊重降级关闭。
	cache := filepath.Join(st.DataDir, file)
	if err := store.WriteJSON(cache, api.M{
		"cache_key":        k.key(s.Runtime()),
		"source":           "native_agent_live",
		"detected_version": "1.14.13",
		"probed_epoch":     time.Now().Unix(),
		"tags_known":       true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Settings.SavePanelData(api.M{"target_singbox_version": "auto"}); err != nil {
		t.Fatal(err)
	}
	if api.Obj(k.Resolve(false, false)["effective_map"])["snell_outbound"] != true {
		t.Fatal("expected snell_outbound=true on confirmed sing-box 1.14.13 gateway")
	}
	if err := s.Settings.SavePanelData(api.M{"target_singbox_version": "1.13"}); err != nil {
		t.Fatal(err)
	}
	if api.Obj(k.Resolve(false, false)["effective_map"])["snell_outbound"] == true {
		t.Fatal("expected manual 1.13 target cap to disable snell_outbound")
	}
}
