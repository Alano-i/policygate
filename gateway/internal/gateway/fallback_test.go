package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/fallbackspec"
)

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting for %s", desc)
	}
}

type mockClashServer struct {
	mu             sync.Mutex
	secret         string
	proxies        map[string]clashProxyEntry
	delays         map[string]int // <=0 means 504 error
	delayCalls     map[string]int
	selectCalls    []string
	rawPaths       []string
	authViolations int
	probeDelayWait time.Duration
	inflightProbes atomic.Int32
	maxInflight    atomic.Int32
	srv            *httptest.Server
}

func newMockClashServer(t *testing.T, secret string) *mockClashServer {
	t.Helper()
	m := &mockClashServer{
		secret:     secret,
		proxies:    make(map[string]clashProxyEntry),
		delays:     make(map[string]int),
		delayCalls: make(map[string]int),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockClashServer) handle(w http.ResponseWriter, r *http.Request) {
	if m.secret != "" && r.Header.Get("Authorization") != "Bearer "+m.secret {
		m.mu.Lock()
		m.authViolations++
		m.mu.Unlock()
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	escPath := r.URL.EscapedPath()
	m.mu.Lock()
	m.rawPaths = append(m.rawPaths, escPath)
	m.mu.Unlock()

	if escPath == "/proxies" && r.Method == http.MethodGet {
		m.mu.Lock()
		cp := make(map[string]clashProxyEntry, len(m.proxies))
		for k, v := range m.proxies {
			cp[k] = v
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clashProxiesResp{Proxies: cp})
		return
	}

	if strings.HasPrefix(escPath, "/proxies/") && strings.HasSuffix(escPath, "/delay") && r.Method == http.MethodGet {
		cur := m.inflightProbes.Add(1)
		for {
			prev := m.maxInflight.Load()
			if cur <= prev || m.maxInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer m.inflightProbes.Add(-1)

		if m.probeDelayWait > 0 {
			time.Sleep(m.probeDelayWait)
		}

		encName := strings.TrimSuffix(strings.TrimPrefix(escPath, "/proxies/"), "/delay")
		name, err := url.PathUnescape(encName)
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.delayCalls[name]++
		delay, ok := m.delays[name]
		m.mu.Unlock()
		if !ok || delay <= 0 {
			http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clashDelayResp{Delay: delay})
		return
	}

	if strings.HasPrefix(escPath, "/proxies/") && r.Method == http.MethodPut {
		encName := strings.TrimPrefix(escPath, "/proxies/")
		groupName, err := url.PathUnescape(encName)
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		entry := m.proxies[groupName]
		entry.Name = groupName
		entry.Now = body.Name
		m.proxies[groupName] = entry
		m.selectCalls = append(m.selectCalls, groupName+"="+body.Name)
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}

	http.NotFound(w, r)
}

func (m *mockClashServer) setProxy(name, typ, now string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proxies[name] = clashProxyEntry{Name: name, Type: typ, Now: now}
}

func (m *mockClashServer) setDelay(name string, ms int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delays[name] = ms
}

func (m *mockClashServer) getNow(group string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.proxies[group].Now
}

func (m *mockClashServer) getDelayCalls(node string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.delayCalls[node]
}

func waitForFallbackPrimary(t *testing.T, ctrl *FallbackController, mock *mockClashServer, group, primary string) {
	t.Helper()
	waitForCondition(t, 2*time.Second, "background failback of "+group, func() bool {
		for _, st := range ctrl.StatusSnapshot().Groups {
			if st.Tag == group {
				return st.Mode == fallbackModeAuto && st.ActualNow == primary && st.ExpectedNow == primary && mock.getNow(group) == primary
			}
		}
		return false
	})
}

func TestFallbackControllerSteadyIPFailoverAndFailbackWithSpecialChars(t *testing.T) {
	const (
		secret = "test-clash-secret-token"
		group  = "🇺🇸 美国 | Fallback"
		node1  = "Alpha|US >> Node-1"
		node2  = "US/West Node 2"
		node3  = "🇺🇸 Backup #3"
	)

	mock := newMockClashServer(t, secret)
	mock.setProxy(group, "Selector", node1)
	mock.setDelay(node1, 450) // high latency primary
	mock.setDelay(node2, 20)  // fast backup
	mock.setDelay(node3, 30)

	logs := NewLogBuffer(100, secret)
	ctrl := NewFallbackController(logs)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	ctrl.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 group,
				Kind:                "region",
				Members:             []string{node1, node2, node3},
				URL:                 "http://cp.cloudflare.com/generate_204",
				IntervalSec:         30,
				TimeoutMs:           3000,
				MaxFailedTimes:      3,
				RecoverSuccessTimes: 2,
				SwitchCooldownSec:   180,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-v1", clashAPIInfo{Listen: mock.srv.URL, Secret: secret}, false)
	defer ctrl.Stop()

	// Wait for initial reconcile to finish.
	waitForCondition(t, 2*time.Second, "initial reconcile", func() bool {
		snap := ctrl.StatusSnapshot()
		return len(snap.Groups) == 1 && snap.Groups[0].LastReason != "initialized"
	})

	// 1. Steady-IP: primary healthy with 450ms should NOT switch and should NOT probe backup.
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow(group); got != node1 {
		t.Fatalf("steady-IP violated: expected %q, got %q", node1, got)
	}
	if calls := mock.getDelayCalls(node2); calls != 0 {
		t.Fatalf("steady-IP should not probe backup when primary is healthy, got %d calls", calls)
	}

	// 2. Primary fails 3 times -> failover to node2 (special chars + slash escaped properly).
	mock.setDelay(node1, 0)
	for i := 1; i <= 2; i++ {
		advance(31 * time.Second)
		ctrl.runOnce(ctx, true)
		if got := mock.getNow(group); got != node1 {
			t.Fatalf("failover triggered too early on failure %d: got %q", i, got)
		}
	}
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow(group); got != node2 {
		t.Fatalf("expected failover to %q after 3 failures, got %q", node2, got)
	}
	snap := ctrl.StatusSnapshot()
	if len(snap.Groups) != 1 || snap.Groups[0].Mode != fallbackModeFailover {
		t.Fatalf("expected failover mode, got %+v", snap)
	}

	// Verify URL escaping for '/' in node2 ("US/West Node 2" -> "US%2FWest%20Node%202") and Bearer auth.
	mock.mu.Lock()
	if mock.authViolations != 0 {
		t.Fatalf("expected 0 auth violations, got %d", mock.authViolations)
	}
	sawEscapedSlash := false
	for _, p := range mock.rawPaths {
		if strings.Contains(p, "US%2FWest%20Node%202") {
			sawEscapedSlash = true
			break
		}
	}
	mock.mu.Unlock()
	if !sawEscapedSlash {
		t.Fatalf("expected escaped slash path for node2, got paths: %v", mock.rawPaths)
	}

	// 3. Primary recovers, but cooldown (3m) has not elapsed -> must NOT failback yet.
	mock.setDelay(node1, 120)
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true) // 1st recovery probe
	advance(31 * time.Second)
	ctrl.runOnce(ctx, true) // 2nd recovery probe, still < 3m cooldown
	if got := mock.getNow(group); got != node2 {
		t.Fatalf("failback violated cooldown: switched to %q prematurely", got)
	}

	// Advance past 3m cooldown -> next probe triggers debounced failback to primary.
	advance(3 * time.Minute)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow(group); got != node1 {
		t.Fatalf("expected failback to %q after cooldown + recover successes, got %q", node1, got)
	}
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeAuto {
		t.Fatalf("expected auto mode after failback, got %q", mode)
	}
}

func TestFallbackControllerManualOverrideRescueAndResume(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("us-region", "Selector", "US-1")
	mock.setDelay("US-1", 100)
	mock.setDelay("US-2", 80)
	mock.setDelay("US-3", 90)

	ctrl := NewFallbackController(NewLogBuffer(100))
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	ctrl.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 "us-region",
				Kind:                "region",
				Members:             []string{"US-1", "US-2", "US-3"},
				URL:                 "http://cp.cloudflare.com/generate_204",
				IntervalSec:         60,
				TimeoutMs:           3000,
				MaxFailedTimes:      2,
				RecoverSuccessTimes: 1,
				SwitchCooldownSec:   1,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-v1", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()
	waitForCondition(t, 2*time.Second, "initial reconcile (manual override test)", func() bool {
		snap := ctrl.StatusSnapshot()
		return len(snap.Groups) == 1 && snap.Groups[0].LastReason != "initialized"
	})

	// User manually switches to US-2 in Clash API.
	mock.setProxy("us-region", "Selector", "US-2")
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true)
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeManualOverride {
		t.Fatalf("expected manual_override mode, got %q", mode)
	}
	// Another tick while US-2 is healthy must NOT auto-failback to US-1.
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true)
	if got := mock.getNow("us-region"); got != "US-2" {
		t.Fatalf("manual_override should not auto-failback while healthy, got %q", got)
	}

	// Resume API restores automatic mode and fails back to healthy primary US-1.
	advance(61 * time.Second)
	resumed, err := ctrl.Resume(ctx, "us-region")
	if err != nil || resumed != 1 {
		t.Fatalf("Resume failed: resumed=%d err=%v", resumed, err)
	}
	waitForFallbackPrimary(t, ctrl, mock, "us-region", "US-1")

	// Manual override again -> overridden node dies -> rescue failover kicks in!
	mock.setProxy("us-region", "Selector", "US-2")
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true)
	mock.setDelay("US-2", 0)
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true) // fail 1
	advance(61 * time.Second)
	ctrl.runOnce(ctx, true) // fail 2 -> rescue to US-1
	if got := mock.getNow("us-region"); got != "US-1" {
		t.Fatalf("expected rescue failover from dead US-2 to US-1, got %q", got)
	}
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeAuto {
		t.Fatalf("expected auto mode after rescue to primary, got %q", mode)
	}
}

func TestFallbackControllerNestedGroupsAndDegraded(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("region-a", "Selector", "A-1")
	mock.setProxy("scene-top", "Selector", "region-a")
	mock.setDelay("A-1", 0)
	mock.setDelay("A-2", 0)

	logs := NewLogBuffer(100)
	ctrl := NewFallbackController(logs)
	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:            "scene-top",
				Kind:           "scene",
				Members:        []string{"region-a", "🎯 全球直连"},
				IntervalSec:    60,
				MaxFailedTimes: 1,
				AutoFailback:   true,
			},
			{
				Tag:            "region-a",
				Kind:           "region",
				Members:        []string{"A-1", "A-2"},
				IntervalSec:    60,
				MaxFailedTimes: 1,
				AutoFailback:   true,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-nested", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()
	waitForCondition(t, 2*time.Second, "initial reconcile (nested test)", func() bool {
		snap := ctrl.StatusSnapshot()
		return len(snap.Groups) == 2 && snap.Groups[0].LastReason != "initialized" && snap.Groups[1].LastReason != "initialized"
	})

	// Single tick evaluates region-a first (degraded) then scene-top (switches to direct).
	ctrl.runOnce(ctx, true)
	snap := ctrl.StatusSnapshot()
	byTag := map[string]FallbackGroupStatus{}
	for _, g := range snap.Groups {
		byTag[g.Tag] = g
	}
	if byTag["region-a"].Mode != fallbackModeDegraded {
		t.Fatalf("expected region-a degraded, got %+v", byTag["region-a"])
	}
	if mock.getNow("scene-top") != "🎯 全球直连" || byTag["scene-top"].Mode != fallbackModeFailover {
		t.Fatalf("expected scene-top failover to direct, now=%q state=%+v", mock.getNow("scene-top"), byTag["scene-top"])
	}

	// Second tick while still degraded must not spam duplicate degraded logs.
	beforeLines := len(logs.Query("failover", "warn", 100))
	ctrl.runOnce(ctx, true)
	afterLines := len(logs.Query("failover", "warn", 100))
	if afterLines != beforeLines {
		t.Fatalf("expected deduplicated degraded warning log, before=%d after=%d", beforeLines, afterLines)
	}
}

func TestFallbackControllerClashAPIDisabledDegradesCleanly(t *testing.T) {
	logs := NewLogBuffer(100)
	ctrl := NewFallbackController(logs)
	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "hk-region", Kind: "region", Members: []string{"HK-1", "HK-2"}},
		},
	}
	ctrl.Apply(context.Background(), spec, "sha-no-clash", clashAPIInfo{Listen: ""}, false)
	defer ctrl.Stop()

	snap := ctrl.StatusSnapshot()
	if snap.Enabled {
		t.Fatalf("expected enabled=false when clash_api is disabled")
	}
	if snap.Reason != "clash_api_disabled" {
		t.Fatalf("expected reason=clash_api_disabled, got %q", snap.Reason)
	}
	if _, err := ctrl.Resume(context.Background(), "hk-region"); err == nil {
		t.Fatalf("expected error from Resume when controller disabled")
	}
}

func TestFallbackControllerCacheFileResetOnNewConfigAndZeroGoroutineLeak(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("hk-region", "Selector", "HK-2") // stale cache_file pointing to backup
	mock.setDelay("HK-1", 40)
	mock.setDelay("HK-2", 50)

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "hk-region", Kind: "region", Members: []string{"HK-1", "HK-2"}, IntervalSec: 60},
		},
	}

	baseGoroutines := runtime.NumGoroutine()
	ctrl := NewFallbackController(NewLogBuffer(100))
	ctrl.Apply(context.Background(), spec, "sha-new", clashAPIInfo{Listen: mock.srv.URL}, true)

	// Initial reconcile should reset stale cache_file HK-2 -> healthy primary HK-1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mock.getNow("hk-region") == "HK-1" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := mock.getNow("hk-region"); got != "HK-1" {
		t.Fatalf("expected new config apply to reset stale cache_file to HK-1, got %q", got)
	}

	ctrl.Stop()
	ctrl.httpClient.CloseIdleConnections()
	mock.srv.CloseClientConnections()
	waitForCondition(t, 2*time.Second, "goroutines to settle after Stop", func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+2
	})
}

func TestProbeHubSingleflightAndConcurrencyCap(t *testing.T) {
	var calls atomic.Int32
	var inflight atomic.Int32
	var maxSeen atomic.Int32

	hub := newProbeHub(2, time.Now, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
		cur := inflight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inflight.Add(-1)
		calls.Add(1)
		time.Sleep(30 * time.Millisecond)
		return 42, nil
	})

	var wg sync.WaitGroup
	// 5 concurrent probes for the same node -> deduplicated into 1 call.
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, delay, seq, err := hub.Probe(context.Background(), "same-node", "http://cp.cloudflare.com/generate_204", 3000, time.Second)
			if err != nil || !ok || delay != 42 || seq == 0 {
				t.Errorf("unexpected probe result: ok=%v delay=%d seq=%d err=%v", ok, delay, seq, err)
			}
		}()
	}
	// 4 distinct nodes -> bounded by semaphore cap=2.
	for _, n := range []string{"n1", "n2", "n3", "n4"} {
		wg.Add(1)
		go func(node string) {
			defer wg.Done()
			_, _, _, _ = hub.Probe(context.Background(), node, "http://cp.cloudflare.com/generate_204", 3000, time.Second)
		}(n)
	}
	wg.Wait()

	if calls.Load() != 5 {
		t.Fatalf("expected 5 total underlying probes (1 dedup + 4 distinct), got %d", calls.Load())
	}
	if maxSeen.Load() > 2 {
		t.Fatalf("expected max concurrency <= 2, got %d", maxSeen.Load())
	}
}

func TestFallbackResumeScopedAndSampleDeduplicated(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("A", "Selector", "a1")
	mock.setProxy("D", "Selector", "d1")
	mock.setProxy("B", "Selector", "b1")
	mock.setDelay("a1", 20)
	mock.setDelay("a2", 20)
	mock.setDelay("d1", 20)
	mock.setDelay("d2", 20)
	mock.setDelay("b1", 0) // B fails once
	mock.setDelay("b2", 20)

	ctrl := NewFallbackController(NewLogBuffer(100))
	t0 := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	var ticks atomic.Int64
	ctrl.clock = func() time.Time { return t0.Add(time.Duration(ticks.Load()) * time.Second) }

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "A", Kind: "region", Members: []string{"a1", "a2"}, IntervalSec: 60, MaxFailedTimes: 3, AutoFailback: true, RecoverSuccessTimes: 1},
			{Tag: "D", Kind: "region", Members: []string{"d1", "d2"}, IntervalSec: 60, MaxFailedTimes: 3, AutoFailback: true, RecoverSuccessTimes: 1},
			{Tag: "B", Kind: "region", Members: []string{"b1", "b2"}, IntervalSec: 60, MaxFailedTimes: 3, AutoFailback: true, RecoverSuccessTimes: 1},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctrl.Apply(ctx, spec, "sha-scope", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()

	for ctrl.StatusSnapshot().Groups[2].ActualNow == "" {
		select {
		case <-ctx.Done():
			t.Fatal("initialization timeout")
		case <-time.After(time.Millisecond):
		}
	}

	// Put A and D in manual_override, let B observe 1 failure.
	mock.setProxy("A", "Selector", "a2")
	mock.setProxy("D", "Selector", "d2")
	ticks.Add(61)
	ctrl.runOnce(ctx, false)

	ctrl.mu.Lock()
	bNextBefore := ctrl.groups["B"].nextProbeAt
	ctrl.mu.Unlock()
	if got := ctrl.StatusSnapshot().Groups[2].ConsecutiveFailures; got != 1 {
		t.Fatalf("expected B failures=1, got %d", got)
	}
	if ctrl.StatusSnapshot().Groups[0].Mode != fallbackModeManualOverride || ctrl.StatusSnapshot().Groups[1].Mode != fallbackModeManualOverride {
		t.Fatalf("expected A and D in manual_override")
	}

	// Now b1 recovers, while still inside B's cache window resume A and D sequentially.
	mock.setDelay("b1", 20)
	for _, tag := range []string{"A", "D"} {
		resumed, err := ctrl.Resume(ctx, tag)
		if err != nil || resumed != 1 {
			t.Fatalf("Resume(%s) failed: resumed=%d err=%v", tag, resumed, err)
		}
	}

	waitForFallbackPrimary(t, ctrl, mock, "A", "a1")
	waitForFallbackPrimary(t, ctrl, mock, "D", "d1")

	// B must remain untouched: still on b1, failures still 1, nextProbeAt unchanged, probe count still 1.
	ctrl.mu.Lock()
	bNextAfter := ctrl.groups["B"].nextProbeAt
	ctrl.mu.Unlock()
	if !bNextAfter.Equal(bNextBefore) {
		t.Fatalf("Resume altered unrelated group B schedule: before=%v after=%v", bNextBefore, bNextAfter)
	}
	if got := mock.getNow("B"); got != "b1" {
		t.Fatalf("unrelated group B switched to %q on single failure", got)
	}
	if got := ctrl.StatusSnapshot().Groups[2].ConsecutiveFailures; got != 1 {
		t.Fatalf("unrelated group B failures mutated to %d, want 1", got)
	}
	if calls := mock.getDelayCalls("b1"); calls != 1 {
		t.Fatalf("expected b1 probed once, got %d", calls)
	}

	// Even if runOnce overlaps within cache TTL for B, the same cached sample must not increment failures again.
	mock.setDelay("b1", 0)
	ticks.Add(61)
	ctrl.runOnce(ctx, false) // fresh failure #2
	if got := ctrl.StatusSnapshot().Groups[2].ConsecutiveFailures; got != 2 {
		t.Fatalf("expected B failures=2, got %d", got)
	}
	// Repeat evaluation immediately inside TTL (clock not advanced): cached sample seq is identical -> must NOT reach 3.
	ctrl.runOnce(ctx, true)
	if got := ctrl.StatusSnapshot().Groups[2].ConsecutiveFailures; got != 2 {
		t.Fatalf("cached sample double-counted B failures: got %d, want 2", got)
	}
	if got := mock.getNow("B"); got != "b1" {
		t.Fatalf("cached sample caused premature failover to %q", got)
	}

	// Config switch (Apply new generation) with subsequent Resume remains clean and race-free.
	spec2 := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "A", Kind: "region", Members: []string{"a1", "a2"}, IntervalSec: 60, MaxFailedTimes: 3, AutoFailback: true, RecoverSuccessTimes: 1},
		},
	}
	ctrl.Apply(ctx, spec2, "sha-scope-v2", clashAPIInfo{Listen: mock.srv.URL}, false)
	if _, err := ctrl.Resume(ctx, "B"); err == nil {
		t.Fatalf("expected error resuming removed group B after config switch")
	}
}

func TestFallbackPriorityFailbackMultiBackup(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("G", "Selector", "C") // reconciled cached backup C
	mock.setDelay("A", 0)               // primary down
	mock.setDelay("B", 20)              // higher-priority backup healthy
	mock.setDelay("C", 30)              // current lower-priority backup healthy

	ctrl := NewFallbackController(NewLogBuffer(100))
	t0 := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
	var ticks atomic.Int64
	ctrl.clock = func() time.Time { return t0.Add(time.Duration(ticks.Load()) * time.Second) }

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 "G",
				Kind:                "region",
				Members:             []string{"A", "B", "C"},
				IntervalSec:         60,
				MaxFailedTimes:      3,
				RecoverSuccessTimes: 2,
				SwitchCooldownSec:   30,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctrl.Apply(ctx, spec, "sha-prio", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()

	for ctrl.StatusSnapshot().Groups[0].ActualNow == "" {
		select {
		case <-ctx.Done():
			t.Fatal("initialization timeout")
		case <-time.After(time.Millisecond):
		}
	}

	// 1. A stays down, B & C healthy -> after 2 recover successes, fail back C -> B.
	ticks.Add(61)
	ctrl.runOnce(ctx, false) // B recover 1/2
	if got := mock.getNow("G"); got != "C" {
		t.Fatalf("switched too early on 1st B probe: got %q", got)
	}
	ticks.Add(61)
	ctrl.runOnce(ctx, false) // B recover 2/2 -> switch to B
	if got := mock.getNow("G"); got != "B" {
		t.Fatalf("expected failback to higher-priority healthy backup B, got %q", got)
	}
	if snap := ctrl.StatusSnapshot().Groups[0]; snap.Mode != fallbackModeFailover || snap.LastReason != "higher_priority_backup_recovered" {
		t.Fatalf("unexpected state after failback to B: %+v", snap)
	}

	// 2. Now primary A recovers -> after 2 recover successes + cooldown, fail back B -> A.
	mock.setDelay("A", 15)
	ticks.Add(61)
	ctrl.runOnce(ctx, false) // A recover 1/2
	if got := mock.getNow("G"); got != "B" {
		t.Fatalf("switched to A too early: got %q", got)
	}
	ticks.Add(61)
	ctrl.runOnce(ctx, false) // A recover 2/2 -> switch to A
	if got := mock.getNow("G"); got != "A" {
		t.Fatalf("expected failback to primary A, got %q", got)
	}
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeAuto {
		t.Fatalf("expected auto mode after primary recovery, got %q", mode)
	}

	// 3. Manual override to C while A & B are healthy -> must NOT auto-failback.
	mock.setProxy("G", "Selector", "C")
	ticks.Add(61)
	ctrl.runOnce(ctx, false)
	if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeManualOverride {
		t.Fatalf("expected manual_override, got %q", mode)
	}
	ticks.Add(61)
	ctrl.runOnce(ctx, false)
	if got := mock.getNow("G"); got != "C" {
		t.Fatalf("manual_override should not failback to A/B while C is healthy, got %q", got)
	}

	// 4. AutoFailback=false -> stays on C even when B is healthy.
	specNoFailback := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 "G",
				Kind:                "region",
				Members:             []string{"A", "B", "C"},
				IntervalSec:         60,
				MaxFailedTimes:      3,
				RecoverSuccessTimes: 2,
				SwitchCooldownSec:   30,
				AutoFailback:        false,
			},
		},
	}
	mock.setDelay("A", 0)
	mock.setProxy("G", "Selector", "C")
	ctrl.Apply(ctx, specNoFailback, "sha-nofailback", clashAPIInfo{Listen: mock.srv.URL}, false)
	for ctrl.StatusSnapshot().Groups[0].ActualNow == "" {
		select {
		case <-ctx.Done():
			t.Fatal("initialization timeout")
		case <-time.After(time.Millisecond):
		}
	}
	for i := 0; i < 3; i++ {
		ticks.Add(61)
		ctrl.runOnce(ctx, false)
	}
	if got := mock.getNow("G"); got != "C" {
		t.Fatalf("auto_failback=false must stay on C, got %q", got)
	}
}

func TestWriteFallbackSpecBackupAndRestoreErrorPropagation(t *testing.T) {
	dir := t.TempDir()
	fakeSB := filepath.Join(dir, "fake-singbox.sh")
	script := "#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexec sleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	rawCfg := []byte(`{"log":{"level":"info"}}`)
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := fallbackspec.ConfigDigest(rawCfg)
	spec := &fallbackspec.Spec{
		Version:      1,
		ConfigSHA256: digest,
		Groups:       []fallbackspec.GroupSpec{{Tag: "G", Kind: "region", Members: []string{"a", "b"}}},
	}

	// 1. backupActive propagates LKG fallback spec write error.
	sup1 := NewSupervisor(Config{
		ConfigPath: cfgPath,
		SingBoxBin: fakeSB,
	}, NewLogBuffer(50), nil)
	sup1.activePath = cfgPath
	sup1.activeSHA256 = digest
	sup1.commitSHA = "sha-active"
	sup1.running = true
	if err := writeFallbackSpec(sup1.cfg.FallbackSpecPath(), spec); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sup1.cfg.FallbackSpecLKGPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := sup1.backupActive(ctx); err == nil || !strings.Contains(err.Error(), "write LKG fallback spec") {
		t.Fatalf("expected backupActive to propagate fallback spec write error, got: %v", err)
	}

	// 2. restoreSnapshot propagates active fallback spec write error.
	dir2 := t.TempDir()
	sup2 := NewSupervisor(Config{
		ConfigPath: filepath.Join(dir2, "config.json"),
		SingBoxBin: fakeSB,
	}, NewLogBuffer(50), nil)
	defer sup2.Shutdown(context.Background())
	if err := os.MkdirAll(sup2.cfg.FallbackSpecPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	snap := configSnapshot{
		raw:          rawCfg,
		commit:       "sha-restore",
		fallbackSpec: spec,
	}
	if err := sup2.restoreSnapshot(snap, 2*time.Second, false); err == nil || !strings.Contains(err.Error(), "restore fallback spec") {
		t.Fatalf("expected restoreSnapshot to propagate fallback spec write error, got: %v", err)
	}
}

func TestFallbackGenerationFencingOnApplyAndStop(t *testing.T) {
	variants := []string{"apply-reordered", "apply-disabled", "stop-controller"}
	for _, variant := range variants {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()

			mock := &mockClashServer{
				proxies:    make(map[string]clashProxyEntry),
				delays:     make(map[string]int),
				delayCalls: make(map[string]int),
			}
			mock.setProxy("G", "Selector", "A")
			mock.setDelay("A", 20)
			mock.setDelay("B", 30)

			snapshotStarted := make(chan struct{})
			releaseSnapshot := make(chan struct{})
			var released sync.Once
			var holdSnapshot atomic.Bool
			var fenced atomic.Bool
			var latePuts atomic.Int32
			release := func() { released.Do(func() { close(releaseSnapshot) }) }

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/proxies" && holdSnapshot.CompareAndSwap(true, false) {
					close(snapshotStarted)
					select {
					case <-r.Context().Done():
						return
					case <-releaseSnapshot:
					}
				}
				if r.Method == http.MethodPut && r.URL.Path == "/proxies/G" && fenced.Load() {
					latePuts.Add(1)
				}
				mock.handle(w, r)
			}))
			defer server.Close()
			defer release()

			ctrl := NewFallbackController(NewLogBuffer(100))
			defer func() {
				cancel()
				release()
				ctrl.Stop()
			}()

			t0 := time.Now()
			var ticks atomic.Int64
			ctrl.clock = func() time.Time {
				return t0.Add(time.Duration(ticks.Load()) * time.Second)
			}

			makeSpec := func(members ...string) *fallbackspec.Spec {
				return &fallbackspec.Spec{
					Version: 1,
					Groups: []fallbackspec.GroupSpec{{
						Tag:                 "G",
						Kind:                "region",
						Members:             members,
						IntervalSec:         60,
						AutoFailback:        true,
						RecoverSuccessTimes: 1,
						ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
					}},
				}
			}

			endpoint := clashAPIInfo{Listen: server.URL}
			ctrl.Apply(ctx, makeSpec("A", "B"), "gen-old", endpoint, false)
			for {
				groups := ctrl.StatusSnapshot().Groups
				if len(groups) == 1 && groups[0].ActualNow == "A" {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("old generation did not reconcile")
				case <-time.After(time.Millisecond):
				}
			}

			// Operator manually switches selector to B, then triggers Resume.
			mock.setProxy("G", "Selector", "B")
			ticks.Add(61)
			ctrl.runOnce(ctx, false)
			if st := ctrl.StatusSnapshot().Groups[0]; st.Mode != fallbackModeManualOverride {
				t.Fatalf("expected manual_override, got %s", st.Mode)
			}

			holdSnapshot.Store(true)
			resumedErr := make(chan error, 1)
			go func() {
				_, err := ctrl.Resume(ctx, "G")
				resumedErr <- err
			}()
			select {
			case <-snapshotStarted:
			case <-ctx.Done():
				t.Fatal("in-flight Resume snapshot did not start")
			}

			// Fence old generation via Apply (reordered or disabled) or Stop.
			doneFence := make(chan struct{})
			fenceStart := time.Now()
			var newNextProbeBefore time.Time
			go func() {
				switch variant {
				case "apply-reordered":
					ctrl.Apply(ctx, makeSpec("B", "A"), "gen-new", endpoint, false)
					ctrl.mu.Lock()
					if ctrl.active != nil && ctrl.active.groups["G"] != nil {
						newNextProbeBefore = ctrl.active.groups["G"].nextProbeAt
					}
					ctrl.mu.Unlock()
				case "apply-disabled":
					ctrl.Apply(ctx, nil, "gen-new", endpoint, false)
				case "stop-controller":
					ctrl.Stop()
				}
				fenced.Store(true)
				close(doneFence)
			}()

			select {
			case <-doneFence:
				if elapsed := time.Since(fenceStart); elapsed > 2*time.Second {
					t.Fatalf("fencing took too long (%v); old Resume was not cancelled promptly", elapsed)
				}
			case <-ctx.Done():
				t.Fatal("Apply/Stop did not complete while old Resume was in flight")
			}

			// Release any stalled handler and wait for old Resume goroutine to return.
			release()
			select {
			case err := <-resumedErr:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected old-generation Resume to be cancelled, got %v", err)
				}
			case <-ctx.Done():
				t.Fatal("old-generation Resume did not return")
			}

			if latePuts.Load() != 0 {
				t.Fatalf("expected 0 late PUTs from old generation, got %d", latePuts.Load())
			}
			if got := mock.getNow("G"); got != "B" {
				t.Fatalf("selector must remain B after %s, got %q", variant, got)
			}
			if variant == "apply-reordered" {
				ctrl.mu.Lock()
				newNextProbeAfter := ctrl.active.groups["G"].nextProbeAt
				ctrl.mu.Unlock()
				if !newNextProbeAfter.Equal(newNextProbeBefore) {
					t.Fatalf("old generation polluted new generation schedule: before=%v after=%v", newNextProbeBefore, newNextProbeAfter)
				}
			}
		})
	}
}

func TestFallbackPerGroupResumeConcurrencyAndTimeoutConsistency(t *testing.T) {
	t.Run("unrelated-slow-probes-do-not-block-resume", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		defer cancel()

		mock := &mockClashServer{
			proxies:    make(map[string]clashProxyEntry),
			delays:     make(map[string]int),
			delayCalls: make(map[string]int),
		}
		mock.setProxy("slow-1", "Selector", "a1")
		mock.setProxy("slow-2", "Selector", "a2")
		mock.setProxy("user", "Selector", "b1")
		mock.setDelay("a1", 20)
		mock.setDelay("a2", 20)
		mock.setDelay("b1", 20)
		mock.setDelay("b2", 20)

		var started sync.Once
		probing := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/proxies/a1/delay" || r.URL.Path == "/proxies/a2/delay" {
				started.Do(func() { close(probing) })
				select {
				case <-time.After(2800 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			mock.handle(w, r)
		}))
		defer server.Close()

		ctrl := NewFallbackController(nil)
		defer func() {
			cancel()
			ctrl.Stop()
		}()

		t0 := time.Now()
		var ticks atomic.Int64
		ctrl.clock = func() time.Time { return t0.Add(time.Duration(ticks.Load()) * time.Second) }

		spec := &fallbackspec.Spec{
			Version: 1,
			Groups: []fallbackspec.GroupSpec{
				{Tag: "slow-1", Kind: "region", Members: []string{"a1"}, IntervalSec: 60},
				{Tag: "slow-2", Kind: "region", Members: []string{"a2"}, IntervalSec: 60},
				{Tag: "user", Kind: "region", Members: []string{"b1", "b2"}, IntervalSec: 30, AutoFailback: true, RecoverSuccessTimes: 1},
			},
		}
		ctrl.Apply(ctx, spec, "sha-conc", clashAPIInfo{Listen: server.URL}, false)
		for {
			groups := ctrl.StatusSnapshot().Groups
			if len(groups) == 3 && groups[2].ActualNow == "b1" {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("initial reconcile timeout")
			case <-time.After(time.Millisecond):
			}
		}

		// Put healthy group "user" into manual_override on b2.
		mock.setProxy("user", "Selector", "b2")
		ticks.Add(31)
		ctrl.runOnce(ctx, false)
		if ctrl.StatusSnapshot().Groups[2].Mode != fallbackModeManualOverride {
			t.Fatalf("expected user group in manual_override, got %s", ctrl.StatusSnapshot().Groups[2].Mode)
		}

		// Trigger scheduled slow probes for slow-1 and slow-2 (each 2.8s).
		ticks.Add(30)
		ctrl.signalWake()
		select {
		case <-probing:
		case <-ctx.Done():
			t.Fatal("unrelated slow probes did not start")
		}

		reqCtx, closeReq := context.WithTimeout(ctx, 5*time.Second)
		defer closeReq()
		begin := time.Now()
		resumed, err := ctrl.Resume(reqCtx, "user")
		elapsed := time.Since(begin)
		if err != nil {
			t.Fatalf("Resume(user) failed while unrelated groups probed: err=%v elapsed=%v", err, elapsed)
		}
		if resumed != 1 {
			t.Fatalf("expected resumed=1, got %d", resumed)
		}
		if elapsed >= time.Second {
			t.Fatalf("expected Resume(user) to complete well under 1s, took %v", elapsed)
		}
		st := ctrl.StatusSnapshot().Groups[2]
		if st.Mode != fallbackModeFailover || st.ExpectedNow != "b2" || st.ActualNow != "b2" {
			t.Fatalf("expected automatic management of b2 while the loop is busy, got %+v", st)
		}
	})

	t.Run("same-group-contention-preserves-manual-override-on-timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		mock := &mockClashServer{
			proxies:    make(map[string]clashProxyEntry),
			delays:     make(map[string]int),
			delayCalls: make(map[string]int),
		}
		mock.setProxy("user", "Selector", "b1")
		mock.setDelay("b1", 20)
		mock.setDelay("b2", 20)

		var blockB2 atomic.Bool
		b2Started := make(chan struct{})
		releaseB2 := make(chan struct{})
		var startedOnce, releasedOnce sync.Once
		release := func() { releasedOnce.Do(func() { close(releaseB2) }) }

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/proxies/b2/delay" && blockB2.Load() {
				startedOnce.Do(func() { close(b2Started) })
				select {
				case <-releaseB2:
				case <-r.Context().Done():
					return
				}
			}
			mock.handle(w, r)
		}))
		defer server.Close()
		defer release()

		ctrl := NewFallbackController(nil)
		defer func() {
			cancel()
			release()
			ctrl.Stop()
		}()

		t0 := time.Now()
		var ticks atomic.Int64
		ctrl.clock = func() time.Time { return t0.Add(time.Duration(ticks.Load()) * time.Second) }

		spec := &fallbackspec.Spec{
			Version: 1,
			Groups: []fallbackspec.GroupSpec{
				{Tag: "user", Kind: "region", Members: []string{"b1", "b2"}, IntervalSec: 30, AutoFailback: true, RecoverSuccessTimes: 1},
			},
		}
		ctrl.Apply(ctx, spec, "sha-same-group", clashAPIInfo{Listen: server.URL}, false)
		for {
			groups := ctrl.StatusSnapshot().Groups
			if len(groups) == 1 && groups[0].ActualNow == "b1" {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("initial reconcile timeout")
			case <-time.After(time.Millisecond):
			}
		}

		// Enter manual_override on b2.
		mock.setProxy("user", "Selector", "b2")
		ticks.Add(31)
		ctrl.runOnce(ctx, false)
		if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeManualOverride {
			t.Fatalf("expected manual_override, got %s", mode)
		}

		// Block the next scheduled rescue probe on b2 (same group).
		blockB2.Store(true)
		ticks.Add(31)
		ctrl.signalWake()
		select {
		case <-b2Started:
		case <-ctx.Done():
			t.Fatal("same-group scheduled probe did not start")
		}

		// Short-timeout Resume on the same busy group must fail with DeadlineExceeded
		// and MUST NOT clear manual_override.
		shortCtx, shortCancel := context.WithTimeout(ctx, 150*time.Millisecond)
		defer shortCancel()
		begin := time.Now()
		resumed, err := ctrl.Resume(shortCtx, "user")
		elapsed := time.Since(begin)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got err=%v resumed=%d", err, resumed)
		}
		if resumed != 0 {
			t.Fatalf("expected resumed=0 on timeout, got %d", resumed)
		}
		if elapsed > time.Second {
			t.Fatalf("expected prompt timeout return, took %v", elapsed)
		}
		if mode := ctrl.StatusSnapshot().Groups[0].Mode; mode != fallbackModeManualOverride {
			t.Fatalf("manual_override must be preserved after timed-out Resume, got %s", mode)
		}

		// Release the slow probe; subsequent normal Resume must succeed and switch back to b1.
		blockB2.Store(false)
		release()
		resumed, err = ctrl.Resume(ctx, "user")
		if err != nil || resumed != 1 {
			t.Fatalf("subsequent Resume failed: resumed=%d err=%v", resumed, err)
		}
		waitForFallbackPrimary(t, ctrl, mock, "user", "b1")
	})
}

func TestFallbackResumeReturnsBeforeSlowPrimaryProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mock := &mockClashServer{
		proxies:    map[string]clashProxyEntry{},
		delays:     map[string]int{},
		delayCalls: map[string]int{},
	}
	releaseProbe := make(chan struct{})
	var sawProbe atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxies/A/delay" {
			sawProbe.Store(true)
			select {
			case <-r.Context().Done():
				return
			case <-releaseProbe:
			}
		}
		mock.handle(w, r)
	}))
	defer server.Close()

	ctrl := NewFallbackController(nil)
	defer ctrl.Stop()

	base := time.Now()
	var ticks atomic.Int64
	ctrl.clock = func() time.Time { return base.Add(time.Duration(ticks.Load()) * time.Second) }

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{{
			Tag:                 "G",
			Kind:                "region",
			Members:             []string{"A", "B"},
			IntervalSec:         60,
			TimeoutMs:           5000,
			AutoFailback:        true,
			RecoverSuccessTimes: 1,
			ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
		}},
	}
	mock.setProxy("G", "Selector", "A")
	mock.setDelay("A", 0)
	mock.setDelay("B", 20)
	ctrl.Apply(ctx, spec, "sha-resume-probe-timeout", clashAPIInfo{Listen: server.URL}, false)
	for ctrl.StatusSnapshot().Groups[0].ActualNow != "A" {
		select {
		case <-ctx.Done():
			t.Fatal("initial reconcile timed out")
		case <-time.After(time.Millisecond):
		}
	}

	mock.setProxy("G", "Selector", "B")
	ticks.Add(61)
	ctrl.runOnce(ctx, false)
	if got := ctrl.StatusSnapshot().Groups[0].Mode; got != fallbackModeManualOverride {
		t.Fatalf("expected manual_override, got %s", got)
	}

	ticks.Add(11) // Expire B's cached sample without making the group due.
	reqCtx, closeReq := context.WithTimeout(ctx, 80*time.Millisecond)
	defer closeReq()
	req := httptest.NewRequest(http.MethodPost, "/v1/fallback/resume", strings.NewReader(`{"group":"G"}`)).WithContext(reqCtx)
	rec := httptest.NewRecorder()
	srv := &Server{supervisor: &Supervisor{fallback: ctrl}}
	srv.handleFallbackResume(rec, req)
	if rec.Code != http.StatusOK || reqCtx.Err() != nil {
		t.Fatalf("Resume exceeded the short budget or failed: HTTP %d %v %s", rec.Code, reqCtx.Err(), rec.Body)
	}
	var body struct {
		Resumed int
		Status  FallbackStatusSnapshot
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Resumed != 1 || len(body.Status.Groups) != 1 {
		t.Fatalf("unexpected response: %s (%v)", rec.Body, err)
	}
	st := body.Status.Groups[0]
	if st.Mode != fallbackModeFailover || st.ExpectedNow != "B" || st.ActualNow != "B" || st.LastReason != "manual_resumed" {
		t.Fatalf("expected automatic management of the live selection B, got %+v", st)
	}

	waitForCondition(t, time.Second, "background probe of A", sawProbe.Load)
	<-reqCtx.Done()
	close(releaseProbe)
	waitForCondition(t, time.Second, "background check of B after A times out", func() bool {
		return mock.getDelayCalls("B") == 2
	})
	if got := ctrl.StatusSnapshot().Groups[0].Mode; got != fallbackModeFailover || mock.getNow("G") != "B" {
		t.Fatalf("expected healthy backup B under automatic management, got mode=%s now=%s", got, mock.getNow("G"))
	}

	mock.setDelay("A", 20)
	ticks.Add(61)
	ctrl.runOnce(ctx, true)
	waitForFallbackPrimary(t, ctrl, mock, "G", "A")
}

func TestFallbackResumePreservesManualOverrideOnSnapshotTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mock := &mockClashServer{
		proxies:    map[string]clashProxyEntry{},
		delays:     map[string]int{},
		delayCalls: map[string]int{},
	}
	var slowSnap atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slowSnap.Load() && r.URL.Path == "/proxies" {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(4 * time.Second):
			}
		}
		mock.handle(w, r)
	}))
	defer server.Close()

	ctrl := NewFallbackController(nil)
	defer ctrl.Stop()

	base := time.Now()
	var ticks atomic.Int64
	ctrl.clock = func() time.Time { return base.Add(time.Duration(ticks.Load()) * time.Second) }

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{{
			Tag:                 "G",
			Kind:                "region",
			Members:             []string{"A", "B"},
			IntervalSec:         60,
			TimeoutMs:           5000,
			AutoFailback:        true,
			RecoverSuccessTimes: 1,
			ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
		}},
	}
	mock.setProxy("G", "Selector", "A")
	mock.setDelay("A", 20)
	mock.setDelay("B", 20)
	ctrl.Apply(ctx, spec, "sha-resume-snap-timeout", clashAPIInfo{Listen: server.URL}, false)
	for ctrl.StatusSnapshot().Groups[0].ActualNow != "A" {
		select {
		case <-ctx.Done():
			t.Fatal("initial reconcile timed out")
		case <-time.After(time.Millisecond):
		}
	}

	mock.setProxy("G", "Selector", "B")
	ticks.Add(61)
	ctrl.runOnce(ctx, false)
	if got := ctrl.StatusSnapshot().Groups[0].Mode; got != fallbackModeManualOverride {
		t.Fatalf("expected manual_override, got %s", got)
	}

	for _, invalid := range []string{"", "unknown"} {
		mock.setProxy("G", "Selector", invalid)
		if n, err := ctrl.Resume(ctx, "G"); err == nil || n != 0 || ctrl.StatusSnapshot().Groups[0].Mode != fallbackModeManualOverride {
			t.Fatalf("invalid selection %q must preserve manual_override: n=%d err=%v", invalid, n, err)
		}
	}
	mock.setProxy("G", "Selector", "B")
	slowSnap.Store(true)
	reqCtx, closeReq := context.WithTimeout(ctx, 5*time.Second)
	defer closeReq()
	n, err := ctrl.Resume(reqCtx, "G")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected inner snapshot DeadlineExceeded error, got n=%d err=%v", n, err)
	}
	if reqCtx.Err() != nil {
		t.Fatalf("expected inner 3s snapshot timeout before outer 5s deadline, outer err=%v", reqCtx.Err())
	}
	if n != 0 {
		t.Fatalf("expected resumed=0 on snapshot timeout, got %d", n)
	}
	st := ctrl.StatusSnapshot().Groups[0]
	if st.Mode != fallbackModeManualOverride || st.LastReason != "manual_override" {
		t.Fatalf("snapshot timeout must preserve manual_override, got mode=%s reason=%s", st.Mode, st.LastReason)
	}
}

func TestFallbackResumeStaysAutomaticOnBackgroundSelectFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	mock := &mockClashServer{
		proxies:    map[string]clashProxyEntry{},
		delays:     map[string]int{},
		delayCalls: map[string]int{},
	}
	var failSelect, attempted atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failSelect.Load() && r.Method == http.MethodPut && r.URL.Path == "/proxies/G" {
			attempted.Store(true)
			http.Error(w, "selector write failed", http.StatusInternalServerError)
			return
		}
		mock.handle(w, r)
	}))
	defer server.Close()

	ctrl := NewFallbackController(nil)
	defer ctrl.Stop()

	base := time.Now()
	var ticks atomic.Int64
	ctrl.clock = func() time.Time { return base.Add(time.Duration(ticks.Load()) * time.Second) }

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{{
			Tag:                 "G",
			Kind:                "region",
			Members:             []string{"A", "B"},
			IntervalSec:         60,
			AutoFailback:        true,
			RecoverSuccessTimes: 1,
			ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
		}},
	}
	mock.setProxy("G", "Selector", "A")
	mock.setDelay("A", 20)
	mock.setDelay("B", 20)
	ctrl.Apply(ctx, spec, "sha-resume-select-fail", clashAPIInfo{Listen: server.URL}, false)
	for ctrl.StatusSnapshot().Groups[0].ActualNow != "A" {
		select {
		case <-ctx.Done():
			t.Fatal("initial reconcile timed out")
		case <-time.After(time.Millisecond):
		}
	}

	mock.setProxy("G", "Selector", "B")
	ticks.Add(61)
	ctrl.runOnce(ctx, false)
	if got := ctrl.StatusSnapshot().Groups[0].Mode; got != fallbackModeManualOverride {
		t.Fatalf("expected manual_override, got %s", got)
	}

	failSelect.Store(true)
	n, err := ctrl.Resume(ctx, "G")
	if err != nil || n != 1 {
		t.Fatalf("Resume failed: n=%d err=%v", n, err)
	}
	waitForCondition(t, time.Second, "failed background PUT", attempted.Load)
	st := ctrl.StatusSnapshot().Groups[0]
	if st.Mode != fallbackModeFailover || st.ActualNow != "B" || st.ExpectedNow != "B" {
		t.Fatalf("select failure should keep B under automatic management: %+v", st)
	}
	failSelect.Store(false)
	ticks.Add(61)
	ctrl.runOnce(ctx, true)
	waitForFallbackPrimary(t, ctrl, mock, "G", "A")
}

func TestFallbackStalePeriodicSnapshotDoesNotRevertResume(t *testing.T) {
	runStaleCase := func(t *testing.T, forceAll bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		mock := &mockClashServer{
			proxies:    map[string]clashProxyEntry{},
			delays:     map[string]int{},
			delayCalls: map[string]int{},
		}
		var holdNext atomic.Bool
		captured := make(chan struct{})
		release := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/proxies" && holdNext.CompareAndSwap(true, false) {
				mock.mu.Lock()
				snap := make(map[string]clashProxyEntry, len(mock.proxies))
				for k, v := range mock.proxies {
					snap[k] = v
				}
				mock.mu.Unlock()
				close(captured)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				_ = json.NewEncoder(w).Encode(clashProxiesResp{Proxies: snap})
				return
			}
			mock.handle(w, r)
		}))
		defer server.Close()

		ctrl := NewFallbackController(nil)
		defer ctrl.Stop()

		base := time.Now()
		var ticks atomic.Int64
		ctrl.clock = func() time.Time { return base.Add(time.Duration(ticks.Load()) * time.Second) }

		spec := &fallbackspec.Spec{
			Version: 1,
			Groups: []fallbackspec.GroupSpec{{
				Tag:                 "G",
				Kind:                "region",
				Members:             []string{"A", "B"},
				IntervalSec:         60,
				AutoFailback:        true,
				RecoverSuccessTimes: 1,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			}},
		}
		mock.setProxy("G", "Selector", "A")
		mock.setDelay("A", 20)
		mock.setDelay("B", 20)
		ctrl.Apply(ctx, spec, "sha-stale-snap", clashAPIInfo{Listen: server.URL}, false)
		for ctrl.StatusSnapshot().Groups[0].ActualNow != "A" {
			select {
			case <-ctx.Done():
				t.Fatal("initial reconcile timed out")
			case <-time.After(time.Millisecond):
			}
		}

		mock.setProxy("G", "Selector", "B")
		ticks.Add(61)
		ctrl.runOnce(ctx, false)
		if got := ctrl.StatusSnapshot().Groups[0].Mode; got != fallbackModeManualOverride {
			t.Fatalf("expected manual_override, got %s", got)
		}

		holdNext.Store(true)
		ticks.Add(61)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ctrl.runOnce(ctx, forceAll)
		}()

		select {
		case <-captured:
		case <-ctx.Done():
			t.Fatal("periodic snapshot not captured")
		}

		n, err := ctrl.Resume(ctx, "G")
		if err != nil || n != 1 {
			close(release)
			t.Fatalf("Resume failed: n=%d err=%v selector=%s", n, err, mock.getNow("G"))
		}
		waitForFallbackPrimary(t, ctrl, mock, "G", "A")
		close(release)

		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("periodic runOnce did not return")
		}

		st := ctrl.StatusSnapshot().Groups[0]
		if st.Mode == fallbackModeManualOverride || st.ExpectedNow != "A" || st.ActualNow != "A" || mock.getNow("G") != "A" {
			t.Fatalf("stale periodic snapshot corrupted Resume result: mode=%s expected=%s actual=%s selector=%s",
				st.Mode, st.ExpectedNow, st.ActualNow, mock.getNow("G"))
		}
	}

	t.Run("scheduled_inflight_snapshot_vs_resume", func(t *testing.T) {
		runStaleCase(t, false)
	})

	t.Run("forced_inflight_snapshot_vs_resume", func(t *testing.T) {
		runStaleCase(t, true)
	})

	t.Run("cross_layer_parent_refreshes_after_child_layer", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		mock := &mockClashServer{
			proxies:    map[string]clashProxyEntry{},
			delays:     map[string]int{},
			delayCalls: map[string]int{},
		}
		var holdChildProbe atomic.Bool
		childProbing := make(chan struct{})
		releaseChild := make(chan struct{})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/proxies/c1/delay" && holdChildProbe.CompareAndSwap(true, false) {
				close(childProbing)
				select {
				case <-releaseChild:
				case <-r.Context().Done():
					return
				}
			}
			mock.handle(w, r)
		}))
		defer server.Close()

		ctrl := NewFallbackController(nil)
		defer ctrl.Stop()

		base := time.Now()
		var ticks atomic.Int64
		ctrl.clock = func() time.Time { return base.Add(time.Duration(ticks.Load()) * time.Second) }

		spec := &fallbackspec.Spec{
			Version: 1,
			Groups: []fallbackspec.GroupSpec{
				{Tag: "C", Kind: "region", Members: []string{"c1", "c2"}, IntervalSec: 60, AutoFailback: true, RecoverSuccessTimes: 1},
				{Tag: "P", Kind: "business", Members: []string{"C", "D"}, IntervalSec: 60, AutoFailback: true, RecoverSuccessTimes: 1, ManualOverrideMode: fallbackspec.ManualOverrideRescue},
			},
		}
		mock.setProxy("C", "Selector", "c1")
		mock.setProxy("P", "Selector", "C")
		mock.setDelay("c1", 20)
		mock.setDelay("c2", 20)
		mock.setDelay("D", 20)
		ctrl.Apply(ctx, spec, "sha-cross-layer-stale", clashAPIInfo{Listen: server.URL}, false)
		for {
			groups := ctrl.StatusSnapshot().Groups
			if len(groups) == 2 && groups[0].ActualNow == "c1" && groups[1].ActualNow == "C" {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("initial reconcile timed out")
			case <-time.After(time.Millisecond):
			}
		}

		// Put parent group P into manual_override on D.
		mock.setProxy("P", "Selector", "D")
		ticks.Add(61)
		ctrl.runOnce(ctx, false)
		var pMode string
		for _, g := range ctrl.StatusSnapshot().Groups {
			if g.Tag == "P" {
				pMode = g.Mode
			}
		}
		if pMode != fallbackModeManualOverride {
			t.Fatalf("expected P in manual_override, got %s", pMode)
		}

		// Start a forced periodic run: initial /proxies sees P->D, then Layer 0 pauses in C's probe.
		holdChildProbe.Store(true)
		ticks.Add(61)
		done := make(chan struct{})
		go func() {
			defer close(done)
			ctrl.runOnce(ctx, true)
		}()

		select {
		case <-childProbing:
		case <-ctx.Done():
			t.Fatal("child layer probe did not start")
		}

		// While Layer 0 is busy, Resume parent group P back to C.
		n, err := ctrl.Resume(ctx, "P")
		if err != nil || n != 1 {
			close(releaseChild)
			t.Fatalf("Resume(P) failed: n=%d err=%v selector=%s", n, err, mock.getNow("P"))
		}
		if mode := ctrl.StatusSnapshot().Groups[1].Mode; mode == fallbackModeManualOverride {
			t.Fatal("P still in manual_override")
		}
		close(releaseChild)

		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("cross-layer runOnce did not return")
		}

		for _, g := range ctrl.StatusSnapshot().Groups {
			if g.Tag == "P" {
				if g.Mode == fallbackModeManualOverride || g.ExpectedNow != "C" || g.ActualNow != "C" || mock.getNow("P") != "C" {
					t.Fatalf("cross-layer stale snapshot corrupted P after Resume: mode=%s expected=%s actual=%s selector=%s",
						g.Mode, g.ExpectedNow, g.ActualNow, mock.getNow("P"))
				}
			}
		}
	})
}

func TestFallbackImmediateResumeAfterManualSwitch(t *testing.T) {
	mock := newMockClashServer(t, "")
	mock.setProxy("us-region", "Selector", "US-1")
	mock.setProxy("US-1", "Trojan", "")
	mock.setProxy("US-2", "Trojan", "")
	mock.setDelay("US-1", 40)
	mock.setDelay("US-2", 80)

	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	ctrl := NewFallbackController(NewLogBuffer(100, ""))
	ctrl.clock = func() time.Time { return now }

	spec := &fallbackspec.Spec{
		Version: fallbackspec.SchemaVersion,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 "us-region",
				Kind:                "region",
				Members:             []string{"US-1", "US-2"},
				IntervalSec:         60,
				MaxFailedTimes:      2,
				RecoverSuccessTimes: 1,
				SwitchCooldownSec:   30,
				AutoFailback:        true,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-imm", clashAPIInfo{Listen: mock.srv.URL}, false)
	defer ctrl.Stop()
	waitForCondition(t, 2*time.Second, "initial reconcile (immediate resume)", func() bool {
		snap := ctrl.StatusSnapshot()
		return len(snap.Groups) == 1 && snap.Groups[0].LastReason != "initialized"
	})

	// User manually switches to US-2 in Clash API, and IMMEDIATELY calls Resume
	// BEFORE any periodic tick has observed the manual change.
	mock.setProxy("us-region", "Selector", "US-2")
	resumed, err := ctrl.Resume(ctx, "us-region")
	if err != nil {
		t.Fatalf("immediate Resume failed: %v", err)
	}
	if resumed != 1 {
		t.Fatalf("expected resumed=1, got %d", resumed)
	}
	snap := ctrl.StatusSnapshot()
	if len(snap.Groups) != 1 || snap.Groups[0].Mode == fallbackModeManualOverride {
		t.Fatalf("expected immediate Resume to exit manual_override in one call, got %+v", snap.Groups)
	}
	waitForFallbackPrimary(t, ctrl, mock, "us-region", "US-1")
}

func TestHandleFallbackResumeStrictValidation(t *testing.T) {
	_, _, udsClient, token, _ := startTestEnv(t, true)

	mockClash := newMockClashServer(t, "")
	mockClash.setProxy("us-group", "Selector", "US-1")
	mockClash.setProxy("US-1", "Trojan", "")
	mockClash.setProxy("US-2", "Trojan", "")
	mockClash.setDelay("US-1", 30)
	mockClash.setDelay("US-2", 60)

	cfg := `{"outbounds":[{"type":"selector","tag":"us-group","outbounds":["US-1","US-2"],"default":"US-1"},{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"clash_api":{"external_controller":"` + mockClash.srv.URL + `"}}}`
	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg,
		"fallback_spec": map[string]any{
			"version": 1,
			"groups":  []map[string]any{{"tag": "us-group", "kind": "region", "members": []string{"US-1", "US-2"}, "interval_sec": 30, "auto_failback": true}},
		},
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply failed (%d): %v", resp.StatusCode, r1)
	}

	postRaw := func(rawBody string) int {
		req, err := http.NewRequest(http.MethodPost, "http://unix/v1/fallback/resume", strings.NewReader(rawBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := udsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}

	// Strict validation: top-level null/non-object, unknown fields, trailing JSON, non-string/null/blank group -> 400.
	for _, bad := range []string{
		`null`,
		`  null  `,
		`[]`,
		`123`,
		`"us-group"`,
		`{"gruop":"us-group"}`,
		`{"group":42}`,
		`{"group":null}`,
		`{"group":"   "}`,
		`{"group":"us-group"}{"extra":1}`,
	} {
		if code := postRaw(bad); code != http.StatusBadRequest {
			t.Errorf("POST /v1/fallback/resume %s: got %d, want 400", bad, code)
		}
	}

	// Unknown group -> 404.
	if code := postRaw(`{"group":"NO-SUCH-GROUP"}`); code != http.StatusNotFound {
		t.Errorf("POST /v1/fallback/resume unknown group: got %d, want 404", code)
	}

	// Valid empty body and {} -> 200.
	for _, okBody := range []string{"", "   ", "{}"} {
		if code := postRaw(okBody); code != http.StatusOK {
			t.Errorf("POST /v1/fallback/resume %q: got %d, want 200", okBody, code)
		}
	}
}

func TestHandleFallbackResumeRejectsTopLevelNullAndPreservesManualOverride(t *testing.T) {
	_, sup, udsClient, token, _ := startTestEnv(t, true)

	mockClash := newMockClashServer(t, "")
	mockClash.setProxy("A", "Selector", "a1")
	mockClash.setProxy("B", "Selector", "b1")
	mockClash.setProxy("a1", "Trojan", "")
	mockClash.setProxy("a2", "Trojan", "")
	mockClash.setProxy("b1", "Trojan", "")
	mockClash.setProxy("b2", "Trojan", "")
	mockClash.setDelay("a1", 25)
	mockClash.setDelay("a2", 40)
	mockClash.setDelay("b1", 25)
	mockClash.setDelay("b2", 40)

	cfg := `{"outbounds":[{"type":"selector","tag":"A","outbounds":["a1","a2"],"default":"a1"},{"type":"selector","tag":"B","outbounds":["b1","b2"],"default":"b1"},{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"clash_api":{"external_controller":"` + mockClash.srv.URL + `"}}}`
	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg,
		"fallback_spec": map[string]any{
			"version": 1,
			"groups": []map[string]any{
				{"tag": "A", "kind": "region", "members": []string{"a1", "a2"}, "interval_sec": 60, "auto_failback": true, "recover_success_times": 1},
				{"tag": "B", "kind": "region", "members": []string{"b1", "b2"}, "interval_sec": 60, "auto_failback": true, "recover_success_times": 1},
			},
		},
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply failed (%d): %v", resp.StatusCode, r1)
	}

	waitForCondition(t, 2*time.Second, "initial fallback reconcile for A and B", func() bool {
		snap := sup.FallbackStatus()
		return snap.Enabled && len(snap.Groups) == 2 &&
			snap.Groups[0].LastReason != "initialized" &&
			snap.Groups[1].LastReason != "initialized"
	})

	groupModes := func() map[string]string {
		snap := sup.FallbackStatus()
		out := make(map[string]string, len(snap.Groups))
		for _, g := range snap.Groups {
			out[g.Tag] = g.Mode
		}
		return out
	}

	setBothManual := func() {
		mockClash.setProxy("A", "Selector", "a2")
		mockClash.setProxy("B", "Selector", "b2")
		sup.fallback.runOnce(context.Background(), true)
		modes := groupModes()
		if modes["A"] != fallbackModeManualOverride || modes["B"] != fallbackModeManualOverride {
			t.Fatalf("expected A and B in manual_override, got %v", modes)
		}
	}

	postResume := func(rawBody string) (int, map[string]any) {
		req, err := http.NewRequest(http.MethodPost, "http://unix/v1/fallback/resume", strings.NewReader(rawBody))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := udsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(res.Body).Decode(&body)
		return res.StatusCode, body
	}

	setBothManual()

	// Top-level null, non-object JSON, and {"group":null} must return 400 and leave both groups untouched.
	for _, bad := range []string{`null`, `  null  `, `[]`, `123`, `"A"`, `{"group":null}`} {
		code, _ := postResume(bad)
		if code != http.StatusBadRequest {
			t.Fatalf("POST /v1/fallback/resume %s: got %d, want 400", bad, code)
		}
		modes := groupModes()
		if modes["A"] != fallbackModeManualOverride || modes["B"] != fallbackModeManualOverride {
			t.Fatalf("after %s: expected A/B to stay manual_override, got %v", bad, modes)
		}
		if mockClash.getNow("A") != "a2" || mockClash.getNow("B") != "b2" {
			t.Fatalf("after %s: expected selectors A=a2, B=b2, got A=%s, B=%s", bad, mockClash.getNow("A"), mockClash.getNow("B"))
		}
	}

	// Targeted resume {"group":"A"} -> 200, resumed=1, only A switches back to a1/auto.
	code, body := postResume(`{"group":"A"}`)
	if code != http.StatusOK || body["resumed"] != float64(1) {
		t.Fatalf(`POST {"group":"A"}: got %d %v, want 200 resumed=1`, code, body)
	}
	waitForFallbackPrimary(t, sup.fallback, mockClash, "A", "a1")
	modes := groupModes()
	if modes["A"] != fallbackModeAuto || modes["B"] != fallbackModeManualOverride {
		t.Fatalf(`after {"group":"A"}: got modes %v, want A=auto B=manual_override`, modes)
	}
	if mockClash.getNow("A") != "a1" || mockClash.getNow("B") != "b2" {
		t.Fatalf(`after {"group":"A"}: got selectors A=%s B=%s, want a1/b2`, mockClash.getNow("A"), mockClash.getNow("B"))
	}

	for _, raw := range []string{"{}", ""} {
		setBothManual()
		code, body = postResume(raw)
		if code != http.StatusOK || body["resumed"] != float64(2) {
			t.Fatalf("POST %q: got %d %v, want 200 resumed=2", raw, code, body)
		}
		modes = groupModes()
		if modes["A"] == fallbackModeManualOverride || modes["B"] == fallbackModeManualOverride {
			t.Fatalf("after %q: got modes %v, want both under automatic management", raw, modes)
		}
		waitForFallbackPrimary(t, sup.fallback, mockClash, "A", "a1")
		waitForFallbackPrimary(t, sup.fallback, mockClash, "B", "b1")
	}
}

func TestApplyRejectsSelfReferentialFallbackSpec(t *testing.T) {
	_, sup, udsClient, token, _ := startTestEnv(t, true)

	mockClash := newMockClashServer(t, "")
	mockClash.setProxy("G", "Selector", "n1")
	mockClash.setProxy("n1", "Trojan", "")
	mockClash.setProxy("n2", "Trojan", "")
	mockClash.setDelay("n1", 0) // unhealthy primary
	mockClash.setDelay("n2", 25)

	cfg := `{"outbounds":[{"type":"selector","tag":"G","outbounds":["n1","n2"],"default":"n1"},{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"clash_api":{"external_controller":"` + mockClash.srv.URL + `"}}}`

	// Self-referential sidecar [n1, G, n2] must be rejected with 422 VAL_FALLBACK_SPEC_INVALID
	// and must not activate a broken fallback controller.
	resp, body := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg,
		"fallback_spec": map[string]any{
			"version": 1,
			"groups": []map[string]any{
				{"tag": "G", "kind": "region", "members": []string{"n1", "G", "n2"}, "interval_sec": 30, "auto_failback": true},
			},
		},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("self-cycle apply: got HTTP %d (%v), want 422", resp.StatusCode, body)
	}
	if body["error_code"] != "VAL_FALLBACK_SPEC_INVALID" {
		t.Fatalf("self-cycle apply: got error_code=%v, want VAL_FALLBACK_SPEC_INVALID", body["error_code"])
	}
	if snap := sup.FallbackStatus(); snap.Enabled {
		t.Fatalf("self-cycle apply must not activate fallback controller, got %+v", snap)
	}

	// Control case: valid sidecar [n1, n2] succeeds with 200 and enables the controller.
	resp2, body2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg,
		"fallback_spec": map[string]any{
			"version": 1,
			"groups": []map[string]any{
				{"tag": "G", "kind": "region", "members": []string{"n1", "n2"}, "interval_sec": 30, "auto_failback": true},
			},
		},
	})
	if resp2.StatusCode != http.StatusOK || body2["ok"] != true {
		t.Fatalf("valid control apply failed (%d): %v", resp2.StatusCode, body2)
	}
	if snap := sup.FallbackStatus(); !snap.Enabled || len(snap.Groups) != 1 || snap.Groups[0].Tag != "G" {
		t.Fatalf("valid control apply did not enable fallback controller cleanly: %+v", snap)
	}
}

func TestLoadFallbackSpecRejectsEmptySHAAndApplyRejectsCycle(t *testing.T) {
	dir := t.TempDir()
	specPath := filepath.Join(dir, ".fallback_spec.json")
	raw := `{"version":1,"groups":[{"tag":"US","kind":"region","members":["US-1"],"interval_sec":30}]}`
	if err := os.WriteFile(specPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadFallbackSpec(specPath, "expected-sha"); got != nil {
		t.Fatalf("expected loadFallbackSpec to reject empty config_sha256 when expectedConfigSHA is non-empty, got %+v", got)
	}

	ctrl := NewFallbackController(NewLogBuffer(50, ""))
	cyclic := &fallbackspec.Spec{
		Version: fallbackspec.SchemaVersion,
		Groups: []fallbackspec.GroupSpec{
			{Tag: "A", Kind: "scene", Members: []string{"B"}},
			{Tag: "B", Kind: "scene", Members: []string{"A"}},
		},
	}
	ctrl.Apply(context.Background(), cyclic, "sha-cycle", clashAPIInfo{Listen: "127.0.0.1:9090"}, false)
	defer ctrl.Stop()
	snap := ctrl.StatusSnapshot()
	if snap.Enabled || snap.Reason != "invalid_fallback_cycle" {
		t.Fatalf("expected controller disabled with invalid_fallback_cycle, got %+v", snap)
	}
}
