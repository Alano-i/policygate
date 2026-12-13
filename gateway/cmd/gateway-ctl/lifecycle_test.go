package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func installFakeIP(t *testing.T, dir, iface string) {
	t.Helper()
	t.Setenv("FAKE_NET", dir)
	t.Setenv("FAKE_DEV", iface)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeTestFile(t, filepath.Join(dir, "ip"), `#!/bin/sh
case "$*" in
 "-4 -N rule show")
 echo '1000: from all fwmark 0x1/0x1 lookup 100'
 echo '1100: from all fwmark 0x2/0x2 lookup 101' ;;
 "-4 route show table 100") echo 'local default dev lo scope host' ;;
 "-4 route show table 101") test -f "$FAKE_NET/route" && echo "default dev $FAKE_DEV scope link" ;;
 *) exit 1 ;;
esac
`, 0755)
}

func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatal("condition did not become true")
}

func TestTunEveryGenerationAndMissingRoute(t *testing.T) {
	dir := t.TempDir()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			name = iface.Name
			break
		}
	}
	if name == "" {
		t.Fatal("missing loopback")
	}
	installFakeIP(t, dir, name)
	cfg := Config{SingBoxBin: writeFakeSingBox(t, dir), ConfigPath: filepath.Join(dir, "config.json"), BootstrapConfig: "../../bootstrap-config.json", NetworkMode: "side_router", ProxyEngine: "tun", TunIface: name, StabilityWindow: 50 * time.Millisecond, ProbeInterval: 10 * time.Millisecond}
	hook := filepath.Join(dir, "hook")
	writeTestFile(t, hook, `#!/bin/sh
echo "$1" >> "$FAKE_NET/actions"
if [ "$1" = tun-route ]; then
 if [ -f "$FAKE_NET/fail" ]; then
 rm -f "$FAKE_NET/fail" "$FAKE_NET/route"
 else
 touch "$FAKE_NET/route"
 fi
fi
`, 0755)
	logs := NewLogBuffer(100)
	s := NewSupervisor(cfg, logs, NewDataplaneHook(hook, logs))
	ctx := context.Background()
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.currentActivePath())
	if err != nil || !strings.Contains(string(raw), `"interface_name": "`+name+`"`) || strings.Contains(string(raw), `"tproxy"`) {
		t.Fatalf("invalid bootstrap %s %v", raw, err)
	}
	// The fake process has no controller. Use the controller-free bootstrap for all launches.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "experimental")
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, s.currentActivePath(), string(raw), 0600)
	if err := s.loadConfigMetadata(s.currentActivePath()); err != nil {
		t.Fatal(err)
	}
	if err := s.startGateway(); err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(ctx)
	if res, code := s.ApplyConfig(ctx, string(raw), "A", time.Second); code != 200 {
		t.Fatal(res)
	}
	if res, code := s.Rollback(ctx, time.Second); code != 200 {
		t.Fatal(res)
	}
	writeTestFile(t, filepath.Join(dir, "fail"), "", 0600)
	if res, code := s.ApplyConfig(ctx, string(raw), "B", time.Second); code != 500 || !res.RolledBack {
		t.Fatal(res)
	}
	waitUntil(t, func() bool { return s.HealthSnapshot(ctx)["status"] == "ready" })
	if err := os.Remove(filepath.Join(dir, "route")); err != nil {
		t.Fatal(err)
	}
	if s.HealthSnapshot(ctx)["status"] != "degraded" {
		t.Fatal("missing route passed readiness")
	}
	s.mu.Lock()
	proc := s.cmd.Process
	s.mu.Unlock()
	if err := proc.Kill(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return s.CurrentPID() != proc.Pid && s.HealthSnapshot(ctx)["status"] == "ready" })
	actions, err := os.ReadFile(filepath.Join(dir, "actions"))
	if err != nil || strings.Count(string(actions), "tun-route") != 6 {
		t.Fatalf("unexpected hook calls %q %v", actions, err)
	}
}

func TestShutdownCancelsStream(t *testing.T) {
	_, s, c, token, _ := startTestEnv(t, true)
	req, err := http.NewRequest("GET", "http://gateway-ctl.local/v1/logs?stream=sse", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	s.BeginShutdown()
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, resp.Body); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("SSE blocked drain")
	}
}

func TestCleanupOnPartialFailureAndExpiredShutdown(t *testing.T) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "hook")
	log := filepath.Join(dir, "calls")
	t.Setenv("CALLS", log)
	writeTestFile(t, hook, "#!/bin/sh\necho \"$1\" >> \"$CALLS\"\nexit 1\n", 0755)
	logs := NewLogBuffer(50)
	newSup := func() *Supervisor { return NewSupervisor(Config{}, logs, NewDataplaneHook(hook, logs)) }
	if err := newSup().startGateway(); err == nil {
		t.Fatal("partial apply accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	newSup().Shutdown(ctx)
	data, err := os.ReadFile(log)
	if err != nil || string(data) != "apply\nclear\nclear\n" {
		t.Fatalf("cleanup calls %q %v", data, err)
	}
	if !strings.Contains(fmt.Sprint(logs.Query("agent", "error", 20)), "cleanup failed") {
		t.Fatal("cleanup error hidden")
	}
}

func TestReloadExitReconcilesAndRejectsStaleTimer(t *testing.T) {
	_, s, _, _, _ := startTestEnv(t, true)
	waitUntil(t, func() bool { return s.HealthSnapshot(context.Background())["status"] == "ready" })
	path := s.currentActivePath()
	writeTestFile(t, path, `{"__crash_on_run__": true}`, 0600)
	if _, code := s.Reload(context.Background(), time.Second); code != 500 {
		t.Fatal(code)
	}
	// Simulate a fired timer stalled behind maintenance, then another maintenance
	// exit with a different outstanding retry. Both generations have PID zero.
	writeTestFile(t, path, "{}", 0600)
	s.applyMu.Lock()
	s.mu.Lock()
	old := s.generation
	queued := s.restartTimer != nil
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.restartGeneration(old); close(done) }()
	s.setManagedPause(true)
	s.setManagedPause(false)
	s.applyMu.Unlock()
	<-done
	if !queued || s.CurrentPID() != 0 {
		t.Fatal("missing backoff or stale timer started child")
	}
	waitUntil(t, func() bool { return s.CurrentPID() > 0 })
	pid := s.CurrentPID()
	s.restartGeneration(old)
	if s.CurrentPID() != pid {
		t.Fatal("stale callback replaced healthy child")
	}
	s.BeginShutdown()
	s.restartGeneration(old)
	if s.CurrentPID() != pid {
		t.Fatal("unexpected spawn during shutdown")
	}
}

func TestFailClosedAndVerifiedBackupFallback(t *testing.T) {
	_, s, _, _, _ := startTestEnv(t, true)
	ctx := context.Background()
	path := s.currentActivePath()
	pid := s.CurrentPID()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if _, code := s.ApplyConfig(ctx, "{}", "B", time.Second); code != 500 || s.CurrentPID() != pid || fileExists(s.cfg.ConfigPath) {
			t.Fatal("replaced process without valid backup")
		}
	}
	check()
	writeTestFile(t, path, "", 0600)
	writeTestFile(t, s.cfg.LKGPath(), `{"__fail_check__": true}`, 0600)
	check()
	writeTestFile(t, s.cfg.LKGPath(), "{}", 0600)
	writeTestFile(t, s.cfg.LKGPath()+".commit", "A", 0600)
	res, code := s.ApplyConfig(ctx, `{"__crash_on_run__": true}`, "B", time.Second)
	if code != 500 || !res.RolledBack || s.CurrentPID() == 0 {
		t.Fatal(res)
	}
	assertSnapshot(t, s, "{}", "A")
}

func assertSnapshot(t *testing.T, s *Supervisor, raw, commit string) {
	t.Helper()
	data, err := os.ReadFile(s.cfg.ConfigPath)
	meta, mErr := os.ReadFile(s.cfg.CommitMetaPath())
	active := s.InfoSnapshot("", "")["active_config"].(ActiveConfigInfo)
	if err != nil || string(data) != raw || active.CommitSHA != commit || strings.TrimSpace(string(meta)) != commit || (commit == "" && !os.IsNotExist(mErr)) {
		t.Fatalf("snapshot mismatch: %s %s %+v %v %v", data, meta, active, err, mErr)
	}
}

func TestRollbackCommitAndUnknownCommit(t *testing.T) {
	_, s, _, _, _ := startTestEnv(t, true)
	ctx := context.Background()
	for _, v := range []string{"A", "B"} {
		if _, code := s.ApplyConfig(ctx, fmt.Sprintf(`{"version":"%s"}`, v), v, time.Second); code != 200 {
			t.Fatal(code)
		}
	}
	if _, code := s.Rollback(ctx, time.Second); code != 200 {
		t.Fatal(code)
	}
	assertSnapshot(t, s, `{"version":"A"}`, "A")
	// The candidate's tiny verification window must not be reused for recovery.
	if res, code := s.ApplyConfig(ctx, "{}", "short", time.Millisecond); code != 500 || !res.RolledBack || s.CurrentPID() == 0 {
		t.Fatal(res)
	}
	assertSnapshot(t, s, `{"version":"A"}`, "A")
	if _, code := s.ApplyConfig(ctx, "{}", "", time.Second); code != 200 {
		t.Fatal(code)
	}
	assertSnapshot(t, s, "{}", "")
}

func TestCancelledApplyStillRecovers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel(); w.WriteHeader(503) }))
	defer ctl.Close()
	dir := t.TempDir()
	cfg := Config{NetworkMode: "none", ConfigPath: filepath.Join(dir, "config.json"), SingBoxBin: writeFakeSingBox(t, dir), ProbeInterval: 10 * time.Millisecond, StabilityWindow: 50 * time.Millisecond}
	writeTestFile(t, cfg.ConfigPath, "{}", 0600)
	s := NewSupervisor(cfg, NewLogBuffer(50), nil)
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(context.Background())
	waitUntil(t, func() bool { return s.HealthSnapshot(ctx)["status"] == "ready" })
	res, code := s.ApplyConfig(ctx, fmt.Sprintf(`{"experimental":{"clash_api":{"external_controller":%q}}}`, ctl.URL), "B", time.Second)
	if ctx.Err() == nil || code != 500 || !res.RolledBack || s.CurrentPID() == 0 {
		t.Fatal(res)
	}
	assertSnapshot(t, s, "{}", "")
}

func TestReadinessRequiresConfiguredController(t *testing.T) {
	_, s, c, _, _ := startTestEnv(t, false)
	time.Sleep(s.cfg.StabilityWindow)
	resp, body := doAuthedJSON(t, c, "GET", "/v1/healthz", "", nil)
	if resp.StatusCode != 200 || body["status"] != "degraded" {
		t.Fatal(body)
	}
	resp, body = doAuthedJSON(t, c, "GET", "/v1/readyz", "", nil)
	if resp.StatusCode != 503 || body["ok"] != false || executeHealthcheck(s.cfg) == 0 {
		t.Fatal(body)
	}
}

func TestStrictPolicyRuleAndRoute(t *testing.T) {
	cfg := Config{NetworkMode: "side_router", ProxyEngine: "tproxy"}
	snap := diagProbeSnapshot{IsLinux: true, HookInstalled: true, NFTTablesRaw: "table inet policygate_tproxy", TProxyRoute: true}
	for _, rule := range []string{"2000: from all fwmark 0x1000/0x1000 lookup 90", "1000: from all fwmark 0x1/0x2 lookup 100", "1000: from all fwmark 0x1 lookup 100", "1000: from all fwmark 0x1/0x1 lookup 101", "1100: from all fwmark 0x1/0x1 lookup 100"} {
		snap.IPRulesRaw = rule
		if got := evaluateDiagnostics(cfg, snap).Dataplane; got.TProxyRulePresent || got.Status == "ok" {
			t.Fatal(rule)
		}
	}
	snap.IPRulesRaw = "1000: from all fwmark 0x0001/0x0001 lookup 100"
	snap.TProxyRoute = false
	if got := evaluateDiagnostics(cfg, snap).Dataplane; !got.TProxyRulePresent || got.Status != "warn" {
		t.Fatal(got)
	}
}

func TestValidationDoesNotRetainCandidates(t *testing.T) {
	_, s, c, token, _ := startTestEnv(t, true)
	secrets := func() string { s.logs.mu.RLock(); defer s.logs.mu.RUnlock(); return strings.Join(s.logs.secrets, ",") }
	before := secrets()
	for i := 0; i < 12; i++ {
		cfg := fmt.Sprintf(`{"experimental":{"clash_api":{"secret":"candidate-%d"}}}`, i)
		_, body := doAuthedJSON(t, c, "POST", "/v1/validate", token, ValidateRequest{ConfigJSON: cfg})
		if body["ok"] != true {
			t.Fatal(body)
		}
	}
	if secrets() != before {
		t.Fatal("validation retained credentials")
	}
	for _, v := range []string{"alpha", "beta", "gamma"} {
		if _, code := s.ApplyConfig(context.Background(), fmt.Sprintf(`{"experimental":{"clash_api":{"secret":%q}}}`, v), v, time.Second); code != 200 {
			t.Fatal(code)
		}
	}
	if secrets() != token+",gamma,beta" {
		t.Fatal("unexpected redaction generations")
	}
}

func TestPreviousTokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "previous")
	writeTestFile(t, path, "prior\n", 0600)
	t.Setenv("GATEWAY_CTL_TOKEN_PREV_FILE", path)
	t.Setenv("GATEWAY_CTL_TOKEN_PREV", "")
	if LoadConfig().PrevToken != "prior" {
		t.Fatal("previous file ignored")
	}
	t.Setenv("GATEWAY_CTL_TOKEN_PREV", "override")
	if LoadConfig().PrevToken != "override" {
		t.Fatal("inline previous token ignored")
	}
}

func TestScopedCheckOutput(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "checker")
	writeTestFile(t, bin, `#!/bin/sh
 echo 'WARN unexpected candidate-one'
 echo 'WARN unexpected candidate-two' >&2
 if grep -q reject "$3"; then exit 1; fi
`, 0755)
	logs := NewLogBuffer(10)
	s := NewSupervisor(Config{SingBoxBin: bin}, logs, nil)
	defer s.cancel()
	for _, reject := range []bool{true, false} {
		candidate := `{"experimental":{"clash_api":{"secret":"candidate-one"}},"outbounds":[{"password":"candidate-two"}]}`
		if reject {
			candidate = strings.Replace(candidate, "outbounds", "reject", 1)
		}
		res := s.ValidateConfig(context.Background(), candidate, false)
		data, err := json.Marshal(res)
		if err != nil || res.OK == reject || strings.Contains(string(data), "candidate-") || strings.Count(string(data), "***") != 2 || len(logs.secrets) != 0 {
			t.Fatal(string(data), err)
		}
	}
}

func TestInterruptedSnapshotFinalizesCommit(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{ConfigPath: filepath.Join(dir, "config.json"), SingBoxBin: writeFakeSingBox(t, dir)}
	raw := []byte("{}")
	writeTestFile(t, cfg.ConfigPath, string(raw), 0600)
	writeTestFile(t, cfg.CommitMetaPath(), "old", 0600)
	pending, err := json.Marshal(commitIntent{fmt.Sprintf("%x", sha256.Sum256(raw)), "restored"})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, cfg.CommitMetaPath()+".pending", string(pending), 0600)
	s := NewSupervisor(cfg, NewLogBuffer(10), nil)
	defer s.cancel()
	if err := s.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertSnapshot(t, s, "{}", "restored")
}
