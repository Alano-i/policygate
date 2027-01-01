package gateway

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoadConfigDataplaneWatchInterval(t *testing.T) {
	t.Run("default 5s", func(t *testing.T) {
		t.Setenv("GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC", "")
		cfg := LoadConfig()
		if cfg.DataplaneWatchInterval != 5*time.Second {
			t.Fatalf("got %v, want 5s", cfg.DataplaneWatchInterval)
		}
	})
	t.Run("zero disables watcher", func(t *testing.T) {
		t.Setenv("GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC", "0")
		cfg := LoadConfig()
		if cfg.DataplaneWatchInterval != 0 {
			t.Fatalf("got %v, want 0", cfg.DataplaneWatchInterval)
		}
	})
	t.Run("positive override", func(t *testing.T) {
		t.Setenv("GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC", "12")
		cfg := LoadConfig()
		if cfg.DataplaneWatchInterval != 12*time.Second {
			t.Fatalf("got %v, want 12s", cfg.DataplaneWatchInterval)
		}
	})
	t.Run("invalid falls back to default", func(t *testing.T) {
		for _, bad := range []string{"-3", "abc"} {
			t.Setenv("GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC", bad)
			cfg := LoadConfig()
			if cfg.DataplaneWatchInterval != 5*time.Second {
				t.Fatalf("input %q: got %v, want 5s", bad, cfg.DataplaneWatchInterval)
			}
		}
	})
}

func TestNextDataplaneWatchBackoff(t *testing.T) {
	base := 5 * time.Second
	want := []time.Duration{
		5 * time.Second,
		10 * time.Second,
		20 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for i, exp := range want {
		if got := nextDataplaneWatchBackoff(base, i+1); got != exp {
			t.Fatalf("failures=%d: got %v, want %v", i+1, got, exp)
		}
	}
}

func TestDataplaneWatcherRecoversDrift(t *testing.T) {
	dir := t.TempDir()
	actionsPath := filepath.Join(dir, "actions.log")
	hookPath := filepath.Join(dir, "hook.sh")
	writeTestFile(t, hookPath, `#!/bin/sh
echo "$1" >> "`+actionsPath+`"
if [ "$1" = "reconcile" ]; then
  touch "`+filepath.Join(dir, "reconciled")+`"
fi
`, 0o755)

	logs := NewLogBuffer(128)
	hook := NewDataplaneHook(hookPath, logs)
	hook.NetworkMode = "pbr_return"
	cfg := Config{
		SingBoxBin:             writeFakeSingBox(t, dir),
		ConfigPath:             filepath.Join(dir, "config.json"),
		BootstrapConfig:        "../../bootstrap-config.json",
		NetworkMode:            "pbr_return",
		ProxyEngine:            "tproxy",
		StabilityWindow:        20 * time.Millisecond,
		ProbeInterval:          10 * time.Millisecond,
		DataplaneWatchInterval: 25 * time.Millisecond,
	}
	sup := NewSupervisor(cfg, logs, hook)
	var ready atomic.Bool
	ready.Store(true)
	sup.dataplaneReadyFn = func(_ context.Context, _ Config) bool {
		if _, err := os.Stat(filepath.Join(dir, "reconciled")); err == nil {
			ready.Store(true)
		}
		return ready.Load()
	}

	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer sup.Shutdown(context.Background())

	initialPID := sup.CurrentPID()
	if initialPID == 0 {
		t.Fatal("expected running sing-box PID")
	}

	sup.StartDataplaneWatcher()
	// Calling StartDataplaneWatcher twice must be idempotent.
	sup.StartDataplaneWatcher()

	time.Sleep(60 * time.Millisecond)
	if _, err := os.Stat(actionsPath); err == nil {
		t.Fatalf("expected no reconcile while dataplane is ready")
	}

	// Simulate kernel flushing table 90 on carrier bounce.
	ready.Store(false)

	waitUntil(t, func() bool { return ready.Load() })
	if gotPID := sup.CurrentPID(); gotPID != initialPID {
		t.Fatalf("reconcile must not restart sing-box: pid changed %d -> %d", initialPID, gotPID)
	}
	raw, err := os.ReadFile(actionsPath)
	if err != nil {
		t.Fatalf("read actions: %v", err)
	}
	if strings.Count(string(raw), "reconcile") < 1 {
		t.Fatalf("expected reconcile action, got %q", string(raw))
	}
}

func TestDataplaneWatcherSlowCheck(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GATEWAY_DATAPLANE_STATE_DIR", dir)
	t.Setenv("GATEWAY_LAN_IP", "")
	writeTestFile(t, filepath.Join(dir, "ip"), `#!/bin/sh
echo "2: lan0 inet 192.168.1.1/24"
`, 0755)
	writeTestFile(t, filepath.Join(dir, "nft"), `#!/bin/sh
[ "$*" = "-j list tables" ] || exit 2
echo probe >> "$GATEWAY_DATAPLANE_STATE_DIR/probes"
cd "$GATEWAY_DATAPLANE_STATE_DIR" || exit 1
if [ ! -f actions ]; then
  case "$SCENARIO" in
    denied) echo "Operation not permitted" >&2; exit 1 ;;
    timeout) exec sleep 8 ;;
    invalid) echo '{}'; exit 0 ;;
    incomplete) echo '{"nftables":[{"table":{"family":"inet"}}]}'; exit 0 ;;
    no-pbr) echo '{"nftables":[{"table":{"family":"inet","name":"policygate_tproxy"}}]}'; exit 0 ;;
    no-tproxy) echo '{"nftables":[{"table":{"family":"inet","name":"policygate_pbr"}},{"table":{"family":"ip","name":"policygate_tproxy"}}]}'; exit 0 ;;
  esac
fi
echo '{"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{"family":"inet","name":"policygate_pbr"}},{"table":{"family":"inet","name":"policygate_tproxy"}}]}'
`, 0755)
	hookPath := filepath.Join(dir, "hook.sh")
	writeTestFile(t, hookPath, `#!/bin/sh
echo "$1" >> "$GATEWAY_DATAPLANE_STATE_DIR/actions"
echo 'transit0 lan0' > "$GATEWAY_DATAPLANE_STATE_DIR/dataplane-ifaces.state"
`, 0755)
	logs := NewLogBuffer(64)
	cfg := Config{
		SingBoxBin: writeFakeSingBox(t, dir), ConfigPath: filepath.Join(dir, "config.json"),
		BootstrapConfig: "../../bootstrap-config.json", NetworkMode: "pbr_return", ProxyEngine: "tproxy",
		TransitIface: "transit0", LANIface: "auto",
	}
	sup := NewSupervisor(cfg, logs, NewDataplaneHook(hookPath, logs))
	sup.dataplaneReadyFn = func(context.Context, Config) bool { return true }
	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sup.Start(); err != nil {
		t.Fatal(err)
	}
	defer sup.Shutdown(context.Background())
	pid := sup.CurrentPID()
	for i := 0; i < 12; i++ {
		if err := sup.reconcileDataplaneOnce(false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "probes")); !os.IsNotExist(err) {
		t.Fatal("fast ticks must not invoke nft")
	}
	for _, tc := range []struct {
		scenario     string
		repair, warn bool
	}{
		{"healthy", false, false}, {"no-pbr", true, false}, {"no-tproxy", true, false},
		{"renamed-lan", true, false}, {"denied", false, true}, {"timeout", false, true}, {"invalid", false, true}, {"incomplete", false, true},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			t.Setenv("SCENARIO", tc.scenario)
			actions := filepath.Join(dir, "actions")
			_ = os.Remove(actions)
			if tc.scenario == "renamed-lan" {
				writeTestFile(t, filepath.Join(dir, "dataplane-ifaces.state"), "transit0 old-lan\n", 0600)
			}
			before := len(logs.Query("", "warn", 0))
			if err := sup.reconcileDataplaneOnce(true); err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.repair {
				want = "reconcile\n"
			}
			raw, _ := os.ReadFile(actions)
			if string(raw) != want || pid == 0 || sup.CurrentPID() != pid {
				t.Fatalf("actions=%q, want %q, sing-box PID %d -> %d", raw, want, pid, sup.CurrentPID())
			}
			if (len(logs.Query("", "warn", 0)) > before) != tc.warn {
				t.Fatalf("expected warn=%t, logs: %+v", tc.warn, logs.Query("", "", 0))
			}
		})
	}
}

func TestDataplaneWatcherFailureBackoffAndRecovery(t *testing.T) {
	dir := t.TempDir()
	failMarker := filepath.Join(dir, "fail_reconcile")
	writeTestFile(t, failMarker, "1\n", 0o600)
	attemptsPath := filepath.Join(dir, "attempts.log")
	hookPath := filepath.Join(dir, "hook.sh")
	writeTestFile(t, hookPath, `#!/bin/sh
if [ "$1" = "reconcile" ]; then
  echo "reconcile" >> "`+attemptsPath+`"
  if [ -f "`+failMarker+`" ]; then
    echo "Error: Nexthop has invalid gateway." >&2
    exit 2
  fi
  touch "`+filepath.Join(dir, "recovered")+`"
fi
`, 0o755)

	logs := NewLogBuffer(128)
	hook := NewDataplaneHook(hookPath, logs)
	hook.NetworkMode = "pbr_return"
	cfg := Config{
		SingBoxBin:             writeFakeSingBox(t, dir),
		ConfigPath:             filepath.Join(dir, "config.json"),
		BootstrapConfig:        "../../bootstrap-config.json",
		NetworkMode:            "pbr_return",
		ProxyEngine:            "tproxy",
		StabilityWindow:        20 * time.Millisecond,
		ProbeInterval:          10 * time.Millisecond,
		DataplaneWatchInterval: 30 * time.Millisecond,
	}
	sup := NewSupervisor(cfg, logs, hook)
	sup.dataplaneReadyFn = func(_ context.Context, _ Config) bool {
		_, err := os.Stat(filepath.Join(dir, "recovered"))
		return err == nil
	}

	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer sup.Shutdown(context.Background())

	initialPID := sup.CurrentPID()
	sup.StartDataplaneWatcher()

	waitUntil(t, func() bool {
		raw, err := os.ReadFile(attemptsPath)
		return err == nil && strings.Count(string(raw), "reconcile") >= 2
	})
	if gotPID := sup.CurrentPID(); gotPID != initialPID {
		t.Fatalf("failed reconcile must not kill sing-box: pid %d -> %d", initialPID, gotPID)
	}

	// Simulate transit carrier coming back up; next reconcile succeeds.
	if err := os.Remove(failMarker); err != nil {
		t.Fatalf("remove fail marker: %v", err)
	}
	waitUntil(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, "recovered"))
		return err == nil
	})
	if gotPID := sup.CurrentPID(); gotPID != initialPID {
		t.Fatalf("sing-box pid changed during recovery: %d -> %d", initialPID, gotPID)
	}
}

func TestDataplaneWatcherSkipsWhenPausedOrStopped(t *testing.T) {
	dir := t.TempDir()
	actionsPath := filepath.Join(dir, "actions.log")
	hookPath := filepath.Join(dir, "hook.sh")
	writeTestFile(t, hookPath, `#!/bin/sh
echo "$1" >> "`+actionsPath+`"
`, 0o755)

	logs := NewLogBuffer(64)
	hook := NewDataplaneHook(hookPath, logs)
	hook.NetworkMode = "pbr_return"
	cfg := Config{
		SingBoxBin:             writeFakeSingBox(t, dir),
		ConfigPath:             filepath.Join(dir, "config.json"),
		BootstrapConfig:        "../../bootstrap-config.json",
		NetworkMode:            "pbr_return",
		ProxyEngine:            "tproxy",
		DataplaneWatchInterval: 20 * time.Millisecond,
	}
	sup := NewSupervisor(cfg, logs, hook)
	sup.dataplaneReadyFn = func(_ context.Context, _ Config) bool { return false }

	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer sup.Shutdown(context.Background())

	sup.setManagedPause(true)
	sup.StartDataplaneWatcher()
	time.Sleep(80 * time.Millisecond)

	if raw, err := os.ReadFile(actionsPath); err == nil && strings.Contains(string(raw), "reconcile") {
		t.Fatalf("reconcile must not run during managedPause, got: %q", string(raw))
	}

	// Simulate stopped state before lifting pause.
	sup.mu.Lock()
	sup.stopped = true
	sup.managedPause = false
	sup.mu.Unlock()
	time.Sleep(60 * time.Millisecond)

	if raw, err := os.ReadFile(actionsPath); err == nil && strings.Contains(string(raw), "reconcile") {
		t.Fatalf("reconcile must not run while stopped, got: %q", string(raw))
	}
}

func TestDataplaneWatcherShutdownRace(t *testing.T) {
	for iter := 0; iter < 5; iter++ {
		dir := t.TempDir()
		actionsPath := filepath.Join(dir, "actions.log")
		hookPath := filepath.Join(dir, "hook.sh")
		writeTestFile(t, hookPath, `#!/bin/sh
if [ "$1" = "reconcile" ]; then
  sleep 0.05
fi
echo "$1" >> "`+actionsPath+`"
`, 0o755)

		logs := NewLogBuffer(64)
		hook := NewDataplaneHook(hookPath, logs)
		hook.NetworkMode = "pbr_return"
		cfg := Config{
			SingBoxBin:             writeFakeSingBox(t, dir),
			ConfigPath:             filepath.Join(dir, "config.json"),
			BootstrapConfig:        "../../bootstrap-config.json",
			NetworkMode:            "pbr_return",
			ProxyEngine:            "tproxy",
			DataplaneWatchInterval: 10 * time.Millisecond,
		}
		sup := NewSupervisor(cfg, logs, hook)
		sup.dataplaneReadyFn = func(_ context.Context, _ Config) bool { return false }

		if err := sup.Initialize(context.Background()); err != nil {
			t.Fatalf("iter %d initialize: %v", iter, err)
		}
		if err := sup.Start(); err != nil {
			t.Fatalf("iter %d start: %v", iter, err)
		}

		sup.StartDataplaneWatcher()
		time.Sleep(25 * time.Millisecond)

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		sup.Shutdown(shutdownCtx)
		cancel()

		// Allow a brief settling window to catch any stray post-clear reconcile.
		time.Sleep(40 * time.Millisecond)

		raw, err := os.ReadFile(actionsPath)
		if err != nil {
			t.Fatalf("iter %d read actions: %v", iter, err)
		}
		lines := strings.Fields(string(raw))
		if len(lines) == 0 || lines[len(lines)-1] != "clear" {
			t.Fatalf("iter %d expected final action to be clear (no post-clear reconcile), got %v", iter, lines)
		}
	}
}

func TestDataplaneWatcherPostReconcileNotReadyBacksOff(t *testing.T) {
	dir := t.TempDir()
	attemptsPath := filepath.Join(dir, "attempts.log")
	hookPath := filepath.Join(dir, "hook.sh")
	// Simulate reconcile exiting 0 while kernel route remains linkdown.
	writeTestFile(t, hookPath, `#!/bin/sh
if [ "$1" = "reconcile" ]; then
  echo "reconcile" >> "`+attemptsPath+`"
fi
exit 0
`, 0o755)

	logs := NewLogBuffer(128)
	hook := NewDataplaneHook(hookPath, logs)
	hook.NetworkMode = "pbr_return"
	cfg := Config{
		SingBoxBin:             writeFakeSingBox(t, dir),
		ConfigPath:             filepath.Join(dir, "config.json"),
		BootstrapConfig:        "../../bootstrap-config.json",
		NetworkMode:            "pbr_return",
		ProxyEngine:            "tproxy",
		StabilityWindow:        20 * time.Millisecond,
		ProbeInterval:          10 * time.Millisecond,
		DataplaneWatchInterval: 60 * time.Millisecond,
	}
	sup := NewSupervisor(cfg, logs, hook)
	var ready atomic.Bool
	ready.Store(false)
	sup.dataplaneReadyFn = func(_ context.Context, _ Config) bool {
		return ready.Load()
	}

	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer sup.Shutdown(context.Background())

	// First execution of a new script can take hundreds of milliseconds on
	// macOS. Exclude that one-time cost from the backoff measurement. The
	// fixture records only "reconcile", so this cannot count as an attempt.
	if err := hook.Run(context.Background(), "check"); err != nil {
		t.Fatal(err)
	}
	initialPID := sup.CurrentPID()
	start := time.Now()
	sup.StartDataplaneWatcher()

	// Process launch can itself take hundreds of milliseconds. Check the
	// minimum elapsed delay for three attempts (60 + 60 + 120 ms).
	var attempts int
	waitUntil(t, func() bool {
		raw, _ := os.ReadFile(attemptsPath)
		attempts = strings.Count(string(raw), "reconcile")
		return attempts >= 3
	})
	if elapsed := time.Since(start); elapsed < 4*cfg.DataplaneWatchInterval {
		t.Fatalf("three reconcile attempts without backoff in %v", elapsed)
	}

	entries := logs.Query("", "", 0)
	sawNotReadyWarn := false
	for _, entry := range entries {
		if strings.Contains(entry.Message, "reconciled routes and rules") {
			t.Fatalf("must not log recovery success while post-reconcile probe is still false: %q", entry.Message)
		}
		if entry.Level == "warn" && strings.Contains(entry.Message, "still not ready after reconcile") &&
			strings.Contains(entry.Message, "attempt=2, retry_in=120ms") {
			sawNotReadyWarn = true
		}
	}
	if !sawNotReadyWarn {
		t.Fatalf("expected the second failed verification to double the retry interval")
	}
	if gotPID := sup.CurrentPID(); gotPID != initialPID {
		t.Fatalf("sing-box pid changed during linkdown backoff: %d -> %d", initialPID, gotPID)
	}

	// Simulate link coming back up; watcher should stop calling reconcile.
	ready.Store(true)
	time.Sleep(5 * cfg.DataplaneWatchInterval)
	rawAfter, _ := os.ReadFile(attemptsPath)
	if after := strings.Count(string(rawAfter), "reconcile"); after > attempts+1 {
		t.Fatalf("unexpected reconcile calls after link recovered: before=%d after=%d", attempts, after)
	}
}

func TestDataplaneWatcherDisabledOutsidePBRReturn(t *testing.T) {
	for _, mode := range []string{"side_router", "none", ""} {
		t.Run("mode="+mode, func(t *testing.T) {
			dir := t.TempDir()
			actionsPath := filepath.Join(dir, "actions.log")
			hookPath := filepath.Join(dir, "hook.sh")
			writeTestFile(t, hookPath, `#!/bin/sh
echo "$1" >> "`+actionsPath+`"
`, 0o755)

			logs := NewLogBuffer(32)
			hook := NewDataplaneHook(hookPath, logs)
			hook.NetworkMode = mode
			cfg := Config{
				SingBoxBin:             writeFakeSingBox(t, dir),
				ConfigPath:             filepath.Join(dir, "config.json"),
				BootstrapConfig:        "../../bootstrap-config.json",
				NetworkMode:            mode,
				ProxyEngine:            "tproxy",
				DataplaneWatchInterval: 20 * time.Millisecond,
			}
			sup := NewSupervisor(cfg, logs, hook)
			sup.dataplaneReadyFn = func(_ context.Context, _ Config) bool { return false }

			if err := sup.Initialize(context.Background()); err != nil {
				t.Fatalf("initialize: %v", err)
			}
			if err := sup.Start(); err != nil {
				t.Fatalf("start: %v", err)
			}
			defer sup.Shutdown(context.Background())

			sup.StartDataplaneWatcher()
			time.Sleep(70 * time.Millisecond)

			if raw, err := os.ReadFile(actionsPath); err == nil && strings.Contains(string(raw), "reconcile") {
				t.Fatalf("watcher must stay disabled for mode=%q, got %q", mode, string(raw))
			}
		})
	}
}

func TestStartEmbeddedStartsDataplaneWatcher(t *testing.T) {
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "0")
	for _, interval := range []time.Duration{time.Minute, 0} {
		t.Run(interval.String(), func(t *testing.T) {
			dir := t.TempDir()
			hookPath := filepath.Join(dir, "hook.sh")
			writeTestFile(t, hookPath, "#!/bin/sh\nexit 0\n", 0o755)
			cfg := Config{
				SingBoxBin:             writeFakeSingBox(t, dir),
				ConfigPath:             filepath.Join(dir, "config.json"),
				BootstrapConfig:        "../../bootstrap-config.json",
				SocketPath:             filepath.Join(dir, "gateway.sock"),
				DataplaneScript:        hookPath,
				NetworkMode:            "pbr_return",
				ProxyEngine:            "tproxy",
				StabilityWindow:        20 * time.Millisecond,
				ProbeInterval:          10 * time.Millisecond,
				DataplaneWatchInterval: interval,
			}
			cfg.DNS.Enabled = false
			srv, err := StartEmbedded(context.Background(), cfg)
			if err != nil {
				t.Fatalf("StartEmbedded: %v", err)
			}
			if runtime.GOOS == "linux" {
				if got, want := srv.supervisor.dataplaneWatchStarted, interval > 0; got != want {
					t.Errorf("dataplaneWatchStarted = %v, want %v", got, want)
				}
			}
			srv.StopEmbedded()
			if pid := srv.supervisor.CurrentPID(); pid != 0 {
				t.Errorf("sing-box PID after StopEmbedded = %d, want 0", pid)
			}
		})
	}
}
