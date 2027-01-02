package gateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEmbeddedShutdownAndUDS(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "gw.sock")
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "0")
	t.Setenv("GATEWAY_CTL_SOCKET", sockPath)

	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0600)

	const testToken = "test-embedded-uds-token"
	cfg := Config{
		SingBoxBin:       writeFakeSingBox(t, dir),
		ConfigPath:       cfgPath,
		SocketPath:       sockPath,
		Token:            testToken,
		NetworkMode:      "none",
		StopGraceTimeout: 2 * time.Second,
		StabilityWindow:  20 * time.Millisecond,
		ProbeInterval:    10 * time.Millisecond,
	}

	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	srv, err := StartEmbedded(parentCtx, cfg)
	if err != nil {
		t.Fatalf("StartEmbedded failed: %v", err)
	}

	// Open an active SSE stream over UDS; BeginShutdown + BaseContext must unwind it promptly on StopEmbedded.
	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://unix/v1/logs?stream=sse", nil)
	if err != nil {
		srv.StopEmbedded()
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := udsClient.Do(req)
	if err != nil {
		srv.StopEmbedded()
		t.Fatalf("UDS SSE request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		srv.StopEmbedded()
		t.Fatalf("unexpected SSE response: status=%d content-type=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// Verify StopEmbedded unwinds SSE promptly (well under the legacy 12s hang) and removes stale socket.
	stopStart := time.Now()
	srv.StopEmbedded()
	if elapsed := time.Since(stopStart); elapsed > 4*time.Second {
		t.Fatalf("StopEmbedded stalled with active UDS SSE stream: elapsed=%v", elapsed)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected UDS socket %s to be removed on StopEmbedded, stat err=%v", sockPath, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)

	// Verify parent context cancellation stays wired after StartEmbedded returns.
	dir2 := t.TempDir()
	sockPath2 := filepath.Join(dir2, "gw2.sock")
	t.Setenv("GATEWAY_CTL_SOCKET", sockPath2)
	cfg2 := cfg
	cfg2.SingBoxBin = writeFakeSingBox(t, dir2)
	cfg2.ConfigPath = filepath.Join(dir2, "config.json")
	cfg2.SocketPath = sockPath2
	writeTestFile(t, cfg2.ConfigPath, `{}`, 0600)

	parentCtx2, parentCancel2 := context.WithCancel(context.Background())
	srv2, err := StartEmbedded(parentCtx2, cfg2)
	if err != nil {
		t.Fatalf("second StartEmbedded failed: %v", err)
	}
	defer srv2.StopEmbedded()

	parentCancel2()
	waitUntil(t, func() bool { return srv2.supervisor.IsShuttingDown() })
}

func TestSupervisorStreamOutputTruncationAndDrain(t *testing.T) {
	// 1. Direct bounded truncation on an oversized single line (>512 KiB) followed by a normal line.
	logs := NewLogBuffer(16)
	s := NewSupervisor(Config{}, logs, nil)
	defer s.cancel()

	oversized := strings.Repeat("a", maxSingBoxLogLineBytes+4096) + "\nafter-oversized-line\n"
	s.streamOutput(strings.NewReader(oversized), "singbox", "info")

	entries := logs.Query("", "", 0)
	if len(entries) != 2 {
		t.Fatalf("expected 2 log entries, got %d", len(entries))
	}
	if !strings.HasSuffix(entries[0].Message, " [truncated]") || len(entries[0].Message) > maxSingBoxLogLineBytes+32 {
		t.Fatalf("oversized line was not bounded/truncated cleanly: len=%d", len(entries[0].Message))
	}
	if entries[1].Message != "after-oversized-line" {
		t.Fatalf("expected trailing line after oversized line, got %q", entries[1].Message)
	}

	// 2. Real subprocess writing >512 KiB line + final markers before immediate exit must drain before exit.
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-sing-box")
	writeTestFile(t, bin, `#!/bin/sh
if [ "$1" = "check" ]; then exit 0; fi
dd if=/dev/zero bs=1024 count=600 2>/dev/null | tr '\0' 'x'
printf '\nfinal-stdout-marker\n'
printf 'final-stderr-marker\n' >&2
exit 0
`, 0755)
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0600)

	subLogs := NewLogBuffer(32)
	sub := NewSupervisor(Config{
		SingBoxBin:       bin,
		ConfigPath:       cfgPath,
		NetworkMode:      "none",
		StopGraceTimeout: time.Second,
	}, subLogs, nil)
	defer sub.Shutdown(context.Background())

	if err := sub.spawnLockedStart(context.Background(), cfgPath, true); err != nil {
		t.Fatalf("spawnLockedStart failed: %v", err)
	}
	sub.mu.Lock()
	doneCh := sub.doneCh
	sub.mu.Unlock()
	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("child process did not exit/drain in time (possible pipe deadlock)")
	}

	gotOut, gotErr, gotTrunc := false, false, false
	for _, e := range subLogs.Query("", "", 0) {
		if strings.HasSuffix(e.Message, " [truncated]") {
			gotTrunc = true
		}
		if e.Message == "final-stdout-marker" {
			gotOut = true
		}
		if e.Message == "final-stderr-marker" {
			gotErr = true
		}
	}
	if !gotTrunc || !gotOut || !gotErr {
		t.Fatalf("missing drained logs on child exit: trunc=%v out=%v err=%v", gotTrunc, gotOut, gotErr)
	}
}

func TestSupervisorReloadDecoupledFromCallerContext(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{}`, 0600)

	cfg := Config{
		SingBoxBin:       writeFakeSingBox(t, dir),
		ConfigPath:       cfgPath,
		NetworkMode:      "none",
		StopGraceTimeout: 2 * time.Second,
		StabilityWindow:  250 * time.Millisecond,
		ProbeInterval:    20 * time.Millisecond,
		VerifyTimeout:    2 * time.Second,
	}
	logs := NewLogBuffer(32)
	s := NewSupervisor(cfg, logs, nil)
	if err := s.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.startGateway(); err != nil {
		t.Fatal(err)
	}
	defer s.Shutdown(context.Background())

	oldPID := s.CurrentPID()
	callerCtx, callerCancel := context.WithCancel(context.Background())
	defer callerCancel()

	var canceledDuringReload atomic.Bool
	done := make(chan struct{})
	defer close(done)
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				s.mu.Lock()
				paused := s.managedPause
				s.mu.Unlock()
				if paused {
					callerCancel()
					canceledDuringReload.Store(true)
					return
				}
			}
		}
	}()

	res, code := s.Reload(callerCtx, 2*time.Second)
	if !canceledDuringReload.Load() {
		t.Fatal("expected caller context to be canceled during Reload restart/probe phase")
	}
	if code != 200 || !res.OK || !res.Applied {
		t.Fatalf("Reload aborted by caller context cancellation: code=%d res=%+v", code, res)
	}
	newPID := s.CurrentPID()
	if newPID == 0 || newPID == oldPID {
		t.Fatalf("expected healthy new sing-box PID after Reload, old=%d new=%d", oldPID, newPID)
	}
}

func TestIsVirtualOrTunnelIfaceNameDockerBridgeOnly(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"br-0123456789ab", true},
		{"BR-ABCDEF012345", true},
		{"docker0", true},
		{"veth1a2b3c", true},
		{"lo", true},
		{"br-lan", false},
		{"br-wan", false},
		{"br-0123456789a", false},
		{"br-0123456789abc", false},
		{"br-0123456789ag", false},
		{"vmbr0", false},
		{"eth0", false},
	}
	for _, tc := range cases {
		if got := isVirtualOrTunnelIfaceName(tc.name); got != tc.want {
			t.Errorf("isVirtualOrTunnelIfaceName(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
