package gateway

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseCLIArgs(t *testing.T) {
	validCases := []struct {
		name           string
		args           []string
		wantMode       cliMode
		wantStderrHint string
	}{
		{name: "nil args starts daemon", args: nil, wantMode: cliModeServe},
		{name: "empty args starts daemon", args: []string{}, wantMode: cliModeServe},
		{name: "double dash only starts daemon", args: []string{"--"}, wantMode: cliModeServe},
		{name: "single dash version", args: []string{"-version"}, wantMode: cliModeVersion},
		{name: "double dash version", args: []string{"--version"}, wantMode: cliModeVersion},
		{name: "version subcommand", args: []string{"version"}, wantMode: cliModeVersion},
		{name: "single dash healthcheck", args: []string{"-healthcheck"}, wantMode: cliModeHealthcheck},
		{name: "double dash healthcheck", args: []string{"--healthcheck"}, wantMode: cliModeHealthcheck},
		{name: "healthcheck subcommand", args: []string{"healthcheck"}, wantMode: cliModeHealthcheck},
		{name: "short help", args: []string{"-h"}, wantMode: cliModeHelp, wantStderrHint: "Usage: gateway-ctl"},
		{name: "long help", args: []string{"--help"}, wantMode: cliModeHelp, wantStderrHint: "Usage: gateway-ctl"},
		{name: "single dash help", args: []string{"-help"}, wantMode: cliModeHelp, wantStderrHint: "Usage: gateway-ctl"},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			mode, err := parseCLIArgs(tc.args, &stderr)
			if err != nil {
				t.Fatalf("parseCLIArgs(%q) returned unexpected error: %v (stderr=%q)", tc.args, err, stderr.String())
			}
			if mode != tc.wantMode {
				t.Fatalf("parseCLIArgs(%q) mode = %v, want %v", tc.args, mode, tc.wantMode)
			}
			if tc.wantStderrHint != "" {
				if !strings.Contains(stderr.String(), tc.wantStderrHint) {
					t.Fatalf("parseCLIArgs(%q) stderr = %q, want substring %q", tc.args, stderr.String(), tc.wantStderrHint)
				}
			} else if stderr.Len() != 0 {
				t.Fatalf("parseCLIArgs(%q) wrote unexpected stderr: %q", tc.args, stderr.String())
			}
		})
	}

	invalidCases := []struct {
		name       string
		args       []string
		wantErrSub string
	}{
		{name: "unknown status", args: []string{"status"}, wantErrSub: `unknown command "status"`},
		{name: "unknown reload", args: []string{"reload"}, wantErrSub: `unknown command "reload"`},
		{name: "unknown foo", args: []string{"foo"}, wantErrSub: `unknown command "foo"`},
		{name: "unknown multiple args", args: []string{"status", "--json"}, wantErrSub: `unknown command "status"`},
		{name: "empty string positional arg", args: []string{""}, wantErrSub: `unknown command ""`},
		{name: "double dash then status", args: []string{"--", "status"}, wantErrSub: `unknown command "status"`},
		{name: "double dash then flag-like arg", args: []string{"--", "-version"}, wantErrSub: `unknown command "-version"`},
		{name: "healthcheck with extra arg", args: []string{"healthcheck", "extra"}, wantErrSub: `unexpected arguments for "healthcheck"`},
		{name: "healthcheck with multiple extra args", args: []string{"healthcheck", "a", "b"}, wantErrSub: `unexpected arguments for "healthcheck"`},
		{name: "healthcheck with trailing flag", args: []string{"healthcheck", "-version"}, wantErrSub: `unexpected arguments for "healthcheck"`},
		{name: "healthcheck with empty extra arg", args: []string{"healthcheck", ""}, wantErrSub: `unexpected arguments for "healthcheck": ""`},
		{name: "version with extra arg", args: []string{"version", "extra"}, wantErrSub: `unexpected arguments for "version"`},
		{name: "flag healthcheck with unknown positional", args: []string{"-healthcheck", "status"}, wantErrSub: `unexpected arguments with -healthcheck`},
		{name: "double dash healthcheck with unknown positional", args: []string{"--healthcheck", "status"}, wantErrSub: `unexpected arguments with -healthcheck`},
		{name: "flag healthcheck with duplicate subcommand", args: []string{"-healthcheck", "healthcheck"}, wantErrSub: `unexpected arguments with -healthcheck`},
		{name: "flag version with unknown positional", args: []string{"-version", "status"}, wantErrSub: `unexpected arguments with -version`},
		{name: "double dash version with unknown positional", args: []string{"--version", "status"}, wantErrSub: `unexpected arguments with -version`},
		{name: "flag version with duplicate subcommand", args: []string{"-version", "version"}, wantErrSub: `unexpected arguments with -version`},
		{name: "mutually exclusive flags", args: []string{"-version", "-healthcheck"}, wantErrSub: `-version and -healthcheck cannot be used together`},
		{name: "mutually exclusive flags reversed", args: []string{"--healthcheck", "--version"}, wantErrSub: `-version and -healthcheck cannot be used together`},
		{name: "unknown flag", args: []string{"--unknown"}, wantErrSub: `flag provided but not defined: -unknown`},
		{name: "explicit false flag with unknown positional", args: []string{"-version=false", "status"}, wantErrSub: `unknown command "status"`},
		{name: "help with unknown positional", args: []string{"-h", "status"}, wantErrSub: `unexpected arguments with -help`},
		{name: "help with unknown flag", args: []string{"-h", "--unknown"}, wantErrSub: `unexpected arguments with -help`},
		{name: "long help with extra arg", args: []string{"--help", "extra"}, wantErrSub: `unexpected arguments with -help`},
		{name: "version combined with help", args: []string{"-version", "-h"}, wantErrSub: `-help cannot be combined with other action flags`},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			_, err := parseCLIArgs(tc.args, &stderr)
			if err == nil {
				t.Fatalf("parseCLIArgs(%q) unexpectedly succeeded", tc.args)
			}
			gotErr := stderr.String()
			if !strings.Contains(gotErr, tc.wantErrSub) {
				t.Fatalf("parseCLIArgs(%q) stderr = %q, want substring %q", tc.args, gotErr, tc.wantErrSub)
			}
			if !strings.Contains(gotErr, "Usage: gateway-ctl") {
				t.Fatalf("parseCLIArgs(%q) stderr = %q, want usage text", tc.args, gotErr)
			}
		})
	}
}

func TestRunContextVersionAndHelp(t *testing.T) {
	wantVersion := fmt.Sprintf("gateway-ctl %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)

	for _, args := range [][]string{{"-version"}, {"--version"}, {"version"}} {
		var stdout, stderr bytes.Buffer
		code := runContext(context.Background(), args, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("runContext(%q) code = %d, want 0 (stderr=%q)", args, code, stderr.String())
		}
		if stdout.String() != wantVersion {
			t.Fatalf("runContext(%q) stdout = %q, want %q", args, stdout.String(), wantVersion)
		}
		if stderr.Len() != 0 {
			t.Fatalf("runContext(%q) wrote unexpected stderr: %q", args, stderr.String())
		}
	}

	for _, args := range [][]string{{"-h"}, {"--help"}} {
		var stdout, stderr bytes.Buffer
		code := runContext(context.Background(), args, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("runContext(%q) code = %d, want 0", args, code)
		}
		if stdout.Len() != 0 {
			t.Fatalf("runContext(%q) wrote unexpected stdout: %q", args, stdout.String())
		}
		if !strings.Contains(stderr.String(), "Usage: gateway-ctl") || !strings.Contains(stderr.String(), "-healthcheck") || !strings.Contains(stderr.String(), "-version") {
			t.Fatalf("runContext(%q) stderr = %q, missing usage details", args, stderr.String())
		}
	}
}

func TestRunContextHealthcheck(t *testing.T) {
	dir := t.TempDir()
	hookLog := filepath.Join(dir, "dataplane.calls")
	hookScript := filepath.Join(dir, "dataplane.sh")
	writeTestFile(t, hookScript, fmt.Sprintf("#!/bin/sh\necho \"$1\" >> %q\n", hookLog), 0755)

	var statusCode atomic.Int32
	statusCode.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/readyz" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(int(statusCode.Load()))
	}))
	defer srv.Close()

	t.Setenv("GATEWAY_CTL_SOCKET", "none")
	t.Setenv("GATEWAY_CTL_LISTEN", strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("GATEWAY_CTL_TOKEN", "test-token")
	t.Setenv("GATEWAY_NETWORK_MODE", "side_router")
	t.Setenv("GATEWAY_DATAPLANE_SCRIPT", hookScript)

	for _, args := range [][]string{{"-healthcheck"}, {"--healthcheck"}, {"healthcheck"}} {
		var stdout, stderr bytes.Buffer
		if code := runContext(context.Background(), args, &stdout, &stderr); code != 0 {
			t.Fatalf("runContext(%q) ready code = %d, want 0 (stderr=%q)", args, code, stderr.String())
		}
		if stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("runContext(%q) unexpected output stdout=%q stderr=%q", args, stdout.String(), stderr.String())
		}
	}

	statusCode.Store(http.StatusServiceUnavailable)
	for _, args := range [][]string{{"-healthcheck"}, {"--healthcheck"}, {"healthcheck"}} {
		var stdout, stderr bytes.Buffer
		if code := runContext(context.Background(), args, &stdout, &stderr); code != 1 {
			t.Fatalf("runContext(%q) not-ready code = %d, want 1", args, code)
		}
	}

	if _, err := os.Stat(hookLog); !os.IsNotExist(err) {
		raw, _ := os.ReadFile(hookLog)
		t.Fatalf("healthcheck unexpectedly invoked dataplane hook: %q", string(raw))
	}
}

func TestRunContextRejectsInvalidArgsWithoutTouchingStartupOrDataplane(t *testing.T) {
	dir := t.TempDir()
	dataplaneLog := filepath.Join(dir, "dataplane.calls")
	dataplaneScript := filepath.Join(dir, "dataplane.sh")
	writeTestFile(t, dataplaneScript, fmt.Sprintf("#!/bin/sh\necho \"$1\" >> %q\n", dataplaneLog), 0755)

	singboxLog := filepath.Join(dir, "singbox.calls")
	singboxBin := filepath.Join(dir, "sing-box")
	writeTestFile(t, singboxBin, fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %q\n", singboxLog), 0755)

	// Simulate an already-running primary gateway holding a listener port.
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedLn.Close()

	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{"outbounds":[]}`, 0600)

	t.Setenv("GATEWAY_NETWORK_MODE", "side_router")
	t.Setenv("GATEWAY_DATAPLANE_SCRIPT", dataplaneScript)
	t.Setenv("SINGBOX_BIN", singboxBin)
	t.Setenv("GATEWAY_CONFIG_PATH", cfgPath)
	t.Setenv("GATEWAY_CTL_SOCKET", "none")
	t.Setenv("GATEWAY_CTL_LISTEN", occupiedLn.Addr().String())
	t.Setenv("GATEWAY_CTL_TOKEN", "test-token")
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "0")

	invalidInvocations := [][]string{
		{"status"},
		{"reload"},
		{"foo"},
		{"healthcheck", "extra"},
		{"version", "extra"},
		{"-healthcheck", "status"},
		{"--healthcheck", "status"},
		{"-version", "status"},
		{"--version", "status"},
		{"-version", "-healthcheck"},
		{"--unknown"},
		{"--", "status"},
	}

	for _, args := range invalidInvocations {
		var stdout, stderr bytes.Buffer
		code := runContext(context.Background(), args, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("runContext(%q) code = %d, want 2 (stderr=%q)", args, code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("runContext(%q) wrote unexpected stdout: %q", args, stdout.String())
		}
		if stderr.Len() == 0 || !strings.Contains(stderr.String(), "Usage: gateway-ctl") {
			t.Fatalf("runContext(%q) stderr = %q, want error and usage", args, stderr.String())
		}
	}

	// Also verify the exported RunContext entrypoint directly.
	if code := RunContext(context.Background(), []string{"status"}); code != 2 {
		t.Fatalf("RunContext([status]) code = %d, want 2", code)
	}

	if _, err := os.Stat(dataplaneLog); !os.IsNotExist(err) {
		raw, _ := os.ReadFile(dataplaneLog)
		t.Fatalf("invalid CLI args triggered dataplane hook calls: %q", string(raw))
	}
	if _, err := os.Stat(singboxLog); !os.IsNotExist(err) {
		raw, _ := os.ReadFile(singboxLog)
		t.Fatalf("invalid CLI args triggered sing-box calls: %q", string(raw))
	}
}

func TestRunContextServeLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	writeTestFile(t, cfgPath, `{"outbounds":[]}`, 0600)

	// Keep the socket path short for macOS sun_path length limits.
	socketDir, err := os.MkdirTemp("", "pg-gw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "ctl.sock")

	t.Setenv("GATEWAY_NETWORK_MODE", "none")
	t.Setenv("SINGBOX_BIN", writeFakeSingBox(t, dir))
	t.Setenv("GATEWAY_CONFIG_PATH", cfgPath)
	t.Setenv("GATEWAY_CTL_SOCKET", socketPath)
	t.Setenv("GATEWAY_CTL_LISTEN", "")
	t.Setenv("GATEWAY_CTL_TOKEN", "serve-token")
	t.Setenv("GATEWAY_CTL_STABILITY_MS", "0")
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "0")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runContext(ctx, nil, &stdout, &stderr)
	}()

	waitUntil(t, func() bool {
		return Healthcheck(LoadConfig()) == 0
	})

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("runContext(nil) code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runContext(nil) did not shut down in time")
	}

	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket %s to be removed on shutdown, err=%v", socketPath, err)
	}
}
