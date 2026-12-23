//go:build unix

package gateway

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRouteTraceControl(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nexttrace")
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
case "$*" in *--version*) echo v1.7.7 >> "$0.checks"; echo "NextTrace v1.7.7"; exit 0;; esac
sleep 30 &
echo "$$ $!" >> "$0.pids"
wait
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	cfg := Config{Token: "test-control", ConfigPath: filepath.Join(dir, "unused.json")}
	server := NewServer(cfg, NewSupervisor(cfg, nil, nil), nil, nil, "test")
	handler := server.Handler(transportUDS)
	for _, path := range []string{"/v1/info", "/v1/status"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer test-control")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"nexttrace":{"available":true,"version":"v1.7.7"}`) {
			t.Error(w.Body.String())
		}
	}
	if checks, _ := os.ReadFile(bin + ".checks"); string(checks) != "v1.7.7\n" {
		t.Error("expected one capability probe")
	}
	call := func(ctx context.Context, body string, auth bool) int {
		req := httptest.NewRequest("POST", "/v1/probe/trace", strings.NewReader(body)).WithContext(ctx)
		if auth {
			req.Header.Set("Authorization", "Bearer test-control")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}
	const good = `{"target":"1.1.1.1","disable_geoip":true}`
	if call(context.Background(), good, false) != 401 {
		t.Fatal("no control auth")
	}
	for _, body := range []string{good + "{}", `{"target":"--help"}`, `{"target":"127.0.0.1"}`, `{"target":"1.1.1.1","max_hops":0}`, `{"target":"1.1.1.1","fwmark":0}`} {
		if got := call(context.Background(), body, true); got != 400 {
			t.Errorf("%s got %d", body, got)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	done := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() { done <- call(ctx, good, true) }()
	}
	var pids []byte
	for ctx.Err() == nil {
		pids, _ = os.ReadFile(bin + ".pids")
		if len(strings.Fields(string(pids))) == 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var a, b, c, d int
	if _, err := fmt.Sscan(string(pids), &a, &b, &c, &d); err != nil || a <= 0 || b <= 0 || c <= 0 || d <= 0 {
		t.Fatal("did not launch two probes")
	}
	if got := call(ctx, good, true); got != 429 {
		t.Fatalf("busy returned %d", got)
	}
	for i := 0; i < 2; i++ {
		select {
		case code := <-done:
			if code != 504 {
				t.Errorf("timeout returned %d", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("process group did not terminate")
		}
	}
	for _, pid := range []int{a, b, c, d} {
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && syscall.Kill(pid, 0) == nil {
			time.Sleep(10 * time.Millisecond)
		}
		if syscall.Kill(pid, 0) != syscall.ESRCH {
			t.Errorf("leftover pid %d", pid)
		}
	}
}
