package gateway

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestExitProbeControl(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	bin := filepath.Join(dir, "waiter")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 30 &\necho $! > \"$TMPDIR/helper.pid\"\necho $$ > \"$TMPDIR/child.pid\"\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	s := NewServer(Config{Token: "test-control", SingBoxBin: bin}, nil, nil, nil, "test")
	call := func(ctx context.Context, body string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/probe/exit", strings.NewReader(body)).WithContext(ctx)
		if auth {
			r.Header.Set("Authorization", "Bearer test-control")
		}
		w := httptest.NewRecorder()
		s.Handler(transportHTTP).ServeHTTP(w, r)
		return w
	}
	const good = `{"target_tag":"node","outbounds":[{"type":"socks","tag":"node","server":"node.example","server_port":1080,"password":"private-fixture"}]}`
	for _, tc := range []struct {
		body string
		auth bool
		want int
	}{
		{good, false, 401}, {"{}", true, 400}, {good + "{}", true, 400}, {`{"endpoints":[]}`, true, 400},
		{strings.Replace(good, "socks", "direct", 1), true, 400}, {good + strings.Repeat(" ", 256<<10), true, 413},
	} {
		w := call(context.Background(), tc.body, tc.auth)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "private-fixture") {
			t.Fatalf("invalid status or leaked credential: %d", w.Code)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- call(ctx, good, true) }()
	var pid int
	for pid == 0 && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
		b, _ := os.ReadFile(filepath.Join(dir, "child.pid"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if pid == 0 {
		t.Fatal("child not started")
	}
	helperPID, _ := os.ReadFile(filepath.Join(dir, "helper.pid"))
	helper, _ := strconv.Atoi(strings.TrimSpace(string(helperPID)))
	if group, err := syscall.Getpgid(helper); err != nil || helper <= 0 || group != pid {
		t.Fatalf("wrapper and helper not in private group: %d %d %v", pid, group, err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "pg-exitprobe-*"))
	if len(files) != 1 {
		t.Fatalf("expected one config, got %d", len(files))
	}
	if info, err := os.Stat(files[0]); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("config permissions")
	}
	if w := call(ctx, good, true); w.Code != 429 || !strings.Contains(w.Body.String(), "已有节点正在体检中") {
		t.Error("expected busy")
	}
	cancel()
	select {
	case w := <-done:
		if w.Code != 502 {
			t.Error(w.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not cancel")
	}
	if !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		t.Error("child still alive")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && syscall.Kill(helper, 0) == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if !errors.Is(syscall.Kill(helper, 0), syscall.ESRCH) {
		t.Error("wrapper helper still alive")
	}
	if _, err := os.Stat(files[0]); !os.IsNotExist(err) {
		t.Error("leftover config")
	}
}
