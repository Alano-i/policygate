package gateway

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLogBufferRingCapacityRedactionAndFilters(t *testing.T) {
	buf := NewLogBuffer(10, "my-ctl-token-999")

	for i := 0; i < 15; i++ {
		buf.Append("singbox", "info", fmt.Sprintf("line-%02d Authorization: Bearer my-ctl-token-999", i))
	}

	entries := buf.Query("all", "", 100)
	if len(entries) != 10 {
		t.Fatalf("expected 10 entries in ring buffer, got %d", len(entries))
	}
	if !strings.Contains(entries[0].Message, "line-05") || !strings.Contains(entries[9].Message, "line-14") {
		t.Fatalf("unexpected ring wraparound bounds: first=%q last=%q", entries[0].Message, entries[9].Message)
	}
	for _, e := range entries {
		if strings.Contains(e.Message, "my-ctl-token-999") {
			t.Fatalf("secret leaked in log buffer: %q", e.Message)
		}
	}

	buf.Append("agent", "error", `failed with {"secret":"hidden-val"} and password=topsecret`)
	errs := buf.Query("agent", "error", 10)
	if len(errs) != 1 {
		t.Fatalf("expected 1 agent error entry, got %d", len(errs))
	}
	if strings.Contains(errs[0].Message, "hidden-val") || strings.Contains(errs[0].Message, "topsecret") {
		t.Fatalf("inline secret leaked in log message: %q", errs[0].Message)
	}

	// Tail cap enforcement at 500
	big := NewLogBuffer(2000)
	for i := 0; i < 700; i++ {
		big.Append("singbox", "info", fmt.Sprintf("msg-%d", i))
	}
	capped := big.Query("all", "", 9999)
	if len(capped) != 500 {
		t.Fatalf("expected tail cap 500, got %d", len(capped))
	}
}

func TestLogsSSEStreaming(t *testing.T) {
	buf := NewLogBuffer(100, "tok-1")
	buf.Append("agent", "info", "history-line-1")

	cfg := Config{
		Token:      "tok-1",
		ConfigPath: "/tmp/unused.json",
		SingBoxBin: "/bin/true",
	}
	sup := NewSupervisor(cfg, buf, nil)
	srv := NewServer(cfg, sup, buf, nil, "0.2.0-test")

	ts := httptest.NewServer(srv.Handler(transportHTTP))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/logs?stream=sse&tail=10", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer tok-1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do sse request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for SSE, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	scanner := bufio.NewScanner(resp.Body)
	gotHistory := false
	gotLive := false

	go func() {
		time.Sleep(80 * time.Millisecond)
		buf.Append("singbox", "warn", "live-stream-event Bearer tok-1")
	}()

	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "history-line-1") {
			gotHistory = true
		}
		if strings.Contains(line, "live-stream-event") {
			if strings.Contains(line, "tok-1") {
				t.Fatalf("SSE line leaked token: %s", line)
			}
			gotLive = true
			cancel()
			break
		}
	}

	if !gotHistory || !gotLive {
		t.Fatalf("SSE stream incomplete: gotHistory=%v gotLive=%v", gotHistory, gotLive)
	}
}
