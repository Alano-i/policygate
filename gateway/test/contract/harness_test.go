// Package contract exercises the shipped Go entrypoint on isolated volumes.
package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	binary string
	client = &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

func TestMain(m *testing.M) {
	if os.Getenv("PG_STORAGE_PROBE") == "1" {
		os.Exit(m.Run())
	}
	temp, err := os.MkdirTemp("", "contract-*")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(temp, "policygate")
	cmd := exec.Command("go", "build", "-o", binary, "../../cmd/policygate")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		os.RemoveAll(temp)
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(temp)
	os.Exit(code)
}

type volume struct{ data, secrets, dist string }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0755))
	must(t, os.WriteFile(path, []byte(body), 0600))
}

func seed(t *testing.T) volume {
	v := volume{t.TempDir(), t.TempDir(), t.TempDir()}
	write(t, filepath.Join(v.dist, "index.html"), "<html>contract-index</html>")
	write(t, filepath.Join(v.dist, "manifest.json"), `{"name":"PolicyGate"}`)
	write(t, filepath.Join(v.dist, "icon.svg"), "<svg></svg>")
	write(t, filepath.Join(v.dist, "assets/app-test123.js"), "console.log('ok');")
	return v
}

type instance struct {
	volume
	url string
	env []string
}

func start(t *testing.T, v volume, env ...string) *instance {
	t.Helper()
	return startBinary(t, binary, v, env...)
}
func startBinary(t *testing.T, binary string, v volume, env ...string) *instance {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	addr := ln.Addr().String()
	must(t, ln.Close())
	cmd := exec.Command(binary, "--role=panel", "--listen", addr)
	cmd.Dir = v.data
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + v.data,
		"DATA_DIR=" + v.data, "SECRETS_DIR=" + v.secrets, "FRONTEND_DIST_DIR=" + v.dist, "AUTO_WARMUP_RULESETS=0", "RULESET_AUTO_REFRESH=0", "VPS_AUTO_REFRESH=0", "SUB_AUTO_REFRESH=0", "TRAFFIC_COLLECTOR_ENABLED=0", "DDNS_AUTO_SYNC=0", "ACME_AUTO_RENEW=0"}, env...)
	var log bytes.Buffer
	cmd.Stdout = &log
	cmd.Stderr = &log
	must(t, cmd.Start())
	finished := make(chan struct{})
	var exit error
	go func() { exit = cmd.Wait(); close(finished) }()
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-finished:
			if exit != nil {
				t.Errorf("panel exit: %v", exit)
			}
			if log.Len() != 0 {
				t.Errorf("unexpected panel output (%d bytes)", log.Len())
			}
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
			<-finished
			t.Error("shutdown timeout")
		}
	})
	s := &instance{v, "http://" + addr, cmd.Env}
	deadline := time.After(25 * time.Second)
	for {
		select {
		case <-finished:
			t.Fatalf("panel exited: %v %s", exit, log.String())
		case <-deadline:
			t.Fatalf("panel startup timeout")
		case <-time.After(30 * time.Millisecond):
			if resp, e := client.Get(s.url + "/health"); e == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					return s
				}
			}
		}
	}
}

type result struct {
	status  int
	header  http.Header
	body    string
	cookies []*http.Cookie
}

func (s *instance) request(t *testing.T, method, path, body string, headers ...string) result {
	t.Helper()
	req, err := http.NewRequest(method, s.url+path, strings.NewReader(body))
	must(t, err)
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := client.Do(req)
	must(t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	must(t, err)
	return result{resp.StatusCode, resp.Header, string(raw), resp.Cookies()}
}

func (s *instance) expect(t *testing.T, status int, method, path, body string, headers ...string) result {
	t.Helper()
	r := s.request(t, method, path, body, headers...)
	if r.status != status {
		t.Fatalf("%s %s: got %d want %d", method, path, r.status, status)
	}
	return r
}

func (r result) json(t *testing.T) map[string]any {
	t.Helper()
	var v map[string]any
	must(t, json.Unmarshal([]byte(r.body), &v))
	return v
}

func (r result) check(t *testing.T, key string, want any) {
	t.Helper()
	if fmt.Sprint(r.json(t)[key]) != fmt.Sprint(want) {
		t.Fatalf("unexpected %s", key)
	}
}
