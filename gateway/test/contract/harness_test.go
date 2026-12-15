// Package contract runs the same wire and volume assertions against isolated
// subprocesses. Set CONTRACT_TARGET=both for the v1/v2 parity gate.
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

	"policygate/gateway/internal/testgit"
)

var (
	targets                 []string
	binary, python, backend string
	client                  = &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

func TestMain(m *testing.M) {
	if os.Getenv("PG_STORAGE_PROBE") == "1" {
		os.Exit(m.Run())
	}
	switch os.Getenv("CONTRACT_TARGET") {
	case "", "go":
		targets = []string{"go"}
	case "python":
		targets = []string{"python"}
	case "both":
		targets = []string{"python", "go"}
	default:
		panic("CONTRACT_TARGET must be go, python or both")
	}
	temp, err := os.MkdirTemp("", "contract-*")
	if err != nil {
		panic(err)
	}
	backend, _ = filepath.Abs("../../../backend")
	for _, target := range targets {
		if target == "go" {
			binary = filepath.Join(temp, "policygate")
			cmd := exec.Command("go", "build", "-o", binary, "../../cmd/policygate")
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				panic(string(out))
			}
		} else {
			python = filepath.Join(backend, ".venv/bin/python")
			if _, err := os.Stat(python); err != nil {
				venv := filepath.Join(temp, "venv")
				python = filepath.Join(venv, "bin/python")
				for _, args := range [][]string{{"venv", venv}, {"pip", "install", "--python", python, "-r", filepath.Join(backend, "requirements.txt")}} {
					if out, err := exec.Command("uv", args...).CombinedOutput(); err != nil {
						panic(string(out))
					}
				}
			}
		}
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
	target, url string
	env         []string
}

func start(t *testing.T, target string, v volume, env ...string) *instance {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	must(t, ln.Close())
	cmd := exec.Command(binary, "--role=panel", "--listen", addr)
	if target == "python" {
		// Preseed .git to avoid invoking the v1 first-boot staging workflow.
		if _, err := os.Stat(filepath.Join(v.data, ".git")); os.IsNotExist(err) {
			testgit.Seed(t, v.data, 0)
		}
		cmd = exec.Command(python, "-m", "uvicorn", "app.main:app", "--app-dir", backend, "--host", "127.0.0.1", "--port", port, "--no-proxy-headers", "--no-access-log")
	}
	cmd.Dir = v.data
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "PYTHONDONTWRITEBYTECODE=1", "HOME=" + v.data, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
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
			if target == "go" && exit != nil {
				t.Errorf("panel exit: %v", exit)
			}
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
			<-finished
			t.Error("shutdown timeout")
		}
	})
	s := &instance{v, target, "http://" + addr, cmd.Env}
	deadline := time.After(25 * time.Second)
	for {
		select {
		case <-finished:
			t.Fatalf("%s exited: %v %s", target, exit, log.String())
		case <-deadline:
			t.Fatalf("%s startup timeout", target)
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

func pair(t *testing.T, prepare func(volume), env ...string) []*instance {
	var list []*instance
	for _, target := range targets {
		v := seed(t)
		if prepare != nil {
			prepare(v)
		}
		list = append(list, start(t, target, v, env...))
	}
	return list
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
		t.Fatalf("%s %s %s: got %d want %d", s.target, method, path, r.status, status)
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
