package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeFakeSingBox creates a small POSIX shell script emulating `sing-box` commands
// (`version`, `check -c <cfg>`, `run -c <cfg>`) controlled via markers inside the JSON config.
func writeFakeSingBox(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fake-sing-box")
	script := `#!/bin/sh
cmd="$1"
shift || true
case "$cmd" in
  version)
    echo "sing-box version 1.12.25"
    echo "Environment: go1.23.0 linux/amd64"
    echo "Tags: with_gvisor,with_quic,with_utls,with_clash_api"
    exit 0
    ;;
  check)
    cfg=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-c" ]; then cfg="$2"; shift 2; continue; fi
      shift
    done
    if grep -q '"__fail_check__": true' "$cfg"; then
      echo "FATAL: invalid configuration with secret=leak-me-not" >&2
      exit 1
    fi
    if grep -q '"__slow_check__": true' "$cfg"; then
      sleep 0.4
    fi
    exit 0
    ;;
  run)
    cfg=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "-c" ]; then cfg="$2"; shift 2; continue; fi
      shift
    done
    trap 'echo "sing-box caught SIGTERM"; exit 0' TERM INT
    echo "INFO sing-box started with $cfg"
    if grep -q '"__crash_on_run__": true' "$cfg"; then
      echo "FATAL port already in use" >&2
      exit 2
    fi
    if grep -q '"__crash_once_flag__":' "$cfg"; then
      flag=$(sed -n 's/.*"__crash_once_flag__":[[:space:]]*"\([^"]*\)".*/\1/p' "$cfg")
      if [ -n "$flag" ] && [ ! -f "$flag" ]; then
        touch "$flag"
        echo "FATAL simulated transient crash" >&2
        exit 3
      fi
    fi
    while true; do
      sleep 0.1
    done
    ;;
esac
exit 0
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake sing-box: %v", err)
	}
	return bin
}

func startTestEnv(t *testing.T, clashReady bool) (*Server, *Supervisor, *http.Client, string, string) {
	t.Helper()
	dir := t.TempDir()
	fakeBin := writeFakeSingBox(t, dir)

	// This fixture simulates a side router without touching the host routing table.
	installFakeIP(t, dir, "lo")

	// Mock Clash API /version server
	var clashMu sync.Mutex
	ready := clashReady
	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clashMu.Lock()
		ok := ready
		clashMu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/version" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.12.25"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(clashSrv.Close)

	bootstrapPath := filepath.Join(dir, "bootstrap-config.json")
	bootstrapJSON := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 1053}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"},
		"experimental": {
			"cache_file": {"enabled": true, "path": "%s/cache.db"},
			"clash_api": {"external_controller": "127.0.0.1:9095", "secret": "bootstrap-clash-secret"}
		}
	}`, dir)
	if err := os.WriteFile(bootstrapPath, []byte(bootstrapJSON), 0o644); err != nil {
		t.Fatalf("write bootstrap config: %v", err)
	}

	sockDir, err := os.MkdirTemp("/tmp", "pg-ctl-")
	if err != nil {
		t.Fatalf("mkdirtemp for socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ctl.sock")
	cfgPath := filepath.Join(dir, "state", "config.json")
	token := "test-bearer-token-xyz"

	cfg := Config{
		SocketPath:       sockPath,
		Token:            token,
		ConfigPath:       cfgPath,
		BootstrapConfig:  bootstrapPath,
		SingBoxBin:       fakeBin,
		NetworkMode:      "side_router",
		ProxyEngine:      "tproxy",
		ClashProbeURL:    clashSrv.URL + "/version",
		MaxRequestBytes:  1024 * 1024,
		ValidateTimeout:  5 * time.Second,
		StopGraceTimeout: 2 * time.Second,
		VerifyTimeout:    3 * time.Second,
		StabilityWindow:  150 * time.Millisecond,
		ProbeInterval:    30 * time.Millisecond,
	}

	logs := NewLogBuffer(500, token)
	sup := NewSupervisor(cfg, logs, nil)
	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("supervisor initialize: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("supervisor start: %v", err)
	}
	t.Cleanup(func() {
		sup.Shutdown(context.Background())
	})

	srv := NewServer(cfg, sup, logs, nil, "0.2.0-test")
	ln, err := listenUnixSocket(sockPath)
	if err != nil {
		t.Fatalf("listen UDS: %v", err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(transportUDS)}
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		_ = os.Remove(sockPath)
	})

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	return srv, sup, client, token, dir
}

func doAuthedJSON(t *testing.T, client *http.Client, method, path, token string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req, err := http.NewRequest(method, "http://gateway-ctl.local"+path, &buf)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()

	var decoded map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&decoded)
	return resp, decoded
}

func TestUDSPermissionsHealthInfoDiagnosticsAndValidate(t *testing.T) {
	srv, _, client, token, _ := startTestEnv(t, true)

	// Verify UDS socket permissions are 0660
	st, err := os.Stat(srv.cfg.SocketPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o660 {
		t.Fatalf("expected UDS socket mode 0660, got %#o", perm)
	}

	// GET /v1/healthz without token works on UDS
	resp, health := doAuthedJSON(t, client, http.MethodGet, "/v1/healthz", "", nil)
	if resp.StatusCode != http.StatusOK || health["ok"] != true {
		t.Fatalf("unexpected healthz response (%d): %v", resp.StatusCode, health)
	}

	// GET /v1/info requires token and never echoes clash secret
	resp, _ = doAuthedJSON(t, client, http.MethodGet, "/v1/info", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on /v1/info, got %d", resp.StatusCode)
	}
	resp, info := doAuthedJSON(t, client, http.MethodGet, "/v1/info", token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /v1/info, got %d: %v", resp.StatusCode, info)
	}
	rawInfo, _ := json.Marshal(info)
	if strings.Contains(string(rawInfo), "bootstrap-clash-secret") {
		t.Fatalf("/v1/info leaked clash API secret: %s", string(rawInfo))
	}
	singboxObj := info["singbox"].(map[string]any)
	if singboxObj["version"] != "1.12.25" {
		t.Fatalf("expected sing-box version 1.12.25, got %v", singboxObj["version"])
	}

	// POST /v1/validate success (also with missing TLS cert substitution)
	validWithMissingCert := `{"inbounds":[{"type":"hysteria2","tls":{"enabled":true,"certificate_path":"/nonexistent/cert.pem","key_path":"/nonexistent/key.pem"}}],"outbounds":[{"type":"direct"}],"route":{"final":"direct"}}`
	resp, valOK := doAuthedJSON(t, client, http.MethodPost, "/v1/validate", token, map[string]any{
		"config_json":              validWithMissingCert,
		"substitute_missing_certs": true,
	})
	if resp.StatusCode != http.StatusOK || valOK["ok"] != true {
		t.Fatalf("expected validate ok=true, got (%d): %v", resp.StatusCode, valOK)
	}

	// POST /v1/config/check alias failure with secret redaction
	resp, valFail := doAuthedJSON(t, client, http.MethodPost, "/v1/config/check", token, map[string]any{
		"config_json": `{"__fail_check__": true}`,
	})
	if resp.StatusCode != http.StatusOK || valFail["ok"] != false {
		t.Fatalf("expected validate ok=false, got (%d): %v", resp.StatusCode, valFail)
	}
	errStr, _ := valFail["error"].(string)
	if strings.Contains(errStr, "leak-me-not") {
		t.Fatalf("validate error leaked secret: %q", errStr)
	}

	// GET /v1/diagnostics
	resp, diag := doAuthedJSON(t, client, http.MethodGet, "/v1/diagnostics", token, nil)
	if resp.StatusCode != http.StatusOK || diag["network_mode"] != "side_router" {
		t.Fatalf("unexpected diagnostics (%d): %v", resp.StatusCode, diag)
	}
}

func TestApplySuccessValidationFailureConcurrencyAndAutoRollback(t *testing.T) {
	srv, sup, client, token, _ := startTestEnv(t, true)

	initialPID := sup.CurrentPID()
	if initialPID <= 0 {
		t.Fatalf("expected running sing-box PID > 0, got %d", initialPID)
	}

	// 1. Static check failure returns 422 and MUST NOT restart running process
	resp, res422 := doAuthedJSON(t, client, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": `{"__fail_check__": true}`,
		"commit_sha":  "badcheck1",
	})
	if resp.StatusCode != http.StatusUnprocessableEntity || res422["ok"] != false || res422["rolled_back"] != false {
		t.Fatalf("expected 422 on invalid config, got (%d): %v", resp.StatusCode, res422)
	}
	if sup.CurrentPID() != initialPID {
		t.Fatalf("running PID changed on 422 validation failure: before=%d after=%d", initialPID, sup.CurrentPID())
	}

	// 2. Valid apply succeeds, writes LKG, updates config.json (0600), and restarts process
	goodV1 := `{"version":"v1","outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"clash_api":{"external_controller":"127.0.0.1:9095"}}}`
	resp, resOK := doAuthedJSON(t, client, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":        goodV1,
		"commit_sha":         "sha-v1",
		"verify_timeout_sec": 3,
	})
	if resp.StatusCode != http.StatusOK || resOK["ok"] != true || resOK["applied"] != true {
		t.Fatalf("expected 200 apply success, got (%d): %v", resp.StatusCode, resOK)
	}
	v1PID := sup.CurrentPID()
	if v1PID == initialPID || v1PID <= 0 {
		t.Fatalf("expected new PID after apply: initial=%d v1=%d", initialPID, v1PID)
	}
	if st, err := os.Stat(srv.cfg.ConfigPath); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected config.json mode 0600, err=%v mode=%v", err, st)
	}
	if st, err := os.Stat(srv.cfg.LKGPath()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected config.json.lkg mode 0600, err=%v mode=%v", err, st)
	}

	// 3. Concurrent apply returns 409 Conflict
	slowGood := `{"__slow_check__": true,"version":"v2","outbounds":[{"type":"direct"}],"route":{"final":"direct"}}`
	var wg sync.WaitGroup
	wg.Add(2)
	statuses := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func(idx int) {
			defer wg.Done()
			r, _ := doAuthedJSON(t, client, http.MethodPost, "/v1/apply", token, map[string]any{
				"config_json": slowGood,
				"commit_sha":  fmt.Sprintf("sha-conc-%d", idx),
			})
			statuses <- r.StatusCode
		}(i)
	}
	wg.Wait()
	close(statuses)
	got200, got409 := 0, 0
	for code := range statuses {
		if code == http.StatusOK {
			got200++
		} else if code == http.StatusConflict {
			got409++
		}
	}
	if got200 != 1 || got409 != 1 {
		t.Fatalf("expected one 200 and one 409 on concurrent apply, got 200=%d 409=%d", got200, got409)
	}

	// Apply goodV1 cleanly so LKG/active baseline is known before rollback test
	resp, _ = doAuthedJSON(t, client, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": goodV1,
		"commit_sha":  "sha-known-good",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("baseline apply failed: %d", resp.StatusCode)
	}

	// 4. Runtime crash triggers automatic rollback to LKG
	crashCfg := `{"__crash_on_run__": true,"outbounds":[{"type":"direct"}],"route":{"final":"direct"}}`
	resp, resRB := doAuthedJSON(t, client, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":        crashCfg,
		"commit_sha":         "sha-bad-runtime",
		"verify_timeout_sec": 2,
	})
	if resp.StatusCode != http.StatusInternalServerError || resRB["ok"] != false || resRB["rolled_back"] != true {
		t.Fatalf("expected 500 with rolled_back=true, got (%d): %v", resp.StatusCode, resRB)
	}
	activeRaw, err := os.ReadFile(srv.cfg.ConfigPath)
	if err != nil {
		t.Fatalf("read restored config: %v", err)
	}
	if string(activeRaw) != goodV1 {
		t.Fatalf("config.json was not restored to LKG! got: %s", string(activeRaw))
	}
	if sup.CurrentPID() <= 0 {
		t.Fatalf("expected running LKG process after automatic rollback")
	}

	// 5. Manual reload succeeds
	resp, relRes := doAuthedJSON(t, client, http.MethodPost, "/v1/reload", token, nil)
	if resp.StatusCode != http.StatusOK || relRes["ok"] != true {
		t.Fatalf("expected 200 on /v1/reload, got (%d): %v", resp.StatusCode, relRes)
	}

	// 6. Manual rollback restores LKG
	resp, manRB := doAuthedJSON(t, client, http.MethodPost, "/v1/rollback", token, nil)
	if resp.StatusCode != http.StatusOK || manRB["ok"] != true || manRB["rolled_back"] != true {
		t.Fatalf("expected 200 on /v1/rollback, got (%d): %v", resp.StatusCode, manRB)
	}
}

func TestSupervisorAutoRestartAndDataplaneClearHook(t *testing.T) {
	dir := t.TempDir()
	fakeBin := writeFakeSingBox(t, dir)
	crashFlag := filepath.Join(dir, "crashed-once")
	hookLog := filepath.Join(dir, "hook.log")
	hookScript := filepath.Join(dir, "dataplane.sh")

	if err := os.WriteFile(hookScript, []byte(fmt.Sprintf("#!/bin/sh\necho \"$1\" >> %q\n", hookLog)), 0o755); err != nil {
		t.Fatalf("write hook script: %v", err)
	}

	cfgPath := filepath.Join(dir, "config.json")
	cfgJSON := fmt.Sprintf(`{"__crash_once_flag__": %q, "outbounds":[{"type":"direct"}], "route":{"final":"direct"}}`, crashFlag)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := Config{
		SocketPath:       filepath.Join(dir, "ctl.sock"),
		ConfigPath:       cfgPath,
		SingBoxBin:       fakeBin,
		DataplaneScript:  hookScript,
		StopGraceTimeout: 2 * time.Second,
	}
	logs := NewLogBuffer(200)
	hook := NewDataplaneHook(hookScript, logs)
	sup := NewSupervisor(cfg, logs, hook)

	if err := sup.Initialize(context.Background()); err != nil {
		t.Fatalf("init: %v", err)
	}
	if err := hook.Run(context.Background(), "apply"); err != nil {
		t.Fatalf("hook apply: %v", err)
	}
	if err := sup.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	// Wait for transient crash + backoff restart to recover
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap := sup.HealthSnapshot(context.Background())
		singboxStatus := snap["singbox"].(SingBoxProcessStatus)
		if singboxStatus.Restarts >= 1 && singboxStatus.Running && singboxStatus.PID > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	snap := sup.HealthSnapshot(context.Background())
	singboxStatus := snap["singbox"].(SingBoxProcessStatus)
	if singboxStatus.Restarts < 1 || !singboxStatus.Running {
		t.Fatalf("expected auto-restart recovery (restarts>=1, running=true), got %+v", singboxStatus)
	}

	// Graceful shutdown triggers dataplane clear hook
	sup.Shutdown(context.Background())
	hookContent, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("read hook log: %v", err)
	}
	if !strings.Contains(string(hookContent), "apply") || !strings.Contains(string(hookContent), "clear") {
		t.Fatalf("expected both apply and clear in hook log, got: %q", string(hookContent))
	}
}
