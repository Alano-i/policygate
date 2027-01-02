package sysupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

type updaterSandbox struct {
	root       string
	scriptPath string
	dataDir    string
	updaterDir string
	appDir     string
	etcDir     string
	stateDir   string
	mockBinDir string
	manageBin  string
}

func newUpdaterSandbox(t *testing.T) updaterSandbox {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("policygate-updater.sh requires linux bash/flock")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("flock not found")
	}

	origPath := filepath.Join("..", "..", "..", "..", "scripts", "policygate-updater.sh")
	raw, err := os.ReadFile(origPath)
	if err != nil {
		t.Fatalf("read updater script %s: %v", origPath, err)
	}

	root := t.TempDir()
	mockBinDir := filepath.Join(root, "mockbin")
	dataDir := filepath.Join(root, "data")
	updaterDir := filepath.Join(dataDir, "updater")
	appDir := filepath.Join(root, "app")
	etcDir := filepath.Join(root, "etc")
	stateDir := filepath.Join(root, "state")
	for _, dir := range []string{mockBinDir, updaterDir, appDir, etcDir, stateDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	uid := strconv.Itoa(os.Getuid())
	patched := string(raw)
	patched = strings.Replace(
		patched,
		"export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		fmt.Sprintf("export PATH=%q:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", mockBinDir),
		1,
	)
	patched = strings.Replace(
		patched,
		`lock_file="/run/policygate-updater.lock"`,
		`lock_file="$updater_dir/updater.lock"`,
		1,
	)
	patched = strings.ReplaceAll(patched, `$(stat -c %u `, `$(stat -c %u `)
	patched = strings.ReplaceAll(patched, `) != 0`, `) != `+uid)
	patched = strings.ReplaceAll(patched, `) == 0`, `) == `+uid)

	scriptPath := filepath.Join(root, "policygate-updater.sh")
	if err := os.WriteFile(scriptPath, []byte(patched), 0o700); err != nil {
		t.Fatal(err)
	}

	manageBin := filepath.Join(root, "policygate-manage")
	return updaterSandbox{
		root:       root,
		scriptPath: scriptPath,
		dataDir:    dataDir,
		updaterDir: updaterDir,
		appDir:     appDir,
		etcDir:     etcDir,
		stateDir:   stateDir,
		mockBinDir: mockBinDir,
		manageBin:  manageBin,
	}
}

func (box updaterSandbox) baseEnv(extra ...string) []string {
	env := []string{
		"HOME=" + box.root,
		"DATA_DIR=" + box.dataDir,
		"SECRETS_DIR=" + filepath.Join(box.root, "secrets"),
		"POLICYGATE_APP_DIR=" + box.appDir,
		"POLICYGATE_ETC_DIR=" + box.etcDir,
		"POLICYGATE_STATE_DIR=" + box.stateDir,
		"POLICYGATE_MANAGE_BIN=" + box.manageBin,
		"POLICYGATE_UPDATER_MIN_FREE_KIB=1",
	}
	return append(env, extra...)
}

func (box updaterSandbox) writeRequest(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(box.updaterDir, "request.env"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (box updaterSandbox) readStatus(t *testing.T) TaskStatus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(box.updaterDir, "status.json"))
	if err != nil {
		t.Fatalf("read status.json: %v", err)
	}
	var st TaskStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("unmarshal status.json (%q): %v", string(raw), err)
	}
	return st
}

func TestUpdaterDirectFallbackNoProxyAndRedactsStderr(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("linux amd64/arm64 required")
	}

	t.Run("upgrade fetch_official_sums uses --noproxy * and redacts proxied stderr", func(t *testing.T) {
		box := newUpdaterSandbox(t)
		if err := os.WriteFile(box.manageBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(box.etcDir, "policygate.env"), []byte("GATEWAY_PROXY_URL=http://cfg-user:cfg-pass@proxy.example.invalid:3128\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		pkgName := fmt.Sprintf("policygate-v2.2.0-linux-%s.tar.gz", runtime.GOARCH)
		pkgBody := []byte("fixture-release-archive")
		pkgSum := sha256.Sum256(pkgBody)
		pkgHex := hex.EncodeToString(pkgSum[:])
		dlDir := filepath.Join(box.updaterDir, "downloads", "req_sum_1")
		if err := os.MkdirAll(dlDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dlDir, pkgName), pkgBody, 0o600); err != nil {
			t.Fatal(err)
		}

		curlLog := filepath.Join(box.root, "curl.log")
		mockCurl := fmt.Sprintf(`#!/usr/bin/env bash
printf 'ARGS: %%s\n' "$*" >> %q
use_cfg=0
has_noproxy=0
out_file=""
while [[ $# -gt 0 ]]; do
  case $1 in
    -K) use_cfg=1; shift 2 ;;
    --noproxy)
      if [[ ${2:-} == "*" ]]; then has_noproxy=1; fi
      shift 2 ;;
    -o) out_file=$2; shift 2 ;;
    *) shift ;;
  esac
done
if [[ $use_cfg == 1 ]]; then
  echo "curl: (56) Received HTTP code 407 from proxy http://cfg-user:cfg-pass@proxy.example.invalid:3128" >&2
  exit 56
fi
if [[ $has_noproxy != 1 ]]; then
  echo "curl: (56) hijacked by HTTPS_PROXY http://env-user:env-pass@proxy.example.invalid:3128" >&2
  exit 56
fi
printf '%s  %s\n' > "$out_file"
exit 0
`, curlLog, pkgHex, pkgName)
		if err := os.WriteFile(filepath.Join(box.mockBinDir, "curl"), []byte(mockCurl), 0o700); err != nil {
			t.Fatal(err)
		}

		box.writeRequest(t, fmt.Sprintf("ID=req_sum_1\nACTION=upgrade\nVERSION=v2.2.0\nPACKAGE_DIR=req_sum_1\nPACKAGE_FILE=%s\nSOURCE=manual\n", pkgName))

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv(
			"HTTPS_PROXY=http://env-user:env-pass@proxy.example.invalid:3128",
			"ALL_PROXY=socks5h://env-user:env-pass@proxy.example.invalid:1080",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("updater script failed: %v\nout=%s", err, string(out))
		}
		for _, leaked := range []string{"cfg-user", "cfg-pass", "env-user", "env-pass"} {
			if strings.Contains(string(out), leaked) {
				t.Fatalf("stderr leaked credential token %q: %s", leaked, string(out))
			}
		}
		logBytes, err := os.ReadFile(curlLog)
		if err != nil {
			t.Fatalf("read curl log: %v", err)
		}
		logText := string(logBytes)
		if !strings.Contains(logText, "-K -") || !strings.Contains(logText, "--noproxy *") {
			t.Fatalf("expected proxied attempt followed by --noproxy * fallback, got:\n%s", logText)
		}
		if st := box.readStatus(t); st.State != "succeeded" || st.Action != "upgrade" {
			t.Fatalf("unexpected status: %+v", st)
		}
	})

	t.Run("kernel_upgrade fetch_official_singbox_release uses --noproxy * and preserves direct stderr diagnostics", func(t *testing.T) {
		box := newUpdaterSandbox(t)
		if err := os.WriteFile(box.manageBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(box.etcDir, "policygate.env"), []byte("GATEWAY_PROXY_URL=http://kcfg-user:kcfg-pass@proxy.example.invalid:3128\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		archiveName := fmt.Sprintf("sing-box-1.14.12-linux-%s-musl.tar.gz", runtime.GOARCH)
		archiveBody := []byte("fixture-kernel-archive")
		archiveSum := sha256.Sum256(archiveBody)
		archiveHex := hex.EncodeToString(archiveSum[:])
		kdlDir := filepath.Join(box.updaterDir, "kernel-downloads", "req_kern_1")
		if err := os.MkdirAll(kdlDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(kdlDir, archiveName), archiveBody, 0o600); err != nil {
			t.Fatal(err)
		}

		curlLog := filepath.Join(box.root, "curl.log")
		// Proxied call emits credential-bearing error (must be silenced via 2>/dev/null);
		// direct --noproxy * fallback emits DNS diagnostic (must be preserved on stderr).
		mockCurl := fmt.Sprintf(`#!/usr/bin/env bash
printf 'ARGS: %%s\n' "$*" >> %q
use_cfg=0
has_noproxy=0
while [[ $# -gt 0 ]]; do
  case $1 in
    -K) use_cfg=1; shift 2 ;;
    --noproxy)
      if [[ ${2:-} == "*" ]]; then has_noproxy=1; fi
      shift 2 ;;
    *) shift ;;
  esac
done
if [[ $use_cfg == 1 ]]; then
  echo "curl: (56) proxy failure http://kcfg-user:kcfg-pass@proxy.example.invalid:3128" >&2
  exit 56
fi
if [[ $has_noproxy != 1 ]]; then
  echo "curl: (56) hijacked by env proxy http://kenv-user:kenv-pass@proxy.example.invalid:3128" >&2
  exit 56
fi
echo "curl: (6) Could not resolve host: api.github.com" >&2
exit 6
`, curlLog)
		if err := os.WriteFile(filepath.Join(box.mockBinDir, "curl"), []byte(mockCurl), 0o700); err != nil {
			t.Fatal(err)
		}

		box.writeRequest(t, fmt.Sprintf(
			"ID=req_kern_1\nACTION=kernel_upgrade\nVERSION=v1.14.12\nKERNEL_DIR=req_kern_1\nARCHIVE_FILE=%s\nARCHIVE_SHA256=%s\nKERNEL_SHA256=%s\nSOURCE=manual\n",
			archiveName, archiveHex, strings.Repeat("a", 64),
		))

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv(
			"HTTPS_PROXY=http://kenv-user:kenv-pass@proxy.example.invalid:3128",
			"ALL_PROXY=socks5h://kenv-user:kenv-pass@proxy.example.invalid:1080",
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit when official release fetch fails, got success")
		}
		for _, leaked := range []string{"kcfg-user", "kcfg-pass", "kenv-user", "kenv-pass"} {
			if strings.Contains(string(out), leaked) {
				t.Fatalf("stderr leaked credential token %q: %s", leaked, string(out))
			}
		}
		if !strings.Contains(string(out), "Could not resolve host: api.github.com") {
			t.Fatalf("expected direct-fallback DNS error to be preserved on stderr, got: %s", string(out))
		}
		logBytes, err := os.ReadFile(curlLog)
		if err != nil {
			t.Fatalf("read curl log: %v", err)
		}
		logText := string(logBytes)
		if !strings.Contains(logText, "-K -") || !strings.Contains(logText, "--noproxy *") {
			t.Fatalf("expected proxied attempt followed by --noproxy * fallback, got:\n%s", logText)
		}
		if st := box.readStatus(t); st.State != "failed" || st.Action != "kernel_upgrade" {
			t.Fatalf("expected failed kernel_upgrade status, got %+v", st)
		}
	})
}

func TestUpdaterCleanupWritesFailedStatusOnAppInterruption(t *testing.T) {
	waitForFile := func(t *testing.T, path string, timeout time.Duration) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(path); err == nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", path)
	}

	t.Run("upgrade SIGTERM writes failed without leaving running lock", func(t *testing.T) {
		box := newUpdaterSandbox(t)
		readyFile := filepath.Join(box.root, "manage.ready")
		manageScript := fmt.Sprintf("#!/usr/bin/env bash\necho 'PolicyGate: upgrading service'\ntouch %q\nsleep 30\n", readyFile)
		if err := os.WriteFile(box.manageBin, []byte(manageScript), 0o700); err != nil {
			t.Fatal(err)
		}
		box.writeRequest(t, "ID=req_term_upg\nACTION=upgrade\nVERSION=v2.2.0\nSOURCE=manual\n")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv()
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForFile(t, readyFile, 5*time.Second)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		_ = cmd.Wait()

		st := box.readStatus(t)
		if st.ID != "req_term_upg" || st.Action != "upgrade" || st.State != "failed" || st.Target != "v2.2.0" || st.RolledBack {
			t.Fatalf("expected failed upgrade status on SIGTERM, got %+v (out=%s)", st, out.String())
		}
		if !strings.Contains(st.Message, "状态未知") || !strings.Contains(st.Message, "journalctl -u policygate-updater") || strings.Contains(st.Message, "保持原版本不变") {
			t.Fatalf("interrupted upgrade without Rollback healthy must report unknown state, got %q", st.Message)
		}
	})

	t.Run("upgrade SIGTERM after Rollback healthy sets rolled_back=true", func(t *testing.T) {
		box := newUpdaterSandbox(t)
		readyFile := filepath.Join(box.root, "manage.ready")
		manageScript := fmt.Sprintf("#!/usr/bin/env bash\necho 'Rollback healthy: restored previous release'\ntouch %q\nsleep 30\n", readyFile)
		if err := os.WriteFile(box.manageBin, []byte(manageScript), 0o700); err != nil {
			t.Fatal(err)
		}
		box.writeRequest(t, "ID=req_term_rb\nACTION=upgrade\nVERSION=v2.2.1\nSOURCE=auto\n")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv()
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForFile(t, readyFile, 5*time.Second)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		_ = cmd.Wait()

		st := box.readStatus(t)
		if st.ID != "req_term_rb" || st.Action != "upgrade" || st.State != "failed" || !st.RolledBack || st.Source != "auto" {
			t.Fatalf("expected failed+rolled_back upgrade status on SIGTERM, got %+v", st)
		}
	})

	t.Run("upgrade set -e failure mid-pipeline writes failed status", func(t *testing.T) {
		if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
			t.Skip("amd64/arm64 required")
		}
		box := newUpdaterSandbox(t)
		if err := os.WriteFile(box.manageBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		pkgName := fmt.Sprintf("policygate-v2.2.2-linux-%s.tar.gz", runtime.GOARCH)
		pkgBody := []byte("fixture-pkg")
		pkgSum := sha256.Sum256(pkgBody)
		pkgHex := hex.EncodeToString(pkgSum[:])
		dlDir := filepath.Join(box.updaterDir, "downloads", "req_sete_1")
		if err := os.MkdirAll(dlDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dlDir, pkgName), pkgBody, 0o600); err != nil {
			t.Fatal(err)
		}
		mockCurl := fmt.Sprintf("#!/usr/bin/env bash\nout=\"\"\nwhile [[ $# -gt 0 ]]; do\n  if [[ $1 == -o ]]; then out=$2; shift 2; else shift; fi\ndone\nprintf '%s  %s\\n' > \"$out\"\n", pkgHex, pkgName)
		if err := os.WriteFile(filepath.Join(box.mockBinDir, "curl"), []byte(mockCurl), 0o700); err != nil {
			t.Fatal(err)
		}
		// Force cp to fail under set -e after status.json was written as "running".
		if err := os.WriteFile(filepath.Join(box.mockBinDir, "cp"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		box.writeRequest(t, fmt.Sprintf("ID=req_sete_1\nACTION=upgrade\nVERSION=v2.2.2\nPACKAGE_DIR=req_sete_1\nPACKAGE_FILE=%s\nSOURCE=manual\n", pkgName))

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv()
		_ = cmd.Run()

		st := box.readStatus(t)
		if st.ID != "req_sete_1" || st.Action != "upgrade" || st.State != "failed" || st.Target != "v2.2.2" {
			t.Fatalf("expected cleanup to write failed status on set -e exit, got %+v", st)
		}
		if !strings.Contains(st.Message, "状态未知") || strings.Contains(st.Message, "保持原版本不变") {
			t.Fatalf("unexpected set -e interrupted message: %q", st.Message)
		}
	})

	t.Run("rollback SIGTERM writes failed status", func(t *testing.T) {
		box := newUpdaterSandbox(t)
		readyFile := filepath.Join(box.root, "manage.ready")
		manageScript := fmt.Sprintf("#!/usr/bin/env bash\necho 'PolicyGate: rolling back'\ntouch %q\nsleep 30\n", readyFile)
		if err := os.WriteFile(box.manageBin, []byte(manageScript), 0o700); err != nil {
			t.Fatal(err)
		}
		const snap = "20261225T150000111222333Z"
		box.writeRequest(t, fmt.Sprintf("ID=req_term_snap\nACTION=rollback\nSNAPSHOT=%s\nSOURCE=manual\n", snap))

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv()
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitForFile(t, readyFile, 5*time.Second)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		_ = cmd.Wait()

		st := box.readStatus(t)
		if st.ID != "req_term_snap" || st.Action != "rollback" || st.State != "failed" || st.Target != snap {
			t.Fatalf("expected failed rollback status on SIGTERM, got %+v", st)
		}
		if !strings.Contains(st.Message, "状态未知") || !strings.Contains(st.Message, "journalctl -u policygate-updater") {
			t.Fatalf("interrupted rollback must report unknown state, got %q", st.Message)
		}
	})

	t.Run("cleanup does not overwrite already written terminal status", func(t *testing.T) {
		box := newUpdaterSandbox(t)
		if err := os.WriteFile(box.manageBin, []byte("#!/usr/bin/env bash\necho 'PolicyGate: intentional failure'\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		box.writeRequest(t, "ID=req_norm_fail\nACTION=upgrade\nVERSION=v2.2.3\nSOURCE=manual\n")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "bash", box.scriptPath)
		cmd.Env = box.baseEnv()
		_ = cmd.Run()

		st := box.readStatus(t)
		if st.State != "failed" || st.Message != "升级失败，服务保持原版本不变" {
			t.Fatalf("normal failed status was unexpectedly overwritten by cleanup: %+v", st)
		}
	})
}
