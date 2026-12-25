package contract

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"policygate-render", "gateway-ctl"} {
		must(t, os.Symlink(binary, filepath.Join(dir, name)))
	}
	for _, item := range []struct {
		name string
		args []string
		want string
	}{
		{binary, []string{"--role=gateway", "version"}, "role=gateway"},
		{binary, []string{"-version"}, "role=panel"},
		{filepath.Join(dir, "gateway-ctl"), []string{"-version"}, "gateway-ctl "},
		{filepath.Join(dir, "gateway-ctl"), []string{"version"}, "gateway-ctl "},
		{filepath.Join(dir, "gateway-ctl"), []string{"-h"}, "Usage: gateway-ctl"},
		{binary, []string{"render"}, `"results":{}`},
		{filepath.Join(dir, "policygate-render"), nil, `"results":{}`},
	} {
		cmd := exec.Command(item.name, item.args...)
		cmd.Env = []string{"POLICYGATE_ROLE=panel"}
		cmd.Stdin = strings.NewReader(`{"batch":[]}`)
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte(item.want)) {
			t.Fatalf("CLI: %v %s", err, out)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"status"}, `unknown command "status"`},
		{[]string{"healthcheck", "extra"}, `unexpected arguments for "healthcheck"`},
		{[]string{"version", "extra"}, `unexpected arguments for "version"`},
		{[]string{"-healthcheck", "status"}, `unexpected arguments with -healthcheck`},
		{[]string{"-version", "status"}, `unexpected arguments with -version`},
	} {
		cmd := exec.Command(filepath.Join(dir, "gateway-ctl"), tc.args...)
		cmd.Env = []string{"GATEWAY_NETWORK_MODE=side_router"}
		out, err := cmd.CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte(tc.want)) || !bytes.Contains(out, []byte("Usage: gateway-ctl")) {
			t.Fatalf("gateway-ctl %v: err=%v out=%s", tc.args, err, out)
		}
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
			t.Fatalf("gateway-ctl %v: exit=%v, want exit code 2", tc.args, err)
		}
	}
}

func TestAIOLifecycle(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			v := seed(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			addr := ln.Addr().String()
			ln.Close()
			// Keep the socket below the Unix path length limit on macOS.
			socketDir, err := os.MkdirTemp("", "pg-")
			must(t, err)
			defer os.RemoveAll(socketDir)
			socket := filepath.Join(socketDir, "s")
			fake := filepath.Join(v.data, "fake")
			write(t, fake, `#!/bin/sh
case "$1" in
version) echo "sing-box version 1.12.25" ;;
run) trap 'exit 0' TERM INT; while :; do sleep 0.1; done ;;
esac
`)
			must(t, os.Chmod(fake, 0700))
			write(t, filepath.Join(v.data, "config.json"), `{"outbounds":[]}`)
			cmd := exec.Command(binary, "--role=aio")
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SINGBOX_BIN=" + fake, "DATA_DIR=" + v.data, "SECRETS_DIR=" + v.secrets, "PANEL_LISTEN=" + addr,
				"GATEWAY_API_URL=http://127.0.0.1:9095", "GATEWAY_BUILTIN_DNS_LISTEN=127.0.0.1:0", "GATEWAY_BUILTIN_DNS_REWRITES_PATH=" + filepath.Join(v.data, "dns-rewrites.json"), "GATEWAY_NETWORK_MODE=none", "GATEWAY_CTL_STABILITY_MS=0", "GATEWAY_CTL_SOCKET=" + socket, "GATEWAY_CONFIG_PATH=" + filepath.Join(v.data, "config.json")}
			cmd.Stderr = os.Stderr
			must(t, cmd.Start())
			defer cmd.Process.Kill()
			for _, args := range [][]string{{"healthcheck"}, {"--role=panel", "-healthcheck"}, {"-healthcheck", "--role=gateway"}} {
				deadline := time.Now().Add(10 * time.Second)
				for {
					probe := exec.Command(binary, args...)
					probe.Env = cmd.Env
					if probe.Run() == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("not ready", args)
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
			s := &instance{volume: v, url: "http://" + addr}
			status := call(t, s, "GET", "status", nil)
			setup := call(t, s, "GET", "setup/status", nil)
			check(t, setup, "needs_setup", true)
			check(t, setup, "auto_detected_existing", false)
			driver := status["gateway"].(object)
			check(t, driver, "driver_name", "native_agent")
			check(t, driver, "is_uds_transport", true)
			check(t, driver, "control_token_configured", false)
			check(t, driver, "control_endpoint", "in-process")
			check(t, status["gateway_kernel"].(object), "source", "native_agent_live")
			check(t, call(t, s, "GET", "gateway/capabilities", nil), "source", "native_agent_live")
			check(t, call(t, s, "GET", "dns/config", nil), "effective_provider", "builtin")
			check(t, call(t, s, "GET", "dns/status", nil), "running", true)
			rule := object{"domain": "unit.example", "answer": "203.0.113.4"}
			check(t, call(t, s, "POST", "dns/rewrites", rule), "ok", true)
			check(t, call(t, s, "DELETE", "dns/rewrites", rule), "ok", true)
			must(t, cmd.Process.Signal(sig))
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case e := <-done:
				must(t, e)
			case <-time.After(16 * time.Second):
				t.Fatal("shutdown timeout")
			}
			if _, e := os.Lstat(socket); !os.IsNotExist(e) {
				t.Fatal("socket was not cleaned up")
			}
		})
	}
}

func TestGatewayUpgradeImage(t *testing.T) {
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	write(t, docker, `#!/bin/sh
case "$1" in
  image) echo "$5" > "$IMAGE_LOG"; echo sha256:test ;;
  run) exit 0 ;;
  *) exit 1 ;;
esac
`)
	must(t, os.Chmod(docker, 0700))
	for _, tc := range []struct {
		current string
		args    []string
		want    string
	}{
		{"", []string{"--target-tag", "2.0.1"}, "ghcr.io/jsl9208/policygate-gateway:2.0.1"},
		{"registry.example:5000/gw:old", []string{"--target-tag", "new"}, "registry.example:5000/gw:new"},
		{"", []string{"--image", "policygate-gateway:local"}, "policygate-gateway:local"},
		{"", []string{"--image", "sandbox", "--target-tag", "local"}, "sandbox:local"},
	} {
		env := filepath.Join(dir, ".env")
		write(t, env, "GATEWAY_IMAGE="+tc.current+"\n")
		log := filepath.Join(dir, "image")
		args := []string{"../../../scripts/upgrade-gateway.sh", "--env-file", env, "--state-volume", dir, "--skip-pull", "--dry-run"}
		cmd := exec.Command("bash", append(args, tc.args...)...)
		cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "IMAGE_LOG=" + log}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		got, err := os.ReadFile(log)
		must(t, err)
		if strings.TrimSpace(string(got)) != tc.want {
			t.Fatalf("%v: got %q, want %q", tc.args, got, tc.want)
		}
	}
}
