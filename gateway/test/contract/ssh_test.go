package contract

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestLegacySSHDriver(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	must(t, err)
	m := &gwdriver.Manager{State: &api.State{PolicyStore: st}}
	rt := config.Runtime{GatewayDriver: "legacy_ssh", GatewayReloadCmd: "/etc/init.d/momo restart", GatewayLocalCheckURL: "http://127.0.0.1:9090/version", GatewayAPIURL: "http://router.example:9090"}
	d := m.For(rt).(*gwdriver.LegacySSHDriver)
	must(t, d.Generate(false))
	publicKey := d.Status()["public_key"].(string)
	var table atomic.Bool
	var logs, reloads atomic.Int32
	rt.RouterSSH = sshServer(t, publicKey, func(cmd string, input []byte) string {
		switch {
		case strings.Contains(cmd, "echo SSH_OK"):
			for _, part := range []string{"command -v sing-box", "/usr/bin/sing-box", "/usr/local/bin/sing-box", "/opt/bin/sing-box", "version 2>&1", "|| true"} {
				if !strings.Contains(cmd, part) {
					t.Errorf("missing SSH version lookup %q", part)
				}
			}
			return "SSH_OK\n"
		case strings.Contains(cmd, "ip rule show"):
			if !strings.Contains(cmd, "nft list table inet pbr_return") || strings.Contains(cmd, "grep -q fwmark") {
				t.Error("expected read-only table and rule inspection")
			}
			result := "__PBR_TABLE__\n__IP_RULE__\n0: from all lookup local\n32766: from all lookup main\n"
			if table.Load() {
				return "table inet pbr_return\n" + result
			}
			return result
		case strings.Contains(cmd, "logread"):
			logs.Add(1)
			return "failover event\n"
		case strings.Contains(cmd, "momo restart"):
			n := reloads.Add(1)
			if !strings.Contains(cmd, "-lt 40") || strings.Contains(cmd, password) {
				t.Error("invalid readiness loop or secret in command")
			}
			if (n == 2) != strings.Contains(cmd, "-H @-") || (n == 2) != strings.Contains(string(input), "Bearer "+password) {
				t.Error("incorrect health credentials")
			}
			return ""
		}
		t.Error("unexpected SSH operation")
		return ""
	})
	ctx := context.Background()
	d = m.For(rt).(*gwdriver.LegacySSHDriver)
	probe := d.Probe(ctx, true)
	if probe["ok"] != true || probe["ssh_ok"] != true || probe["singbox_version"] != nil || probe["singbox_semver"] != nil {
		t.Fatalf("connected without a kernel: %v", probe)
	}
	if _, err = d.Call(ctx, "GET", "/v1/info", nil); !errors.Is(err, gwdriver.ErrUnavailable) {
		t.Fatal("missing kernel promoted to live information")
	}
	for _, present := range []bool{false, true} {
		table.Store(present)
		result, err := d.Call(ctx, "GET", "/v1/diagnostics", nil)
		must(t, err)
		check(t, result, "status", map[bool]string{false: "warn", true: "ok"}[present])
		check(t, result["details"].(object), "pbr_return_table_present", present)
	}
	const path = "/v1/logs?source=all&tail=30"
	for range 2 {
		result, err := m.For(rt).Call(ctx, "GET", path, nil)
		must(t, err)
		check(t, result["entries"].([]any)[0].(object), "message", "failover event")
	}
	if logs.Load() != 1 {
		t.Fatal("SSH logs not cached across snapshots")
	}
	must(t, d.Apply(ctx, "", nil))
	rt.GatewayAPISecret = password
	must(t, m.For(rt).Apply(ctx, "", nil))
	rt.GatewayLocalCheckURL = "http://router.example:9090/version"
	must(t, m.For(rt).Apply(ctx, "", nil))
	if reloads.Load() != 3 {
		t.Fatal("missing reload")
	}
	rt.RouterSSH = sshServer(t, publicKey, func(string, []byte) string { return "" })
	for _, p := range []string{path, "/v1/diagnostics"} {
		if _, err = m.For(rt).Call(ctx, "GET", p, nil); !errors.Is(err, gwdriver.ErrUnavailable) {
			t.Fatal("new host bypassed verification or used another host's cache")
		}
	}
}
