package contract

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdUnitBootOrdering(t *testing.T) {
	const wantAfter = "After=network-online.target networking.service systemd-networkd-wait-online.service"
	const wantWants = "Wants=network-online.target"

	forbidden := []string{
		"Requires=networking.service",
		"Wants=networking.service",
		"Requires=systemd-networkd-wait-online.service",
		"Wants=systemd-networkd-wait-online.service",
	}

	units := []string{
		"../../../scripts/systemd/policygate-gateway.service",
		"../../../scripts/systemd/policygate-aio.service",
	}
	for _, unitPath := range units {
		t.Run(unitPath, func(t *testing.T) {
			raw, err := os.ReadFile(unitPath)
			if err != nil {
				t.Fatalf("read %s: %v", unitPath, err)
			}
			unitSection := extractIniSection(string(raw), "[Unit]")
			if unitSection == "" {
				t.Fatalf("%s missing [Unit] section", unitPath)
			}
			if !hasExactLine(unitSection, wantAfter) {
				t.Fatalf("%s [Unit] missing %q:\n%s", unitPath, wantAfter, unitSection)
			}
			if !hasExactLine(unitSection, wantWants) {
				t.Fatalf("%s [Unit] missing %q:\n%s", unitPath, wantWants, unitSection)
			}
			for _, bad := range forbidden {
				if strings.Contains(unitSection, bad) {
					t.Fatalf("%s [Unit] must not contain %q:\n%s", unitPath, bad, unitSection)
				}
			}
		})
	}
}

func TestKernelRollbackMetadataFailureDoesNotRestartAgain(t *testing.T) {
	raw, err := os.ReadFile("../../../scripts/policygate-systemd.sh")
	if err != nil {
		t.Fatal(err)
	}
	defs, _, ok := strings.Cut(string(raw), "\naction=${1:-}\n")
	if !ok {
		t.Fatal("missing systemd dispatch")
	}
	// Exercise the real transaction, EXIT trap and metadata writer, with
	// ownership checks, symlink switches and service operations isolated.
	const harness = `
action=kernel-rollback
mode=aio
kernel_dir=$PWD
kernel_current=$PWD/current
kernel_target_ver=1.2.3
stat() { echo 0; }
check_credentials() { :; }
check_kernel_binding_compat() { :; }
verify_singbox_binary() { probed_singbox_version=$2; probed_singbox_sha256=$3; }
validate_kernel_configs() { :; }
switch_kernel_current() { echo "switch $1"; }
restart_kernel_unit() { echo restart; }
wait_kernel_ready() { echo ready; }
mktemp() {
    echo "metadata $staged_slot_active $staged_slot_committed $kernel_tx_needs_restart" >&2
    [[ $FAIL != mktemp ]] && command mktemp "$@"
}
printf() {
    if [[ $FAIL == write && $1 == *last_used_at* ]]; then
        builtin printf partial
        return 1
    fi
    builtin printf "$@"
}
chmod() { [[ $FAIL != chmod ]] && command chmod "$@"; }
mv() { [[ $FAIL != rename ]] && command mv "$@"; }
trap finish EXIT
if [[ $FAIL == install ]]; then
    FAIL=chmod
    write_kernel_meta "$kernel_dir/v1.2.3" "1.2.3" "digest" ""
    exit 0
fi
kernel_rollback
`
	for _, failure := range []string{"mktemp", "write", "chmod", "rename", "install", "none"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			for _, slot := range []string{"v1.2.3", "v1.2.4"} {
				path := filepath.Join(dir, slot)
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "sing-box"), nil, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(filepath.Join(dir, "v1.2.4"), filepath.Join(dir, "current")); err != nil {
				t.Fatal(err)
			}
			meta := filepath.Join(dir, "v1.2.3", "meta.json")
			original := `{"sha256":"` + strings.Repeat("a", 64) + `","installed_at":"old","last_used_at":"old"}`
			if err := os.WriteFile(meta, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-s")
			cmd.Dir = dir
			cmd.Env = []string{"FAIL=" + failure}
			cmd.Stdin = strings.NewReader(defs + harness)
			out, err := cmd.CombinedOutput()
			log := string(out)
			if failure == "install" {
				if err == nil {
					t.Fatalf("first metadata write must fail closed: %s", log)
				}
			} else if err != nil || strings.Count(log, "restart\n") != 1 || strings.Count(log, "switch ") != 1 ||
				!strings.Contains(log, "ready\nmetadata 0 1 0") || !strings.Contains(log, "Kernel rollback complete") ||
				strings.Contains(log, "Warning: unable to refresh last_used_at") != (failure != "none") {
				t.Fatalf("unexpected rollback result: %v\n%s", err, log)
			}
			got, err := os.ReadFile(meta)
			if err != nil || (failure != "none" && string(got) != original) ||
				(failure == "none" && (!strings.Contains(string(got), `"installed_at":"old"`) || strings.Contains(string(got), `"last_used_at":"old"`))) {
				t.Fatalf("unexpected metadata: %s, err=%v", got, err)
			}
			if leftover, err := filepath.Glob(filepath.Join(filepath.Dir(meta), ".meta.*")); err != nil || len(leftover) != 0 {
				t.Fatalf("temporary metadata left behind: %v %v", leftover, err)
			}
		})
	}
}

func extractIniSection(content, header string) string {
	lines := strings.Split(content, "\n")
	var out []string
	inSection := false
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if trimmed == header {
				inSection = true
				continue
			}
			if inSection {
				break
			}
		}
		if inSection {
			out = append(out, trimmed)
		}
	}
	return strings.Join(out, "\n")
}

func hasExactLine(section, target string) bool {
	for _, ln := range strings.Split(section, "\n") {
		if strings.TrimSpace(ln) == target {
			return true
		}
	}
	return false
}
