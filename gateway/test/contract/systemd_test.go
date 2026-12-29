package contract

import (
	"os"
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
