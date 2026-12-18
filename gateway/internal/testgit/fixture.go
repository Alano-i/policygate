// Package testgit creates isolated legacy volumes for migration tests.
package testgit

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func Run(t *testing.T, dir, input string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	var log bytes.Buffer
	cmd.Stderr = &log
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %s: %v %s", args[0], err, log.String())
	}
	return string(out)
}

func Seed(t *testing.T, dir string, count int) {
	t.Helper()
	Run(t, dir, "", "init", "-q", "-b", "main")
	var input strings.Builder
	zones := []string{"+0000", "+0530", "-0000", "-0800"}
	for i := 0; i < count; i++ {
		body := fmt.Sprintf("version: 1\nrevision: %d\nroutes:\n", i) + strings.Repeat("  - { geosite: example, to: DIRECT }\n", 300)
		msg := fmt.Sprintf("发布策略 %d\n", i)
		fmt.Fprintf(&input, "commit refs/heads/main\nauthor Example <author@example.org> %d %s\ncommitter Example <writer@example.org> %d +0000\ndata %d\n%sM 100644 inline policy.yaml\ndata %d\n%s\n", 1700000000+i, zones[i%len(zones)], 1710000000+i, len(msg), msg, len(body), body)
	}
	Run(t, dir, input.String(), "fast-import", "--quiet")
	if count > 0 {
		raw := Run(t, dir, "", "show", "HEAD:policy.yaml")
		if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// History returns Git log rows using the store's RFC3339 spelling of UTC.
// Git versions differ on whether %aI emits +00:00 or Z.
func History(t *testing.T, dir string) []string {
	t.Helper()
	rows := strings.Split(strings.TrimSpace(Run(t, dir, "", "log", "--format=%H %h %aI %s")), "\n")
	for i, row := range rows {
		fields := strings.SplitN(row, " ", 4)
		if len(fields) != 4 {
			t.Fatalf("unexpected git log row %q", row)
		}
		stamp, err := time.Parse(time.RFC3339, fields[2])
		if err != nil {
			t.Fatal(err)
		}
		fields[2] = stamp.Format(time.RFC3339)
		rows[i] = strings.Join(fields, " ")
	}
	return rows
}
