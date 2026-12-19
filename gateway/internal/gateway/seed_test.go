package gateway

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSeedAndEndpointHints(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "geoip-cn.srs")
	if e := os.WriteFile(seed, []byte("SRS"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "empty.srs"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(seed, filepath.Join(dir, "link.srs")); e != nil {
		t.Fatal(e)
	}
	if hints := rulesetSeeds(dir); len(hints) != 1 || hints["geoip-cn"] != seed {
		t.Fatal(hints)
	}
	for _, tc := range []struct {
		version, tags string
		want          bool
	}{
		{"1.11.9", "with_tailscale", false}, {"1.12.0-beta.1", "with_tailscale", false},
		{"1.12.25", "with_quic,with_tailscale", true}, {"1.14.9", "with_quic", false},
	} {
		info := ParseSingBoxVersionOutput("sing-box version " + tc.version + "\nTags: " + tc.tags)
		if info.Capabilities.TailscaleEndpoint != tc.want {
			t.Fatal(tc)
		}
	}
}
