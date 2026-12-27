package fallbackspec

import (
	"slices"
	"testing"
)

func TestSpecNormalizeAndTopologicalOrder(t *testing.T) {
	spec := &Spec{
		Groups: []GroupSpec{
			{
				Tag:          "🚀 Scene-Top",
				Kind:         "scene",
				Members:      []string{"🇺🇸 US", "🇯🇵 JP"},
				AutoFailback: true,
			},
			{
				Tag:          "🇺🇸 US",
				Kind:         "region",
				Members:      []string{"US-Primary", "US-Backup"},
				IntervalSec:  2, // clamped to MinIntervalSec
				AutoFailback: true,
			},
			{
				Tag:          "🇯🇵 JP",
				Kind:         "region",
				Members:      []string{"JP-1"},
				AutoFailback: true,
			},
		},
	}
	spec.Normalize()
	if err := spec.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if spec.Version != SchemaVersion {
		t.Fatalf("version = %d, want %d", spec.Version, SchemaVersion)
	}
	if spec.Groups[1].IntervalSec != MinIntervalSec {
		t.Fatalf("interval = %d, want %d", spec.Groups[1].IntervalSec, MinIntervalSec)
	}
	if spec.Groups[0].MaxFailedTimes != DefaultMaxFailedTimes || spec.Groups[0].RecoverSuccessTimes != DefaultRecoverSuccessTimes {
		t.Fatalf("defaults not applied: %+v", spec.Groups[0])
	}
	if spec.Groups[0].URL != "https://cp.cloudflare.com/generate_204" {
		t.Fatalf("expected HTTPS default probe URL, got %q", spec.Groups[0].URL)
	}
	order, err := spec.TopologicalOrder()
	if err != nil {
		t.Fatalf("TopologicalOrder failed: %v", err)
	}
	if len(order) != len(spec.Groups) {
		t.Fatalf("expected order len=%d, got %d (%v)", len(spec.Groups), len(order), order)
	}
	seen := make([]int, len(order))
	copy(seen, order)
	slices.Sort(seen)
	if !slices.Equal(seen, []int{0, 1, 2}) {
		t.Fatalf("expected exact index set [0 1 2], got %v", order)
	}
	usPos := slices.Index(order, 1)
	jpPos := slices.Index(order, 2)
	scenePos := slices.Index(order, 0)
	if usPos < 0 || jpPos < 0 || scenePos < 0 {
		t.Fatalf("missing expected group indices in order %v", order)
	}
	if usPos > scenePos || jpPos > scenePos {
		t.Fatalf("expected child regions before parent scene, got order %v", order)
	}
}

func TestSpecNormalizeTrimURLAndRejectCycle(t *testing.T) {
	trimmed := &Spec{
		Groups: []GroupSpec{
			{Tag: "G1", Kind: "region", Members: []string{"n1"}, URL: "  https://probe.example.test/204  "},
		},
	}
	trimmed.Normalize()
	if trimmed.Groups[0].URL != "https://probe.example.test/204" {
		t.Fatalf("expected trimmed URL, got %q", trimmed.Groups[0].URL)
	}
	if err := trimmed.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	cyclic := &Spec{
		Version: SchemaVersion,
		Groups: []GroupSpec{
			{Tag: "A", Kind: "scene", Members: []string{"B"}},
			{Tag: "B", Kind: "scene", Members: []string{"A"}},
		},
	}
	cyclic.Normalize()
	if err := cyclic.Validate(); err == nil {
		t.Fatalf("expected Validate to reject cyclic fallback groups")
	}
}

func TestSpecRejectsSelfCycle(t *testing.T) {
	for _, tc := range []struct {
		name    string
		members []string
	}{
		{name: "mixed_members", members: []string{"n1", "G", "n2"}},
		{name: "only_self", members: []string{"G"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := &Spec{
				Version: SchemaVersion,
				Groups: []GroupSpec{
					{Tag: "G", Kind: "region", Members: tc.members},
				},
			}
			spec.Normalize()
			if err := spec.Validate(); err == nil {
				t.Fatalf("expected Validate to reject self-referential group G (members=%v)", tc.members)
			}
			if _, err := spec.TopologicalOrder(); err == nil {
				t.Fatalf("expected TopologicalOrder to reject self-referential group G (members=%v)", tc.members)
			}
		})
	}
}

func TestSpecBindConfigAndClone(t *testing.T) {
	orig := &Spec{
		Version: SchemaVersion,
		Groups: []GroupSpec{
			{Tag: "EU", Kind: "region", Members: []string{"EU-1", "EU-2"}, AutoFailback: true},
		},
	}
	raw := []byte(`{"outbounds":[]}`)
	bound := orig.BindConfig(raw)
	if bound.ConfigSHA256 != ConfigDigest(raw) {
		t.Fatalf("digest mismatch: got %q", bound.ConfigSHA256)
	}
	bound.Groups[0].Members[0] = "MUTATED"
	if orig.Groups[0].Members[0] != "EU-1" {
		t.Fatalf("BindConfig did not deep-copy Members")
	}
}
