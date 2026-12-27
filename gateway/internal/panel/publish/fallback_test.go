package publish

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

type recordingFallbackController struct {
	applyCalls         int
	applyFallbackCalls int
	lastSHA            string
	lastConfig         []byte
	lastSpec           *fallbackspec.Spec
}

func (r *recordingFallbackController) Apply(_ context.Context, sha string, data []byte) error {
	r.applyCalls++
	r.lastSHA = sha
	r.lastConfig = append([]byte(nil), data...)
	r.lastSpec = nil
	return nil
}

func (r *recordingFallbackController) ApplyWithFallback(_ context.Context, sha string, data []byte, spec *fallbackspec.Spec) error {
	r.applyFallbackCalls++
	r.lastSHA = sha
	r.lastConfig = append([]byte(nil), data...)
	r.lastSpec = spec.Clone()
	return nil
}

func TestLiveFallbackSpecRebindAndApplyPropagation(t *testing.T) {
	dir := t.TempDir()
	liveDir := filepath.Join(dir, "live")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}

	origBytes := []byte(`{"outbounds":[{"type":"selector","tag":"🇺🇸 美国","outbounds":["US-1","US-2"],"default":"US-1"}]}`)
	overlaidBytes := []byte(`{"outbounds":[{"type":"selector","tag":"🇺🇸 美国","outbounds":["US-1","US-2"],"default":"US-1"}],"route":{"rules":[{"ip_cidr":["198.51.100.10/32"],"outbound":"US-1"}]}}`)

	spec := &fallbackspec.Spec{
		Version:      fallbackspec.SchemaVersion,
		ConfigSHA256: fallbackspec.ConfigDigest(origBytes),
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:         "🇺🇸 美国",
				Kind:        "region",
				Members:     []string{"US-1", "US-2"},
				IntervalSec: 30,
			},
		},
	}
	spec.Normalize()
	rawSpec := `{"version":1,"config_sha256":"` + spec.ConfigSHA256 + `","groups":[{"tag":"🇺🇸 美国","kind":"region","members":["US-1","US-2"],"url":"http://cp.cloudflare.com/generate_204","interval_sec":30,"timeout_ms":5000,"max_failed_times":3,"recover_success_times":2,"switch_cooldown_sec":30,"auto_failback":true,"manual_override_mode":"rescue"}]}`
	if err := os.WriteFile(filepath.Join(liveDir, "fallback_spec.json"), []byte(rawSpec), 0o600); err != nil {
		t.Fatal(err)
	}

	ctrl := &recordingFallbackController{}
	svc := &Service{
		State:      &api.State{PolicyStore: &store.PolicyStore{DataDir: dir}},
		Controller: ctrl,
	}

	loaded := svc.loadLiveFallbackSpec(overlaidBytes)
	if loaded == nil {
		t.Fatalf("expected loadLiveFallbackSpec to return spec")
	}
	wantDigest := fallbackspec.ConfigDigest(overlaidBytes)
	if loaded.ConfigSHA256 != wantDigest {
		t.Fatalf("expected rebound ConfigSHA256=%s, got %s", wantDigest, loaded.ConfigSHA256)
	}

	if err := svc.applyToGateway(context.Background(), "abc1234", overlaidBytes, loaded); err != nil {
		t.Fatalf("applyToGateway failed: %v", err)
	}
	if ctrl.applyFallbackCalls != 1 || ctrl.applyCalls != 0 {
		t.Fatalf("expected ApplyWithFallback=1 Apply=0, got %d / %d", ctrl.applyFallbackCalls, ctrl.applyCalls)
	}
	if ctrl.lastSpec == nil || ctrl.lastSpec.ConfigSHA256 != wantDigest || len(ctrl.lastSpec.Groups) != 1 {
		t.Fatalf("unexpected propagated spec: %+v", ctrl.lastSpec)
	}
}

func TestDiffDetectsMissingOrChangedFallbackSpecOnUpgrade(t *testing.T) {
	dir := t.TempDir()
	liveDir := filepath.Join(dir, "live")
	if err := os.MkdirAll(filepath.Join(liveDir, "artifacts"), 0o700); err != nil {
		t.Fatal(err)
	}

	policyYAML := "final: \"🇺🇸 美国\"\n"
	rules := api.M{
		"regions": []any{api.M{"id": "🇺🇸 美国", "type": "fallback", "interval": "30s"}},
		"groups":  []any{},
		"rules":   []any{},
		"final":   "🇺🇸 美国",
	}
	sbJSON := `{"outbounds":[{"type":"selector","tag":"🇺🇸 美国","outbounds":["US-1","US-2"],"default":"US-1"}]}`
	sbHash := digest([]byte(sbJSON))
	manifest := api.M{
		"commit_sha": "11111112222222",
		"digests":    api.M{"singbox": sbHash},
		"sizes":      api.M{"singbox": len(sbJSON)},
	}
	if err := os.WriteFile(filepath.Join(liveDir, "policy.yaml"), []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(liveDir, "rules.json"), rules); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "artifacts", sbHash), []byte(sbJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	st := &api.State{PolicyStore: &store.PolicyStore{DataDir: dir}}
	candSpec := &fallbackspec.Spec{
		Version:      fallbackspec.SchemaVersion,
		ConfigSHA256: fallbackspec.ConfigDigest([]byte(sbJSON)),
		Groups: []fallbackspec.GroupSpec{
			{Tag: "🇺🇸 美国", Kind: "region", Members: []string{"US-1", "US-2"}, IntervalSec: 30, AutoFailback: true},
		},
	}
	candSpec.Normalize()

	// 1. Legacy upgrade: rendered singbox matches live, but live/fallback_spec.json is missing.
	d1 := diff(st, policyYAML, rules, manifest, map[string]string{"singbox": sbJSON}, "", candSpec)
	if d1["has_changes"] != true || d1["fallback_spec_changed"] != true {
		t.Fatalf("expected upgrade diff to detect missing live/fallback_spec.json, got %+v", d1)
	}

	// 2. Once live/fallback_spec.json is written and matches candidate, has_changes becomes false.
	if err := store.WriteJSON(filepath.Join(liveDir, "fallback_spec.json"), candSpec); err != nil {
		t.Fatal(err)
	}
	d2 := diff(st, policyYAML, rules, manifest, map[string]string{"singbox": sbJSON}, "", candSpec)
	if d2["has_changes"] != false || d2["fallback_spec_changed"] != false {
		t.Fatalf("expected matching fallback_spec to report no changes, got %+v", d2)
	}
}

func TestLegacyLiveArtifactReapplyReconstructsFallbackSpecFromLiveRules(t *testing.T) {
	dir := t.TempDir()
	liveDir := filepath.Join(dir, "live")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Draft has a DIFFERENT region name ("Draft-Only"); live/rules.json has "🇺🇸 美国".
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte("regions:\n  list:\n    - name: Draft-Only\n      type: fallback\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	liveRules := api.M{
		"regions": []any{
			api.M{"id": "🇺🇸 美国", "type": "fallback", "interval": "45s"},
		},
		"groups": []any{},
		"rules":  []any{},
		"final":  "🇺🇸 美国",
	}
	if err := store.WriteJSON(filepath.Join(liveDir, "rules.json"), liveRules); err != nil {
		t.Fatal(err)
	}
	// Note: live/fallback_spec.json is intentionally absent (legacy artifact).
	liveSingbox := []byte(`{"outbounds":[{"type":"selector","tag":"🇺🇸 美国","outbounds":["US-1","US-2"],"default":"US-1"}]}`)

	svc := &Service{
		State: &api.State{PolicyStore: &store.PolicyStore{DataDir: dir}},
	}
	reconstructed := svc.loadLiveFallbackSpec(liveSingbox)
	if reconstructed == nil || len(reconstructed.Groups) != 1 {
		t.Fatalf("expected reconstructed fallback spec from live/rules.json, got %+v", reconstructed)
	}
	if reconstructed.Groups[0].Tag != "🇺🇸 美国" || reconstructed.Groups[0].IntervalSec != 45 {
		t.Fatalf("unexpected reconstructed group: %+v", reconstructed.Groups[0])
	}
	if reconstructed.Groups[0].URL != fallbackspec.DefaultProbeURL {
		t.Fatalf("expected HTTPS default probe URL, got %q", reconstructed.Groups[0].URL)
	}
	if reconstructed.ConfigSHA256 != fallbackspec.ConfigDigest(liveSingbox) {
		t.Fatalf("expected SHA256 bound to live sing-box artifact")
	}
}
