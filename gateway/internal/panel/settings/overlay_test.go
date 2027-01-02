package settings

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestOverlayLegacyPortConflict(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Manager: &gwdriver.Manager{State: &api.State{PolicyStore: st}}}
	in := api.M{"tag": "vmess-in", "type": "vmess", "listen_port": 4443}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	lt := api.M{"taken_over": true, "source_tag": in["tag"], "source_fingerprint": fmt.Sprintf("%x", sha256.Sum256(raw)), "suppress_legacy_inbound": true}
	d := api.M{"endpoints": []api.M{{"listen_port": 4443}}, "legacy_takeover": lt}
	dir := filepath.Join(st.SecretsDir, "remote-access")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "draft.json")
	if err := store.WriteJSON(path, d); err != nil {
		t.Fatal(err)
	}
	o := api.M{"inbounds": []any{in}}
	if s.conflict(o, 8080) || !s.conflict(o, 4443) {
		t.Fatal("unexpected conflict for exact takeover or panel port")
	}
	in["listen"] = "::"
	if !s.conflict(o, 8080) {
		t.Fatal("changed inbound escaped conflict detection")
	}
	delete(in, "listen")
	lt["suppress_legacy_inbound"] = false
	if err := store.WriteJSON(path, d); err != nil {
		t.Fatal(err)
	}
	if !s.conflict(o, 8080) {
		t.Fatal("unsuppressed inbound escaped conflict detection")
	}
}

func TestOverlayLegacyMultiProtocolPortConflict(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Manager: &gwdriver.Manager{State: &api.State{PolicyStore: st}}}
	in := api.M{"tag": "anytls-in", "type": "anytls", "listen_port": 4444}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(raw))
	dir := filepath.Join(st.SecretsDir, "remote-access")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "draft.json")
	writeDraft := func(lt api.M) {
		t.Helper()
		if err := store.WriteJSON(path, api.M{"endpoints": []api.M{{"listen_port": 4444}}, "legacy_takeover": lt}); err != nil {
			t.Fatal(err)
		}
	}
	o := api.M{"inbounds": []any{in}}

	// Exact anytls takeover suppresses same-port conflict.
	writeDraft(api.M{"taken_over": true, "source_tag": "anytls-in", "source_protocol": "anytls", "source_fingerprint": fp, "suppress_legacy_inbound": true})
	if s.conflict(o, 8080) {
		t.Fatal("expected exact anytls takeover to suppress conflict")
	}

	// Omitted source_protocol defaults to vmess and must NOT suppress anytls.
	writeDraft(api.M{"taken_over": true, "source_tag": "anytls-in", "source_fingerprint": fp, "suppress_legacy_inbound": true})
	if !s.conflict(o, 8080) {
		t.Fatal("omitted source_protocol must default to vmess and report conflict against anytls")
	}

	// Mismatched source_protocol must NOT suppress anytls.
	writeDraft(api.M{"taken_over": true, "source_tag": "anytls-in", "source_protocol": "trojan", "source_fingerprint": fp, "suppress_legacy_inbound": true})
	if !s.conflict(o, 8080) {
		t.Fatal("mismatched source_protocol escaped conflict detection")
	}
}

func TestOverlayGatewayMgmtPortConflict(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Manager: &gwdriver.Manager{State: &api.State{PolicyStore: st}}}
	dir := filepath.Join(st.SecretsDir, "remote-access")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	draft := api.M{
		"endpoints": []api.M{
			{"listen_port": 4443, "allowed_gateway_ports": []int{22, 8080}},
		},
	}
	if err := store.WriteJSON(filepath.Join(dir, "draft.json"), draft); err != nil {
		t.Fatal(err)
	}
	cleanOverlay := api.M{"inbounds": []any{api.M{"tag": "tproxy-in", "type": "tproxy", "listen_port": 7895}}}
	if s.conflict(cleanOverlay, 9095) {
		t.Fatal("non-colliding clash_api port 9095 unexpectedly conflicted")
	}
	if !s.conflict(cleanOverlay, 8080) {
		t.Fatal("clash_api port colliding with allowed_gateway_ports escaped conflict check")
	}
	collidingOverlay := api.M{"inbounds": []any{api.M{"tag": "custom-in", "type": "mixed", "listen_port": 22}}}
	if !s.conflict(collidingOverlay, 9095) {
		t.Fatal("overlay inbound colliding with allowed_gateway_ports escaped conflict check")
	}

	// Multiple overlay inbounds sharing an allowed_gateway_ports port MUST still conflict even if one is suppressed by legacy takeover.
	suppressed := api.M{"tag": "anytls-in", "type": "anytls", "listen_port": 8080}
	rawSup, err := json.Marshal(suppressed)
	if err != nil {
		t.Fatal(err)
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(rawSup))
	draftMulti := api.M{
		"endpoints": []api.M{
			{"listen_port": 4443, "allowed_gateway_ports": []int{8080}},
		},
		"legacy_takeover": api.M{
			"taken_over":              true,
			"source_tag":              "anytls-in",
			"source_protocol":         "anytls",
			"source_fingerprint":      fp,
			"suppress_legacy_inbound": true,
		},
	}
	if err := store.WriteJSON(filepath.Join(dir, "draft.json"), draftMulti); err != nil {
		t.Fatal(err)
	}
	dualInOverlay := api.M{"inbounds": []any{suppressed, api.M{"tag": "dup-in", "type": "mixed", "listen_port": 8080}}}
	if !s.conflict(dualInOverlay, 9095) {
		t.Fatal("multi-listener overlay inbound on allowed_gateway_ports escaped conflict check")
	}
}
