package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/store"
)

func TestRollbackAfterRename(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	s := Service{State: state, Version: "test"}
	before, err := st.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	b := Bundle{Files: map[string]string{"data/dns_rewrites.json": "[]", "data/policy.yaml": "version: 1\n", runtimeFile: `{"setup_completed":true}`}}
	calls := 0
	s.write = func(path string, raw []byte, mode fs.FileMode) error {
		calls++
		if e := store.AtomicWriteMode(path, raw, mode); e != nil {
			return e
		}
		if calls == 3 {
			return fs.ErrPermission
		}
		return nil
	}
	if _, e := s.restore(b, true, true); e == nil || calls != 3 {
		t.Fatal("expected late failure")
	}
	after, e := st.ReadPolicy()
	if e != nil || string(before) != string(after) || state.Settings.Generation() != 0 {
		t.Fatal("draft not rolled back")
	}
	for _, name := range []string{"data/dns_rewrites.json", runtimeFile} {
		if _, _, e = s.read(name); !os.IsNotExist(e) {
			t.Fatal("new file survived rollback")
		}
	}
	s.write = store.AtomicWriteMode
	if n, e := s.restore(b, false, true); e != nil || n != 2 || state.Runtime().SetupCompleted != nil {
		t.Fatal("sensitive files restored by default")
	}
	if n, e := s.restore(b, true, true); e != nil || n != 3 || state.Runtime().SetupCompleted == nil || !*state.Runtime().SetupCompleted {
		t.Fatal("runtime did not reload")
	}
}

func TestRejectSymlink(t *testing.T) {
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(st.SecretsDir, "remote-access")
	if e = os.Symlink(t.TempDir(), path); e != nil {
		t.Fatal(e)
	}
	s := Service{State: &api.State{PolicyStore: st}, Version: "test"}
	if _, e = s.export(true); e == nil {
		t.Fatal("accepted symbolic link")
	}
}

func TestExportWaitsForDraftWrite(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := Service{State: &api.State{PolicyStore: st}, Version: "test"}
	s.Draft.Lock()
	started := make(chan struct{})
	done := make(chan Bundle, 1)
	go func() {
		close(started)
		b, err := s.export(false)
		if err != nil {
			t.Error(err)
		}
		done <- b
	}()
	<-started
	select {
	case <-done:
		s.Draft.Unlock()
		t.Fatal("export read during draft update")
	case <-time.After(50 * time.Millisecond):
	}
	const policy = "version: 1\n"
	err = st.WritePolicy([]byte(policy))
	s.Draft.Unlock()
	if err != nil || (<-done).Files["data/policy.yaml"] != policy {
		t.Fatal("export did not include completed draft")
	}
}

func TestRouterSecretsSnapshotExportValidateAndRestore(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "backup-test")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(blk))

	writeSec := func(name, content string) {
		t.Helper()
		if err := store.AtomicWrite(filepath.Join(st.SecretsDir, name), []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	writeSec("unifi.env", "UNIFI_HOST=https://192.0.2.1\nUNIFI_API_KEY=unifi-secret\nUNIFI_SITE=default\nUNIFI_VERIFY_SSL=false\n")
	writeSec("ikuai.env", "IKUAI_AUTH_MODE=token\nIKUAI_HOST=https://192.0.2.2\nIKUAI_API_TOKEN=ikuai-secret\nIKUAI_VERIFY_SSL=false\n")
	writeSec("openwrt.env", "OPENWRT_AUTH_MODE=key\nOPENWRT_HOST=192.0.2.3\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_KEY_SOURCE=pasted\n")
	writeSec("openwrt_id", privPEM)
	writeSec("openwrt_known_hosts", "192.0.2.3 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n")
	writeSec("asus.env", "ASUS_AUTH_MODE=key\nASUS_HOST=192.0.2.4\nASUS_PORT=22\nASUS_USERNAME=admin\nASUS_KEY_SOURCE=pasted\n")
	writeSec("asus_id", privPEM)
	writeSec("asus_known_hosts", "192.0.2.4 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n")

	cfg := config.Settings{SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state := &api.State{PolicyStore: st, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	s := Service{State: state, Version: "test", write: store.AtomicWriteMode}

	// 1. Public export (include_secrets=false) MUST NOT contain any router secret files
	pubBundle, err := s.export(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"secrets/unifi.env", "secrets/ikuai.env", "secrets/openwrt.env", "secrets/openwrt_id", "secrets/openwrt_known_hosts", "secrets/asus.env", "secrets/asus_id", "secrets/asus_known_hosts"} {
		if _, ok := pubBundle.Files[forbidden]; ok {
			t.Fatalf("public export leaked %s", forbidden)
		}
	}

	// 2. Full export (include_secrets=true) includes router creds but NEVER openwrt_known_hosts
	secBundle, err := s.export(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"secrets/unifi.env", "secrets/ikuai.env", "secrets/openwrt.env", "secrets/openwrt_id", "secrets/asus.env", "secrets/asus_id"} {
		if _, ok := secBundle.Files[expected]; !ok {
			t.Fatalf("secret export missing %s", expected)
		}
	}
	for _, excluded := range []string{"secrets/openwrt_known_hosts", "secrets/asus_known_hosts"} {
		if _, ok := secBundle.Files[excluded]; ok {
			t.Fatalf("%s must never be exported in snapshots", excluded)
		}
	}
	if _, err := s.validate(secBundle); err != nil {
		t.Fatalf("exported secret bundle failed validate: %v", err)
	}

	// 3. Restore onto fresh store sets 0600 permissions and triggers ClearDevices callback
	st2, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cleared := false
	cfg2 := config.Settings{SecretsDir: st2.SecretsDir, Runtime: config.Runtime{DNSProvider: "auto"}}
	state2 := &api.State{PolicyStore: st2, Settings: config.NewRuntimeSettingsStore(cfg2, st2)}
	s2 := Service{
		State:        state2,
		Version:      "test",
		write:        store.AtomicWriteMode,
		ClearDevices: func() { cleared = true },
	}
	if _, err := s2.restore(secBundle, true, true); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if !cleared {
		t.Fatal("expected ClearDevices callback to be invoked after restoring router credentials")
	}
	for _, rel := range []string{"unifi.env", "ikuai.env", "openwrt.env", "openwrt_id", "asus.env", "asus_id"} {
		fi, err := os.Stat(filepath.Join(st2.SecretsDir, rel))
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 restored file %s, err=%v mode=%v", rel, err, fi.Mode())
		}
	}

	// 4. Validation rejects disallowed env keys, control characters, and non-private-key openwrt_id
	tamperCases := []struct {
		file, content string
	}{
		{"secrets/openwrt.env", "EVIL_KEY=1\n"},
		{"secrets/openwrt.env", "OPENWRT_HOST=192.0.2.3\x00evil\n"},
		{"secrets/openwrt.env", "OPENWRT_HOST=192.0.2.3\x1b[31m\n"},
		{"secrets/openwrt_id", "not a valid ssh private key\n"},
		{"secrets/asus.env", "EVIL_KEY=1\n"},
		{"secrets/asus.env", "ASUS_HOST=192.0.2.4\x00evil\n"},
		{"secrets/asus_id", "not a valid ssh private key\n"},
	}
	for _, tc := range tamperCases {
		bad := secBundle
		bad.Files = map[string]string{}
		for k, v := range secBundle.Files {
			bad.Files[k] = v
		}
		bad.Files[tc.file] = tc.content
		bad.Hash = checksum(bad.Files)
		if _, err := s.validate(bad); err == nil {
			t.Fatalf("expected validate to reject tampered %s = %q", tc.file, tc.content)
		}
	}

	// 5. Validation rejects orphaned or mode-mismatched secrets/openwrt_id
	orphan := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml":   "version: 1\n",
			"secrets/openwrt_id": privPEM,
		},
	}
	orphan.Hash = checksum(orphan.Files)
	if _, err := s.validate(orphan); err == nil {
		t.Fatal("expected validate to reject orphan secrets/openwrt_id without secrets/openwrt.env")
	}

	mismatchEnvs := []string{
		"OPENWRT_AUTH_MODE=password\nOPENWRT_HOST=192.0.2.3\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_PASSWORD=secret\n",
		"OPENWRT_AUTH_MODE=key\nOPENWRT_HOST=192.0.2.3\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_KEY_SOURCE=managed\n",
		"OPENWRT_AUTH_MODE=key\nOPENWRT_HOST=192.0.2.3\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_KEY_SOURCE=path\nOPENWRT_KEY_PATH=/secrets/ext_id\n",
	}
	for _, envContent := range mismatchEnvs {
		mismatched := Bundle{
			Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
			Files: map[string]string{
				"data/policy.yaml":    "version: 1\n",
				"secrets/openwrt.env": envContent,
				"secrets/openwrt_id":  privPEM,
			},
		}
		mismatched.Hash = checksum(mismatched.Files)
		if _, err := s.validate(mismatched); err == nil {
			t.Fatalf("expected validate to reject openwrt_id paired with env:\n%s", envContent)
		}
	}
}

func TestRestoreOpenWrtWithoutKeyDeletesStaleKeyAndRollsBack(t *testing.T) {
	_, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blkB, err := ssh.MarshalPrivateKey(privB, "host-b-key")
	if err != nil {
		t.Fatal(err)
	}
	privBPEM := string(pem.EncodeToMemory(blkB))

	makeTargetWithHostB := func(t *testing.T) (*store.PolicyStore, Service) {
		t.Helper()
		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.AtomicWrite(filepath.Join(st.SecretsDir, "openwrt.env"), []byte(
			"OPENWRT_AUTH_MODE=key\nOPENWRT_HOST=192.0.2.99\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_KEY_SOURCE=pasted\n",
		)); err != nil {
			t.Fatal(err)
		}
		if err := store.AtomicWrite(filepath.Join(st.SecretsDir, "openwrt_id"), []byte(privBPEM)); err != nil {
			t.Fatal(err)
		}
		cfg := config.Settings{SecretsDir: st.SecretsDir, OpenWrtEnvPath: filepath.Join(st.SecretsDir, "openwrt.env"), Runtime: config.Runtime{DNSProvider: "auto"}}
		state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
		return st, Service{State: state, Version: "test", write: store.AtomicWriteMode}
	}

	// Case 1: Restore password-mode snapshot onto non-empty dir with Host B's openwrt_id -> deletes old openwrt_id & re-export has no openwrt_id
	st1, svc1 := makeTargetWithHostB(t)
	pwBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml":    "version: 1\n",
			"secrets/openwrt.env": "OPENWRT_AUTH_MODE=password\nOPENWRT_HOST=192.0.2.10\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_PASSWORD=host-a-pass\n",
		},
	}
	pwBundle.Hash = checksum(pwBundle.Files)
	if _, err := svc1.validate(pwBundle); err != nil {
		t.Fatalf("password bundle should validate: %v", err)
	}
	if _, err := svc1.restore(pwBundle, true, true); err != nil {
		t.Fatalf("restore password bundle failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(st1.SecretsDir, "openwrt_id")); !os.IsNotExist(err) {
		t.Fatalf("expected stale Host B openwrt_id to be deleted after password-mode restore, err=%v", err)
	}
	ow1 := devices.LoadOpenWrt(filepath.Join(st1.SecretsDir, "openwrt.env"), st1.SecretsDir)
	if !ow1.Configured() || ow1.EffectiveAuthMode() != devices.OpenWrtAuthModePassword || ow1.Host != "192.0.2.10" {
		t.Fatalf("unexpected OpenWrt config after password restore: %+v", ow1)
	}
	reexported1, err := svc1.export(true)
	if err != nil {
		t.Fatalf("re-export after password restore failed: %v", err)
	}
	if _, leaked := reexported1.Files["secrets/openwrt_id"]; leaked {
		t.Fatal("stale Host B openwrt_id leaked into re-exported snapshot")
	}

	// Case 2: Restore cleared pasted-key snapshot (key/pasted env without openwrt_id) -> deletes Host B's openwrt_id, Configured() == false
	st2, svc2 := makeTargetWithHostB(t)
	clearedKeyBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml":    "version: 1\n",
			"secrets/openwrt.env": "OPENWRT_AUTH_MODE=key\nOPENWRT_HOST=192.0.2.11\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_KEY_SOURCE=pasted\n",
		},
	}
	clearedKeyBundle.Hash = checksum(clearedKeyBundle.Files)
	if _, err := svc2.validate(clearedKeyBundle); err != nil {
		t.Fatalf("cleared pasted-key bundle should validate: %v", err)
	}
	if _, err := svc2.restore(clearedKeyBundle, true, true); err != nil {
		t.Fatalf("restore cleared pasted-key bundle failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(st2.SecretsDir, "openwrt_id")); !os.IsNotExist(err) {
		t.Fatalf("expected stale Host B openwrt_id to be deleted after cleared-key restore, err=%v", err)
	}
	ow2 := devices.LoadOpenWrt(filepath.Join(st2.SecretsDir, "openwrt.env"), st2.SecretsDir)
	if ow2.Configured() {
		t.Fatalf("cleared pasted-key host unexpectedly became Configured() by reusing stale key: %+v", ow2)
	}
	reexported2, err := svc2.export(true)
	if err != nil {
		t.Fatalf("re-export after cleared-key restore failed: %v", err)
	}
	if _, leaked := reexported2.Files["secrets/openwrt_id"]; leaked {
		t.Fatal("stale Host B openwrt_id leaked into re-exported snapshot after cleared-key restore")
	}

	// Case 3: Legacy snapshot without secrets/openwrt.env AND public restore (restore_secrets=false) MUST NOT touch openwrt_id
	st3, svc3 := makeTargetWithHostB(t)
	legacyBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml":   "version: 1\n",
			"secrets/unifi.env":  "UNIFI_HOST=https://192.0.2.1\nUNIFI_API_KEY=k\n",
		},
	}
	legacyBundle.Hash = checksum(legacyBundle.Files)
	if _, err := svc3.restore(legacyBundle, true, true); err != nil {
		t.Fatalf("legacy restore failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(st3.SecretsDir, "openwrt_id")); err != nil || string(got) != privBPEM {
		t.Fatalf("legacy snapshot without openwrt.env modified existing openwrt_id: err=%v", err)
	}
	if _, err := svc3.restore(pwBundle, false, true); err != nil {
		t.Fatalf("public restore failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(st3.SecretsDir, "openwrt_id")); err != nil || string(got) != privBPEM {
		t.Fatalf("public restore (restore_secrets=false) modified existing openwrt_id: err=%v", err)
	}

	// Case 4: Mid-restore failure AFTER openwrt_id deletion rolls back openwrt_id with exact bytes and 0600 perm
	st4, svc4 := makeTargetWithHostB(t)
	failBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml":    "version: 1\n",
			"secrets/openwrt.env": "OPENWRT_AUTH_MODE=password\nOPENWRT_HOST=192.0.2.12\nOPENWRT_PORT=22\nOPENWRT_USERNAME=root\nOPENWRT_PASSWORD=host-a-pass\n",
			"secrets/unifi.env":   "UNIFI_HOST=https://192.0.2.1\nUNIFI_API_KEY=k\n",
		},
	}
	failBundle.Hash = checksum(failBundle.Files)
	svc4.write = func(path string, raw []byte, mode fs.FileMode) error {
		if filepath.Base(path) == "unifi.env" {
			return fs.ErrPermission
		}
		return store.AtomicWriteMode(path, raw, mode)
	}
	if _, err := svc4.restore(failBundle, true, true); err == nil {
		t.Fatal("expected mid-restore failure on secrets/unifi.env")
	}
	keyPath4 := filepath.Join(st4.SecretsDir, "openwrt_id")
	fi, err := os.Stat(keyPath4)
	gotKey, rerr := os.ReadFile(keyPath4)
	if err != nil || rerr != nil || fi.Mode().Perm() != 0600 || string(gotKey) != privBPEM {
		t.Fatalf("openwrt_id not cleanly rolled back after mid-restore failure: statErr=%v readErr=%v mode=%v", err, rerr, fi.Mode())
	}
}

func TestRestoreASUSWithoutKeyDeletesStaleKeyAndRollsBack(t *testing.T) {
	_, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blkB, err := ssh.MarshalPrivateKey(privB, "asus-host-b-key")
	if err != nil {
		t.Fatal(err)
	}
	privBPEM := string(pem.EncodeToMemory(blkB))

	makeTargetWithHostB := func(t *testing.T) (*store.PolicyStore, Service) {
		t.Helper()
		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.AtomicWrite(filepath.Join(st.SecretsDir, "asus.env"), []byte(
			"ASUS_AUTH_MODE=key\nASUS_HOST=10.0.0.99\nASUS_PORT=22\nASUS_USERNAME=admin\nASUS_KEY_SOURCE=pasted\n",
		)); err != nil {
			t.Fatal(err)
		}
		if err := store.AtomicWrite(filepath.Join(st.SecretsDir, "asus_id"), []byte(privBPEM)); err != nil {
			t.Fatal(err)
		}
		cfg := config.Settings{SecretsDir: st.SecretsDir, ASUSEnvPath: filepath.Join(st.SecretsDir, "asus.env"), Runtime: config.Runtime{DNSProvider: "auto"}}
		state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
		return st, Service{State: state, Version: "test", write: store.AtomicWriteMode}
	}

	st1, svc1 := makeTargetWithHostB(t)
	pwBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml": "version: 1\n",
			"secrets/asus.env": "ASUS_AUTH_MODE=password\nASUS_HOST=10.0.0.1\nASUS_PORT=22\nASUS_USERNAME=admin\nASUS_PASSWORD=host-a-pass\n",
		},
	}
	pwBundle.Hash = checksum(pwBundle.Files)
	if _, err := svc1.validate(pwBundle); err != nil {
		t.Fatalf("password bundle should validate: %v", err)
	}
	if _, err := svc1.restore(pwBundle, true, true); err != nil {
		t.Fatalf("restore password bundle failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(st1.SecretsDir, "asus_id")); !os.IsNotExist(err) {
		t.Fatalf("expected stale asus_id deleted after password restore, err=%v", err)
	}
	st2, svc2 := makeTargetWithHostB(t)
	failBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml":  "version: 1\n",
			"secrets/asus.env":  "ASUS_AUTH_MODE=password\nASUS_HOST=10.0.0.1\nASUS_PORT=22\nASUS_USERNAME=admin\nASUS_PASSWORD=host-a-pass\n",
			"secrets/unifi.env": "UNIFI_HOST=https://192.0.2.1\nUNIFI_API_KEY=k\n",
		},
	}
	failBundle.Hash = checksum(failBundle.Files)
	svc2.write = func(path string, raw []byte, mode fs.FileMode) error {
		if filepath.Base(path) == "unifi.env" {
			return fs.ErrPermission
		}
		return store.AtomicWriteMode(path, raw, mode)
	}
	if _, err := svc2.restore(failBundle, true, true); err == nil {
		t.Fatal("expected mid-restore failure on secrets/unifi.env")
	}
	keyPath := filepath.Join(st2.SecretsDir, "asus_id")
	fi, err := os.Stat(keyPath)
	gotKey, rerr := os.ReadFile(keyPath)
	if err != nil || rerr != nil || fi.Mode().Perm() != 0600 || string(gotKey) != privBPEM {
		t.Fatalf("asus_id not rolled back cleanly: statErr=%v readErr=%v mode=%v", err, rerr, fi.Mode())
	}

	// HTTP(S) WebUI mode bundle with ASUS_VERIFY_SSL passes validation, restores cleanly, and removes stale asus_id
	st3, svc3 := makeTargetWithHostB(t)
	httpBundle := Bundle{
		Schema: 1, Product: "policygate", Version: "test", Exported: time.Now().UTC(), Secrets: true,
		Files: map[string]string{
			"data/policy.yaml": "version: 1\n",
			"secrets/asus.env": "ASUS_AUTH_MODE=http\nASUS_HOST=https://10.0.0.1:8443\nASUS_USERNAME=admin\nASUS_PASSWORD=host-a-web\nASUS_VERIFY_SSL=false\n",
		},
	}
	httpBundle.Hash = checksum(httpBundle.Files)
	if _, err := svc3.validate(httpBundle); err != nil {
		t.Fatalf("http asus bundle should validate: %v", err)
	}
	if _, err := svc3.restore(httpBundle, true, true); err != nil {
		t.Fatalf("restore http asus bundle failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(st3.SecretsDir, "asus_id")); !os.IsNotExist(err) {
		t.Fatalf("expected stale asus_id deleted after http asus restore, err=%v", err)
	}
	gotEnv, err := os.ReadFile(filepath.Join(st3.SecretsDir, "asus.env"))
	if err != nil || !strings.Contains(string(gotEnv), "ASUS_AUTH_MODE=http") || !strings.Contains(string(gotEnv), "ASUS_VERIFY_SSL=false") {
		t.Fatalf("restored http asus.env unexpected: err=%v body=%q", err, string(gotEnv))
	}
}
