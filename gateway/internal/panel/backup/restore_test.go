package backup

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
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
