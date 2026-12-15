package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"policygate/gateway/internal/testgit"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPrivateFiles(t *testing.T) {
	root, sec := t.TempDir(), t.TempDir()
	nested := filepath.Join(sec, "nested")
	check(t, os.Mkdir(nested, 0755))
	path := filepath.Join(nested, "existing.json")
	check(t, os.WriteFile(path, []byte("{}"), 0644))
	draft := filepath.Join(root, "policy.yaml")
	check(t, os.WriteFile(draft, []byte("version: 1\nregions: {list: [one, two]}\nfinal: DIRECT"), 0644))
	s, err := New(root, sec)
	check(t, err)
	for _, file := range []string{nested, path, draft, filepath.Join(sec, "tokens.json")} {
		info, err := os.Stat(file)
		check(t, err)
		if info.Mode().Perm()&0077 != 0 {
			t.Fatal("insecure mode", file)
		}
	}
	raw, err := s.ReadPolicy()
	check(t, err)
	if string(raw) != "version: 1\nregions:\n  list:\n    - one\n    - two\nfinal: DIRECT\n" {
		t.Fatalf("YAML: %s", raw)
	}
	again, err := CanonicalYAML(raw)
	check(t, err)
	if !bytes.Equal(raw, again) {
		t.Fatal("non-idempotent YAML")
	}
	for _, bad := range []string{"[]", "a: b\n---\nx: 1", "bad: ["} {
		if s.WritePolicy([]byte(bad)) == nil {
			t.Fatal("bad YAML accepted")
		}
	}
	original, err := ReadFile(sec, "tokens.json")
	check(t, err)
	_, err = New(root, sec)
	check(t, err)
	current, err := ReadFile(sec, "tokens.json")
	check(t, err)
	if !bytes.Equal(original, current) {
		t.Fatal("unexpected token rotation")
	}
	if _, err = os.Stat(s.path(".git")); !os.IsNotExist(err) {
		t.Fatal("unexpected git directory")
	}
}

func TestRejectSymlinks(t *testing.T) {
	for _, name := range []string{"live", "backups", "history", "policy.yaml", "secrets", "secrets/tokens.json", "secrets/remote-access"} {
		t.Run(name, func(t *testing.T) {
			root, out := t.TempDir(), t.TempDir()
			file := filepath.Join(out, "external")
			check(t, os.WriteFile(file, []byte("private"), 0644))
			check(t, os.Chmod(file, 0644))
			p := filepath.Join(root, name)
			check(t, os.MkdirAll(filepath.Dir(p), 0700))
			target := out
			if filepath.Ext(name) != "" {
				target = file
			}
			check(t, os.Symlink(target, p))
			if _, err := New(root, filepath.Join(root, "secrets")); err == nil {
				t.Fatal("symlink accepted")
			}
			if _, err := ReadFile(root, name+"/external"); err == nil {
				t.Fatal("symlink read")
			}
			st, err := os.Stat(file)
			check(t, err)
			if st.Mode().Perm() != 0644 {
				t.Fatal("external permissions changed")
			}
		})
	}
}

func TestImportRetry(t *testing.T) {
	root, sec := t.TempDir(), t.TempDir()
	testgit.Seed(t, root, 4)
	testgit.Run(t, root, "", "gc")
	packs, err := filepath.Glob(filepath.Join(root, ".git/objects/pack/*.pack"))
	check(t, err)
	if len(packs) != 1 {
		t.Fatal("expected one pack")
	}
	original, err := os.ReadFile(packs[0])
	check(t, err)
	check(t, os.Chmod(packs[0], 0600))
	check(t, os.WriteFile(packs[0], original[:len(original)-2], 0600))
	if _, e := New(root, sec); e == nil {
		t.Fatal("accepted damaged pack")
	}
	if _, e := os.Stat(filepath.Join(root, "history/index.json")); !os.IsNotExist(e) {
		t.Fatal("published incomplete history")
	}
	check(t, os.WriteFile(packs[0], original, 0600))
	manifest := filepath.Join(root, "live/manifest.json")
	check(t, WriteJSON(manifest, map[string]string{"commit_sha": strings.Repeat("a", 40)}))
	if _, e := New(root, sec); e == nil {
		t.Fatal("missing live revision accepted")
	}
	check(t, os.Remove(manifest))
	_, err = New(root, sec)
	check(t, err)
}

func TestConcurrentHistory(t *testing.T) {
	s, err := New(t.TempDir(), t.TempDir())
	check(t, err)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sha, e := s.CommitPolicy("repeat", "version: 3\n")
			if e != nil {
				t.Error(e)
				return
			}
			if raw, e := s.ShowPolicy(sha); e != nil || raw != "version: 3\n" {
				t.Error("wrong snapshot", e)
			}
		}()
	}
	wg.Wait()
	rows, err := s.ListHistory(20)
	check(t, err)
	if len(rows) != 11 {
		t.Fatal("lost commit")
	}
	blobs, err := os.ReadDir(s.path("history/blobs"))
	check(t, err)
	if len(blobs) != 2 {
		t.Fatal("blob deduplication")
	}
}
