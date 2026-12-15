package store

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/testgit"
)

func gitFingerprint(t *testing.T, root string) string {
	h := sha256.New()
	err := filepath.WalkDir(filepath.Join(root, ".git"), func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		fmt.Fprint(h, p, st.Mode(), st.ModTime())
		if d.IsDir() {
			return nil
		}
		data, e := os.ReadFile(p)
		h.Write(data)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(h.Sum(nil))
}

func TestGitImport(t *testing.T) {
	for _, mode := range []string{"loose", "ofs", "ref"} {
		t.Run(mode, func(t *testing.T) {
			root, sec := t.TempDir(), t.TempDir()
			testgit.Seed(t, root, 26)
			git := func(args ...string) string { return testgit.Run(t, root, "", args...) }
			switch mode {
			case "ofs":
				git("gc", "--aggressive", "--prune=now")
			case "ref":
				git("pack-objects", "--all", ".git/objects/pack/pack")
				git("prune-packed")
			}
			packs, err := filepath.Glob(filepath.Join(root, ".git/objects/pack/*.idx"))
			if err != nil {
				t.Fatal(err)
			}
			if mode == "loose" {
				if len(packs) != 0 {
					t.Fatal("expected loose objects")
				}
			} else {
				found := false
				for _, idx := range packs {
					pack, err := os.ReadFile(strings.TrimSuffix(idx, "idx") + "pack")
					if err != nil {
						t.Fatal(err)
					}
					for _, line := range strings.Split(git("verify-pack", "-v", idx), "\n") {
						var id, kind string
						var size, compressed, off int
						if _, e := fmt.Sscan(line, &id, &kind, &size, &compressed, &off); e == nil && kind == "blob" {
							typ := (pack[off] >> 4) & 7
							found = found || (mode == "ofs" && typ == 6) || (mode == "ref" && typ == 7)
						}
					}
				}
				if !found {
					t.Fatal("missing requested delta type")
				}
			}
			log := strings.Split(strings.TrimSpace(git("log", "--format=%H %h %aI %s")), "\n")
			live := log[3][:40]
			if err := os.Mkdir(filepath.Join(root, "live"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := WriteJSON(filepath.Join(root, "live/manifest.json"), map[string]string{"commit_sha": live}); err != nil {
				t.Fatal(err)
			}
			before := gitFingerprint(t, root)
			s, err := New(root, sec)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := s.ListHistory(50)
			if err != nil || len(rows) != len(log) {
				t.Fatalf("history %d: %v", len(rows), err)
			}
			for i, c := range rows {
				if strings.Join([]string{c.SHA, c.ShortSHA, c.Timestamp, c.Message}, " ") != log[i] || c.IsLive != (i == 3) {
					t.Fatalf("row %d: %+v vs %s", i, c, log[i])
				}
				raw, e := s.ShowPolicy(c.SHA)
				if e != nil || raw != git("show", c.SHA+":policy.yaml") {
					t.Fatalf("snapshot %d: %v", i, e)
				}
			}
			sha, err := s.CommitPolicy("new", "version: 2\n")
			if err != nil || !fullID.MatchString(sha) {
				t.Fatal("commit failed", err)
			}
			s, err = New(root, sec)
			if err != nil {
				t.Fatal(err)
			}
			rows, err = s.ListHistory(100)
			if err != nil || len(rows) != len(log)+1 || rows[0].SHA != sha || gitFingerprint(t, root) != before {
				t.Fatal("non-idempotent import or git write")
			}
			if stamp, err := time.Parse(time.RFC3339, rows[0].Timestamp); err != nil || stamp.Format(time.RFC3339) != rows[0].Timestamp {
				t.Fatal("non-canonical timestamp on new commit")
			}
			if raw, e := s.ShowPolicy(sha[:8]); e != nil || raw != "version: 2\n" {
				t.Fatal("prefix", e)
			}
			for _, bad := range []string{"", "../policy.yaml", "HEAD", sha + ":policy.yaml", sha + "a", "--help"} {
				if _, e := s.ShowPolicy(bad); e == nil {
					t.Fatal("accepted invalid SHA")
				}
			}
		})
	}
}

func TestInvalidDelta(t *testing.T) {
	for _, d := range [][]byte{{}, {0, 1}, {1, 1, 0}, {1, 1, 0x91, 1, 1}, {1, 1, 0x80}, {1, 2, 2, 1}, {1, 1, 0x90}} {
		if _, err := applyDelta([]byte{1}, d); err == nil {
			t.Errorf("accepted delta %x", d)
		}
	}
}
