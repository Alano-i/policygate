package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// importGit reads an existing repository without invoking git or writing
// locks, refs, objects or the working tree. Prefer HEAD, then other local
// branches and any detached live revision.
func importGit(root, live string, emit func(Commit, []byte) error) error {
	r := gitReader{root: root, packed: make(map[string]location)}
	defer r.close()
	tips, err := r.tips()
	if err != nil {
		return err
	}
	if live != "" {
		tips = append(tips, live)
	}
	packDir := filepath.Join(root, ".git/objects/pack")
	for _, d := range []string{".git", ".git/objects", ".git/objects/pack"} {
		if _, err = exists(filepath.Join(root, d)); err != nil {
			return err
		}
	}
	files, err := os.ReadDir(packDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, entry := range files {
		if base, ok := strings.CutSuffix(entry.Name(), ".idx"); ok {
			if err = r.addPack(".git/objects/pack/" + base); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	for len(tips) > 0 {
		id := tips[0]
		tips = tips[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		obj, e := r.object(id, 0)
		if e != nil {
			return e
		}
		if obj.kind != "commit" {
			return errGit
		}
		c, tree, parents, e := parseCommit(id, obj.data)
		if e != nil {
			return e
		}
		tips = append(parents, tips...)
		raw, e := r.policy(tree)
		if e != nil {
			return e
		}
		if e = emit(c, raw); e != nil {
			return e
		}
	}
	return nil
}

func (r *gitReader) tips() ([]string, error) {
	head, err := ReadFile(r.root, ".git/HEAD")
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	packed, err := ReadFile(r.root, ".git/packed-refs")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, line := range strings.Split(string(packed), "\n") {
		id, name, _ := strings.Cut(line, " ")
		if strings.HasPrefix(name, "refs/heads/") {
			refs[name] = id
		}
	}
	if _, err = exists(filepath.Join(r.root, ".git/refs")); err != nil {
		return nil, err
	}
	gitDir := filepath.Join(r.root, ".git")
	err = filepath.WalkDir(filepath.Join(gitDir, "refs/heads"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasSuffix(path, ".lock") {
			return nil
		}
		name, err := filepath.Rel(gitDir, path)
		if err != nil {
			return err
		}
		raw, err := ReadFile(r.root, ".git/"+name)
		if err != nil {
			return err
		}
		refs[name] = strings.TrimSpace(string(raw))
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	id := strings.TrimSpace(string(head))
	if ref, ok := strings.CutPrefix(id, "ref: "); ok {
		if !strings.HasPrefix(ref, "refs/heads/") || !fs.ValidPath(ref) {
			return nil, errGit
		}
		id = refs[ref]
		if id == "" && len(refs) == 0 {
			return nil, nil
		} // unborn repository
	}
	if !fullID.MatchString(id) {
		return nil, errGit
	}
	var other []string
	for _, tip := range refs {
		if tip != id {
			other = append(other, tip)
		}
	}
	sort.Strings(other)
	return append([]string{id}, other...), nil
}

func parseCommit(id string, raw []byte) (Commit, string, []string, error) {
	c := Commit{SHA: id, ShortSHA: id[:7]}
	headers, message, ok := strings.Cut(string(raw), "\n\n")
	if !ok {
		return c, "", nil, errGit
	}
	tree := ""
	var parents []string
	for _, header := range strings.Split(headers, "\n") {
		key, value, _ := strings.Cut(header, " ")
		switch key {
		case "tree":
			tree = value
		case "parent":
			parents = append(parents, value)
		case "author":
			fields := strings.Fields(value)
			n := len(fields)
			if n < 2 {
				return c, "", nil, errGit
			}
			sec, err := strconv.ParseInt(fields[n-2], 10, 64)
			zone, e := time.Parse("-0700", fields[n-1])
			if err != nil || e != nil {
				return c, "", nil, errGit
			}
			c.Timestamp = time.Unix(sec, 0).In(zone.Location()).Format(time.RFC3339)
		}
	}
	if tree == "" || c.Timestamp == "" {
		return c, "", nil, errGit
	}
	// Python uses git log %s. Retain the full text separately for commits
	// with a body, while exposing the subject to ListHistory.
	message = strings.TrimSuffix(message, "\n")
	subject, _, _ := strings.Cut(strings.TrimLeft(message, "\n"), "\n\n")
	c.Message = strings.ReplaceAll(subject, "\n", " ")
	if message != c.Message {
		c.FullMessage = message
	}
	return c, tree, parents, nil
}

func (r *gitReader) policy(tree string) ([]byte, error) {
	obj, err := r.object(tree, 0)
	if err != nil {
		return nil, err
	}
	if obj.kind != "tree" {
		return nil, errGit
	}
	for entries := obj.data; len(entries) > 0; {
		entry, rest, ok := bytes.Cut(entries, []byte{0})
		if !ok || len(rest) < 20 {
			return nil, errGit
		}
		entries = rest[20:]
		mode, name, _ := strings.Cut(string(entry), " ")
		if name != "policy.yaml" {
			continue
		}
		if mode != "100644" && mode != "100755" {
			return nil, errGit
		}
		blob, e := r.object(hex.EncodeToString(rest[:20]), 0)
		if e != nil {
			return nil, e
		}
		if blob.kind != "blob" {
			return nil, errGit
		}
		return blob.data, nil
	}
	return nil, errors.New("policy.yaml missing from git tree")
}
