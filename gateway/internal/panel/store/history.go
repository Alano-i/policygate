package store

import (
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"time"
)

type Commit struct {
	SHA         string `json:"sha"`
	ShortSHA    string `json:"short_sha"`
	Timestamp   string `json:"timestamp"`
	Message     string `json:"message"`
	FullMessage string `json:"full_message,omitempty"`
	IsLive      bool   `json:"is_live,omitempty"`
	Blob        string `json:"blob"`
}

var (
	fullID   = regexp.MustCompile("^[0-9a-f]{40}$")
	prefixID = regexp.MustCompile("^[0-9a-fA-F]{4,40}$")
	blobID   = regexp.MustCompile("^[0-9a-f]{64}$")
)

func (s *PolicyStore) liveSHA() (string, error) {
	var manifest struct {
		SHA string `json:"commit_sha"`
	}
	err := ReadJSON(s.DataDir, "live/manifest.json", &manifest)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return manifest.SHA, err
}

func (s *PolicyStore) initHistory() error {
	const index = "history/index.json"
	err := ReadJSON(s.DataDir, index, &s.commits)
	if err == nil {
		if s.commits == nil {
			return errors.New("empty history index")
		}
		for _, c := range s.commits {
			if !fullID.MatchString(c.SHA) || !blobID.MatchString(c.Blob) {
				return errors.New("invalid history index")
			}
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	git, err := exists(s.path(".git"))
	if err != nil {
		return err
	}
	if !git {
		raw, err := s.ReadPolicy()
		if err != nil {
			return err
		}
		_, err = s.CommitPolicy("Initial policy.yaml", string(raw))
		return err
	}
	live, err := s.liveSHA()
	if err != nil {
		return err
	}
	err = importGit(s.DataDir, live, func(c Commit, raw []byte) error {
		digest, e := s.putBlob(raw)
		if e != nil {
			return e
		}
		c.Blob = digest
		s.commits = append(s.commits, c)
		return nil
	})
	if err != nil {
		return fmt.Errorf("import policy history: %w", err)
	}
	if live != "" {
		if _, err = s.ShowPolicy(live); err != nil {
			return fmt.Errorf("missing live revision: %w", err)
		}
	}
	// Only publish the index after the entire traversal succeeded. A retry
	// after interruption can safely reuse any already synced blobs.
	if s.commits == nil {
		s.commits = []Commit{}
	}
	return WriteJSON(s.path(index), s.commits)
}

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func blobPath(id string) string { return "history/blobs/" + id + ".yaml" }

func (s *PolicyStore) putBlob(raw []byte) (string, error) {
	id := digest(raw)
	old, err := ReadFile(s.DataDir, blobPath(id))
	if err == nil && digest(old) == id {
		return id, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return id, AtomicWrite(s.path(blobPath(id)), raw)
}

func (s *PolicyStore) CommitPolicy(message, policyYAML string) (string, error) {
	return s.CommitAndInstall(message, policyYAML, nil)
}

// CommitAndInstall holds the history lock until the matching live snapshot
// is visible. A failed directory switch must not leave a phantom revision.
func (s *PolicyStore) CommitAndInstall(message, policyYAML string, install func(string) error) (string, error) {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	blob, err := s.putBlob([]byte(policyYAML))
	if err != nil {
		return "", err
	}
	message = strings.TrimSpace(message)
	if message == "" {
		message = "Publish routing policy"
	}
	parent := ""
	if len(s.commits) > 0 {
		parent = s.commits[0].SHA
	}
	now := time.Now()
	sha := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("%s\n%s\n%d\n%s", parent, blob, now.UnixNano(), message))))
	c := Commit{SHA: sha, ShortSHA: sha[:7], Blob: blob, Timestamp: now.Format(time.RFC3339), Message: message}
	next := append([]Commit{c}, s.commits...)
	if err = WriteJSON(s.path("history/index.json"), next); err != nil {
		return "", err
	}
	if install != nil {
		if err = install(sha); err != nil {
			return "", errors.Join(err, WriteJSON(s.path("history/index.json"), s.commits))
		}
	}
	s.commits = next
	return sha, nil
}

func (s *PolicyStore) ListHistory(limit int) ([]Commit, error) {
	s.historyMu.RLock()
	defer s.historyMu.RUnlock()
	live, err := s.liveSHA()
	if err != nil {
		return nil, err
	}
	rows := append([]Commit{}, s.commits[:min(max(limit, 0), len(s.commits))]...)
	for i := range rows {
		rows[i].IsLive = live == rows[i].SHA
	}
	return rows, nil
}

func (s *PolicyStore) ShowPolicy(sha string) (string, error) {
	if !prefixID.MatchString(sha) {
		return "", errors.New("invalid commit SHA")
	}
	sha = strings.ToLower(sha)
	s.historyMu.RLock()
	defer s.historyMu.RUnlock()
	id := ""
	for _, c := range s.commits {
		if strings.HasPrefix(c.SHA, sha) {
			if id != "" {
				return "", errors.New("ambiguous commit SHA")
			}
			id = c.Blob
		}
	}
	if id == "" {
		return "", os.ErrNotExist
	}
	raw, err := ReadFile(s.DataDir, blobPath(id))
	if err != nil {
		return "", err
	}
	if digest(raw) != id {
		return "", errors.New("corrupt history blob")
	}
	return string(raw), nil
}
