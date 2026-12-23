package backup

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

type Service struct {
	*api.State
	Version string
	// Uses the same exclusion as publish, reapply and device overrides.
	Begin               func() (release func(), ok bool)
	PauseFuses          func() (release func(), ok bool)
	ReloadNotifications func() error
	Reconnect           func()
	write               func(string, []byte, fs.FileMode) error
}

type change struct {
	path     string
	original []byte
	mode     fs.FileMode
	existed  bool
	next     []byte
	secret   bool
}

func (s *Service) restore(b Bundle, withSecrets, preserveAuth bool) (int, error) {
	s.ConfigWrite.Lock()
	defer s.ConfigWrite.Unlock()
	s.Draft.Lock()
	defer s.Draft.Unlock()
	s.Nodes.Lock()
	defer s.Nodes.Unlock()
	s.Subs.Lock()
	defer s.Subs.Unlock()
	s.Remote.Lock()
	defer s.Remote.Unlock()

	// Freeze all destinations and original modes before the first rename.
	var changes []change
	notifications := false
	for _, name := range slices.Sorted(maps.Keys(b.Files)) {
		if secret(name) && !withSecrets || preserveAuth && name == tokens {
			continue
		}
		raw, mode, err := s.read(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		root, rel := s.location(name)
		changes = append(changes, change{filepath.Join(root, rel), raw, mode, err == nil, []byte(b.Files[name]), secret(name)})
		notifications = notifications || name == "secrets/notifications.json"
	}
	rollback := func(n int, cause error) error {
		for i := n - 1; i >= 0; i-- {
			c := changes[i]
			if c.existed {
				cause = errors.Join(cause, store.AtomicWriteMode(c.path, c.original, c.mode))
			} else if e := os.Remove(c.path); e != nil && !errors.Is(e, os.ErrNotExist) {
				cause = errors.Join(cause, e)
			}
		}
		return cause
	}
	err := s.Settings.Restore(func() error {
		for i, c := range changes {
			mode := fs.FileMode(0644)
			if c.secret {
				mode = 0600
			}
			// Even the failed write may have renamed its target before fsync failed.
			if e := s.write(c.path, c.next, mode); e != nil {
				return rollback(i+1, e)
			}
		}
		if notifications && s.ReloadNotifications != nil {
			if e := s.ReloadNotifications(); e != nil {
				return rollback(len(changes), e)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if withSecrets && s.Reconnect != nil {
		s.Reconnect()
	}
	return len(changes), nil
}
