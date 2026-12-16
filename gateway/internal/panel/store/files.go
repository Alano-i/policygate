// Package store owns the on-disk panel formats. All paths below a volume
// root are relative and never cross symlinks.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func OpenFile(root, name string) (*os.File, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, fs.ErrInvalid
	}
	f, err := openBeneath(root, name)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = fs.ErrInvalid
		}
		return nil, err
	}
	return f, nil
}

// ReadDir enumerates a relative directory with the same no-link policy as ReadFile.
func ReadDir(root, name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, fs.ErrInvalid
	}
	dir, err := openBeneath(root, name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.ReadDir(-1)
}

func ReadFile(root, name string) ([]byte, error) {
	f, err := OpenFile(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func ReadJSON(root, name string, v any) error {
	data, err := ReadFile(root, name)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func WriteJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(path, append(data, '\n'))
}

// AtomicWrite creates its temporary file exclusively in the same private
// directory. Sync the directory too so a successful rename survives a crash.
func AtomicWrite(path string, data []byte) error {
	return AtomicWriteMode(path, data, 0600)
}
func AtomicWriteMode(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	parent, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer parent.Close()
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return parent.Sync()
}

func privateTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("private storage contains symlink: %s", path)
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		mode := fs.FileMode(0600)
		if path == filepath.Join(root, "ssh", "id_ed25519.pub") || path == filepath.Join(root, "ssh", "known_hosts") {
			mode = 0644
		}
		if entry.IsDir() {
			mode = 0700
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm() == mode {
			return nil
		}
		var f *os.File
		if path == root {
			f, err = os.OpenFile(root, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		} else {
			rel, e := filepath.Rel(root, path)
			if e != nil {
				return e
			}
			f, err = openBeneath(root, rel)
		}
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Chmod(mode)
	})
}

func ensureDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("expected real directory: %s", path)
	}
	return nil
}

func exists(path string) (bool, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("symlink refused: %s", path)
	}
	return true, nil
}
