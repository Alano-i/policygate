//go:build !linux

package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Go 1.23 does not expose syscall.Openat on Darwin.
func openBeneath(root, name string) (*os.File, error) {
	path := root
	for _, part := range strings.Split(name, "/") {
		st, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			return nil, fs.ErrInvalid
		}
		path = filepath.Join(path, part)
	}
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
