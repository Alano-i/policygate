//go:build !linux

package gateway

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openRelFileBeneath opens relPath strictly inside rootDir without following any symlinks or escaping rootDir.
// Walks each segment with Lstat + O_NOFOLLOW and verifies fstat regular-file identity & canonical containment.
func openRelFileBeneath(rootDir, relPath string) (*os.File, os.FileInfo, error) {
	parts, err := validateControlledRelPath(relPath)
	if err != nil {
		return nil, nil, err
	}

	rootInfo, err := os.Lstat(rootDir)
	if err != nil {
		return nil, nil, fmt.Errorf("cert source root inaccessible: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, nil, errors.New("cert source root must be a real directory (not a symlink)")
	}
	resolvedRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve cert source root: %w", err)
	}

	curPath := rootDir
	for i, seg := range parts {
		curPath = filepath.Join(curPath, seg)
		st, lerr := os.Lstat(curPath)
		if lerr != nil {
			return nil, nil, lerr
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, nil, errors.New("symlink forbidden inside controlled certificate source")
		}
		isLast := i == len(parts)-1
		if !isLast {
			if !st.IsDir() {
				return nil, nil, errors.New("intermediate certificate path segment is not a directory")
			}
			continue
		}
		if !st.Mode().IsRegular() {
			return nil, nil, errors.New("certificate path must reference a regular file")
		}
	}

	leafLstat, err := os.Lstat(curPath)
	if err != nil {
		return nil, nil, err
	}
	if leafLstat.Mode()&os.ModeSymlink != 0 || !leafLstat.Mode().IsRegular() {
		return nil, nil, errors.New("certificate path must reference a regular non-symlink file")
	}

	fd, err := syscall.Open(curPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), strings.Join(parts, "/"))
	if f == nil {
		_ = syscall.Close(fd)
		return nil, nil, errors.New("failed to wrap opened certificate descriptor")
	}

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("fstat certificate file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errors.New("certificate path must reference a regular file")
	}
	if !os.SameFile(leafLstat, fi) {
		_ = f.Close()
		return nil, nil, errors.New("certificate file identity changed concurrently during open")
	}
	if fi.Size() <= 0 || fi.Size() > maxCertFileBytes {
		_ = f.Close()
		return nil, nil, fmt.Errorf("certificate file size %d out of bounds (1..%d)", fi.Size(), maxCertFileBytes)
	}

	resolvedLeaf, err := filepath.EvalSymlinks(curPath)
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("resolve certificate leaf path: %w", err)
	}
	relCheck, err := filepath.Rel(resolvedRoot, resolvedLeaf)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		_ = f.Close()
		return nil, nil, errors.New("certificate file escaped controlled source root")
	}

	return f, fi, nil
}

func fileDevIno(fi os.FileInfo) (uint64, uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}
