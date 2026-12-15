//go:build linux

package gateway

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const (
	linuxSysOpenat2     = 437
	resolveNoMagicLinks = 0x02
	resolveNoSymlinks   = 0x04
	resolveBeneath      = 0x08
)

type linuxOpenHow struct {
	flags   uint64
	mode    uint64
	resolve uint64
}

// openRelFileBeneath opens relPath strictly inside rootDir without following any symlinks or escaping rootDir.
// Uses Linux openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS) with step-by-step
// openat + O_NOFOLLOW fallback on older kernels returning ENOSYS.
func openRelFileBeneath(rootDir, relPath string) (*os.File, os.FileInfo, error) {
	parts, err := validateControlledRelPath(relPath)
	if err != nil {
		return nil, nil, err
	}
	cleanRel := strings.Join(parts, "/")

	rootInfo, err := os.Lstat(rootDir)
	if err != nil {
		return nil, nil, fmt.Errorf("cert source root inaccessible: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return nil, nil, errors.New("cert source root must be a real directory (not a symlink)")
	}

	rootFD, err := syscall.Open(rootDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open cert source root: %w", err)
	}
	defer syscall.Close(rootFD)

	fd, err := openat2Beneath(rootFD, cleanRel)
	if errors.Is(err, syscall.ENOSYS) {
		fd, err = openatStepByStep(rootFD, parts)
	}
	if err != nil {
		return nil, nil, err
	}

	f := os.NewFile(uintptr(fd), cleanRel)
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
	if fi.Size() <= 0 || fi.Size() > maxCertFileBytes {
		_ = f.Close()
		return nil, nil, fmt.Errorf("certificate file size %d out of bounds (1..%d)", fi.Size(), maxCertFileBytes)
	}
	return f, fi, nil
}

func openat2Beneath(dirFD int, relPath string) (int, error) {
	pathPtr, err := syscall.BytePtrFromString(relPath)
	if err != nil {
		return -1, err
	}
	how := linuxOpenHow{
		flags:   uint64(syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK),
		mode:    0,
		resolve: resolveBeneath | resolveNoSymlinks | resolveNoMagicLinks,
	}
	r1, _, errno := syscall.Syscall6(
		linuxSysOpenat2,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&how)),
		unsafe.Sizeof(how),
		0,
		0,
	)
	if errno != 0 {
		return -1, errno
	}
	return int(r1), nil
}

func openatStepByStep(rootFD int, parts []string) (int, error) {
	curFD := rootFD
	closeCur := false
	for i, seg := range parts {
		isLast := i == len(parts)-1
		flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if isLast {
			flags |= syscall.O_NONBLOCK
		} else {
			flags |= syscall.O_DIRECTORY
		}
		nextFD, err := syscall.Openat(curFD, seg, flags, 0)
		if closeCur {
			_ = syscall.Close(curFD)
		}
		if err != nil {
			return -1, err
		}
		curFD = nextFD
		closeCur = true
	}
	return curFD, nil
}

func fileDevIno(fi os.FileInfo) (uint64, uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}
