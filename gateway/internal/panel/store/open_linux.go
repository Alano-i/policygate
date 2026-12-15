//go:build linux

package store

import (
	"os"
	"strings"
	"syscall"
)

// Pin every component by descriptor, including when directories are renamed.
func openBeneath(root, name string) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	fd, err := syscall.Open(root, flags|syscall.O_DIRECTORY, 0)
	for err == syscall.EINTR {
		fd, err = syscall.Open(root, flags|syscall.O_DIRECTORY, 0)
	}
	if err != nil {
		return nil, err
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		mode := flags
		if i < len(parts)-1 {
			mode |= syscall.O_DIRECTORY
		}
		next, e := syscall.Openat(fd, part, mode, 0)
		for e == syscall.EINTR {
			next, e = syscall.Openat(fd, part, mode, 0)
		}
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), name), nil
}
