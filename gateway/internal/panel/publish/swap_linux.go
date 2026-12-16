//go:build linux && (amd64 || arm64)

package publish

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// Go 1.23's frozen syscall package lacks Renameat2 on linux/amd64.
// Use RENAME_EXCHANGE on the two release architectures so even concurrent
// filesystem consumers outside the panel never observe a missing live tree.
func exchange(a, b string) error {
	const atFDCWD = ^uintptr(99)
	const renameExchange = 2
	trap := uintptr(316) // __NR_renameat2 on x86_64
	if runtime.GOARCH == "arm64" {
		trap = 276
	}
	x, e := syscall.BytePtrFromString(a)
	if e != nil {
		return e
	}
	y, e := syscall.BytePtrFromString(b)
	if e != nil {
		return e
	}
	_, _, errno := syscall.Syscall6(trap, atFDCWD, uintptr(unsafe.Pointer(x)), atFDCWD, uintptr(unsafe.Pointer(y)), renameExchange, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func switchLive(stage, live, backup string) error {
	// Position the candidate at the final backup path first. Exchange then
	// installs the candidate and archives the previous tree in one operation.
	if err := os.Rename(stage, backup); err != nil {
		if errors.Is(err, syscall.EXDEV) {
			return renameLive(stage, live, backup)
		}
		return err
	}
	if err := exchange(backup, live); err != nil {
		if restore := os.Rename(backup, stage); restore != nil {
			return errors.Join(err, restore)
		}
		if errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) {
			return renameLive(stage, live, backup)
		}
		return err
	}
	return nil
}
