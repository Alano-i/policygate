//go:build linux

package gateway

import (
	"fmt"
	"os"
	"syscall"
)

// wanProbeDialControl enforces Linux SO_MARK (anti-transparent-proxy loopback) and optional
// SO_BINDTODEVICE on direct WAN probe sockets. Fails closed if the requested sockopt fails.
// Calls onMarkApplied(mark) only after setsockopt(SO_MARK) genuinely succeeds.
func wanProbeDialControl(mark int, bindIface string, onMarkApplied func(int)) func(network, address string, c syscall.RawConn) error {
	if mark <= 0 && bindIface == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if mark > 0 {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark); err != nil {
					sockErr = fmt.Errorf("setsockopt SO_MARK(0x%x): %w", mark, err)
					return
				}
				if onMarkApplied != nil {
					onMarkApplied(mark)
				}
			}
			if bindIface != "" {
				if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, bindIface); err != nil {
					sockErr = fmt.Errorf("setsockopt SO_BINDTODEVICE(%s): %w", bindIface, err)
					return
				}
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return sockErr
	}
}

func readLinuxIPv6AddrFlags() map[string]ipv6AddrFlags {
	raw, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return nil
	}
	return parseLinuxProcIfInet6(string(raw))
}
