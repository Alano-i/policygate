//go:build !linux

package gateway

import "syscall"

func wanProbeDialControl(mark int, bindIface string, onMarkApplied func(int)) func(network, address string, c syscall.RawConn) error {
	_ = mark
	_ = bindIface
	_ = onMarkApplied
	return nil
}

func readLinuxIPv6AddrFlags() map[string]ipv6AddrFlags {
	return nil
}
