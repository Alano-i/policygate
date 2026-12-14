//go:build !linux

package main

import "syscall"

func wanProbeDialControl(mark int, bindIface string) func(network, address string, c syscall.RawConn) error {
	_ = mark
	_ = bindIface
	return nil
}

func readLinuxIPv6AddrFlags() map[string]ipv6AddrFlags {
	return nil
}
