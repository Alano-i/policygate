//go:build !linux

package gateway

import (
	"errors"
	"syscall"
)

var errHALinux = errors.New("虚拟地址与二层探测需要 Linux")

func haMark(_, _ string, _ syscall.RawConn) error    { return nil }
func haCaps() (bool, bool)                           { return false, false }
func (vipBinder) AddIP(string, string, uint32) error { return errHALinux }
func (vipBinder) DelIP(string, string) error         { return errHALinux }
