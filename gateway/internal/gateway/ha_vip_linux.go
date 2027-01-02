//go:build linux

package gateway

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func haMark(_, _ string, c syscall.RawConn) error {
	var err error
	if e := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x0200) }); e != nil {
		return e
	}
	return err
}
func haCaps() (bool, bool) {
	b, _ := os.ReadFile("/proc/self/status")
	var caps uint64
	for _, line := range strings.Split(string(b), "\n") {
		if val, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, _ = strconv.ParseUint(strings.TrimSpace(val), 16, 64)
		}
	}
	open := func(af, proto int) bool {
		fd, e := unix.Socket(af, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
		if e != nil {
			return false
		}
		unix.Close(fd)
		return true
	}
	return caps&(1<<12) != 0 && open(unix.AF_NETLINK, unix.NETLINK_ROUTE), caps&(1<<13) != 0 && open(unix.AF_PACKET, arpProtocol())
}
func (vipBinder) AddIP(name, cidr string, validSec uint32) error {
	return changeVIP(name, cidr, true, validSec)
}
func (vipBinder) DelIP(name, cidr string) error {
	err := changeVIP(name, cidr, false, 0)
	if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}
func changeVIP(name, cidr string, add bool, validSec uint32) error {
	p, e := netip.ParsePrefix(cidr)
	if e != nil || !p.Addr().Is4() {
		return unix.EINVAL
	}
	nic, e := net.InterfaceByName(name)
	if e != nil {
		return e
	}
	fd, e := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200000}); e != nil {
		return e
	}
	op, flags := uint16(unix.RTM_DELADDR), uint16(unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	if add {
		op = unix.RTM_NEWADDR
		flags |= unix.NLM_F_CREATE | unix.NLM_F_REPLACE
	}
	// nlmsghdr + ifaddrmsg followed by 4-byte aligned rtattrs.
	b := make([]byte, 24, 68)
	ne := binary.NativeEndian
	ne.PutUint16(b[4:], op)
	ne.PutUint16(b[6:], flags)
	ne.PutUint32(b[8:], 1)
	b[16], b[17] = unix.AF_INET, byte(p.Bits())
	ne.PutUint32(b[20:], uint32(nic.Index))
	attr := func(kind uint16, data []byte) {
		b = ne.AppendUint16(b, uint16(unix.SizeofRtAttr+len(data)))
		b = ne.AppendUint16(b, kind)
		b = append(b, data...)
	}
	attr(unix.IFA_LOCAL, p.Addr().AsSlice())
	attr(unix.IFA_ADDRESS, p.Addr().AsSlice())
	if add {
		attr(unix.IFA_FLAGS, ne.AppendUint32(nil, unix.IFA_F_NOPREFIXROUTE))
		if validSec != 0 {
			var info [unix.SizeofIfaCacheinfo]byte
			ne.PutUint32(info[0:4], validSec) // ifa_prefered
			ne.PutUint32(info[4:8], validSec) // ifa_valid
			attr(unix.IFA_CACHEINFO, info[:])
		}
	}
	ne.PutUint32(b, uint32(len(b)))
	for {
		e = unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if !errors.Is(e, unix.EINTR) {
			break
		}
	}
	if e != nil {
		return e
	}
	var ack [4096]byte
	var n int
	var from unix.Sockaddr
	for {
		n, from, e = unix.Recvfrom(fd, ack[:], 0)
		if !errors.Is(e, unix.EINTR) {
			break
		}
	}
	if e != nil {
		return e
	}
	src, ok := from.(*unix.SockaddrNetlink)
	if !ok || src.Pid != 0 || n < 20 || ne.Uint16(ack[4:]) != unix.NLMSG_ERROR || ne.Uint32(ack[8:]) != 1 {
		return unix.EPROTO
	}
	if code := int32(ne.Uint32(ack[16:])); code != 0 {
		return syscall.Errno(-code)
	}
	return nil
}
