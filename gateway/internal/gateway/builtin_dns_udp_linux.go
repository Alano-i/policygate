//go:build linux

package gateway

import (
	"encoding/binary"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

func enableDNSPacketInfo(c *net.UDPConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		if optErr == nil && c.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
			optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		}
	})
	if err != nil {
		return err
	}
	return optErr
}

// Let routing choose the outgoing interface except for scoped IPv6 addresses.
func dnsReplyOOB(oob []byte) []byte {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var mapped []byte
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= 12:
			ip := [4]byte(m.Data[4:8]) // ipi_spec_dst is a local unicast address.
			if ip == [4]byte{} {
				ip = [4]byte(m.Data[8:12])
			}
			return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: ip})
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= 20:
			ip := [16]byte(m.Data[:16])
			addr := netip.AddrFrom16(ip)
			if addr.Is4In6() {
				// Dual-stack sockets may also supply a more specific IP_PKTINFO.
				mapped = unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: addr.As4()})
				continue
			}
			info := unix.Inet6Pktinfo{Addr: ip}
			if addr.IsLinkLocalUnicast() {
				info.Ifindex = binary.NativeEndian.Uint32(m.Data[16:20])
			}
			return unix.PktInfo6(&info)
		}
	}
	return mapped
}

func readDNSUDP(c *net.UDPConn, buf, oob []byte) (int, netip.AddrPort, []byte, error) {
	n, k, _, addr, err := c.ReadMsgUDPAddrPort(buf, oob)
	return n, addr, dnsReplyOOB(oob[:k]), err
}
func writeDNSUDP(c *net.UDPConn, out, oob []byte, addr netip.AddrPort) {
	_, _, _ = c.WriteMsgUDPAddrPort(out, oob, addr)
}
