//go:build !linux

package gateway

import (
	"net"
	"net/netip"
)

func enableDNSPacketInfo(*net.UDPConn) error { return nil }
func readDNSUDP(c *net.UDPConn, buf, _ []byte) (int, netip.AddrPort, []byte, error) {
	n, addr, err := c.ReadFromUDPAddrPort(buf)
	return n, addr, nil, err
}
func writeDNSUDP(c *net.UDPConn, out, _ []byte, addr netip.AddrPort) {
	_, _ = c.WriteToUDPAddrPort(out, addr)
}
