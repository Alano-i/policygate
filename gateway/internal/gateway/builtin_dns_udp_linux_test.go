//go:build linux

package gateway

import (
	"bytes"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDNSReplyOOB(t *testing.T) {
	ip := [4]byte{192, 0, 2, 33}
	in := unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: 7, Addr: ip})
	if !bytes.Equal(dnsReplyOOB(in), unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: ip})) {
		t.Fatal("IPv4 source or ifindex")
	}
	broadcast := unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: 7, Spec_dst: ip, Addr: [4]byte{192, 0, 2, 255}})
	mapped := unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: 7, Addr: [16]byte{10: 0xff, 0xff, 192, 0, 2, 255}})
	for _, oob := range [][]byte{broadcast, append(mapped, broadcast...)} {
		if !bytes.Equal(dnsReplyOOB(oob), unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: ip})) {
			t.Fatal("did not select the local IPv4 source")
		}
	}
	ip6 := [16]byte{0x20, 1, 0xd, 0xb8, 0, 1}
	in = unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: 7, Addr: ip6})
	if !bytes.Equal(dnsReplyOOB(in), unix.PktInfo6(&unix.Inet6Pktinfo{Addr: ip6})) {
		t.Fatal("IPv6 source or ifindex")
	}
	linkLocal := unix.PktInfo6(&unix.Inet6Pktinfo{Ifindex: 7, Addr: [16]byte{0xfe, 0x80, 15: 1}})
	if !bytes.Equal(dnsReplyOOB(linkLocal), linkLocal) {
		t.Fatal("lost IPv6 link-local scope")
	}
	if dnsReplyOOB(in[:5]) != nil {
		t.Fatal("truncated")
	}
}
