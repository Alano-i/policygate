//go:build linux

package gateway

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Opt in only inside a disposable network namespace without external links.
func TestHANetlinkIsolated(t *testing.T) {
	if os.Getenv("POLICYGATE_HA_TEST_NETNS") != "isolated" {
		t.Skip("requires a disposable isolated netns")
	}
	ifaces, e := net.Interfaces()
	if e != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("requires isolated loopback")
	}
	b := vipBinder{}
	const ip = "192.0.2.250/32"
	for range 2 {
		if e := b.AddIP("lo", ip, 8); e != nil {
			t.Fatal(e)
		}
	}
	defer b.DelIP("lo", ip)
	if ok, e := b.HasIP("lo", ip); !ok || e != nil {
		t.Fatal(ok, e)
	}
	for range 2 {
		if e := b.DelIP("lo", ip); e != nil {
			t.Fatal(e)
		}
	}
	if ok, e := b.HasIP("lo", ip); ok || e != nil {
		t.Fatal(ok, e)
	}
	// Recreate a surviving /32 VIP alongside the host's actual /24 address.
	const host = "192.0.2.1/24"
	if err := b.AddIP("lo", host, 0); err != nil {
		t.Fatal(err)
	}
	defer b.DelIP("lo", host)
	h := &HAController{binder: b}
	cfg := HAConfig{Mode: HAModeActive, VIPBindings: []VIPBinding{{"lo", ip, "lan"}}}
	for _, lease := range []uint32{0, 8} {
		if err := b.AddIP("lo", ip, lease); err != nil {
			t.Fatal(err)
		}
		if err := h.releaseSurvivors(cfg); err != nil {
			t.Fatal(err)
		}
		if present, err := b.HasIP("lo", ip); err != nil || present {
			t.Fatal("surviving VIP was not released", err)
		}
		if present, err := b.HasIP("lo", host); err != nil || !present {
			t.Fatal("host IP was removed", err)
		}
	}
	c, e := listenHA(context.Background(), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	raw, _ := c.SyscallConn()
	var mark int
	raw.Control(func(fd uintptr) { mark, e = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) })
	if e != nil || mark != 0x200 {
		t.Fatal(mark, e)
	}
}

// Fixture: an isolated network namespace with only lo and an up dummy0.
func TestHANetlinkLeaseIsolated(t *testing.T) {
	if os.Getenv("POLICYGATE_HA_TEST_NETNS") != "lease" {
		t.Skip("requires isolated dummy0")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 2 || ifaces[0].Name != "lo" || ifaces[1].Name != "dummy0" {
		t.Fatal("requires isolated dummy0")
	}
	const cidr = "192.0.2.250/32"
	b := vipBinder{}
	show := func(want bool) {
		t.Helper()
		out, err := exec.Command("ip", "-4", "addr", "show", "dev", "dummy0").CombinedOutput()
		t.Logf("ip -4 addr show dev dummy0: %q", out)
		if err != nil || bytes.Contains(out, []byte(cidr)) != want {
			t.Fatal("unexpected address state", err)
		}
		if want && !regexp.MustCompile(`(?s)dynamic.*valid_lft [1-3]sec preferred_lft [1-3]sec`).Match(out) {
			t.Fatal("expected a finite 3s lease")
		}
	}
	if err := b.AddIP("dummy0", cidr, 3); err != nil {
		t.Fatal(err)
	}
	show(true)
	ip := net.IP(netip.MustParsePrefix(cidr).Addr().AsSlice())
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	start := time.Now()
	for i := 0; i <= 45; i++ {
		time.Sleep(time.Until(start.Add(time.Duration(i) * 100 * time.Millisecond)))
		if i > 0 && i%10 == 0 {
			if err := b.AddIP("dummy0", cidr, 3); err != nil {
				t.Fatal(err)
			}
			t.Logf("renewed at %v", time.Since(start).Round(time.Millisecond))
		}
		deadline := time.Now().Add(500 * time.Millisecond)
		udp.SetDeadline(deadline)
		client.SetDeadline(deadline)
		server.SetDeadline(deadline)
		p := []byte{byte(i)}
		if _, err := udp.WriteTo(p, udp.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(p); err != nil {
			t.Fatal(err)
		}
		for _, c := range []net.Conn{udp, server} {
			var got [1]byte
			if n, err := c.Read(got[:]); err != nil || n != 1 || got[0] != p[0] {
				t.Fatalf("%T interrupted at sample %d: %v", c, i, err)
			}
		}
	}
	t.Log("46/46 UDP datagrams and 46/46 TCP reads over 4.5s on the original sockets")
	show(true)
	time.Sleep(4500 * time.Millisecond)
	t.Log("4.5s without renewals or deletion")
	show(false)
	if err := b.AddIP("dummy0", cidr, 3); err != nil {
		t.Fatal(err)
	}
	show(true)
	if err := b.DelIP("dummy0", cidr); err != nil {
		t.Fatal(err)
	}
	t.Log("immediately after DelIP")
	show(false)
}

// Fixture: test0 and veth0 are the only two ends of a private veth pair.
func TestHAARPIsolated(t *testing.T) {
	if os.Getenv("POLICYGATE_HA_TEST_NETNS") != "veth" {
		t.Skip("requires isolated veth pair")
	}
	ifaces, e := net.Interfaces()
	if e != nil || len(ifaces) != 3 {
		t.Fatal("requires isolated veth pair")
	}
	peer, e := openARP("veth0")
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(peer.fd)
	target := netip.MustParseAddr("192.0.2.2")
	a := arpAnnouncer{}
	ctx := context.Background()
	if conflict, mac, e := a.ProbeConflict(ctx, "test0", target, nil); e != nil || !conflict || mac != peer.mac.String() {
		t.Fatal("conflict", conflict, mac, e)
	}
	if conflict, _, e := a.ProbeConflict(ctx, "test0", target, []net.HardwareAddr{peer.mac}); e != nil || conflict {
		t.Fatal("ignored MAC", e)
	}
	if ok, e := a.ProbeWitness(ctx, "test0", target); e != nil || !ok {
		t.Fatal("witness", ok, e)
	}
	vip := netip.MustParseAddr("192.0.2.250")
	if e := a.AnnounceVIP("test0", vip); e != nil {
		t.Fatal(e)
	}
	var got []byte
	var frame [2048]byte
	for {
		n, _, e := unix.Recvfrom(peer.fd, frame[:], 0)
		if e == unix.EAGAIN {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if n < 42 || !bytes.Equal(frame[28:32], vip.AsSlice()) || !bytes.Equal(frame[38:42], vip.AsSlice()) {
			continue
		}
		op := frame[21]
		got = append(got, op)
		if op == 1 && !bytes.Equal(frame[32:38], make([]byte, 6)) || op == 2 && !bytes.Equal(frame[32:38], broadcastMAC) {
			t.Fatal("target MAC")
		}
	}
	if !bytes.Equal(got, []byte{1, 2, 1, 2, 1, 2}) {
		t.Fatal("announcement bursts", got)
	}
}
