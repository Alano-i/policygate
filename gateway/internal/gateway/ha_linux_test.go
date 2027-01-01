//go:build linux

package gateway

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"testing"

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
		if e := b.AddIP("lo", ip); e != nil {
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
	if err := b.AddIP("lo", host); err != nil {
		t.Fatal(err)
	}
	defer b.DelIP("lo", host)
	if err := b.AddIP("lo", ip); err != nil {
		t.Fatal(err)
	}
	h := &HAController{binder: b}
	cfg := HAConfig{Mode: HAModeActive, VIPBindings: []VIPBinding{{"lo", ip, "lan"}}}
	if err := h.releaseSurvivors(cfg); err != nil {
		t.Fatal(err)
	}
	if present, err := b.HasIP("lo", ip); err != nil || present {
		t.Fatal("surviving VIP was not released", err)
	}
	if present, err := b.HasIP("lo", host); err != nil || !present {
		t.Fatal("host IP was removed", err)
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
