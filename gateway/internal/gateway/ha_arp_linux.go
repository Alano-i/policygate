//go:build linux

package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var broadcastMAC = net.HardwareAddr{255, 255, 255, 255, 255, 255}

func arpProtocol() int { return int(binary.NativeEndian.Uint16([]byte{8, 6})) }

type arpSocket struct {
	fd  int
	dst unix.SockaddrLinklayer
	mac net.HardwareAddr
}

func openARP(name string) (arpSocket, error) {
	var a arpSocket
	nic, e := net.InterfaceByName(name)
	if e != nil {
		return a, e
	}
	if len(nic.HardwareAddr) != 6 {
		return a, unix.EINVAL
	}
	a.mac = nic.HardwareAddr
	a.fd, e = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, arpProtocol())
	if e != nil {
		return a, e
	}
	a.dst = unix.SockaddrLinklayer{Protocol: uint16(arpProtocol()), Ifindex: nic.Index, Halen: 6}
	copy(a.dst.Addr[:], broadcastMAC)
	if e = unix.Bind(a.fd, &a.dst); e != nil {
		unix.Close(a.fd)
	}
	return a, e
}
func (a arpSocket) send(op uint16, src, dst netip.Addr) error {
	var f [42]byte
	copy(f[:], broadcastMAC)
	copy(f[6:], a.mac)
	copy(f[12:], []byte{8, 6, 0, 1, 8, 0, 6, 4})
	binary.BigEndian.PutUint16(f[20:], op)
	copy(f[22:], a.mac)
	copy(f[28:], src.AsSlice())
	if op == 2 {
		copy(f[32:], broadcastMAC)
	}
	copy(f[38:], dst.AsSlice())
	return unix.Sendto(a.fd, f[:], 0, &a.dst)
}
func (a arpAnnouncer) AnnounceVIP(name string, ip netip.Addr) error {
	s, e := openARP(name)
	if e != nil {
		return e
	}
	defer unix.Close(s.fd)
	start := time.Now()
	for _, offset := range []time.Duration{0, 150 * time.Millisecond, 400 * time.Millisecond} {
		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return a.ctx.Err()
			case <-time.After(time.Until(start.Add(offset))):
			}
		} else {
			time.Sleep(time.Until(start.Add(offset)))
		}
		for _, op := range []uint16{1, 2} {
			if e = s.send(op, ip, ip); e != nil {
				return e
			}
		}
	}
	return nil
}
func (arpAnnouncer) ProbeConflict(ctx context.Context, name string, ip netip.Addr, ignore []net.HardwareAddr) (bool, string, error) {
	return probeARP(ctx, name, netip.IPv4Unspecified(), ip, ignore)
}
func (arpAnnouncer) ProbeWitness(ctx context.Context, name string, ip netip.Addr) (bool, error) {
	ips, e := (vipBinder{}).ListInterfaceIPs(name)
	if e != nil {
		return false, e
	}
	// On point-to-point links ARP is unavailable. Only use a routed TCP
	// witness on these links and pin the probe to the configured interface.
	nic, e := net.InterfaceByName(name)
	if e != nil {
		return false, e
	}
	if nic.Flags&net.FlagPointToPoint != 0 {
		dialer := net.Dialer{Timeout: 800 * time.Millisecond, Control: func(network, address string, raw syscall.RawConn) error {
			if e := haMark(network, address, raw); e != nil {
				return e
			}
			var err error
			if e := raw.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), name) }); e != nil {
				return e
			}
			return err
		}}
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			return false, err
		}
		conn.Close()
		return true, nil
	}
	for _, p := range ips {
		if p.Contains(ip) && p.Addr() != ip {
			ok, _, e := probeARP(ctx, name, p.Addr(), ip, nil)
			return ok, e
		}
	}
	return false, unix.ENETUNREACH
}
func probeARP(ctx context.Context, name string, src, target netip.Addr, ignore []net.HardwareAddr) (bool, string, error) {
	a, e := openARP(name)
	if e != nil {
		return false, "", e
	}
	defer unix.Close(a.fd)
	start := time.Now()
	end := start.Add(800 * time.Millisecond)
	retry := src.IsUnspecified()
	if retry {
		end = start.Add(450 * time.Millisecond)
	}
	if e = a.send(1, src, target); e != nil {
		return false, "", e
	}
	var f [2048]byte
	for time.Now().Before(end) {
		if err := ctx.Err(); err != nil {
			return false, "", err
		}
		if retry && time.Since(start) >= 150*time.Millisecond {
			retry = false
			if e = a.send(1, src, target); e != nil {
				return false, "", e
			}
		}
		n, e := unix.Poll([]unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN}}, 15)
		if e == unix.EINTR || e == nil && n == 0 {
			continue
		}
		if e != nil {
			return false, "", e
		}
		n, _, e = unix.Recvfrom(a.fd, f[:], 0)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return false, "", e
		}
		if n < 42 || !bytes.Equal(f[12:20], []byte{8, 6, 0, 1, 8, 0, 6, 4}) || !bytes.Equal(f[6:12], f[22:28]) || bytes.Equal(f[22:28], a.mac) {
			continue
		}
		op := binary.BigEndian.Uint16(f[20:])
		if op != 2 && op != 1 {
			continue
		}
		claims := bytes.Equal(f[28:32], target.AsSlice())
		if src.IsUnspecified() {
			// RFC 5227 also treats a simultaneous probe for the address as a conflict.
			if !claims && !(op == 1 && bytes.Equal(f[28:32], src.AsSlice()) && bytes.Equal(f[38:42], target.AsSlice())) {
				continue
			}
		} else if !claims || op != 2 || !bytes.Equal(f[32:38], a.mac) || !bytes.Equal(f[38:42], src.AsSlice()) {
			continue
		}
		ignored := false
		for _, mac := range ignore {
			if bytes.Equal(f[22:28], mac) {
				ignored = true
				break
			}
		}
		if !ignored {
			return true, net.HardwareAddr(f[22:28]).String(), nil
		}
	}
	return false, "", ctx.Err()
}
