package exitprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

type socksProxy struct{ address, password string }

var errSOCKS = errors.New("隔离代理握手失败")

// RFC 1928 CONNECT, with per-process RFC 1929 credentials. Always carry
// the original host in ATYP 3, including for literal trace destinations.
func (p socksProxy) dial(ctx context.Context, _, address string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", p.address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	err = p.handshake(c, address)
	if !stop() || err != nil || c.SetDeadline(time.Time{}) != nil {
		c.Close()
		return nil, errSOCKS
	}
	return c, nil
}

func (p socksProxy) handshake(c net.Conn, address string) error {
	exchange := func(msg []byte, version, status byte) bool {
		var response [2]byte
		if _, err := c.Write(msg); err != nil {
			return false
		}
		_, err := io.ReadFull(c, response[:])
		return err == nil && response == [2]byte{version, status}
	}
	if !exchange([]byte{5, 1, 2}, 5, 2) {
		return errSOCKS
	}
	auth := append([]byte{1, 5}, "probe"...)
	auth = append(auth, byte(len(p.password)))
	if !exchange(append(auth, p.password...), 1, 0) {
		return errSOCKS
	}
	if address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || len(host) == 0 || len(host) > 255 {
		return errSOCKS
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return errSOCKS
	}
	msg := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	if !exchange(binary.BigEndian.AppendUint16(msg, uint16(n)), 5, 0) {
		return errSOCKS
	}
	var reply [2]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != 0 {
		return errSOCKS
	}
	size := 0
	switch reply[1] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(c, reply[:1]); err != nil || reply[0] == 0 {
			return errSOCKS
		}
		size = int(reply[0])
	default:
		return errSOCKS
	}
	_, err = io.CopyN(io.Discard, c, int64(size+2))
	return err
}
