package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

// Probe frames use a separate authenticated domain. An echo is never
// processed as a heartbeat and cannot refresh the election deadline.
func probeFrame(c HAConfig, nonce uint64, reply bool) []byte {
	b := []byte("PGHQ")
	if reply {
		b[3] = 'R'
	}
	for _, v := range []uint64{haHash(c.ClusterID), c.VIPGroupHash(), c.ConfigGen, nonce} {
		b = binary.BigEndian.AppendUint64(b, v)
	}
	return append(b, haMAC(c.ClusterPSK, b)...)
}
func probeHeartbeat(ctx context.Context, c HAConfig) bool {
	if c.ClusterPSK == "" || c.ClusterID == "" {
		return false
	}
	addr, e := net.ResolveUDPAddr("udp4", c.PeerAddr)
	if e != nil {
		return false
	}
	conn, e := listenHA(ctx, ":0")
	if e != nil {
		return false
	}
	defer conn.Close()
	nonce := haNonce()
	conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, e = conn.WriteToUDP(probeFrame(c, nonce, false), addr); e != nil {
		return false
	}
	var b [haSize + 1]byte
	n, src, e := conn.ReadFromUDP(b[:])
	return e == nil && src.IP.Equal(addr.IP) && src.Port == addr.Port && subtle.ConstantTimeCompare(b[:n], probeFrame(c, nonce, true)) == 1
}
func (h *HAController) readLoop(conn *net.UDPConn) {
	var buf [haSize + 1]byte
	for {
		n, addr, err := conn.ReadFromUDP(buf[:])
		if err != nil {
			return
		}
		h.mu.Lock()
		if h.closed || h.conn != conn {
			h.mu.Unlock()
			return
		}
		c := h.cfg
		if addr.IP.Equal(h.remote.IP) {
			if n == 68 && string(buf[:4]) == "PGHQ" {
				nonce := binary.BigEndian.Uint64(buf[28:])
				if subtle.ConstantTimeCompare(buf[:n], probeFrame(c, nonce, false)) == 1 {
					conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
					conn.WriteToUDP(probeFrame(c, nonce, true), addr)
				}
			} else if addr.Port == h.remote.Port {
				if p, e := decodeHA(buf[:n], c.ClusterPSK); e == nil {
					h.receive(p, time.Now())
				}
			}
		}
		h.mu.Unlock()
	}
}

func (h *HAController) configure(c HAConfig, persist bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("网关正在关闭")
	}
	if c.ClusterPSK == "" {
		c.ClusterPSK = h.cfg.ClusterPSK
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		return err
	}
	var conn *net.UDPConn
	var remote *net.UDPAddr
	if c.Enabled {
		var err error
		remote, err = net.ResolveUDPAddr("udp4", c.PeerAddr)
		if err != nil || remote.IP.IsUnspecified() || remote.IP.IsMulticast() {
			return errors.New("对端地址无效")
		}
		if h.conn != nil && h.cfg.ListenAddr == c.ListenAddr {
			conn = h.conn
		} else {
			conn, err = listenHA(context.Background(), c.ListenAddr)
			if err != nil {
				return err
			}
		}
	}
	cleanup := func() {
		if conn != nil && conn != h.conn {
			conn.Close()
		}
	}
	if len(h.bound) > 0 {
		if err := h.release(); err != nil {
			cleanup()
			return err
		}
		h.transition(haStandby, time.Now())
	}
	if err := h.releaseSurvivors(c); err != nil {
		cleanup()
		return err
	}
	if persist {
		if e := saveHA(h.path, c); e != nil {
			cleanup()
			return e
		}
	}
	if h.cancel != nil {
		h.cancel()
	}
	h.stopDrill()
	if h.conn != nil && h.conn != conn {
		h.conn.Close()
	}
	startReader := conn != nil && conn != h.conn
	if c.ClusterID != h.cfg.ClusterID || c.ClusterPSK != h.cfg.ClusterPSK {
		h.replay = haReplay{}
	}
	h.conn, h.remote, h.cfg = conn, remote, c
	h.peer, h.peerAt, h.peerHold, h.mismatch = haPacket{}, time.Time{}, time.Time{}, false
	h.started = time.Now()
	h.lastErr = ""
	h.waitUntil = time.Time{}
	h.bound = map[VIPBinding]bool{}
	h.macs = map[string]string{}
	if c.Enabled {
		for _, v := range c.VIPBindings {
			if nic, e := net.InterfaceByName(v.Iface); e == nil {
				h.macs[v.Iface] = nic.HardwareAddr.String()
			}
		}
	}
	h.witness, h.misses, h.witnessRestored = len(c.WitnessIPs) == 0, 0, time.Time{}
	h.healthy, h.healthySince, h.probeMissed = false, time.Time{}, false
	if !c.Enabled {
		h.transition(haDisabled, h.started)
		h.cancel = nil
		return nil
	}
	h.transition(haInit, h.started)
	if c.Mode == HAModeShadow {
		h.transition(haShadow, h.started)
	} else if c.MaintenanceDrain {
		h.transition(haDrain, h.started)
	} else {
		h.transition(haStandby, h.started)
	}
	h.ctx, h.cancel = context.WithCancel(context.Background())
	if h.epoch == 0 {
		h.epoch = haNonce()
	}
	if startReader {
		go h.readLoop(conn)
	}
	go h.run(h.ctx, c)
	go h.sample(h.ctx, c, false)
	if len(c.WitnessIPs) > 0 {
		go h.sample(h.ctx, c, true)
	}
	return nil
}
func (h *HAController) run(ctx context.Context, c HAConfig) {
	adv := time.NewTicker(time.Duration(c.AdvertiseIntervalMS) * time.Millisecond)
	defer adv.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	reconcile := time.NewTicker(2 * time.Second)
	defer reconcile.Stop()
	for {
		var send, check bool
		select {
		case <-ctx.Done():
			return
		case <-adv.C:
			send = true
		case <-tick.C:
		case <-reconcile.C:
			check = true
		}
		h.mu.Lock()
		if ctx.Err() != nil {
			h.mu.Unlock()
			return
		}
		now := time.Now()
		h.tick(now)
		if h.state == haActive && (send || check) {
			// The controller retains ownership during a planned reload.
			h.bind(now, send)
		} else if check && len(h.bound) > 0 {
			h.release()
		}
		if send {
			h.emit(MsgHeartbeat, 0)
		}
		h.mu.Unlock()
	}
}
func (h *HAController) sample(ctx context.Context, c HAConfig, witness bool) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		h.mu.Lock()
		gen := h.healthGen
		h.mu.Unlock()
		sample, cancel := context.WithTimeout(ctx, 950*time.Millisecond)
		var ok bool
		var health haHealthResult
		if witness {
			ch := make(chan bool, len(c.WitnessIPs))
			for _, w := range c.WitnessIPs {
				go func() { ch <- checkWitness(sample, c, h.l2, netip.MustParseAddr(w)) }()
			}
			for range c.WitnessIPs {
				if <-ch {
					ok = true
					break
				}
			}
		} else {
			health = h.health(sample)
		}
		cancel()
		h.mu.Lock()
		if ctx.Err() != nil {
			h.mu.Unlock()
			return
		}
		if witness {
			h.setWitness(ok, time.Now())
		} else if gen == h.healthGen {
			h.recordHealth(health, time.Now())
		}
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func checkWitness(ctx context.Context, c HAConfig, l2 L2Announcer, ip netip.Addr) bool {
	names := witnessInterfaces(c)
	ch := make(chan bool, len(names))
	for _, name := range names {
		go func() { ok, e := l2.ProbeWitness(ctx, name, ip); ch <- ok && e == nil }()
	}
	for range names {
		if <-ch {
			return true
		}
	}
	return false
}
