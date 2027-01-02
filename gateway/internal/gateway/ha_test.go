package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func testHAConfig() HAConfig {
	c := HAConfig{Enabled: true, Mode: HAModeActive, NodeID: "gw-primary", ClusterID: "test", ClusterPSK: strings.Repeat("a", 64), Priority: 120, Role: "primary", PeerAddr: "127.0.0.1:5394", VIPBindings: []VIPBinding{{"eth0", "192.0.2.250/24", "lan"}, {"eth1", "198.51.100.250/24", "transit"}}, ConfigGen: 1}
	c.Defaults()
	return c
}
func TestHAWire(t *testing.T) {
	c := testHAConfig()
	if e := c.Validate(); e != nil || c.Preempt || c.PreemptDelaySec != 300 {
		t.Fatal(e)
	}
	now := time.Now()
	p := haPacket{MsgHeartbeat, FlagWitnessOK | FlagReloadHold, haHash(c.ClusterID), 2, 3, 4, now.Unix(), haActive, 120, c.VIPGroupHash(), 6, 7}
	b := p.encode(c.ClusterPSK)
	if len(b) != 104 || string(b[:4]) != "PGHA" || b[48] != 4 || b[49] != 120 || b[71] != 7 {
		t.Fatal("wire layout")
	}
	if got, e := decodeHA(b, c.ClusterPSK); e != nil || got != p {
		t.Fatal(got, e)
	}
	for i := range b {
		b[i] ^= 1
		if _, e := decodeHA(b, c.ClusterPSK); e == nil {
			t.Fatalf("tamper %d", i)
		}
		b[i] ^= 1
	}
	if _, e := decodeHA(b, "wrong"); e == nil {
		t.Fatal("wrong key")
	}
	var r haReplay
	if !r.accept(p, now) || r.accept(p, now) {
		t.Fatal("replay")
	}
	p.Seq++
	if !r.accept(p, now) {
		t.Fatal("next")
	}
	p.BootEpoch++
	p.Seq = 1
	if !r.accept(p, now) {
		t.Fatal("restart")
	}
	p.BootEpoch--
	p.Seq = 10
	if r.accept(p, now) {
		t.Fatal("retired epoch")
	}
	p.BootEpoch += 2
	if r.accept(p, now.Add(31*time.Second)) || r.accept(p, now.Add(-31*time.Second)) {
		t.Fatal("drift")
	}
	c.VIPBindings[0], c.VIPBindings[1] = c.VIPBindings[1], c.VIPBindings[0]
	if c.VIPGroupHash() != p.VIPGroupHash {
		t.Fatal("hash depends on order")
	}
	c.VIPBindings[0].Iface = "eth2"
	if c.VIPGroupHash() == p.VIPGroupHash {
		t.Fatal("iface ignored")
	}
}

type mockHA struct {
	mu         sync.Mutex
	ips        map[string]bool
	fail       string
	adds, dels int
	leases     []uint32
	conflict   bool
	probes     int
	announced  chan netip.Addr
}

func (m *mockHA) AddIP(name, cidr string, validSec uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == m.fail {
		return errors.New("injected")
	}
	m.ips[cidr] = true
	m.adds++
	m.leases = append(m.leases, validSec)
	return nil
}
func (m *mockHA) DelIP(_, cidr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.ips, cidr)
	m.dels++
	return nil
}
func (m *mockHA) HasIP(_, cidr string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ips[cidr], nil
}
func (m *mockHA) ListInterfaceIPs(string) ([]netip.Prefix, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Prefix
	for cidr := range m.ips {
		out = append(out, netip.MustParsePrefix(cidr))
	}
	return out, nil
}
func (m *mockHA) AnnounceVIP(_ string, ip netip.Addr) error {
	if m.announced != nil {
		m.announced <- ip
	}
	return nil
}
func (m *mockHA) ProbeConflict(context.Context, string, netip.Addr, []net.HardwareAddr) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probes++
	return m.conflict, "", nil
}
func (*mockHA) ProbeWitness(context.Context, string, netip.Addr) (bool, error) { return true, nil }
func testElection(t *testing.T) (*HAController, *mockHA) {
	t.Helper()
	m := &mockHA{ips: map[string]bool{}}
	h := newHA(filepath.Join(t.TempDir(), "ha-config.json"), func(context.Context) haHealthResult { return haHealthy })
	h.binder, h.l2 = m, m
	h.cfg = testHAConfig()
	h.witness = true
	h.state = haStandby
	h.ctx, h.cancel = context.WithCancel(context.Background())
	h.bound = map[VIPBinding]bool{}
	h.setHealth(true, time.Now())
	t.Cleanup(func() { h.mu.Lock(); defer h.mu.Unlock(); h.cancel(); h.stopDrill() })
	return h, m
}

func TestHARestartAndDeactivateSurvivingVIP(t *testing.T) {
	const host = "192.0.2.1/24"
	for _, tc := range []struct {
		name, mode, other, state string
		remove                   bool
	}{
		{"crashed active", HAModeActive, host, "standby", true},
		{"drained", HAModeActive, host, "maintenance_drain", true},
		{"shadow host typo", HAModeShadow, host, "shadow_standby", false},
		{"only address", HAModeActive, "", "standby", false},
		{"different subnet", HAModeActive, "198.51.100.1/24", "standby", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testHAConfig()
			c.Mode, c.MaintenanceDrain = tc.mode, tc.state == "maintenance_drain"
			c.VIPBindings = c.VIPBindings[:1]
			v := c.VIPBindings[0]
			m := &mockHA{ips: map[string]bool{v.VIPCIDR: true}}
			if tc.other != "" {
				m.ips[tc.other] = true
			}
			addr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			c.ListenAddr = addr.LocalAddr().String()
			h := newHA(filepath.Join(t.TempDir(), "ha-config.json"), func(context.Context) haHealthResult { return haHealthy })
			h.binder, h.l2 = m, m
			// Reuse a loopback socket so the kernel-state test needs no SO_MARK privilege.
			defer addr.Close()
			h.conn, h.cfg.ListenAddr = addr, c.ListenAddr
			if err := h.configure(c, false); err != nil {
				t.Fatal(err)
			}
			defer h.GracefulHandoff(time.Second)
			check := func(state string) {
				t.Helper()
				status := h.Status()
				present, _ := m.HasIP(v.Iface, v.VIPCIDR)
				other, _ := m.HasIP(v.Iface, tc.other)
				if status.State != state || status.VIPBindings[0].Bound || present == tc.remove || tc.other != "" && !other {
					t.Fatalf("status %+v, present %t, other %t", status, present, other)
				}
			}
			check(tc.state)
			if tc.remove && !c.MaintenanceDrain {
				h.mu.Lock()
				h.setHealth(true, time.Now())
				err = h.promote(time.Now(), true)
				h.mu.Unlock()
				if err != nil || !h.Status().VIPBindings[0].Bound {
					t.Fatal("promotion after restart", err, h.Status())
				}
				if err := h.action(HAAction{Action: "drain"}); err != nil {
					t.Fatal(err)
				}
			}
			// Also exercise deactivation with an untracked address on the NIC.
			if tc.remove {
				if err := m.AddIP(v.Iface, v.VIPCIDR, 0); err != nil {
					t.Fatal(err)
				}
			}
			if err := h.action(HAAction{Action: "deactivate"}); err != nil {
				t.Fatal(err)
			}
			check("shadow_standby")
		})
	}
}

func TestHAShadowTopologyAndPreflight(t *testing.T) {
	h, m := testElection(t)
	const lan = "192.168.1.2"
	t.Setenv("GATEWAY_LAN_IP", lan)
	v := VIPBinding{"ha-test-missing", lan + "/24", "lan"}
	h.cfg.VIPBindings = []VIPBinding{v}
	h.cfg.Mode, h.cfg.PeerAddr, h.state = HAModeShadow, "", haShadow
	m.ips[v.VIPCIDR] = true
	sup := NewSupervisor(Config{LANIface: v.Iface}, nil, nil)
	defer sup.Shutdown(context.Background())
	sup.reloadObserver = h
	topology := func() NetworkTopology {
		return sup.InfoSnapshot("", "")["network_topology"].(NetworkTopology)
	}
	if n := topology(); n.LANIP != lan || len(n.HAVIPs) != 1 || n.HAVIPs[0] != lan {
		t.Fatal(n)
	}
	report := haPreflight(context.Background(), h.cfg, "side_router", nil, m, m, h.Status())
	conflict := false
	for _, check := range report.Checks {
		if check.Code == "HA_VIP_EQUALS_HOST_IP" && check.Status == "fail" {
			conflict = true
		}
	}
	if !conflict {
		t.Fatal(report)
	}
	h.cfg.Mode, h.state, h.bound[v] = HAModeActive, haActive, true
	if n := topology(); n.LANIP != "" || len(n.HAVIPs) != 1 {
		t.Fatal("bound VIP reported as a fixed address", n)
	}
}

func TestHAVIPLeaseSeconds(t *testing.T) {
	for _, tc := range []struct {
		adv, dead int
		want      uint32
	}{
		{0, 0, 8},
		{250, 1000, 8},
		{1000, 3000, 8},
		{1000, 3001, 10},
		{2001, 3000, 12},
		{5000, 5001, 20},
		{5000, 30000, 62},
	} {
		c := HAConfig{AdvertiseIntervalMS: tc.adv, DeadIntervalMS: tc.dead}
		if got := vipLeaseSeconds(c); got != tc.want {
			t.Errorf("advertise=%d dead=%d: lease=%d, want %d", tc.adv, tc.dead, got, tc.want)
		}
	}
}

func TestHAVIPLeaseHeartbeat(t *testing.T) {
	for _, hold := range []bool{false, true} {
		h, m := testElection(t)
		h.cfg.AdvertiseIntervalMS = 250
		h.cfg.DeadIntervalMS = 3001
		if err := h.promote(time.Now(), true); err != nil {
			t.Fatal(err)
		}
		if hold {
			h.BeginPlannedReload(10 * time.Second)
			h.setHealth(false, time.Now())
		}
		ctx, cancel := context.WithTimeout(h.ctx, 3*time.Second)
		var writes []int
		h.sendHook = func(p haPacket) {
			if p.State != haActive || (p.Flags&FlagReloadHold != 0) != hold {
				t.Errorf("hold=%t unexpected heartbeat %+v", hold, p)
			}
			writes = append(writes, m.adds)
			if len(writes) == 2 {
				cancel()
			}
		}
		h.run(ctx, h.cfg)
		cancel()
		if !slices.Equal(writes, []int{4, 6}) || m.dels != 0 || !slices.Equal(m.leases, []uint32{10, 10, 10, 10, 10, 10}) {
			t.Fatalf("hold=%t writes=%v deletes=%d leases=%v", hold, writes, m.dels, m.leases)
		}
	}
}

func TestHAVIPLeaseRenewalFailure(t *testing.T) {
	h, m := testElection(t)
	now := time.Now()
	if err := h.promote(now, true); err != nil {
		t.Fatal(err)
	}
	m.fail = "eth0"
	if err := h.bind(now, true); err == nil || h.state != haActive || m.dels != 0 || m.adds != 3 || !strings.Contains(h.lastErr, "HA_VIP_RENEW_FAILED") {
		t.Fatal("transient failure must not prevent renewal of the other VIP", err, h.Status())
	}
	m.fail = ""
	if err := h.bind(now, true); err != nil || h.lastErr != "" || m.adds != 5 || m.dels != 0 {
		t.Fatal("renewal did not recover", err, h.Status())
	}
	delete(m.ips, h.cfg.VIPBindings[0].VIPCIDR)
	m.fail = "eth0"
	if err := h.bind(now, true); err == nil || h.state != haStandby || len(m.ips) != 0 || !strings.Contains(h.lastErr, "HA_VIP_PARTIAL_BIND_FAILED") {
		t.Fatal("missing VIP must still enforce group binding", err, h.Status())
	}
}

func TestHAVIPLeaseConflictRetryWhileDamped(t *testing.T) {
	h, m := testElection(t)
	h.cfg.VIPBindings = h.cfg.VIPBindings[:1]
	h.cfg.Role, h.cfg.Preempt = "standby", true
	h.dampedUntil = time.Now().Add(time.Minute)
	h.peer = haPacket{State: haActive, EffectivePriority: 90}
	h.peerAt = time.Now().Add(-8 * time.Second)
	m.conflict = true
	m.announced = make(chan netip.Addr, 1)
	h.tick(h.peerAt.Add(2 * time.Second))
	if h.state != haStandby || m.probes != 0 {
		t.Fatal("premature takeover", h.Status())
	}
	for sec := 3; sec < 8; sec++ {
		h.tick(h.peerAt.Add(time.Duration(sec) * time.Second))
		awaitHA(t, h, "standby")
		if s := h.Status(); !s.FlapDamped || !strings.Contains(s.LastError, "HA_VIP_ARP_CONFLICT") || m.probes != sec-2 || m.adds != 0 {
			t.Fatalf("second %d: probes=%d status=%+v", sec, m.probes, s)
		}
	}
	m.conflict = false
	h.tick(h.peerAt.Add(8 * time.Second))
	awaitHA(t, h, "active")
	if s := h.Status(); !s.FlapDamped || s.LastError != "" || !s.VIPBindings[0].Bound || m.probes != 6 || !slices.Equal(m.leases, []uint32{8}) {
		t.Fatal(s, m.probes, m.leases)
	}
	select {
	case ip := <-m.announced:
		if ip != h.cfg.VIPBindings[0].ip() {
			t.Fatal(ip)
		}
	case <-time.After(time.Second):
		t.Fatal("missing takeover announcement")
	}
}

func TestHAHealthProbeTolerance(t *testing.T) {
	for _, failure := range []haHealthResult{haProbeMiss, haProcessDown} {
		h, m := testElection(t)
		now := time.Now()
		if err := h.promote(now, true); err != nil {
			t.Fatal(err)
		}
		h.recordHealth(haProbeMiss, now)
		h.tick(now)
		h.recordHealth(haHealthy, now)
		if failure == haProbeMiss {
			h.recordHealth(haProbeMiss, now)
		}
		if h.state != haActive || !h.healthy || m.dels != 0 {
			t.Fatal("transient miss released ownership", h.Status())
		}
		h.recordHealth(failure, now)
		if h.state != haStandby || h.healthy || m.dels != 2 {
			t.Fatal("failed to demote", h.Status())
		}
	}
}
func TestHAAtomicGroupAndHandoff(t *testing.T) {
	h, m := testElection(t)
	var sent []haPacket
	h.sendHook = func(p haPacket) { sent = append(sent, p) }
	m.fail = "eth1"
	if h.promote(time.Now(), true) == nil || len(m.ips) != 0 || m.dels != 1 || h.state != haStandby || !strings.Contains(h.lastErr, "HA_VIP_PARTIAL_BIND_FAILED") || len(sent) != 1 || sent[0].MsgType != MsgResign || sent[0].EffectivePriority != 0 {
		t.Fatal(h.Status(), sent)
	}
	m.fail = ""
	h.waitUntil = time.Time{}
	if e := h.promote(time.Now(), true); e != nil {
		t.Fatal(e)
	}
	delete(m.ips, h.cfg.VIPBindings[0].VIPCIDR)
	if e := h.bind(time.Now(), false); e != nil || len(m.ips) != 2 || m.adds != 4 {
		t.Fatal(e, m)
	}
	sent = nil
	start := time.Now()
	h.GracefulHandoff(2 * time.Second)
	if time.Since(start) >= 300*time.Millisecond || len(sent) != 3 || len(m.ips) != 0 {
		t.Fatal(time.Since(start), sent)
	}
	for _, p := range sent {
		if p.MsgType != MsgResign || p.EffectivePriority != 0 {
			t.Fatal(p)
		}
	}
}
func TestHAPlannedReloadAndFailure(t *testing.T) {
	_, sup, _, _, _ := startTestEnv(t, true)
	h, m := testElection(t)
	sup.reloadObserver = h
	if e := h.promote(time.Now(), true); e != nil {
		t.Fatal(e)
	}
	held := false
	h.sendHook = func(p haPacket) {
		if p.Flags&FlagReloadHold != 0 {
			held = true
		}
	}
	res, code := sup.ApplyConfig(context.Background(), `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`, "test", 3*time.Second)
	if code != 200 || !held || m.dels != 0 || h.Status().ReloadHold {
		t.Fatal(code, res, h.Status())
	}
	h.BeginPlannedReload(time.Minute)
	h.setHealth(false, time.Now())
	if !h.Status().LocalHealthy || h.state != haActive || time.Until(h.holdUntil) > 10*time.Second {
		t.Fatal(h.Status())
	}
	h.EndPlannedReload(false)
	if h.state != haStandby || m.dels != 2 {
		t.Fatal(h.Status())
	}
}
func TestHAWitnessAndMismatch(t *testing.T) {
	h, m := testElection(t)
	now := time.Now()
	h.setWitness(false, now)
	if h.promote(now, true) == nil {
		t.Fatal("isolated promotion")
	}
	h.setWitness(true, now)
	p := haPacket{MsgType: MsgResign, ClusterIDHash: haHash(h.cfg.ClusterID), NodeIDHash: 42, ConfigGen: 1, BootEpoch: 1, Seq: 1, UnixSec: now.Unix()}
	h.receive(p, now)
	if !h.mismatch || h.state != haStandby || !strings.Contains(h.lastErr, "HA_CONFIG_MISMATCH") {
		t.Fatal(h.Status())
	}
	p.Seq++
	p.VIPGroupHash = h.cfg.VIPGroupHash()
	h.receive(p, now)
	if h.state != haActive {
		t.Fatal(h.Status())
	}
	h.setWitness(false, now)
	h.setWitness(false, now)
	if len(m.ips) != 2 {
		t.Fatal("early fence")
	}
	h.setWitness(false, now)
	if len(m.ips) != 0 || h.state != haStandby {
		t.Fatal("late fence")
	}
}
func TestHAWitnessRestoredBeforeHeartbeat(t *testing.T) {
	for _, next := range []string{"heartbeat", "silence", "release"} {
		t.Run(next, func(t *testing.T) {
			h, _ := testElection(t)
			now := time.Now()
			h.peer = haPacket{State: haActive, EffectivePriority: 120}
			h.peerAt = now.Add(-5 * time.Second)
			h.setWitness(false, h.peerAt)
			h.setWitness(true, now)
			h.tick(now.Add(100 * time.Millisecond))
			if s := h.Status(); s.State != "standby" || s.LastTransitionAt != nil {
				t.Fatalf("started election before peer could advertise after L2 recovery: %+v", s)
			}
			p := haPacket{MsgType: MsgHeartbeat, State: haActive, EffectivePriority: 120,
				ClusterIDHash: haHash(h.cfg.ClusterID), NodeIDHash: 42, ConfigGen: uint32(h.cfg.ConfigGen),
				VIPGroupHash: h.cfg.VIPGroupHash(), BootEpoch: 1, Seq: 1, UnixSec: now.Unix()}
			switch next {
			case "heartbeat":
				h.receive(p, now.Add(500*time.Millisecond))
				h.tick(now.Add(1100 * time.Millisecond))
				if s := h.Status(); s.State != "standby" || s.LastTransitionAt != nil {
					t.Fatal(s)
				}
			case "silence":
				h.tick(now.Add(1100 * time.Millisecond))
				awaitHA(t, h, "active")
			case "release":
				p.MsgType, p.State, p.EffectivePriority = MsgResign, haStandby, 0
				h.receive(p, now.Add(200*time.Millisecond))
				if s := h.Status(); s.State != "active" {
					t.Fatal("signed release should still be immediate", s)
				}
			}
		})
	}
}

func TestHANoPreemptDelayHoldAndDamper(t *testing.T) {
	h, _ := testElection(t)
	now := time.Now()
	h.peer = haPacket{State: haActive, EffectivePriority: 90}
	h.peerAt = now
	h.healthySince = now.Add(-time.Hour)
	var requests int
	h.sendHook = func(p haPacket) {
		if p.Flags&FlagPreemptReq != 0 {
			requests++
		}
	}
	h.tick(now)
	if requests != 0 || h.state != haStandby {
		t.Fatal("default preempt")
	}
	h.cfg.Preempt = true
	h.healthySince = now.Add(-299 * time.Second)
	h.tick(now)
	if requests != 0 {
		t.Fatal("early")
	}
	h.tick(now.Add(time.Second))
	if requests != 1 {
		t.Fatal("missing request")
	}
	h.peerHold = now.Add(10 * time.Second)
	h.cfg.Preempt = false
	h.tick(now.Add(5 * time.Second))
	if h.state != haStandby {
		t.Fatal("peer reload hold")
	}
	for _, state := range []byte{haActive, haStandby, haActive, haStandby} {
		h.transition(state, now)
	}
	h.cfg.Preempt = true
	h.tick(now.Add(time.Second))
	if requests != 1 || !h.Status().FlapDamped {
		t.Fatal("flapping")
	}
	h.peerAt = now.Add(-12 * time.Second)
	h.peerHold = now.Add(-time.Second)
	h.tick(now)
	awaitHA(t, h, "active")
}
func awaitHA(t *testing.T, h *HAController, state string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.Status().State == state {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal(h.Status())
}
func TestHADrillDisconnect(t *testing.T) {
	h, _ := testElection(t)
	if e := h.promote(time.Now(), true); e != nil {
		t.Fatal(e)
	}
	if e := h.ActionDrillYield(12, 1); e != nil {
		t.Fatal(e)
	}
	if h.Status().State != "failover_test" {
		t.Fatal("not yielded")
	}
	awaitHA(t, h, "active")
}
func TestHAPreflightCLI(t *testing.T) {
	h, m := testElection(t)
	h.cfg.PeerAddr = ""
	r := haPreflight(context.Background(), h.cfg, "side_router", nil, m, m, h.Status())
	codes := map[string]bool{}
	for _, v := range r.Checks {
		codes[v.Code] = true
		if v.Status != "pass" && v.Remediation == "" {
			t.Fatal(v)
		}
	}
	for _, code := range []string{"HA_CAP_NET_ADMIN", "HA_CAP_NET_RAW", "HA_IFACE_MISSING", "HA_VIP_EQUALS_HOST_IP", "HA_VIP_ARP_CONFLICT", "HA_DNS_PORT_53_READY", "HA_WITNESS_REACHABLE", "HA_SYSCTL_CHECK"} {
		if !codes[code] {
			t.Fatal(code)
		}
	}
	t.Setenv("GATEWAY_CONFIG_PATH", filepath.Join(t.TempDir(), "config.json"))
	var out bytes.Buffer
	if code := HACLI("ha-preflight", []string{"--json", "--vip", "192.0.2.5/24@missing0", "--peer", "192.0.2.2:5394", "--witness", "192.0.2.1", "--network-mode", "side_router"}, &out, &out); code != 1 || json.Unmarshal(out.Bytes(), &r) != nil || r.OK || !strings.Contains(out.String(), "HA_PEER_HEARTBEAT_UDP") {
		t.Fatal(code, out.String())
	}
	if m.adds+m.dels != 0 {
		t.Fatal("preflight mutation")
	}
}
func TestHAAgentAndLoopback(t *testing.T) {
	c := testHAConfig()
	c.Mode = HAModeShadow
	c.ListenAddr = "127.0.0.1:5394"
	addr, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	c.ListenAddr = addr.LocalAddr().String()
	addr.Close()
	d := c
	d.NodeID = "gw-other"
	d.PeerAddr = c.ListenAddr
	addr, e = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	c.PeerAddr = addr.LocalAddr().String()
	d.ListenAddr = c.PeerAddr
	addr.Close()
	s := NewServer(Config{ConfigPath: filepath.Join(t.TempDir(), "config.json"), Token: "test-agent-token"}, nil, nil, nil, "")
	s.ha.health = func(context.Context) haHealthResult { return haHealthy }
	second := newHA(filepath.Join(t.TempDir(), "ha-config.json"), s.ha.health)
	d.Priority = 90
	d.Role = "standby"
	for _, h := range []*HAController{s.ha, second} {
		m := &mockHA{ips: map[string]bool{}}
		h.binder, h.l2 = m, m
	}
	if e = second.configure(d, false); e != nil {
		if errors.Is(e, os.ErrPermission) {
			t.Skip(e)
		}
		t.Fatal(e)
	}
	defer second.GracefulHandoff(time.Second)
	defer s.ha.GracefulHandoff(time.Second)
	for i := 0; i < 2; i++ {
		if i == 1 {
			c.ClusterPSK = ""
		}
		body, _ := json.Marshal(c)
		w := httptest.NewRecorder()
		s.DispatchLocal(w, httptest.NewRequest(http.MethodPut, "/v1/ha/config", bytes.NewReader(body)))
		if w.Code != 200 || strings.Contains(w.Body.String(), "cluster_psk") {
			t.Fatal(w.Body.String())
		}
	}
	info, e := os.Stat(s.ha.path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal(e)
	}
	// Probe after a heartbeat's write deadline has expired.
	s.ha.mu.Lock()
	s.ha.emit(MsgHeartbeat, 0)
	s.ha.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	if !probeHeartbeat(context.Background(), d) {
		t.Fatal("authenticated echo")
	}
	d.ClusterPSK = "bad"
	if probeHeartbeat(context.Background(), d) {
		t.Fatal("unauthenticated echo")
	}
	if s.ha.Status().State != "shadow_standby" || s.ha.Status().PeerSeenAt == nil {
		t.Fatal(s.ha.Status())
	}
	if s.ha.action(HAAction{Action: "promote"}) == nil {
		t.Fatal("shadow promoted")
	}
	srv := httptest.NewServer(s.Handler(transportHTTP))
	defer srv.Close()
	t.Setenv("GATEWAY_CTL_TOKEN", "test-agent-token")
	var out bytes.Buffer
	if code := HACLI("ha-status", []string{"--json", "--ctl-url", srv.URL}, &out, &out); code != 0 || !strings.Contains(out.String(), "shadow_standby") {
		t.Fatal(code, out.String())
	}
	for _, h := range []*HAController{second, s.ha} {
		if e := h.action(HAAction{Action: "activate", ConfigGen: 1}); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.ha.action(HAAction{Action: "promote"}); e != nil {
		t.Fatal(e)
	}
	awaitHA(t, s.ha, "active")
	start := time.Now()
	s.ha.GracefulHandoff(2 * time.Second)
	awaitHA(t, second, "active")
	if time.Since(start) >= 300*time.Millisecond {
		t.Fatal("UDP takeover delayed", time.Since(start))
	}
	if e := second.action(HAAction{Action: "drain"}); e != nil {
		t.Fatal(e)
	}
	if saved, e := loadHA(second.path); e != nil || !saved.MaintenanceDrain {
		t.Fatal("drain persistence", e)
	}
	if e := second.action(HAAction{Action: "resume"}); e != nil {
		t.Fatal(e)
	}
}
