package gateway

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	haInit byte = iota
	haShadow
	haStandby
	haPreActive
	haActive
	haDrain
	haDrill
	haDisabled
)

var haStates = []string{"init", "shadow_standby", "standby", "pre_active", "active", "maintenance_drain", "failover_test", "disabled"}

type haHealthResult byte

const (
	haProcessDown haHealthResult = iota
	haProbeMiss
	haHealthy
)

type BoundVIP struct {
	MAC string `json:"mac,omitempty"`
	VIPBinding
	Bound bool `json:"bound"`
}
type HAStatus struct {
	State            string     `json:"state"`
	NodeID           string     `json:"node_id"`
	Mode             string     `json:"mode"`
	VIPBindings      []BoundVIP `json:"vip_bindings"`
	PeerSeenAt       *time.Time `json:"peer_seen_at"`
	PeerState        string     `json:"peer_state"`
	WitnessOK        bool       `json:"witness_ok"`
	LocalHealthy     bool       `json:"local_healthy"`
	ReloadHold       bool       `json:"reload_hold"`
	FlapDamped       bool       `json:"flap_damped"`
	LastTransitionAt *time.Time `json:"last_transition_at"`
	LastError        string     `json:"last_error"`
	Warning          string     `json:"warning"`
	ConfigGen        uint64     `json:"config_gen"`
}

// All elections, including manual actions, serialize here. Probes, DAD
// and GARP bursts run outside the lock and belong to one config lifetime.
type HAController struct {
	macs                    map[string]string
	mu                      sync.Mutex
	path                    string
	binder                  VIPBinder
	l2                      L2Announcer
	health                  func(context.Context) haHealthResult
	cfg                     HAConfig
	ctx                     context.Context
	cancel, stopGARP        context.CancelFunc
	closed                  bool
	conn                    *net.UDPConn
	remote                  *net.UDPAddr
	epoch, seq              uint64
	replay                  haReplay
	peer                    haPacket
	peerAt, peerHold        time.Time
	witnessRestored         time.Time
	mismatch                bool
	state                   byte
	since, started          time.Time
	healthySince, holdUntil time.Time
	dampedUntil, waitUntil  time.Time
	changes                 []time.Time
	healthy, witness        bool
	probeMissed             bool
	misses                  int
	bound                   map[VIPBinding]bool
	lastErr                 string
	drill                   uint64
	revert                  *time.Timer
	healthGen               uint64
	sendHook                func(haPacket)
}

func newHA(path string, health func(context.Context) haHealthResult) *HAController {
	return &HAController{path: path, health: health, binder: vipBinder{}, l2: arpAnnouncer{}, state: haDisabled, cfg: HAConfig{Mode: HAModeDisabled}}
}
func (h *HAController) Status() HAStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	s := HAStatus{State: haStates[h.state], Mode: h.cfg.Mode, NodeID: h.cfg.NodeID, VIPBindings: []BoundVIP{}, LocalHealthy: h.healthy || now.Before(h.holdUntil), ReloadHold: now.Before(h.holdUntil), WitnessOK: h.witness, FlapDamped: now.Before(h.dampedUntil), LastError: h.lastErr, ConfigGen: h.cfg.ConfigGen}
	if !h.since.IsZero() {
		v := h.since
		s.LastTransitionAt = &v
	}
	if !h.peerAt.IsZero() {
		v := h.peerAt
		s.PeerSeenAt = &v
		s.PeerState = haStates[h.peer.State]
	}
	for _, v := range h.cfg.VIPBindings {
		s.VIPBindings = append(s.VIPBindings, BoundVIP{MAC: h.macs[v.Iface], VIPBinding: v, Bound: h.bound[v]})
	}
	switch h.state {
	case haDrain:
		s.Warning = "节点已移交 VIP，点「恢复待命」可重新参与高可用。"
	case haShadow:
		s.Warning = "当前为待命热备，不会接管 VIP；预检通过后可启用，或停用退出。"
	}
	if s.FlapDamped {
		s.Warning += "近期切换频繁，已暂停自动抢回 10 分钟，可手动切回主网关。"
	}
	return s
}
func (h *HAController) transition(state byte, now time.Time) {
	if state == h.state {
		return
	}
	// Count ownership changes, not transient stages of a single takeover.
	if state == haActive || h.state == haActive {
		h.changes = slices.DeleteFunc(h.changes, func(t time.Time) bool { return now.Sub(t) > 5*time.Minute })
		h.changes = append(h.changes, now)
		if len(h.changes) >= 3 {
			h.dampedUntil = now.Add(10 * time.Minute)
		}
	}
	h.state, h.since = state, now
}
func (h *HAController) eligible(now time.Time) bool {
	return !h.closed && h.cfg.Mode == HAModeActive && h.healthy && h.witness && !h.mismatch && !now.Before(h.holdUntil) && !now.Before(h.waitUntil)
}
func (h *HAController) peerActive(now time.Time) bool {
	return h.peer.State == haActive && h.peer.EffectivePriority > 0 && (now.Sub(h.peerAt) < h.cfg.dead() || now.Before(h.peerHold))
}
func (h *HAController) higher() bool {
	return h.cfg.Priority > int(h.peer.EffectivePriority) || h.cfg.Priority == int(h.peer.EffectivePriority) && haHash(h.cfg.NodeID) > h.peer.NodeIDHash
}
func (h *HAController) emit(kind byte, flags uint16) {
	if h.conn == nil && h.sendHook == nil {
		return
	}
	priority := byte(h.cfg.Priority)
	if time.Now().Before(h.holdUntil) {
		flags |= FlagReloadHold
	} else if !h.healthy {
		priority = 0
	}
	if h.witness {
		flags |= FlagWitnessOK
	}
	if h.state == haShadow {
		flags |= FlagShadowStandby
		priority = 0
	}
	if h.state == haDrain {
		flags |= FlagMaintenance
		priority = 0
	}
	if kind != MsgHeartbeat || h.state == haDrill || h.closed || time.Now().Before(h.waitUntil) || len(h.bound) > 0 && h.state != haActive {
		priority = 0
	}
	h.seq++
	p := haPacket{kind, flags, haHash(h.cfg.ClusterID), haHash(h.cfg.NodeID), h.epoch, h.seq, time.Now().Unix(), h.state, priority, h.cfg.VIPGroupHash(), h.drill, uint32(h.cfg.ConfigGen)}
	if h.sendHook != nil {
		h.sendHook(p)
	}
	if h.conn != nil {
		h.conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		if _, e := h.conn.WriteToUDP(p.encode(h.cfg.ClusterPSK), h.remote); e != nil {
			h.lastErr = "心跳发送失败：" + e.Error()
		}
	}
}

// A restart can precede lease expiry or inherit permanent VIPs from an upgrade.
// Never infer ownership from a shadow configuration or a lone host address.
func (h *HAController) releaseSurvivors(c HAConfig) error {
	if c.Mode != HAModeActive {
		return nil
	}
	var err error
	for _, v := range c.VIPBindings {
		if h.bound[v] {
			continue // release handles addresses we actually bound.
		}
		ips, e := h.binder.ListInterfaceIPs(v.Iface)
		if e == nil {
			vip, _ := netip.ParsePrefix(v.VIPCIDR)
			if slices.Contains(ips, vip) && slices.ContainsFunc(ips, func(p netip.Prefix) bool {
				return p.Addr().Is4() && p.Addr() != vip.Addr() && p.Contains(vip.Addr())
			}) {
				e = h.binder.DelIP(v.Iface, v.VIPCIDR)
			}
		}
		if e != nil {
			err = errors.Join(err, fmt.Errorf("清理残留 VIP 失败 %s %s: %w", v.Iface, v.VIPCIDR, e))
		}
	}
	return err
}

func (h *HAController) release() error {
	if h.stopGARP != nil {
		h.stopGARP()
		h.stopGARP = nil
	}
	var err error
	for v := range h.bound {
		if e := h.binder.DelIP(v.Iface, v.VIPCIDR); e != nil {
			err = errors.Join(err, e)
			continue
		}
		delete(h.bound, v)
	}
	if err != nil {
		h.lastErr = "浮动 VIP 未完全释放，检查权限后重试停用：" + err.Error()
	}
	return err
}
func (h *HAController) resign(to, kind byte, now time.Time) error {
	err := h.release()
	h.transition(to, now)
	h.waitUntil = now.Add(h.cfg.dead())
	if err == nil {
		h.emit(kind, 0)
	}
	return err
}
func (h *HAController) bind(now time.Time, renew bool) error {
	const renewFailure = "HA_VIP_RENEW_FAILED: "
	rebinding := h.state == haActive
	lease := vipLeaseSeconds(h.cfg)
	var renewErr error
	var added []VIPBinding
	for _, v := range h.cfg.VIPBindings {
		present, e := h.binder.HasIP(v.Iface, v.VIPCIDR)
		// A failed refresh is retryable. A confirmed missing VIP still
		// needs the normal group bind and announcement below.
		if h.bound[v] && (present || renew && e != nil) {
			if renew && e == nil {
				e = h.binder.AddIP(v.Iface, v.VIPCIDR, lease)
			}
			if e != nil {
				renewErr = errors.Join(renewErr, fmt.Errorf("%s %s: %w", v.Iface, v.VIPCIDR, e))
			}
			continue
		}
		if e == nil && present {
			e = errors.New("浮动 VIP 已配置在本机网卡上")
		}
		if e == nil {
			e = h.binder.AddIP(v.Iface, v.VIPCIDR, lease)
		}
		if e != nil {
			h.lastErr = fmt.Sprintf("HA_VIP_PARTIAL_BIND_FAILED: %s %s: %v", v.Iface, v.VIPCIDR, e)
			h.resign(haStandby, MsgResign, now)
			return errors.New(h.lastErr)
		}
		h.bound[v] = true
		added = append(added, v)
	}
	if renewErr != nil {
		h.lastErr = renewFailure + renewErr.Error()
	} else if len(added) > 0 || renew && strings.HasPrefix(h.lastErr, renewFailure) {
		h.lastErr = ""
	}
	if len(added) == 0 {
		return renewErr
	}
	h.transition(haActive, now)
	if !rebinding {
		h.emit(MsgHeartbeat, 0)
	}
	if h.stopGARP != nil {
		h.stopGARP()
	}
	ctx, cancel := context.WithCancel(h.ctx)
	h.stopGARP = cancel
	l2 := h.l2
	if _, native := l2.(arpAnnouncer); native {
		l2 = arpAnnouncer{ctx}
	}
	for _, v := range h.cfg.VIPBindings {
		go func() {
			if err := l2.AnnounceVIP(v.Iface, v.ip()); err != nil {
				h.mu.Lock()
				defer h.mu.Unlock()
				if ctx.Err() == nil {
					h.lastErr = "地址通告失败：" + err.Error()
				}
			}
		}()
	}
	return renewErr
}

var errHAVIPConflict = errors.New("HA_VIP_ARP_CONFLICT")

// A signed release is sent after address removal, so it can skip the
// normal 450 ms conflict check. Timeouts never bypass duplicate detection.
func (h *HAController) promote(now time.Time, released bool) error {
	if h.state == haActive {
		return nil
	}
	if !h.eligible(now) || h.state != haStandby && h.state != haPreActive {
		return errors.New("节点未就绪，请检查服务健康、主路由仲裁和维护状态")
	}
	h.transition(haPreActive, now)
	if released {
		return h.bind(now, false)
	}
	ctx, l2, bindings, since := h.ctx, h.l2, h.cfg.VIPBindings, h.since
	go func() {
		ch := make(chan error, len(bindings))
		for _, v := range bindings {
			go func() {
				conflict, mac, err := l2.ProbeConflict(ctx, v.Iface, v.ip(), nil)
				if conflict {
					err = fmt.Errorf("%w: %s %s", errHAVIPConflict, v.VIPCIDR, mac)
				}
				ch <- err
			}()
		}
		var err error
		for range bindings {
			err = errors.Join(err, <-ch)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if ctx.Err() != nil || h.state != haPreActive || h.since != since {
			return
		}
		now := time.Now()
		if err != nil || !h.eligible(now) || h.peerActive(now) {
			h.transition(haStandby, now)
			if err != nil {
				h.lastErr = err.Error()
				h.waitUntil = now.Add(h.cfg.dead())
				if errors.Is(err, errHAVIPConflict) {
					// Allow 100 ms for the election tick and 450 ms for DAD
					// after a stale lease expires. Never skip probing.
					adv := time.Duration(h.cfg.AdvertiseIntervalMS) * time.Millisecond
					h.waitUntil = since.Add(min(adv, 400*time.Millisecond))
				}
			}
			return
		}
		h.bind(now, false)
	}()
	return nil
}
func (h *HAController) receive(p haPacket, now time.Time) {
	if p.ClusterIDHash != haHash(h.cfg.ClusterID) || p.NodeIDHash == haHash(h.cfg.NodeID) || !h.replay.accept(p, now) {
		return
	}
	h.peer, h.peerAt = p, now
	if h.mismatch {
		h.lastErr = ""
	}
	h.mismatch = p.VIPGroupHash != h.cfg.VIPGroupHash() || uint64(p.ConfigGen) != h.cfg.ConfigGen
	if h.mismatch {
		h.lastErr = "HA_CONFIG_MISMATCH：主备 VIP 或配置版本不一致，请重新同步。"
		return
	}
	if p.Flags&FlagReloadHold == 0 {
		h.peerHold = time.Time{}
	} else if h.peerHold.IsZero() {
		h.peerHold = now.Add(h.cfg.hold())
	}
	if h.state == haActive {
		requested := p.Flags&FlagPreemptReq != 0 && p.Flags&FlagWitnessOK != 0 && p.State == haStandby && p.EffectivePriority > 0
		allow := h.cfg.Preempt && !now.Before(h.dampedUntil) && !now.Before(h.holdUntil)
		if !h.higher() && (h.peerActive(now) || requested && allow) {
			h.resign(haStandby, MsgResign, now)
		}
		return
	}
	if h.peerActive(now) && h.state == haPreActive {
		h.transition(haStandby, now)
	}
	if p.MsgType != MsgHeartbeat && p.EffectivePriority == 0 && h.eligible(now) {
		_ = h.promote(now, true)
	}
}
func (h *HAController) tick(now time.Time) {
	if h.state == haActive {
		if !h.healthy && !now.Before(h.holdUntil) {
			h.resign(haStandby, MsgResign, now)
		}
		return
	}
	if h.state != haStandby || !h.eligible(now) {
		return
	}
	if h.peerActive(now) {
		if h.cfg.Preempt && h.higher() && !now.Before(h.dampedUntil) && !h.healthySince.IsZero() && now.Sub(h.healthySince) >= time.Duration(h.cfg.PreemptDelaySec)*time.Second {
			h.emit(MsgHeartbeat, FlagPreemptReq)
		}
		return
	}
	if now.Sub(h.started) < h.cfg.dead() || h.peer.State == haShadow && now.Sub(h.peerAt) < h.cfg.dead() {
		return
	}
	// L2 may recover just before the next authenticated heartbeat. Give a
	// previously active peer one advertisement before probing its VIPs.
	// A signed release still promotes immediately via receive.
	if h.peer.State == haActive && h.peerAt.Before(h.witnessRestored) &&
		now.Sub(h.witnessRestored) < time.Duration(h.cfg.AdvertiseIntervalMS)*time.Millisecond {
		return
	}
	// Let the winner initiate DAD first on concurrent cold starts.
	if now.Sub(h.peerAt) < h.cfg.dead() && h.peer.EffectivePriority > 0 && !h.higher() && h.peer.Flags&FlagWitnessOK != 0 {
		return
	}
	if h.peerAt.IsZero() && h.cfg.Role == "standby" && now.Sub(h.started) < h.cfg.dead()+time.Second {
		return
	}
	_ = h.promote(now, false)
}
func (h *HAController) recordHealth(result haHealthResult, now time.Time) {
	// Tolerate a single slow probe only for an already healthy owner.
	if result == haProbeMiss && h.state == haActive && h.healthy && !h.probeMissed {
		h.probeMissed = true
		return
	}
	h.setHealth(result == haHealthy, now)
}
func (h *HAController) setHealth(ok bool, now time.Time) {
	h.probeMissed = false
	if !ok {
		h.healthySince = time.Time{}
	} else if !h.healthy {
		h.healthySince = now
	}
	h.healthy = ok
	if !ok && h.state == haActive && !now.Before(h.holdUntil) {
		h.lastErr = "本机服务异常，已释放浮动 VIP。"
		h.resign(haStandby, MsgResign, now)
	}
}
func (h *HAController) setWitness(ok bool, now time.Time) {
	h.witness = ok
	if ok {
		if h.misses > 0 {
			h.witnessRestored = now
		}
		h.misses = 0
		return
	}
	h.misses++
	if h.state == haActive && h.misses >= 3 {
		h.lastErr = "连续 3 次联系不上主路由仲裁地址，已释放浮动 VIP。"
		h.resign(haStandby, MsgResign, now)
	}
}
func (h *HAController) BeginPlannedReload(maxHold time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.cfg.Enabled || h.closed {
		return
	}
	h.healthGen++
	h.holdUntil = time.Now().Add(min(maxHold, h.cfg.hold(), 15*time.Second))
	h.emit(MsgHeartbeat, 0)
}
func (h *HAController) EndPlannedReload(healthy bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.cfg.Enabled || h.closed {
		return
	}
	h.healthGen++
	h.holdUntil = time.Time{}
	h.setHealth(healthy, time.Now())
	h.emit(MsgHeartbeat, 0)
}
func (h *HAController) stopDrill() {
	if h.revert != nil {
		h.revert.Stop()
		h.revert = nil
	}
	h.drill = 0
}
func (h *HAController) ActionDrillYield(id uint64, sec int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sec == 0 {
		sec = 20
	}
	if id == 0 || sec < 1 || sec > 300 || h.closed || h.state != haActive || time.Now().Before(h.holdUntil) {
		return errors.New("演练参数或节点状态不满足要求")
	}
	h.drill = id
	if e := h.resign(haDrill, MsgDrillYield, time.Now()); e != nil {
		h.stopDrill()
		h.transition(haStandby, time.Now())
		return e
	}
	h.revert = time.AfterFunc(time.Duration(sec)*time.Second, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.closed || h.state != haDrill || h.drill != id {
			return
		}
		now := time.Now()
		h.stopDrill()
		h.transition(haStandby, now)
		h.waitUntil = time.Time{}
		if !h.peerActive(now) {
			_ = h.promote(now, false)
		}
	})
	return nil
}
func (h *HAController) GracefulHandoff(timeout time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	h.stopDrill()
	if h.cancel == nil {
		return
	}
	h.cancel()
	deadline := time.Now().Add(timeout)
	wasActive := h.state == haActive
	err := h.release()
	if wasActive && err == nil {
		// Disabled is local-only. Advertise the released standby state on the wire.
		h.transition(haStandby, time.Now())
		for i := 0; i < 3; i++ {
			if i != 0 {
				if time.Until(deadline) < 50*time.Millisecond {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			h.emit(MsgResign, 0)
		}
	}
	h.transition(haDisabled, time.Now())
	if h.conn != nil {
		h.conn.Close()
	}
}

func witnessInterfaces(c HAConfig) []string {
	var names []string
	for _, v := range c.VIPBindings {
		if !slices.Contains(names, v.Iface) {
			names = append(names, v.Iface)
		}
	}
	return names
}
