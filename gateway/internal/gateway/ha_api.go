package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

type HAAction struct {
	ConfigGen     uint64 `json:"config_gen,omitempty"`
	Action        string `json:"action"`
	DrillID       uint64 `json:"drill_id,omitempty"`
	AutoRevertSec int    `json:"auto_revert_sec,omitempty"`
}

func (h *HAController) action(a HAAction) error {
	if a.Action == "drill_yield" {
		return h.ActionDrillYield(a.DrillID, a.AutoRevertSec)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New("网关正在关闭")
	}
	now := time.Now()
	if a.Action == "deactivate" {
		if !h.cfg.Enabled {
			return nil
		}
		// Keep the active configuration recoverable until all VIPs are gone.
		if err := h.releaseSurvivors(h.cfg); err != nil {
			return err
		}
		if len(h.bound) > 0 {
			err := h.release()
			h.transition(haStandby, now)
			if err != nil {
				return err
			}
		}
		c := h.cfg
		c.Mode = HAModeShadow
		c.MaintenanceDrain = false
		if e := saveHA(h.path, c); e != nil {
			return e
		}
		h.stopDrill()
		h.cfg = c
		h.transition(haShadow, now)
		h.emit(MsgHeartbeat, 0)
		return nil
	}
	if !h.cfg.Enabled {
		return errors.New("高可用尚未配置")
	}
	if a.Action == "activate" {
		if a.ConfigGen != 0 && a.ConfigGen != h.cfg.ConfigGen {
			return errors.New("节点配置已变更，请重新预检")
		}
		if h.state == haShadow {
			if !h.healthy || !h.witness || h.mismatch {
				return errors.New("节点未就绪，请检查主路由仲裁、配置和服务状态")
			}
			c := h.cfg
			c.Mode = HAModeActive
			if e := saveHA(h.path, c); e != nil {
				return e
			}
			h.cfg = c
			h.started = now
			h.waitUntil = time.Time{}
			h.transition(haStandby, now)
			h.emit(MsgHeartbeat, 0)
		}
		return nil
	}
	if h.cfg.Mode != HAModeActive {
		return errors.New("待命热备仅支持预检，请先启用高可用")
	}
	switch a.Action {
	case "drain":
		c := h.cfg
		c.MaintenanceDrain = true
		if e := saveHA(h.path, c); e != nil {
			return e
		}
		h.cfg = c
		h.stopDrill()
		return h.resign(haDrain, MsgResign, now)
	case "resume":
		if h.state == haDrain {
			c := h.cfg
			c.MaintenanceDrain = false
			if e := saveHA(h.path, c); e != nil {
				return e
			}
			h.cfg = c
			h.transition(haStandby, now)
			h.started = now
			h.waitUntil = time.Time{}
		}
	case "yield":
		if h.state == haDrain {
			return errors.New("请先恢复待命，解除维护状态")
		}
		h.stopDrill()
		return h.resign(haStandby, MsgResign, now)
	case "promote":
		if h.state == haActive {
			return nil
		}
		if h.state == haDrain || h.peerActive(now) {
			return errors.New("请先解除维护，或确认对端已释放浮动 VIP")
		}
		if h.state == haDrill {
			h.stopDrill()
			h.transition(haStandby, now)
		}
		h.waitUntil = time.Time{}
		if h.state == haPreActive {
			return nil
		}
		return h.promote(now, h.peer.MsgType == MsgResign && now.Sub(h.peerAt) < h.cfg.dead())
	case "drill_commit":
		if h.state != haDrill || h.drill != a.DrillID {
			return errors.New("演练标识不匹配")
		}
		h.stopDrill()
		h.transition(haStandby, now)
	default:
		return errors.New("不支持的高可用操作")
	}
	return nil
}
func (s *Server) haHealth(ctx context.Context) haHealthResult {
	sup := s.supervisor
	sup.mu.Lock()
	running := sup.running && !sup.stopped && (sup.consecutiveCrashes < 2 || time.Since(sup.startedAt) > 15*time.Second)
	sup.mu.Unlock()
	if !running || s.dns.cfg.Enabled && !s.dns.running.Load() {
		return haProcessDown
	}
	if !sup.ProbeClashAPI(ctx) || !dataplaneReady(ctx, s.cfg) {
		return haProbeMiss
	}
	return haHealthy
}
func (s *Server) startHA() {
	c, e := loadHA(s.ha.path)
	if e == nil && (c.Enabled || c.ClusterPSK != "") {
		e = s.ha.configure(c, false)
	}
	if e != nil {
		s.ha.mu.Lock()
		s.ha.lastErr = e.Error()
		s.ha.mu.Unlock()
		s.logs.Append("agent", "error", "高可用启动失败："+e.Error())
	}
}
func (s *Server) registerHA() {
	h := s.ha
	result := func(w http.ResponseWriter, e error) {
		w.Header().Set("Cache-Control", "no-store")
		if e != nil {
			writeJSON(w, 409, map[string]any{"ok": false, "error": e.Error()})
			return
		}
		writeJSON(w, 200, h.Status())
	}
	s.mux.HandleFunc("GET /v1/ha/status", func(w http.ResponseWriter, r *http.Request) { result(w, nil) })
	s.mux.HandleFunc("PUT /v1/ha/config", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			HAConfig
			StageOnly bool `json:"stage_only"`
		}
		if e := s.decodeStrictBoundedJSONBody(w, r, &request, 64<<10); e != nil {
			writeDecodeError(w, e)
			return
		}
		if request.StageOnly {
			h.mu.Lock()
			ready := !h.closed && h.state == haShadow && request.Mode == HAModeActive && h.cfg.ConfigGen == request.ConfigGen && h.cfg.ClusterID == request.ClusterID && h.cfg.NodeID == request.NodeID && h.cfg.VIPGroupHash() == request.VIPGroupHash()
			h.mu.Unlock()
			if !ready {
				result(w, errors.New("待命配置与待启用版本不一致"))
				return
			}
			result(w, nil)
			return
		}
		result(w, h.configure(request.HAConfig, true))
	})
	s.mux.HandleFunc("POST /v1/ha/action", func(w http.ResponseWriter, r *http.Request) {
		var a HAAction
		if e := s.decodeStrictJSONBody(w, r, &a); e != nil {
			writeDecodeError(w, e)
			return
		}
		result(w, h.action(a))
	})
	s.mux.HandleFunc("POST /v1/ha/preflight", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		c := h.cfg
		h.mu.Unlock()
		// Decode into a private candidate so the saved slices cannot be mutated.
		c.VIPBindings = append([]VIPBinding(nil), c.VIPBindings...)
		c.WitnessIPs = append([]string(nil), c.WitnessIPs...)
		candidate := struct {
			*HAConfig
			PeerMACs []string `json:"peer_macs"`
		}{HAConfig: &c}
		if e := s.decodeStrictBoundedJSONBody(w, r, &candidate, 64<<10); e != nil && e != io.EOF {
			writeDecodeError(w, e)
			return
		}
		c.Defaults()
		if e := c.ValidateGroup(); e != nil {
			result(w, e)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		var ignore []net.HardwareAddr
		for _, raw := range candidate.PeerMACs {
			if m, e := net.ParseMAC(raw); e == nil {
				ignore = append(ignore, m)
			}
		}
		writeJSON(w, 200, haPreflight(r.Context(), c, s.cfg.NetworkMode, s.dns, h.binder, h.l2, h.Status(), ignore...))
	})
}
