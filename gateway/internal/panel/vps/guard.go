package vps

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/store"
)

const (
	guardFile      = "quota_guard.json"
	guardStateFile = "quota_guard_state.json"
)

type QuotaGuardAction struct {
	Group     string `json:"group"`
	OffloadTo string `json:"offload_to"`
	RestoreTo string `json:"restore_to,omitempty"`
}
type QuotaGuardRule struct {
	ID      string             `json:"id"`
	Name    string             `json:"name"`
	Enabled bool               `json:"enabled"`
	VPSID   string             `json:"vps_id"`
	Warn    int                `json:"warn_percent"`
	Offload int                `json:"offload_percent"`
	Restore int                `json:"restore_percent"`
	Actions []QuotaGuardAction `json:"actions"`
}
type guardState struct {
	State     string            `json:"state"`
	Previous  map[string]string `json:"previous_selections"`
	Pending   bool              `json:"pending"`
	Triggered string            `json:"last_triggered_at,omitempty"`
	Restored  string            `json:"last_restored_at,omitempty"`
	Log       []M               `json:"log"`
}
type guardStates map[string]guardState

func (s guardStates) get(id string) guardState {
	v, ok := s[id]
	if !ok {
		return guardState{State: "normal", Previous: map[string]string{}, Log: []M{}}
	}
	return v
}

type Guard struct {
	Drivers  *gwdriver.Manager
	monitors *Service
	alerts   *notify.Engine
	mu       sync.Mutex // serialize edits and switch sequences, including manual recovery
}

func NewGuard(monitors *Service, alerts *notify.Engine) *Guard {
	return &Guard{monitors: monitors, alerts: alerts}
}

func groups(ctx context.Context, rt config.Runtime) (map[string]M, error) {
	data, err := runtime.Clash(ctx, rt, "proxies", 3*time.Second)
	out := map[string]M{}
	proxies := api.Obj(data["proxies"])
	if err != nil || proxies == nil {
		return out, gwdriver.ErrUnavailable
	}
	for name, item := range proxies {
		row := api.Obj(item)
		kind := strings.ToLower(api.S(row, "type"))
		if kind != "" && kind != "selector" && kind != "select" {
			continue
		}
		if all := api.Strings(row["all"]); len(all) > 0 && name != "." && name != ".." && name != "" {
			out[name] = M{"now": api.S(row, "now"), "all": all}
		}
	}
	return out, nil
}

func switchGroup(ctx context.Context, rt config.Runtime, group, to string) error {
	req, err := gwdriver.Request(ctx, "PUT", rt.GatewayAPIURL+"/proxies/"+url.PathEscape(group), M{"name": to})
	if err != nil {
		return err
	}
	maps.Copy(req.Header, gwdriver.Bearer(rt.GatewayAPISecret))
	return gwdriver.JSON(gwdriver.Client(4*time.Second), req, nil)
}

func (g *Guard) persist(states guardStates) error {
	return store.WriteJSON(filepath.Join(g.monitors.DataDir, guardStateFile), states)
}

func (g *Guard) Check(ctx context.Context) {
	if g.monitors.AdminLocked() {
		return
	}
	g.mu.Lock()
	rules, _, err := g.load()
	g.mu.Unlock()
	if err != nil {
		return
	}
	for _, rule := range rules {
		if ctx.Err() != nil {
			return
		}
		if rule.Enabled {
			g.evaluate(ctx, rule.ID, false, false)
		}
	}
}

func (g *Guard) evaluate(ctx context.Context, id string, dry, manual bool) (M, *api.Failure) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rules, states, err := g.load()
	if err != nil {
		return api.Fail(500, "护航配置或运行状态读取失败")
	}
	idx := slices.IndexFunc(rules, func(r QuotaGuardRule) bool { return r.ID == id })
	if idx < 0 {
		return api.Fail(404, "护航规则不存在")
	}
	rule, st := rules[idx], states.get(id)
	steps := []M{}
	out := M{"dry_run": dry, "notification": false, "event": "", "steps": steps}
	save := func() error {
		states[id] = st
		return g.persist(states)
	}
	finish := func(message string, ok bool, ev notify.Event) (M, *api.Failure) {
		out["message"], out["ok"], out["steps"], out["state"] = message, ok, steps, st.State
		if !dry {
			line := M{"timestamp": api.Now(), "message": message, "ok": ok, "steps": steps}
			st.Log = append([]M{line}, st.Log[:min(len(st.Log), 19)]...)
			if save() != nil {
				return api.Fail(500, "护航状态保存失败，请检查磁盘并重新评估")
			}
		}
		if ev.Event != "" {
			out["event"] = ev.Event
			ev.Message = rule.Name + " · " + message
			ev.Details = M{"rule_id": id, "vps_id": rule.VPSID, "used_pct": out["used_pct"], "steps": steps}
			out["notification"] = g.alerts.Emit(id, ev, dry)
		}
		return out, nil
	}
	skip := func(msg string, ok bool) (M, *api.Failure) { return finish(msg, ok, notify.Event{}) }
	active := st.State == "offloaded" || st.Pending
	restore := manual
	var monitor M
	pct := 0.0
	if manual {
		if !active {
			return skip("当前无需恢复", true)
		}
	} else {
		if !rule.Enabled {
			return skip("规则已停用", true)
		}
		monitor = find(g.monitors.List(), rule.VPSID)
		if monitor != nil && monitor["enabled"] == true && !dry {
			if g.monitors.Refresh(ctx, rule.VPSID, false) != nil {
				return skip("VPS 用量刷新失败", false)
			}
			monitor = find(g.monitors.List(), rule.VPSID)
		}
		if monitor == nil {
			return skip("关联 VPS 已移除", false)
		}
		if monitor["enabled"] != true {
			return skip("关联 VPS 监控已停用", false)
		}
		if monitor["last_error"] != nil {
			return skip("VPS 用量拉取失败，已跳过", false)
		}
		if monitor["stale"] == true {
			return skip("VPS 用量已过期，请先刷新", false)
		}
		usage := api.Obj(monitor["usage"])
		value, ok := usage["used_pct"].(float64)
		if !ok || value < 0 || usage["plan_bytes"] != nil && number(usage["plan_bytes"]) <= 0 {
			return skip("VPS 配额数据无效", false)
		}
		pct = value
		out["used_pct"] = pct
		restore = active && pct <= float64(rule.Restore)
		if active && !restore && !st.Pending {
			return skip("已降级护航，等待用量回落", true)
		}
		if !active && pct < float64(rule.Warn) {
			return skip("用量低于预警阈值", true)
		}
		if st.Pending && !restore && pct < float64(rule.Offload) {
			return skip("上次切换未完成，可手动恢复", false)
		}
	}
	rt := g.monitors.Runtime()
	if g.Drivers != nil {
		rt, _ = g.Drivers.Select("")
	}
	current, err := groups(ctx, rt)
	if err != nil {
		return skip("网关离线或无法读取策略组，已跳过", false)
	}
	// A refresh, edit or deletion while awaiting Clash invalidates this plan.
	if !manual && !reflect.DeepEqual(monitor, find(g.monitors.List(), rule.VPSID)) {
		return skip("关联 VPS 用量或配置已变化，请重新评估", false)
	}
	if !restore && pct < float64(rule.Offload) {
		return finish(fmt.Sprintf("VPS 用量 %.1f%%，已达到预警阈值", pct), true, notify.Event{Event: "vps_quota_warn", Severity: "warning", Title: "VPS 配额预警"})
	}

	// Preflight every group before the first write. Never take ownership of a
	// group already on its fallback, or overwrite the original after a retry.
	previous := maps.Clone(st.Previous)
	for _, a := range rule.Actions {
		target := a.OffloadTo
		if restore {
			if previous[a.Group] == "" {
				continue
			}
			target = api.Or(a.RestoreTo, previous[a.Group])
		}
		for _, other := range rules {
			if other.ID != id && states[other.ID].Previous[a.Group] != "" {
				return skip("策略组已由其他规则护航："+a.Group, false)
			}
		}
		row := current[a.Group]
		from, all := api.S(row, "now"), api.Strings(row["all"])
		if from == "" || !slices.Contains(all, target) {
			return skip("策略组或候选项不可用："+a.Group+" → "+target, false)
		}
		if !restore && from != target && previous[a.Group] == "" {
			if !slices.Contains(all, from) {
				return skip("当前出口不可恢复："+a.Group, false)
			}
			previous[a.Group] = from
		}
		steps = append(steps, M{"group": a.Group, "from": from, "to": target, "skipped": from == target})
	}
	if !restore && len(previous) == 0 {
		return skip("策略组已使用降级出口，无需切换", true)
	}
	if !dry {
		// A crash or ambiguous PUT result must never destroy the restore targets.
		for _, step := range steps {
			if step["skipped"] == true {
				continue
			}
			group := api.S(step, "group")
			if !restore && st.Previous[group] == "" {
				st.Pending = true
				st.Previous[group] = previous[group]
				if save() != nil {
					return api.Fail(500, "无法保存原出口，已中止切换")
				}
			}
			to := api.S(step, "to")
			if switchGroup(ctx, rt, group, to) != nil || g.Drivers != nil && g.Drivers.Replicate(ctx, "", func(c context.Context, v config.Runtime) error {
				if v.GatewayAPIURL == "" {
					return nil
				}
				return switchGroup(c, v, group, to)
			}) != nil {
				return skip("切换失败，已保留原出口记录："+group, false)
			}
			step["applied"] = true
		}
		st.Pending = false
		if restore {
			st.State, st.Previous, st.Restored = "normal", map[string]string{}, api.Now()
		} else {
			st.State, st.Triggered = "offloaded", api.Now()
		}
	}
	if restore {
		return finish("恢复原出口", true, notify.Event{Event: "vps_quota_restore", Severity: "info", Title: "VPS 配额护航恢复"})
	}
	return finish(fmt.Sprintf("VPS 用量 %.1f%%，切换至降级出口", pct), true, notify.Event{Event: "vps_quota_offload", Severity: "warning", Title: "VPS 配额护航降级"})
}
