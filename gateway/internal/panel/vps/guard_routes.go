package vps

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func (g *Guard) load() ([]QuotaGuardRule, guardStates, error) {
	rules := []QuotaGuardRule{}
	states := guardStates{}
	for name, dest := range map[string]any{guardFile: &rules, guardStateFile: &states} {
		if err := store.ReadJSON(g.monitors.DataDir, name, dest); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	}
	if rules == nil || states == nil {
		return nil, nil, errors.New("护航文件为空")
	}
	for _, r := range rules {
		if r.ID == "" || r.validate() != "" {
			return nil, nil, errors.New("护航规则无效")
		}
		st := states.get(r.ID)
		if st.State != "normal" && st.State != "offloaded" || st.Previous == nil || (st.State == "offloaded" || st.Pending) && len(st.Previous) == 0 {
			return nil, nil, errors.New("护航状态无效")
		}
	}
	return rules, states, nil
}

func (r *QuotaGuardRule) validate() string {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len([]rune(r.Name)) > 100 {
		return "请填写规则名称，最多 100 个字符"
	}
	if r.Warn < 1 || r.Warn > 99 || r.Offload < 1 || r.Offload > 100 || r.Restore < 0 || r.Restore > 99 || r.Warn >= r.Offload || r.Restore >= r.Offload {
		return "预警和恢复阈值必须低于降级阈值"
	}
	if len(r.Actions) == 0 {
		return "请添加至少一个动作"
	}
	seen := map[string]bool{}
	for i := range r.Actions {
		a := &r.Actions[i]
		a.Group, a.OffloadTo, a.RestoreTo = strings.TrimSpace(a.Group), strings.TrimSpace(a.OffloadTo), strings.TrimSpace(a.RestoreTo)
		if a.Group == "" || a.OffloadTo == "" || a.Group == "." || a.Group == ".." || seen[a.Group] {
			return "请选择策略组及降级出口，策略组不能重复"
		}
		seen[a.Group] = true
	}
	return ""
}

func (g *Guard) Register(m *http.ServeMux) {
	for _, route := range []string{
		"GET /api/quota-guard/rules", "POST /api/quota-guard/rules",
		"PUT /api/quota-guard/rules/{id}", "DELETE /api/quota-guard/rules/{id}",
		"POST /api/quota-guard/rules/{id}/evaluate", "POST /api/quota-guard/rules/{id}/restore",
	} {
		api.Bind(m, route, g.handle)
	}
}

func (g *Guard) handle(r *http.Request, b M) (M, *api.Failure) {
	id := r.PathValue("id")
	if r.Method == "POST" && id != "" {
		dry, ok := b["dry_run"].(bool)
		if _, exists := b["dry_run"]; exists && !ok {
			return api.Fail(422, "试运行参数无效")
		}
		return g.evaluate(r.Context(), id, dry, strings.HasSuffix(r.Pattern, "/restore"))
	}
	if r.Method == "GET" {
		g.mu.Lock()
		rules, states, err := g.load()
		g.mu.Unlock()
		if err != nil {
			return api.Fail(500, "护航配置或状态读取失败")
		}
		monitors := g.monitors.List()
		type row struct {
			QuotaGuardRule
			guardState
			VPS     M      `json:"vps"`
			Warning string `json:"warning,omitempty"`
		}
		rows := make([]row, 0, len(rules))
		for _, rule := range rules {
			item := row{QuotaGuardRule: rule, guardState: states.get(rule.ID)}
			if m := find(monitors, rule.VPSID); m != nil {
				item.VPS = api.Copy(m, "id", "name", "enabled", "stale", "usage", "last_error")
			} else {
				item.Warning = "关联 VPS 已移除"
			}
			rows = append(rows, item)
		}
		choices, err := groups(r.Context(), g.monitors.Runtime())
		return M{"rules": rows, "groups": choices, "gateway_online": err == nil}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rules, states, err := g.load()
	if err != nil {
		return api.Fail(500, "护航配置或状态读取失败")
	}
	idx := slices.IndexFunc(rules, func(rule QuotaGuardRule) bool { return rule.ID == id })
	if id != "" && idx < 0 {
		return api.Fail(404, "护航规则不存在")
	}
	save := func() error { return store.WriteJSON(filepath.Join(g.monitors.DataDir, guardFile), rules) }
	if r.Method == "DELETE" {
		rules = slices.Delete(rules, idx, idx+1)
		delete(states, id)
		if save() != nil || g.persist(states) != nil {
			return api.Fail(500, "护航配置删除失败")
		}
		return M{"ok": true}, nil
	}
	rule := QuotaGuardRule{Enabled: true, Warn: 80, Offload: 90, Restore: 20}
	if idx >= 0 {
		rule = rules[idx]
		if _, exists := b["actions"]; exists {
			rule.Actions = nil
		}
	}
	for _, k := range []string{"enabled", "warn_percent", "offload_percent", "restore_percent"} {
		if v, exists := b[k]; exists && v == nil {
			return api.Fail(422, "护航参数不可为空")
		}
	}
	raw, _ := json.Marshal(b)
	if json.Unmarshal(raw, &rule) != nil {
		return api.Fail(422, "规则字段类型错误，阈值须为整数")
	}
	if msg := rule.validate(); msg != "" {
		return api.Fail(422, msg)
	}
	if find(g.monitors.List(), rule.VPSID) == nil {
		return api.Fail(422, "请选择已有 VPS 监控项")
	}
	if idx < 0 {
		rule.ID = api.ID()
		rules = append(rules, rule)
	} else {
		rule.ID = id
		st := states.get(id)
		if st.State == "offloaded" || st.Pending {
			old := rules[idx]
			if old.VPSID != rule.VPSID || len(old.Actions) != len(rule.Actions) {
				return api.Bad("请先恢复原出口再更换关联项或动作")
			}
			for i, a := range old.Actions {
				if a.Group != rule.Actions[i].Group || a.OffloadTo != rule.Actions[i].OffloadTo {
					return api.Bad("请先恢复原出口再更换策略组或降级目标")
				}
			}
		}
		rules[idx] = rule
	}
	if save() != nil {
		return api.Fail(500, "护航规则保存失败")
	}
	return M{"rule": rule}, nil
}
