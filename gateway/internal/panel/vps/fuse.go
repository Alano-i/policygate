package vps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/store"
)

// The CDT fuse blocks new inbound traffic to one ECS instance by adding
// highest-priority drop rules to its security group. It never edits or removes
// a rule it did not create: release only deletes rules bearing its own mark.
const (
	fuseStateFile = "cdt_fuse_state.json"
	fuseMark      = "PolicyGate-CDT-Fuse"
	fuseDrillMark = "PolicyGate-CDT-Fuse-Drill"
	fuseDefault   = 95.0
)

var (
	fuseRegion   = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+$`)
	fuseInstance = regexp.MustCompile(`^i-[a-z0-9]{8,40}$`)
)

var errNoGroup = errors.New("阿里云 ECS：安全组不存在")

type fuseRule struct{ proto, ports, source string }

// All IPv4 except TCP 22, so the owner can still log in while it is tripped.
var fuseRules = []fuseRule{
	{"TCP", "1/21", "0.0.0.0/0"}, {"TCP", "23/65535", "0.0.0.0/0"},
	{"UDP", "1/65535", "0.0.0.0/0"}, {"ICMP", "-1/-1", "0.0.0.0/0"},
}

var fuseNow = time.Now

type fuseState struct {
	// Tripped is written before the first cloud write, so a crash midway is
	// still released later.
	Tripped bool     `json:"tripped"`
	Since   string   `json:"since,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Used    float64  `json:"used_bytes,omitempty"`
	Reset   float64  `json:"reset_ts,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func fuseOn(m M) bool {
	return m != nil && m["provider"] == cdtProvider && m["enabled"] != false && m["fuse_enabled"] == true
}

func fuseThreshold(m M) float64 {
	if n := number(m["fuse_threshold_pct"]); n > 0 {
		return n
	}
	return fuseDefault
}

func validateFuse(m M) string {
	if m["fuse_enabled"] != true {
		return ""
	}
	region := api.S(m, "fuse_region")
	switch {
	case !fuseRegion.MatchString(region):
		return "请填写实例所在地域，例如 cn-hongkong"
	case cdtMainlandRegion(region) != (m["cdt_scope"] == cdtMainland):
		return "实例所在地域与统计区域不一致"
	case !fuseInstance.MatchString(api.S(m, "fuse_instance_id")):
		return "请填写要熔断的实例 ID，以 i- 开头"
	}
	return ""
}

func (s *Service) fuseLoad() (map[string]fuseState, error) {
	states := map[string]fuseState{}
	err := store.ReadJSON(s.DataDir, fuseStateFile, &states)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil && states == nil {
		err = errors.New("熔断状态文件为空")
	}
	return states, err
}

func (s *Service) fuseSave(id string, st *fuseState) error {
	states, err := s.fuseLoad()
	if err != nil {
		return err
	}
	if st == nil {
		delete(states, id)
	} else {
		states[id] = *st
	}
	return store.WriteJSON(filepath.Join(s.DataDir, fuseStateFile), states)
}

func fuseView(m M, states map[string]fuseState, err error) M {
	st := states[api.S(m, "id")]
	out := M{"enabled": m["fuse_enabled"] == true, "region": api.S(m, "fuse_region"), "instance_id": api.S(m, "fuse_instance_id"),
		"threshold_pct": fuseThreshold(m), "tripped": st.Tripped, "since": st.Since, "error": clean(m, st.Error)}
	if err != nil {
		out["error"] = "熔断状态读取失败"
	}
	return out
}

// ecs performs one signed call. Upstream messages are never forwarded.
func ecs(ctx context.Context, m M, action string, params map[string]string) (M, error) {
	region := api.S(m, "fuse_region")
	if !fuseRegion.MatchString(region) {
		return nil, errors.New("实例地域无效")
	}
	q := map[string]string{"RegionId": region}
	for k, v := range params {
		q[k] = v
	}
	req, err := aliyunRequest(ctx, "https://ecs."+region+".aliyuncs.com/", "2014-05-26", action, api.S(m, "api_key"), api.S(m, "api_hash"), q)
	if err != nil {
		return nil, errors.New("请求阿里云 ECS 失败")
	}
	resp, err := providerClient.Do(req)
	if err != nil {
		return nil, errors.New("请求阿里云 ECS 失败")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	var v M
	if err != nil || len(data) > 2<<20 || json.Unmarshal(data, &v) != nil {
		return nil, errors.New("阿里云 ECS 返回数据格式异常")
	}
	code := api.S(v, "Code")
	switch {
	case code == "" && resp.StatusCode == 200:
		return v, nil
	case code == "":
		return nil, fmt.Errorf("阿里云 ECS HTTP %d", resp.StatusCode)
	case strings.HasPrefix(code, "InvalidAccessKeyId"), code == "SignatureDoesNotMatch", code == "IncompleteSignature":
		return nil, errors.New("阿里云 ECS：AccessKey 无效")
	case strings.HasPrefix(code, "Forbidden"), strings.HasPrefix(code, "NoPermission"):
		return nil, errors.New("阿里云 ECS：该 AccessKey 缺少 ecs:" + action + " 权限")
	case strings.HasPrefix(code, "InvalidSecurityGroupId"):
		return nil, errNoGroup
	case strings.HasPrefix(code, "InvalidInstanceId"):
		return nil, errors.New("阿里云 ECS：该地域没有这个实例")
	}
	return nil, errors.New(clean(m, "阿里云 ECS API 错误: "+code[:min(len(code), 80)]))
}

func fuseGroups(ctx context.Context, m M) ([]string, error) {
	v, err := ecs(ctx, m, "DescribeInstanceAttribute", map[string]string{"InstanceId": api.S(m, "fuse_instance_id")})
	if err != nil {
		return nil, err
	}
	ids := api.Strings(api.Obj(v["SecurityGroupIds"])["SecurityGroupId"])
	if len(ids) == 0 {
		return nil, errors.New("该实例没有安全组")
	}
	return ids, nil
}

// fuseOwned maps each of our rules present in a group to its rule ID.
func fuseOwned(ctx context.Context, m M, group, mark string) (map[fuseRule]string, error) {
	out, token := map[fuseRule]string{}, ""
	for range 20 {
		params := map[string]string{"SecurityGroupId": group, "Direction": "ingress", "MaxResults": "1000"}
		if token != "" {
			params["NextToken"] = token
		}
		v, err := ecs(ctx, m, "DescribeSecurityGroupAttribute", params)
		if err != nil {
			return nil, err
		}
		rows, ok := api.Obj(v["Permissions"])["Permission"].([]any)
		if !ok {
			return nil, errors.New("阿里云 ECS 返回数据缺少安全组规则")
		}
		for _, row := range rows {
			r := api.Obj(row)
			if api.S(r, "Description") != mark || !strings.EqualFold(api.S(r, "Policy"), "drop") {
				continue
			}
			id := api.S(r, "SecurityGroupRuleId")
			if id == "" {
				return nil, errors.New("阿里云 ECS 未返回规则 ID")
			}
			out[fuseRule{strings.ToUpper(api.S(r, "IpProtocol")), api.S(r, "PortRange"), api.S(r, "SourceCidrIp")}] = id
		}
		if token = api.S(v, "NextToken"); token == "" {
			return out, nil
		}
	}
	return nil, errors.New("安全组规则过多")
}

func fuseAdd(ctx context.Context, m M, group, mark string, want []fuseRule) error {
	owned, err := fuseOwned(ctx, m, group, mark)
	if err != nil {
		return err
	}
	params, n := map[string]string{"SecurityGroupId": group}, 0
	for _, r := range want {
		if owned[r] != "" {
			continue
		}
		n++
		p := "Permissions." + strconv.Itoa(n) + "."
		params[p+"Policy"], params[p+"Priority"], params[p+"Description"] = "drop", "1", mark
		params[p+"IpProtocol"], params[p+"PortRange"], params[p+"SourceCidrIp"] = r.proto, r.ports, r.source
	}
	if n == 0 {
		return nil
	}
	if _, err = ecs(ctx, m, "AuthorizeSecurityGroup", params); err != nil {
		return err
	}
	// Acceptance is not enough: read the group back.
	if owned, err = fuseOwned(ctx, m, group, mark); err != nil {
		return err
	}
	for _, r := range want {
		if owned[r] == "" {
			return errors.New("拒绝规则未生效，请到阿里云控制台检查安全组")
		}
	}
	return nil
}

func fuseRemove(ctx context.Context, m M, group, mark string) error {
	owned, err := fuseOwned(ctx, m, group, mark)
	if err != nil || len(owned) == 0 {
		return err
	}
	params, n := map[string]string{"SecurityGroupId": group}, 0
	for _, id := range owned {
		n++
		params["SecurityGroupRuleId."+strconv.Itoa(n)] = id
	}
	if _, err = ecs(ctx, m, "RevokeSecurityGroup", params); err != nil {
		return err
	}
	if owned, err = fuseOwned(ctx, m, group, mark); err != nil {
		return err
	}
	if len(owned) > 0 {
		return errors.New("拒绝规则未能删除，请到阿里云控制台检查安全组")
	}
	return nil
}

func (s *Service) fuseEmit(m M, event, severity, title, message string) {
	s.Alerts.Emit(api.S(m, "id"), notify.Event{Event: event, Severity: severity, Title: title, Message: api.S(m, "name") + " · " + message, Details: M{"vps_id": m["id"]}}, false)
}

// fuseReset returns the time after which a falling counter means a new month.
// CDT may keep reporting last month's total for a while after midnight, so a
// reading that has not dropped yet must not move an expired reset forward.
func fuseReset(st fuseState, u M, now time.Time) float64 {
	next := number(u["next_reset_ts"])
	if !st.Tripped {
		if now.In(cdtZone).Day() == 1 {
			return float64(now.Unix()) // which month this total belongs to is unknown
		}
		return next
	}
	if float64(now.Unix()) >= st.Reset && number(u["used_bytes"]) >= st.Used {
		return st.Reset
	}
	return next
}

// PauseFuses keeps fuses and monitor edits still while a snapshot replaces the
// monitors. It refuses while one is tripped: the snapshot may lack the
// credentials needed to remove its rules.
func (s *Service) PauseFuses() (func(), bool) {
	s.fuseMu.Lock()
	states, err := s.fuseLoad()
	for _, st := range states {
		if st.Tripped {
			err = errors.New("tripped")
		}
	}
	if err != nil {
		s.fuseMu.Unlock()
		return nil, false
	}
	return s.fuseMu.Unlock, true
}

// fuseTrip and fuseRelease require fuseMu.
func (s *Service) fuseTrip(ctx context.Context, m, u M, st fuseState) error {
	groups, err := fuseGroups(ctx, m)
	if err != nil {
		return err
	}
	// One group is enough: rules of all groups are merged and sorted together.
	group := groups[0]
	for _, g := range st.Groups {
		if slices.Contains(groups, g) {
			group = g
		}
	}
	first := !st.Tripped
	if first {
		st.Since = api.Now()
	}
	st.Reset = fuseReset(st, u, fuseNow())
	st.Tripped, st.Used = true, number(u["used_bytes"])
	if !slices.Contains(st.Groups, group) {
		st.Groups = append(st.Groups, group)
	}
	if first {
		pending := st
		pending.Error = "正在写入拒绝规则"
		if s.fuseSave(api.S(m, "id"), &pending) != nil {
			return errors.New("无法保存熔断状态，已中止")
		}
	}
	if err = fuseAdd(ctx, m, group, fuseMark, fuseRules); err != nil {
		return err
	}
	announce := first || st.Error != ""
	st.Error = ""
	if s.fuseSave(api.S(m, "id"), &st) != nil {
		return errors.New("熔断状态保存失败")
	}
	if announce {
		s.fuseEmit(m, "vps_fuse_trip", "error", "阿里云流量熔断", fmt.Sprintf("用量 %.1f%%，已阻断入站访问，仅保留 SSH 22 端口", number(u["used_pct"])))
	}
	return nil
}

func (s *Service) fuseRelease(ctx context.Context, m M, st fuseState) error {
	states, err := s.fuseLoad()
	if err != nil {
		return errors.New("熔断状态读取失败")
	}
	for _, group := range st.Groups {
		// Another tripped monitor still needs the rules in a shared group.
		shared := false
		for id, other := range states {
			shared = shared || id != api.S(m, "id") && other.Tripped && slices.Contains(other.Groups, group)
		}
		if shared {
			continue
		}
		if err := fuseRemove(ctx, m, group, fuseMark); err != nil && !errors.Is(err, errNoGroup) {
			return err
		}
	}
	if s.fuseSave(api.S(m, "id"), nil) != nil {
		return errors.New("熔断状态保存失败")
	}
	s.fuseEmit(m, "vps_fuse_release", "info", "阿里云熔断已解除", "已删除拒绝规则，恢复原有访问")
	return nil
}

func (s *Service) CheckFuses(ctx context.Context) {
	if s.AdminLocked() {
		return
	}
	s.mu.Lock()
	rows, _, err := s.load()
	s.mu.Unlock()
	if err != nil {
		return
	}
	for _, m := range rows {
		if ctx.Err() != nil {
			return
		}
		if fuseOn(m) && s.Refresh(ctx, api.S(m, "id"), false) == nil {
			s.checkFuse(ctx, api.S(m, "id"))
		}
	}
}

func (s *Service) checkFuse(ctx context.Context, id string) {
	s.fuseMu.Lock()
	defer s.fuseMu.Unlock()
	s.mu.Lock()
	rows, cache, err := s.load()
	s.mu.Unlock()
	m := find(rows, id)
	states, stErr := s.fuseLoad()
	if err != nil || stErr != nil || !fuseOn(m) {
		return
	}
	st, c := states[id], api.Obj(cache[id])
	// Without a fresh reading, hold whatever state the fuse is in.
	u := api.Obj(c["usage"])
	if u == nil || c["error"] != nil || stale(c) {
		return
	}
	if number(u["used_pct"]) >= fuseThreshold(m) {
		err = s.fuseTrip(ctx, m, u, st)
	} else if st.Tripped {
		// The counter only grows within a month. A drop before the reset is a
		// bad reading, not a reason to reopen; a raised allowance is.
		if float64(fuseNow().Unix()) < st.Reset && number(u["used_bytes"]) < st.Used {
			err = errors.New("用量在重置日前异常变小，保持熔断")
		} else {
			err = s.fuseRelease(ctx, m, st)
		}
	} else if st.Error != "" {
		_ = s.fuseSave(id, nil)
	}
	if err == nil || ctx.Err() != nil {
		return
	}
	if states, stErr = s.fuseLoad(); stErr != nil {
		return
	}
	now := states[id]
	now.Error = err.Error()
	_ = s.fuseSave(id, &now)
	if st.Error != now.Error {
		s.fuseEmit(m, "vps_fuse_failed", "error", "阿里云熔断异常", now.Error)
	}
}

// fuseBeforeEdit lifts a tripped fuse with the saved credentials before the
// monitor stops protecting that instance. next is nil on deletion.
func (s *Service) fuseBeforeEdit(ctx context.Context, old, next M) *api.Failure {
	states, err := s.fuseLoad()
	if err != nil {
		_, f := api.Fail(500, "熔断状态读取失败")
		return f
	}
	st, ok := states[api.S(old, "id")]
	if !ok || fuseOn(next) && next["fuse_region"] == old["fuse_region"] && next["fuse_instance_id"] == old["fuse_instance_id"] {
		return nil
	}
	if !st.Tripped {
		err = s.fuseSave(api.S(old, "id"), nil)
	} else {
		err = s.fuseRelease(ctx, old, st)
	}
	if err != nil {
		_, f := api.Bad("熔断解除失败，配置未改动：" + err.Error())
		return f
	}
	return nil
}

func (s *Service) fuseClear(id string) (M, *api.Failure) {
	s.fuseMu.Lock()
	defer s.fuseMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, _, err := s.load()
	if err != nil {
		return api.Fail(500, "读取失败")
	}
	m := find(rows, id)
	if m == nil {
		return api.Fail(404, "VPS 监控项不存在")
	}
	if m["provider"] != cdtProvider {
		return api.Bad("该监控项不支持阿里云熔断")
	}
	states, err := s.fuseLoad()
	if err != nil {
		return api.Fail(500, "熔断状态读取失败")
	}
	// Disable first so a fresh CDT reading cannot immediately trip the fuse again.
	if m["fuse_enabled"] == true {
		m["fuse_enabled"], m["updated_at"] = false, api.Now()
		if store.WriteJSON(filepath.Join(s.SecretsDir, monitorsFile), M{"monitors": rows}) != nil {
			return api.Fail(500, "关闭自动熔断失败")
		}
	}
	if s.fuseSave(id, nil) != nil {
		return api.Fail(500, "清除熔断状态失败")
	}
	if states[id].Tripped {
		s.fuseEmit(m, "vps_fuse_release", "info", "阿里云熔断已强制清除", "仅清除了本地熔断状态并关闭自动熔断开关，请确认已在阿里云控制台清理安全组规则")
	}
	return nil, nil
}

// fuseDrill proves write access by adding and removing the same rules for a
// documentation-only source (RFC 5737), which affects no real traffic.
func (s *Service) fuseDrill(ctx context.Context, id string) error {
	s.fuseMu.Lock()
	defer s.fuseMu.Unlock()
	s.mu.Lock()
	rows, _, err := s.load()
	s.mu.Unlock()
	m := find(rows, id)
	if err != nil || !fuseOn(m) {
		return errors.New("请先启用熔断并保存")
	}
	groups, err := fuseGroups(ctx, m)
	if err != nil {
		return err
	}
	rules := slices.Clone(fuseRules)
	for i := range rules {
		rules[i].source = "192.0.2.1/32"
	}
	addErr := fuseAdd(ctx, m, groups[0], fuseDrillMark, rules)
	if err = fuseRemove(ctx, m, groups[0], fuseDrillMark); addErr != nil {
		return addErr
	}
	return err
}
