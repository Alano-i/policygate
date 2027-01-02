// Package publish validates a frozen policy batch and installs it as one generation.
package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
	"policygate/gateway/pkg/render"
)

type GatewayValidator = gwdriver.GatewayValidator
type GatewayController interface {
	Apply(context.Context, string, []byte) error
}

const commitTimeout = 90 * time.Second

type RemoteAccessHook interface {
	Prepare(context.Context, bool, api.M) (*remoteaccess.Plan, error)
	Publish(context.Context, *remoteaccess.Plan, api.M, map[string]string) (api.M, error)
	DraftChanged() bool
	Reconcile(context.Context)
	Reapply(context.Context, api.M, api.M) (api.M, *api.Failure)
}
type Service struct {
	*api.State
	Kernel             *kernelcaps.Resolver
	Validator          GatewayValidator
	Controller         GatewayController
	Remote             RemoteAccessHook
	Drivers            *gwdriver.Manager
	Features           func(context.Context) api.M
	peers              []gwdriver.GatewayEntry
	unavailable        map[string]bool
	appliedPeers       []gwdriver.GatewayEntry
	poolError          error
	busy               *atomic.Bool
	generation         uint64
	target, driver     string
	keepalive          time.Duration
	selectorRetryDelay time.Duration
}
type batch struct {
	tailscale                        remoteaccess.Tailscale
	plan                             *remoteaccess.Plan
	private                          api.M
	raw, fp                          string
	policy, compat, kernel, meta, wg api.M
	nodes                            []api.M
	result                           compiler.Result
	rendered                         map[string]string
	fallbackSpec                     *fallbackspec.Spec
}

func normalize(v any) api.M { b, _ := json.Marshal(v); var m api.M; json.Unmarshal(b, &m); return m }

func (s *Service) compile() *batch {
	return s.compilePolicy(s.Policy())
}
func (s *Service) compilePolicy(p api.M, raw string, e error) *batch {
	inventory, err := nodeparser.SnapshotWithSources(s.State)
	snapshot := s.Kernel.Resolve(false, false)
	compat := kernelcaps.Compat(snapshot)
	c := compiler.ForPublishInventory(p, inventory, compat)
	if err != nil {
		c.Errors = append(c.Errors, "节点读取失败")
		c.OK = false
	}
	if e != nil {
		c.Errors = append(c.Errors, "草稿读取失败")
		c.OK = false
	}
	return &batch{
		nodes:  inventory.Nodes,
		raw:    raw,
		policy: p,
		result: c,
		compat: compat,
		kernel: api.Copy(snapshot, "driver", "effective_version", "effective_profile", "detected_version", "version_override", "source", "stale", "tags_known", "tags", "version_drift_warning"),
	}
}

func (s *Service) render(j *batch) error {
	singboxOverlay, e := s.LoadOverlay()
	if e != nil {
		return e
	}
	var overlay api.M
	if e = store.ReadJSON(s.SecretsDir, "client-overlay.json", &overlay); e != nil {
		return e
	}
	if e = store.ReadJSON(s.SecretsDir, "home-wg.json", &j.wg); e != nil {
		return e
	}
	j.tailscale, e = remoteaccess.LoadTailscale(s.SecretsDir)
	if e != nil {
		return e
	}
	if j.tailscale.Enabled && api.Obj(j.compat["features"])["tailscale_endpoint"] == true {
		j.compat["tailscale_fingerprint"] = j.tailscale.Fingerprint()
		if j.plan != nil {
			j.plan.Tailscale = j.tailscale
		}
	}
	j.fp = nodeparser.Fingerprint(j.nodes)
	jobs := []api.M{}
	seen := map[string]bool{}
	add := func(t, d string) {
		k := t
		if d != "" {
			k = "device:" + d + ":" + t
		}
		if seen[k] {
			return
		}
		seen[k] = true
		job := api.M{"target": t, "id": k, "config": j.result.Rules, "proxies": j.nodes, "overlay": overlay}
		if t == "singbox" {
			job["overlay"] = singboxOverlay
			job["compat"] = j.compat
			if j.tailscale.Enabled {
				job["tailscale"] = j.tailscale.Public()
			}
		}
		if d != "" {
			job["device"] = d
			job["home_wg"] = j.wg
		}
		if j.plan != nil {
			if t == "singbox" {
				job["remote_access"] = j.plan.Server
			} else if d != "" {
				job["remote_access"] = j.plan.Devices[d+":"+t]
			}
		}
		jobs = append(jobs, job)
	}
	for _, t := range []string{"singbox", "clash", "surge"} {
		add(t, "")
	}
	for d, v := range api.Obj(j.policy["devices"]) {
		for _, client := range api.Strings(api.Obj(v)["clients"]) {
			t := "clash"
			if strings.EqualFold(client, "surge") {
				t = "surge"
			}
			add(t, strings.ToLower(d))
		}
	}
	b, e := json.Marshal(api.M{"batch": jobs, "options": api.M{"delayTestUrl": s.Runtime().DelayTestURL}})
	if e != nil {
		return e
	}
	raw, e := render.Render(b)
	if e != nil {
		return e
	}
	var out struct {
		Results map[string]string
		Meta    api.M
	}
	if json.Unmarshal(raw, &out) != nil || len(out.Results) != len(jobs) {
		return errors.New("incomplete render")
	}
	j.rendered = out.Results
	j.meta = out.Meta
	if spec, err := render.ExtractFallbackSpec(j.result.Rules, []byte(j.rendered["singbox"]), s.Runtime().DelayTestURL); err == nil && spec != nil && len(spec.Groups) > 0 {
		j.fallbackSpec = spec
	} else {
		j.fallbackSpec = nil
	}
	// The legacy reload command pulls the public subscription. Never add
	// enrollment material to that subscription, even with a tagged binary.
	if j.tailscale.Enabled && j.tailscale.AuthKey != "" && j.compat["driver"] == "legacy_ssh" && j.compat["tailscale_fingerprint"] != nil {
		j.meta["degradations"] = append(api.Arr(j.meta["degradations"]), api.M{"capability_id": "tailscale_endpoint", "action": "omit_safely", "target": "endpoints[].auth_key", "message": "SSH 网关通过订阅拉取配置，无法注入 Auth Key。请使用原生网关或预先在网关完成登录。"})
	}
	return nil
}

type emit func(string, api.M)

func discard(string, api.M) {}

func (s *Service) Auto(ctx context.Context, message string) api.M {
	s = s.bound()
	return s.run(ctx, api.M{"message": message, "check_remote": false, "reload_gateway": s.Controller != nil}, true, true, discard)
}

func (s *Service) run(ctx context.Context, b api.M, apply, active bool, send emit) api.M {
	return s.runWith(ctx, b, apply, active, send, s.compile)
}

// Rollback supplies the restored revision here so later draft edits cannot
// change the policy being published after the draft lock is released.
func (s *Service) runWith(ctx context.Context, b api.M, apply, active bool, send emit, compile func() *batch) api.M {
	if apply && s.busy != nil {
		if !s.busy.CompareAndSwap(false, true) {
			return api.M{"passed": false, "applied": false, "errors": []string{"发布进行中"}}
		}
		defer s.busy.Store(false)
	}
	title := "预览完成"
	if apply {
		title = "发布与生效"
	}
	steps := []api.M{}
	for i, t := range []string{"编译策略", "生成三端与设备配置", "三端与设备校验", "计算策略差异", title} {
		steps = append(steps, api.M{"step": i + 1, "title": t, "status": "pending", "detail": ""})
	}
	step := func(n int, status, msg string) {
		m := steps[n-1]
		m["status"] = status
		m["detail"] = msg
		send("step", maps.Clone(m))
	}
	log := func(n int, level, msg string) { send("log", api.M{"step": n, "level": level, "message": msg}) }
	res := api.M{
		"passed":                  false,
		"applied":                 false,
		"steps":                   steps,
		"diff":                    nil,
		"errors":                  []string{},
		"warnings":                []string{},
		"gateway_reloaded":        false,
		"momo_reloaded":           false,
		"remote_access_conflicts": []any{},
	}
	fail := func(n int, msg string) api.M {
		if strings.HasPrefix(msg, "RA_") {
			res["error_code"] = msg
		}
		step(n, "error", msg)
		res["errors"] = append(api.Strings(res["errors"]), msg)
		return res
	}
	step(1, "running", "正在编译 policy.yaml")
	if s.poolError != nil {
		return fail(1, s.poolError.Error())
	}
	if len(s.peers) > 0 && s.Validator == nil {
		return fail(1, "请先配置可用的主网关控制端")
	}
	if s.AdminLocked() {
		return fail(1, "RA_ADMIN_AUTH_MISSING")
	}
	if s.PrivateIsolation() && s.Remote == nil {
		return fail(1, "RA_PUBLISH_UNCERTAIN_LOCKED")
	}
	// Explicit preview and publish must verify the active target before
	// freezing the render job, even without a prior UI probe.
	if s.Drivers != nil && s.Controller != nil && (s.driver == "native_agent" || s.driver == "legacy_ssh") {
		s.Kernel.Resolve(false, true)
	}
	j := compile()
	if msg := api.S(j.kernel, "version_drift_warning"); msg != "" {
		res["warnings"] = append(api.Strings(res["warnings"]), msg)
		log(1, "warn", msg)
	}
	res["target_kernel"] = j.kernel
	res["warnings"] = append(api.Strings(res["warnings"]), j.result.Warnings...)
	for _, w := range j.result.Warnings {
		log(1, "warn", w)
	}
	if j.result.OK && b["check_remote"] != false {
		failures, notice := compiler.CheckRemote(ctx, j.policy, rulesets.ForPolicy(s.State, j.policy))
		if notice != "" {
			log(1, "info", notice)
		}
		j.result.Errors = append(j.result.Errors, failures...)
	}
	if len(j.result.Errors) > 0 {
		for _, e := range j.result.Errors {
			log(1, "error", e)
		}
		res["errors"] = j.result.Errors
		step(1, "error", "编译失败")
		return res
	}
	summary := fmt.Sprintf("%v 个场景 · %v 条路由", j.result.Stats["scenes"], j.result.Stats["rules"])
	log(1, "ok", summary)
	step(1, "ok", summary)
	step(2, "running", "正在生成配置")
	if s.Remote != nil {
		plan, e := s.Remote.Prepare(ctx, active, j.policy)
		if e != nil {
			res["error_code"] = e.Error()
			return fail(2, e.Error())
		}
		j.plan = plan
		if plan != nil {
			if b["check_router"] == false || apply && api.Default(b["reload_gateway"], b["reload_momo"]) == false {
				res["error_code"] = "RA_GATEWAY_CHECK_REQUIRED"
				return fail(2, "RA_GATEWAY_CHECK_REQUIRED")
			}
			s.Validator = plan
		}
	}
	if s.render(j) != nil {
		return fail(2, "配置生成失败")
	}
	if j.plan != nil && !j.plan.Check(j.rendered) {
		return fail(2, "RA_CLIENT_INTEGRITY_FAILED")
	}
	res["degradations"] = j.meta["degradations"]
	res["remote_access_conflicts"] = j.meta["remote_access_conflicts"]
	keys := []string{"singbox", "clash", "surge"}
	for k := range j.rendered {
		if strings.HasPrefix(k, "device:") {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys[3:])
	for _, k := range keys {
		log(2, "info", fmt.Sprintf("生成 %s %d B", k, len(j.rendered[k])))
	}
	step(2, "ok", fmt.Sprintf("3 个基础目标 + %d 个设备变体", len(keys)-3))
	step(3, "running", "正在校验配置")
	var failures, missing []string
	for _, v := range api.Arr(j.meta["degradations"]) {
		d := api.Obj(v)
		msg := api.S(d, "message")
		if d["action"] == "block_with_warning" {
			failures = append(failures, msg)
			log(3, "error", msg)
		} else {
			res["warnings"] = append(api.Strings(res["warnings"]), msg)
			log(3, "warn", msg)
		}
	}
	for _, k := range keys {
		target, ip := k, ""
		if p := strings.Split(k, ":"); len(p) == 3 {
			target = p[2]
			ip = api.S(api.Obj(api.Obj(j.wg["devices"])[p[1]]), "ip")
		}
		raw := j.rendered[k]
		if target == "singbox" {
			effective, err := devices.Overlay(s.State, []byte(raw))
			if err != nil {
				return fail(3, "临时加速出口不可用，请先恢复对应设备或检查加速记录")
			}
			raw = string(effective)
		}
		var status string
		if target == "singbox" && len(s.peers) > 0 {
			checked := make(chan string, 1)
			go func() {
				checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				checked <- s.validate(checkCtx, target, raw, ip, j.compat, true)
			}()
			peers, why := s.standbys(ctx, "", []byte(raw), nil, true, j.plan != nil)
			status = <-checked
			res["gateway_syncs"] = peers
			s.unavailable = map[string]bool{}

			if why != "" {
				failures = append(failures, why)
			}
			for id, v := range peers {
				if api.Obj(v)["status"] == "pending_sync" {
					s.unavailable[id] = true
					msg := id + " " + api.S(api.Obj(v), "error")
					log(3, "warn", msg)
					res["warnings"] = append(api.Strings(res["warnings"]), msg)
				}
			}
		} else {
			status = s.validate(ctx, target, raw, ip, j.compat, j.plan != nil || b["check_router"] != false)
		}
		if status == "static-only" {
			name := map[string]string{"singbox": "sing-box", "clash": "mihomo"}[target]
			if !slices.Contains(missing, name) {
				missing = append(missing, name)
			}
			log(3, "ok", k+" ok（静态校验）")
			continue
		}
		if status == "error" {
			failures = append(failures, k+" 校验失败")
		}
		log(3, status, k+" "+status)
	}
	if len(failures) > 0 {
		res["errors"] = failures
		step(3, "error", "校验未通过")
	} else if len(missing) > 0 {
		level, detail := "ok", "静态校验全部通过"
		if len(api.Arr(j.meta["degradations"])) > 0 {
			level, detail = "warn", "静态校验通过，存在兼容性警告"
		}
		step(3, level, detail+"（未启用可选 "+strings.Join(missing, "、")+" 内核复验）")
	} else {
		step(3, "ok", "校验通过")
	}
	step(4, "running", "正在计算差异")
	var prevLiveRules api.M
	if apply {
		s.Live.RLock()
		_ = store.ReadJSON(s.DataDir, "live/rules.json", &prevLiveRules)
		s.Live.RUnlock()
	}
	manifest := s.Manifest()
	delta := diff(s.State, j.raw, j.result.Rules, manifest, j.rendered, j.fp, j.fallbackSpec)
	if j.compat["tailscale_fingerprint"] != api.Obj(manifest["singbox_compat"])["tailscale_fingerprint"] || j.plan != nil && j.plan.Changed(manifest) {
		delta["has_changes"] = true
		delta["remote_access_changed"] = true
	}
	res["diff"] = delta
	same := delta["has_changes"] == false
	msg := "策略配置有变更"
	if same {
		msg = "与线上一致"
	}
	log(4, "info", msg)
	step(4, "ok", msg)
	if len(failures) > 0 {
		step(5, "error", "因校验未通过，未发布")
		return res
	}
	res["no_changes"] = same
	res["gateway_sync"] = manifest["gateway_sync"]
	if manifest["gateway_syncs"] != nil {
		res["gateway_syncs"] = manifest["gateway_syncs"]
	}
	res["gateway_out_of_sync"] = manifest != nil && s.Controller != nil && !s.synced(manifest)
	if !apply || same {
		res["passed"] = true
		step(5, "ok", "未改动线上配置")
		return res
	}
	step(5, "running", "正在发布")
	if ctx.Err() != nil || s.Drivers != nil && s.Settings.Generation() != s.generation {
		return fail(5, "请求已取消")
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	message := api.Or(api.S(b, "message"), "Update routing policy")
	if j.plan != nil || j.tailscale.AuthKey != "" {
		message = s.Config.CollectSecrets()(message)
	}
	var m api.M
	var e error
	if j.plan != nil {
		i := api.M{"policy_yaml": j.raw, "rules_json": j.result.Rules, "commit_message": message, "nodes_fingerprint": j.fp, "singbox_compat": j.compat, "target_kernel": j.kernel, "degradations": j.meta["degradations"]}
		if j.fallbackSpec != nil && len(j.fallbackSpec.Groups) > 0 {
			i["fallback_spec"] = j.fallbackSpec
		}
		if len(s.peers) > 0 {
			raw, err := devices.Overlay(s.State, []byte(j.rendered["singbox"]))
			if err != nil {
				return fail(5, "备用网关配置生成失败")
			}
			peers, why := s.standbys(commitCtx, digest(raw), raw, j.fallbackSpec, false, true)
			res["gateway_syncs"], i["gateway_syncs"] = peers, peers
			if why != "" {
				return fail(5, why)
			}
		}
		m, e = s.Remote.Publish(commitCtx, j.plan, i, j.rendered)
		if e != nil {
			if strings.HasPrefix(e.Error(), "RA_") {
				return fail(5, e.Error())
			}
			return fail(5, "RA_PUBLISH_UNCERTAIN_LOCKED")
		}
		res["gateway_sync"] = m["gateway_sync"]
		res["gateway_syncs"] = m["gateway_syncs"]
		res["gateway_synced"] = true
		res["gateway_out_of_sync"] = false
		res["gateway_reloaded"] = true
		res["momo_reloaded"] = true
	} else {
		m, e = s.install(j, message)
	}
	if e != nil {
		return fail(5, "发布写入失败")
	}
	res["passed"] = true
	res["applied"] = true
	maps.Copy(res, api.Copy(m, "commit_sha", "short_sha", "published_at"))
	if j.plan == nil && s.Controller != nil && api.Default(b["reload_gateway"], b["reload_momo"]) != false {
		sync := s.reload(commitCtx, m, j.tailscale)
		maps.Copy(res, sync)
		res["momo_reloaded"] = sync["gateway_synced"]
		res["gateway_reloaded"] = sync["gateway_synced"]
		if why := api.S(sync, "standby_error"); why != "" {
			res["passed"] = false
			res["applied"] = false
			return fail(5, why)
		}
	}
	if res["gateway_synced"] == true {
		for _, g := range s.peers {
			rec := api.Obj(api.Obj(res["gateway_syncs"])[g.ID])
			if rec["ok"] == true {
				s.appliedPeers = append(s.appliedPeers, g)
			} else {
				msg := g.ID + " " + api.S(rec, "error")
				if !slices.Contains(api.Strings(res["warnings"]), msg) {
					res["warnings"] = append(api.Strings(res["warnings"]), msg)
				}
				log(5, "warn", msg)
			}
		}
		changes := detectChangedSelectorDefaults(prevLiveRules, j.result.Rules, j.rendered["singbox"])
		if syncedGroups := s.syncSelectorDefaults(commitCtx, changes, log); len(syncedGroups) > 0 {
			res["synced_selectors"] = syncedGroups
		}
	}
	if len(s.peers) > 0 {
		defer s.Drivers.Refresh()
		if s.Drivers.SyncDNS != nil {
			failures := gwdriver.Each(commitCtx, s.appliedPeers, 8*time.Second, s.Drivers.SyncDNS)
			for i, err := range failures {
				if err != nil {
					res["warnings"] = append(api.Strings(res["warnings"]), s.appliedPeers[i].Name+" 内置 DNS 未同步，请重试 DNS 同步")
				}
			}
		}
	}
	step(5, "ok", "已发布 "+api.S(m, "short_sha"))
	return res
}

func (s *Service) reload(ctx context.Context, m api.M, ts remoteaccess.Tailscale) api.M {
	sha := api.S(m, "commit_sha")
	s.Live.RLock()
	var data []byte
	if sha != "" && !s.AdminLocked() && !s.PrivateIsolation() && api.S(s.Manifest(), "commit_sha") == sha {
		data = subdelivery.Verified(s.State, m, "singbox")
	}
	s.Live.RUnlock()

	data, err := devices.Overlay(s.State, data)
	if err == nil {
		data, err = remoteaccess.RecheckGateway(data, s.Kernel)
	}
	if err == nil {
		data, err = remoteaccess.GatewayConfig(data, ts, api.Obj(m["singbox_compat"]))
	}
	valid := func() bool { return s.Drivers == nil || s.generation == s.Settings.Generation() }
	var fbSpec *fallbackspec.Spec
	if err == nil && data != nil {
		fbSpec = s.loadLiveFallbackSpec(data)
	}
	peers, why := api.M{}, ""
	if err == nil && data != nil && valid() && len(s.peers) > 0 {
		defer s.Drivers.Refresh()
		peers, why = s.standbys(ctx, sha, data, fbSpec, false, false)
	}
	ok := why == "" && s.poolError == nil && err == nil && data != nil && s.Controller != nil && valid() && s.applyToGateway(ctx, sha, data, fbSpec) == nil
	sync := api.M{"driver": api.Or(s.driver, s.Runtime().GatewayDriver), "endpoint": s.target, "sha": sha, "ok": ok, "applied_at": nil, "error": nil}
	if ok {
		sync["applied_at"] = api.Now()
	} else {
		sync["error"] = "网关同步失败"
	}

	if why != "" {
		sync["error"] = why + "，主网关未更新"
	}
	if len(s.peers) > 0 {
		sync["config_sha256"] = digest(data)
		peers[gwdriver.PrimaryID] = sync
	}
	// Never attach a delayed controller response to a newer generation.
	s.Live.Lock()
	defer s.Live.Unlock()
	current := s.Manifest()
	if !valid() || sha == "" || api.S(current, "commit_sha") != sha || s.AdminLocked() || s.PrivateIsolation() {
		ok = false
	} else {
		current["gateway_sync"] = sync
		if len(s.peers) > 0 {
			current["gateway_syncs"] = peers
		}
		if store.WriteJSON(filepath.Join(s.DataDir, "live/manifest.json"), current) != nil {
			ok = false
		}
	}
	if !ok && sync["ok"] == true {
		sync["ok"], sync["error"] = false, "线上版本已变更或同步状态写入失败"
	}
	out := api.M{"gateway_sync": sync, "gateway_synced": ok, "gateway_out_of_sync": !ok}
	if len(s.peers) > 0 {
		out["gateway_syncs"] = peers
		out["standby_error"] = why
	}
	return out
}

// bound freezes one target for validation and activation. An overlapping write
// fails fast instead of waiting on a publish mutex during remote operations.
func (s *Service) bound() *Service {
	if s.Drivers == nil {
		return s
	}
	job := *s
	job.generation = s.Settings.Generation()
	pool, err := s.Drivers.Inventory()
	job.poolError = err
	for _, g := range pool.Gateways[1:] {
		if g.Enabled {
			job.peers = append(job.peers, g)
		}
	}
	d := s.Drivers.Current()
	meta := d.Metadata()
	job.target = api.S(meta, "control_endpoint")
	job.driver = api.S(meta, "driver_name")
	if legacy, ok := d.(*gwdriver.LegacySSHDriver); ok {
		job.target = legacy.Runtime.RouterSSH
	}
	if meta["control_available"] == true {
		job.Controller = d
		job.Validator = d
	}
	return &job
}

func (s *Service) synced(m api.M) bool {
	rec := api.Obj(m["gateway_sync"])
	return m != nil && rec["ok"] == true && rec["sha"] == m["commit_sha"] && (s.Drivers == nil || rec["driver"] == s.driver && rec["endpoint"] == s.target)
}
