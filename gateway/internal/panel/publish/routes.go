package publish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
)

func (s *Service) Register(m *http.ServeMux) {
	s.busy = new(atomic.Bool)
	for _, path := range []string{"GET /api/history", "GET /api/history/{sha}", "POST /api/history/{sha}/rollback"} {
		api.Bind(m, path, s.history)
	}
	for _, path := range []string{"GET /api/features", "GET /api/status", "GET /api/publish/diff", "POST /api/publish/reapply"} {
		api.Bind(m, path, s.status)
	}
	for _, path := range []string{"POST /api/publish/preview", "POST /api/publish/apply"} {
		m.HandleFunc(path, s.stream)
	}
}

func (s *Service) stream(w http.ResponseWriter, r *http.Request) {
	b, ok := api.Body(w, r)
	if !ok {
		return
	}
	for _, k := range []string{"check_remote", "check_router", "reload_gateway", "reload_momo"} {
		if _, ok := b[k].(bool); !ok && b[k] != nil {
			auth.WriteJSON(w, 422, api.M{"detail": "参数无效"})
			return
		}
		if b[k] == nil && r.URL.Query().Has(k) {
			v, e := strconv.ParseBool(r.URL.Query().Get(k))
			if e != nil {
				auth.WriteJSON(w, 422, api.M{"detail": "参数无效"})
				return
			}
			b[k] = v
		}
	}
	if b["message"] == nil {
		b["message"] = r.URL.Query().Get("message")
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	var mu sync.Mutex
	closed := false
	write := func(frame string) bool {
		mu.Lock()
		defer mu.Unlock()
		if closed || r.Context().Err() != nil {
			return false
		}
		if _, err := fmt.Fprint(w, frame); err != nil {
			closed = true
			return false
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			closed = true
			return false
		}
		return true
	}
	send := func(kind string, v api.M) {
		data, _ := json.Marshal(v)
		write(fmt.Sprintf("event: %s\ndata: %s\n\n", kind, data))
	}
	interval := s.keepalive
	if interval <= 0 {
		interval = 15 * time.Second
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-r.Context().Done():
				return
			case <-ticker.C:
				if !write(": keepalive\n\n") {
					return
				}
			}
		}
	}()
	var stopOnce sync.Once
	stopHeartbeat := func() {
		stopOnce.Do(func() {
			close(stopCh)
			<-doneCh
		})
	}
	defer stopHeartbeat()

	s = s.bound()
	res := s.run(r.Context(), b, strings.HasSuffix(r.Pattern, "/apply"), false, send)
	stopHeartbeat()
	send("result", res)
}

func (s *Service) history(r *http.Request, b api.M) (api.M, *api.Failure) {
	sha := r.PathValue("sha")
	if sha == "" {
		s.Live.RLock()
		defer s.Live.RUnlock()
		rows, e := s.ListHistory(50)
		if e != nil {
			return api.Fail(500, "历史读取失败")
		}
		out := []api.M{}
		for _, c := range rows {
			out = append(out, api.M{"sha": c.SHA, "short_sha": c.ShortSHA, "timestamp": c.Timestamp, "message": c.Message, "is_live": c.IsLive})
		}
		return api.M{"commits": out, "live": s.Manifest()}, nil
	}
	raw, e := s.ShowPolicy(sha)
	if errors.Is(e, os.ErrNotExist) {
		return api.Fail(404, "版本不存在")
	}
	if e != nil {
		return api.Bad("版本号无效")
	}
	var p api.M
	if yaml.Unmarshal([]byte(raw), &p) != nil {
		return api.Bad("策略无效")
	}
	if r.Method == "GET" {
		rules := compiler.Compile(p).Rules
		s.Live.RLock()
		defer s.Live.RUnlock()
		return api.M{"sha": sha, "policy_yaml": raw, "diff_vs_live": diff(s.State, raw, rules, s.Manifest(), nil, "", nil)}, nil
	}
	s = s.bound()
	s.Draft.Lock()
	err := s.WritePolicy([]byte(raw))
	s.Draft.Unlock()
	if err != nil {
		return api.Bad("草稿恢复失败")
	}
	if b["auto_publish"] != true {
		return api.M{"ok": true, "published": false, "restored_sha": sha, "message": "已恢复至草稿区"}, nil
	}
	b["check_remote"] = false
	b["message"] = "回滚至 " + sha
	b["reload_momo"] = b["reload_momo"] == true
	res := s.runWith(r.Context(), b, true, true, discard, func() *batch { return s.compilePolicy(p, raw, nil) })
	if res["applied"] != true {
		return api.Fail(422, api.M{"message": "回滚版本未通过校验，已恢复至草稿区但未发布", "errors": res["errors"]})
	}
	live := s.Manifest()
	return api.M{"ok": true, "published": res["applied"], "restored_sha": sha, "new_commit_sha": live["commit_sha"], "short_sha": live["short_sha"]}, nil
}

func (s *Service) status(r *http.Request, b api.M) (api.M, *api.Failure) {
	s = s.bound()
	if r.Method == "POST" {
		if !r.URL.Query().Has("sha") {
			return api.Fail(422, "缺少版本号")
		}
		if !s.busy.CompareAndSwap(false, true) {
			return api.Fail(409, "发布进行中")
		}
		defer s.busy.Store(false)
		m := s.Manifest()
		if s.Controller == nil || s.AdminLocked() || m == nil || r.URL.Query().Get("sha") != api.S(m, "commit_sha") {
			return api.Fail(409, "线上版本已变更或网关不可用")
		}
		if s.PrivateIsolation() {
			return s.reapplyPrivate(r.Context(), m)
		}
		s.Live.RLock()
		data := subdelivery.Verified(s.State, m, "singbox")
		s.Live.RUnlock()
		data, err := devices.Overlay(s.State, data)
		if err == nil {
			data, err = remoteaccess.RecheckGateway(data, s.Kernel)
		}
		if err != nil || data == nil || s.Validator != nil && s.Validator.Validate(r.Context(), data) != nil || s.Drivers != nil && s.generation != s.Settings.Generation() {
			return api.Fail(409, "线上制品或网关校验失败")
		}
		ts, _ := remoteaccess.LoadTailscale(s.SecretsDir)
		if r.Context().Err() != nil {
			return api.Fail(409, "线上制品或网关校验失败")
		}
		commitCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), commitTimeout)
		defer cancel()
		sync := s.reload(commitCtx, m, ts)
		primary := api.Obj(sync["gateway_sync"])
		if peers := api.Obj(sync["gateway_syncs"]); peers != nil {
			primary = maps.Clone(primary)
			primary["gateway_syncs"] = peers
		}
		return primary, nil
	}
	if s.Remote != nil && (s.busy == nil || !s.busy.Load()) {
		s.Remote.Reconcile(r.Context())
	}

	var j *batch
	if strings.HasSuffix(r.Pattern, "/diff") {
		if s.driver == "native_agent" && s.Controller != nil {
			s.Kernel.RefreshExpired()
		}
		j = s.compile()
		s.Live.RLock()
		canRender := s.Manifest()["singbox_compat"] != nil && !s.PrivateIsolation()
		s.Live.RUnlock()
		if j.result.OK && canRender && s.render(j) != nil {
			j.result.Errors = append(j.result.Errors, "生成配置失败")
			j.result.OK = false
		}
	}
	s.Live.RLock()
	publishBusy := s.busy != nil && s.busy.Load()
	m := s.Manifest()
	live, _ := store.ReadFile(s.DataDir, "live/policy.yaml")
	remoteChanged := s.Remote != nil && s.Remote.DraftChanged()
	var delta api.M
	if j != nil {
		delta = diff(s.State, j.raw, j.result.Rules, m, j.rendered, j.fp, j.fallbackSpec)
		if remoteChanged {
			delta["has_changes"] = true
			delta["remote_access_changed"] = true
		}
	}
	s.Live.RUnlock()
	synced := s.synced(m)
	res := api.M{"gateway_syncs": m["gateway_syncs"], "gateway_sync": m["gateway_sync"], "gateway_synced": synced, "gateway_out_of_sync": m != nil && s.Controller != nil && !synced, "publish_busy": publishBusy}
	draft, _ := s.ReadPolicy()
	dirty := remoteChanged || string(draft) != string(live) || nodeparser.Dirty(s.State, m) || (delta != nil && delta["fallback_spec_changed"] == true)
	if j != nil {
		maps.Copy(delta, res)
		res["diff"] = delta
		res["compile_ok"] = j.result.OK
		res["compile_errors"] = j.result.Errors
		res["compile_warnings"] = j.result.Warnings
		res["dirty"] = dirty
		res["live"] = m
		return res, nil
	}
	rt := s.Runtime()
	kernel := kernelcaps.Summary(s.Kernel.Resolve(false, false))
	var wg, vps api.M
	store.ReadJSON(s.SecretsDir, "home-wg.json", &wg)
	store.ReadJSON(s.SecretsDir, "vps_monitors.json", &vps)
	setup := rt.SetupCompleted != nil && *rt.SetupCompleted
	exists := func(path string) bool {
		st, e := os.Stat(path)
		return e == nil && st.Mode().IsRegular() && st.Size() > 0
	}
	features := api.M{
		"gateway_kernel":         kernel,
		"nexttrace_available":    s.Config.AdminToken != "" && rt.GatewayDriver == "native_agent" && rt.DeploymentMode != "client_only" && s.Kernel.NextTraceAvailable(),
		"deployment_mode":        rt.DeploymentMode,
		"gateway_driver":         rt.GatewayDriver,
		"dns_provider":           rt.DNSProvider,
		"embedded_gateway":       s.Config.Embedded,
		"iptv_enabled":           s.Config.IPTVSourceURL != "" && s.Config.IPTVMSD != "",
		"unifi_configured":       exists(s.Config.UnifiEnvPath),
		"ikuai_configured":       exists(s.Config.IkuaiEnvPath),
		"openwrt_configured":     exists(s.Config.OpenWrtEnvPath),
		"conn_agents_configured": len(rt.ConnAgents) > 0,
		"conn_agents_count":      len(rt.ConnAgents),
		"agh_configured":         exists(s.Config.AGHEnvPath),
		"vps_monitors_count":     len(api.Arr(vps["monitors"])),
		"home_wg_configured":     len(api.Obj(wg["devices"])) > 0,
		"gateway_configured":     rt.GatewayAPIURL != "",
		"ssh_configured":         rt.RouterSSH != "",
		"sub_base_url":           rt.SubBaseURL,
		"fetch_proxy_configured": rt.SubFetchProxy != "",
		"setup_completed":        setup,
		"needs_setup":            !setup,
		"remote_access_enabled":  s.RemoteAccessEnabled(),
		"remote_access_locked":   s.AdminLocked(),
	}
	if s.Features != nil {
		maps.Copy(features, s.Features(r.Context()))
	}
	if r.Pattern == "GET /api/features" {
		return features, nil
	}
	_, singboxErr := exec.LookPath(s.Config.SingBoxBin)
	_, cl := exec.LookPath(s.Config.MihomoBin)
	res["capabilities"] = api.M{
		"node":                      false,
		"render":                    true,
		"singbox":                   singboxErr == nil,
		"mihomo":                    cl == nil,
		"router_ssh_configured":     rt.RouterSSH != "" && rt.DeploymentMode != "client_only",
		"gateway_control_available": s.Controller != nil,
	}
	res["gateway"] = api.M{"driver": rt.GatewayDriver, "deployment_mode": rt.DeploymentMode, "control_available": s.Controller != nil}
	if s.Drivers != nil {
		maps.Copy(api.Obj(res["gateway"]), s.Drivers.Current().Metadata())
	}
	if rt.GatewayDriver == "native_agent" && rt.DeploymentMode != "client_only" && s.Controller != nil {
		if network := s.Kernel.Network(); len(network) > 0 {
			res["gateway_network"] = network
		}
	}
	res["embedded_gateway"] = s.Config.Embedded
	res["gateway_kernel"] = kernel
	res["settings_generation"] = s.Settings.Generation()
	appVersion := strings.TrimSpace(gateway.Version)
	if appVersion == "" {
		appVersion = "dev"
	}
	res["app_version"] = appVersion
	res["features"] = features
	res["dirty"] = dirty
	res["has_live"] = m != nil
	res["live"] = m
	return res, nil
}

func (s *Service) BeginRestore() (func(), bool) {
	if !s.busy.CompareAndSwap(false, true) {
		return nil, false
	}
	return func() { s.busy.Store(false) }, true
}
