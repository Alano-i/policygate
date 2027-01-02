// Package kernelcaps evaluates the v1 feature catalog against a target kernel.
package kernelcaps

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

//go:embed catalog.json
var catalog []byte
var specs []api.M

func init() {
	if err := json.Unmarshal(catalog, &specs); err != nil {
		panic(err)
	}
}

var semver = regexp.MustCompile(`(?i)^v?(\d+)\.(\d+)(?:\.(\d+))?(-[0-9a-z.-]+)?$`)

func version(raw string) (string, [3]int) {
	m := semver.FindStringSubmatch(raw)
	if m == nil {
		return "", [3]int{}
	}
	v := [3]int{api.Int(m[1]), api.Int(m[2]), api.Int(m[3])}
	return fmt.Sprintf("%d.%d.%d%s", v[0], v[1], v[2], m[4]), v
}

func probe(bin string) api.M {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, bin, "version").Output()
	if e != nil {
		return nil
	}
	m := api.M{"tags": []string{}, "tags_known": false, "source": "local_panel", "probed_at": api.Now(), "probed_epoch": time.Now().Unix()}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		low := strings.ToLower(ln)
		if strings.HasPrefix(low, "sing-box version ") {
			m["detected_version"], _ = version(strings.TrimSpace(ln[17:]))
		}
		if strings.HasPrefix(low, "tags:") {
			m["tags_known"] = true
			m["tags"] = api.Unique(strings.Fields(strings.ReplaceAll(ln[5:], ",", " ")))
		}
	}
	if api.S(m, "detected_version") == "" {
		return nil
	}
	return m
}

type localProbeCall struct {
	epoch uint64
	done  chan struct{}
}

type Resolver struct {
	*api.State
	Drivers           *gwdriver.Manager
	probeFn           func(bin string) api.M
	mu                sync.Mutex
	local             api.M
	checked           bool
	localProbe        *localProbeCall
	network           api.M
	nextTrace         bool
	networkGeneration uint64
	networkEpoch      uint64
	probeEpoch        uint64
	networkUntil      time.Time
}

func Register(m *http.ServeMux, s *api.State) *Resolver {
	k := &Resolver{State: s}
	api.Bind(m, "GET /api/gateway/capabilities", func(r *http.Request, b api.M) (api.M, *api.Failure) {
		refresh := false
		switch strings.ToLower(r.URL.Query().Get("refresh")) {
		case "1", "true", "yes", "on":
			refresh = true
		}
		return k.Resolve(refresh, true), nil
	})
	return k
}

func (k *Resolver) topology(deployment string, p api.M) (string, string) {
	mode := strings.ToLower(api.S(p, "network_mode"))
	if mode == "" {
		switch deployment {
		case "side_router":
			mode = "side_router"
		case "client_only":
			mode = "none"
		default:
			mode = "pbr_return"
		}
	}
	if engine := strings.ToLower(api.S(p, "proxy_engine")); engine != "" {
		return mode, engine
	}
	overlay, _ := k.LoadOverlay()
	if engine := strings.ToLower(api.S(overlay, "proxy_engine")); engine == "tun" || engine == "tproxy" {
		return mode, engine
	}
	for _, v := range api.Arr(overlay["inbounds"]) {
		if strings.EqualFold(api.S(api.Obj(v), "type"), "tun") {
			return mode, "tun"
		}
	}
	if deployment == "client_only" {
		return mode, "none"
	}
	return mode, "tproxy"
}

// Resolve may consult a local controller even when remote probes are disabled.
func (k *Resolver) Resolve(refresh, allowProbe bool) api.M {
	k.live(refresh, allowProbe)
	if allowProbe {
		k.probeMembers(refresh)
	}
	return k.snapshot(refresh, false)
}

// ProbeEpoch returns the monotonic probe epoch incremented on every kernel
// cache invalidation so in-flight probes started before a kernel swap cannot
// overwrite freshly probed state.
func (k *Resolver) ProbeEpoch() uint64 {
	if k == nil {
		return 0
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.probeEpoch
}

// InvalidateAndRefresh clears both in-memory and on-disk kernel probe caches,
// advances the probe epoch to reject stale in-flight probes, and immediately
// re-probes the live gateway and local sing-box binary.
func (k *Resolver) InvalidateAndRefresh() api.M {
	k.mu.Lock()
	k.probeEpoch++
	k.checked = false
	k.local = nil
	k.localProbe = nil
	k.network = nil
	k.nextTrace = false
	k.networkUntil = time.Time{}
	_ = os.Remove(filepath.Join(k.DataDir, file))
	k.mu.Unlock()
	return k.Resolve(true, true)
}

// ensureLocalProbe executes the local sing-box version probe outside k.mu and
// coalesces concurrent probes for the same probeEpoch so callers do not block
// unrelated lock holders or spawn duplicate subprocesses.
func (k *Resolver) ensureLocalProbe(refresh bool) {
	k.mu.Lock()
	if !refresh && k.checked {
		k.mu.Unlock()
		return
	}
	if call := k.localProbe; call != nil && call.epoch == k.probeEpoch {
		k.mu.Unlock()
		<-call.done
		return
	}
	epoch := k.probeEpoch
	bin := k.Config.SingBoxBin
	fn := k.probeFn
	if fn == nil {
		fn = probe
	}
	call := &localProbeCall{epoch: epoch, done: make(chan struct{})}
	k.localProbe = call
	k.mu.Unlock()

	res := fn(bin)

	k.mu.Lock()
	if k.probeEpoch == epoch {
		k.local = res
		k.checked = true
	}
	if k.localProbe == call {
		k.localProbe = nil
	}
	k.mu.Unlock()
	close(call.done)
}

// CachedFeature compares drafts with the last confirmed target state. Expiry
// alone is not a capability change. Never probe or use this for rendering.
func (k *Resolver) CachedFeature(id string) bool {
	return api.Obj(k.snapshot(false, true)["effective_map"])[id] == true
}

// CachedCompat reads only saved settings and the last confirmed capability
// record. An independent resolver never waits for an in-flight live probe.
func CachedCompat(s *api.State) api.M {
	k := Resolver{State: s, Drivers: &gwdriver.Manager{State: s}}
	return Compat(k.snapshot(false, true))
}

func (k *Resolver) snapshot(refresh, cachedOnly bool) api.M {
	if !cachedOnly {
		k.ensureLocalProbe(refresh)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	rt := k.Runtime()
	key := k.key(rt)
	// The draft resolver has no live server handle. Use the same endpoint
	// identity as the embedded driver when reading its persisted record.
	if cachedOnly && k.Config.Embedded && rt.GatewayDriver == "native_agent" && rt.GatewayCtlURL == "" && rt.DeploymentMode != "client_only" {
		key = "native_agent::in-process"
	}
	var p api.M
	// Older panel builds accidentally persisted their own binary as a
	// gateway probe. Never promote those records or local compilation tags.
	if store.ReadJSON(k.DataDir, file, &p) != nil || api.S(p, "cache_key") != key || api.S(p, "source") == "local_panel" {
		p = nil
	}
	localMap := k.local
	p, warning, hasStandby := k.poolCaps(p)
	source := api.Or(api.S(p, "source"), "native_agent_live")
	detected, _ := version(api.S(p, "detected_version"))
	eff := detected
	override := api.Or(rt.TargetSingBoxVersion, "auto")
	expired := !cachedOnly && p != nil && expiredProbe(p)
	stale := expired
	if ver, _ := version(override); ver != "" {
		eff = ver
		source = "manual_override"
		stale = false
	} else if eff == "" || rt.DeploymentMode == "client_only" {
		eff = "1.12.0"
		source = "safe_baseline_112"
		stale = false
		p = nil
	}
	if hasStandby && detected != "" {
		_, actual := version(detected)
		_, requested := version(eff)
		if slices.Compare(actual[:], requested[:]) < 0 {
			eff = detected
		}
	}
	_, v := version(eff)
	profile := "legacy"
	if v[0] > 1 || v[0] == 1 && v[1] > 14 {
		profile = "v1.14+"
	} else if v[0] == 1 && v[1] >= 11 {
		profile = fmt.Sprintf("v1.%d", v[1])
	}
	tags := api.Strings(p["tags"])
	known := p["tags_known"] == true
	hints := api.Obj(p["runtime_hints"])
	if hints == nil {
		hints = api.M{}
	}
	hints["ruleset_seed_dir_ready"] = len(api.Obj(hints["ruleset_seeds"])) > 0
	mode, engine := k.topology(rt.DeploymentMode, p)
	local, lv := version(api.S(localMap, "detected_version"))
	m := api.M{
		"driver":                      rt.GatewayDriver,
		"deployment_mode":             rt.DeploymentMode,
		"effective_version":           eff,
		"effective_profile":           profile,
		"detected_version":            p["detected_version"],
		"version_override":            override,
		"source":                      source,
		"stale":                       stale,
		"prerelease":                  strings.Contains(eff, "-"),
		"probed_at":                   p["probed_at"],
		"probe_error":                 nil,
		"tags":                        tags,
		"tags_known":                  known,
		"network_mode":                mode,
		"proxy_engine":                engine,
		"runtime_hints":               hints,
		"local_panel_version":         localMap["detected_version"],
		"version_mismatch_with_local": local != "" && (lv[0] != v[0] || lv[1] != v[1]),
	}
	features := api.M{}
	caps := []api.M{}
	unlocked := []string{}
	summary := map[string]int{"tier_a_active": 0, "tier_b_supported": 0, "tier_b_enabled": 0, "tier_c_total": 0, "tier_c_supported": 0, "locked_count": 0}
	for _, spec := range specs {
		c := maps.Clone(spec)
		id := api.S(c, "id")
		_, minimum := version(api.S(c, "min_version"))
		verOK := slices.Compare(v[:], minimum[:]) >= 0
		// An override may cap compatibility, but cannot grant a feature
		// absent on the actual gateway (or on an unprobed target).
		if id == "tailscale_endpoint" || id == "ruleset_initial_path" || id == "snell_outbound" {
			actual, av := version(detected)
			verOK = verOK && !expired && rt.DeploymentMode != "client_only" && slices.Compare(av[:], minimum[:]) >= 0 &&
				!strings.HasPrefix(actual, api.S(c, "min_version")+"-")
		}
		tagsOK, runtimeOK := true, true
		for _, t := range api.Strings(c["required_tags"]) {
			tagsOK = tagsOK && known && slices.Contains(tags, t)
		}
		for _, x := range api.Strings(c["required_runtime"]) {
			switch x {
			case "same_l2_neighbor":
				runtimeOK = runtimeOK && mode == "side_router" && rt.DeploymentMode != "client_only"
			case "l3_inbound":
				runtimeOK = runtimeOK && engine == "tun"
			default:
				key := map[string]string{"dhcp_lease_source": "dhcp_lease_files_ready", "libcronet": "has_libcronet", "linux_ktls_module": "kernel_tls_module"}[x]
				runtimeOK = runtimeOK && hints[api.Or(key, x)] == true
			}
		}
		supported := verOK && tagsOK && runtimeOK
		enabled := supported
		c["user_enabled"] = nil
		switch api.S(c, "mode") {
		case "auto_compat":
			if enabled {
				summary["tier_a_active"]++
			}
		case "auto_optimize":
			c["user_enabled"] = rt.KernelFeatureToggles[id]
			enabled = supported && rt.KernelFeatureToggles[id]
			if supported {
				summary["tier_b_supported"]++
			}
			if enabled {
				summary["tier_b_enabled"]++
			}
		default:
			summary["tier_c_total"]++
			if supported {
				summary["tier_c_supported"]++
			} else {
				summary["locked_count"]++
			}
		}
		code, reason := "ok", "已满足全部条件"
		switch {
		case !verOK && (id == "tailscale_endpoint" || id == "ruleset_initial_path" || id == "snell_outbound") && (expired || detected == ""):
			code, reason = "probe_required", "请刷新网关内核探测"
		case !verOK:
			code, reason = "version_too_low", "最低要求 "+api.S(c, "min_version")
		case !tagsOK:
			code, reason = "missing_tags", "缺少编译标签 "+strings.Join(api.Strings(c["required_tags"]), ", ")
		case !runtimeOK:
			code, reason = "runtime_unmet", "运行前提未满足"
			if slices.Contains(api.Strings(c["required_runtime"]), "same_l2_neighbor") {
				code = "topology_incompatible"
			}
		case !enabled:
			code, reason = "disabled_by_user", "未开启"
		}
		if supported && c["mode"] != "auto_compat" {
			unlocked = append(unlocked, id)
		}
		features[id] = enabled
		c["reason_code"] = code
		c["reason"] = reason
		c["supported"] = supported
		c["effective_enabled"] = enabled
		c["tags_supported"] = tagsOK
		c["version_supported"] = verOK
		c["runtime_supported"] = runtimeOK
		caps = append(caps, c)
	}
	if warning != "" {
		m["version_drift_warning"] = warning
	}
	m["effective_map"] = features
	m["capabilities"] = caps
	m["summary"] = summary
	m["unlocked_features"] = unlocked
	return m
}

func Summary(m api.M) api.M {
	return api.Copy(m, "driver", "effective_version", "effective_profile", "detected_version", "version_override", "source", "stale", "tags_known", "version_mismatch_with_local", "version_drift_warning", "unlocked_features", "summary")
}

func Compat(m api.M) api.M {
	sem, v := version(api.S(m, "effective_version"))
	return api.M{
		"semver":           sem,
		"major":            v[0],
		"minor":            v[1],
		"patch":            v[2],
		"driver":           m["driver"],
		"source":           m["source"],
		"detected_version": m["detected_version"],
		"stale":            m["stale"],
		"profile":          m["effective_profile"],
		"tags_known":       m["tags_known"],
		"tags":             m["tags"],
		"features":         m["effective_map"],
		"options":          api.Copy(api.Obj(m["runtime_hints"]), "ruleset_seeds"),
	}
}
