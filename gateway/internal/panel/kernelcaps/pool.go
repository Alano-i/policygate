package kernelcaps

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func memberFile(id string) string { return "cache/gateway_kernel_" + id + ".json" }

// RecordMember receives the same /info already read by the status loop.
// Never replace the primary's network topology with a standby's addresses.
func (k *Resolver) RecordMember(g gwdriver.GatewayEntry, info api.M) {
	if k.Drivers == nil {
		return
	}
	v := api.Obj(info["singbox"])
	version, _ := version(api.S(v, "version"))
	if version == "" {
		return
	}
	rt := g.Runtime(k.Runtime())
	rec := api.M{"driver": g.Driver, "source": "native_agent_live", "cache_key": k.key(rt), "detected_version": version, "tags_known": true, "tags": api.Strings(v["tags"]), "probed_at": api.Now(), "probed_epoch": time.Now().Unix(), "runtime_hints": api.Copy(api.Obj(api.Default(v["runtime"], info["runtime"])), "ruleset_seeds", "dhcp_lease_files_ready", "has_libcronet", "kernel_tls_module")}
	k.mu.Lock()
	defer k.mu.Unlock()
	_ = store.WriteJSON(filepath.Join(k.DataDir, memberFile(g.ID)), rec)
}

func (k *Resolver) probeMembers(refresh bool) {
	if k.Drivers == nil {
		return
	}
	targets := k.Drivers.Targets(false)
	if len(targets) < 2 {
		return
	}
	gwdriver.Each(context.Background(), targets[1:], 4*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) bool {
		if g.Maintenance {
			return false
		}
		rt := g.Runtime(k.Runtime())
		var p api.M
		if !refresh && store.ReadJSON(k.DataDir, memberFile(g.ID), &p) == nil && p["cache_key"] == k.key(rt) && !expiredProbe(p) {
			return true
		}
		info, err := k.Drivers.For(rt).Call(ctx, "GET", "/v1/info", nil)
		if err == nil {
			k.RecordMember(g, info)
		}
		return err == nil
	})
}

func intersect(p, peer api.M) api.M {
	out := maps.Clone(p)
	if out == nil {
		out = api.M{}
	}
	_, base := version(api.S(p, "detected_version"))
	raw, v := version(api.S(peer, "detected_version"))
	if raw == "" {
		raw, v = version("1.12.0")
	}
	if slices.Compare(v[:], base[:]) < 0 {
		out["detected_version"] = raw
	}
	tags := slices.Clone(api.Strings(p["tags"]))
	out["tags"] = slices.DeleteFunc(tags, func(tag string) bool { return !slices.Contains(api.Strings(peer["tags"]), tag) })
	out["tags_known"] = p["tags_known"] == true && peer["tags_known"] == true
	hints := maps.Clone(api.Obj(p["runtime_hints"]))
	other := api.Obj(peer["runtime_hints"])
	for key, value := range hints {
		if value == true && other[key] != true {
			delete(hints, key)
		}
	}
	seeds := maps.Clone(api.Obj(hints["ruleset_seeds"]))
	for key, value := range seeds {
		if api.Obj(other["ruleset_seeds"])[key] != value {
			delete(seeds, key)
		}
	}
	if hints != nil {
		hints["ruleset_seeds"] = seeds
	}
	out["runtime_hints"] = hints
	return out
}

func (k *Resolver) poolCaps(p api.M) (api.M, string, bool) {
	if k.Drivers == nil {
		return p, "", false
	}
	targets := k.Drivers.Targets(false)
	if len(targets) < 2 {
		return p, "", false
	}
	hasStandby := false
	warning := ""
	rt := k.Runtime()
	if p == nil {
		var primary api.M
		if store.ReadJSON(k.DataDir, memberFile(gwdriver.PrimaryID), &primary) == nil && primary["cache_key"] == k.key(rt) {
			p = primary
		}
	}
	for _, g := range targets[1:] {
		if g.Maintenance {
			continue
		}
		hasStandby = true
		var peer api.M
		if store.ReadJSON(k.DataDir, memberFile(g.ID), &peer) != nil || peer["cache_key"] != k.key(g.Runtime(rt)) {
			peer = nil
		}
		if peer == nil || p["detected_version"] != peer["detected_version"] {
			warning = "多台网关 sing-box 版本不一致或尚未探测，已按最低共同能力生成配置"
		}
		p = intersect(p, peer)
	}
	return p, warning, hasStandby
}
