package publish

import (
	"context"
	"errors"
	"maps"
	"os"
	"time"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/subdelivery"
)

func (s *Service) standbys(ctx context.Context, sha string, raw []byte, spec *fallbackspec.Spec, validate, private bool) (api.M, string) {
	results := api.M{}
	if len(s.peers) == 0 {
		return results, ""
	}
	timeout := 30 * time.Second
	if validate {
		timeout = 10 * time.Second
	}
	clean, err := remoteaccess.StandbyBase(raw)
	if err != nil || len(clean) == 0 {
		return results, "无法移除远端备机的远程接入配置，请检查后重新发布"
	}
	rows := gwdriver.Each(ctx, s.peers, timeout, func(ctx context.Context, g gwdriver.GatewayEntry) api.M {
		rec := api.M{"ok": false, "sha": sha, "status": "pending_sync", "config_sha256": digest(clean)}
		if private {
			rec["remote_access_omitted_non_uds"] = true
		}
		if g.Maintenance {
			rec["error"] = "维护中，恢复后请补发配置"
			return rec
		}
		if !validate && s.unavailable[g.ID] {
			rec["error"] = gwdriver.ErrOffline.Error()
			return rec
		}
		d := s.Drivers.For(g.Runtime(s.Runtime()))
		var e error
		if validate {
			e = d.Validate(ctx, clean)
		} else {
			e = d.(gwdriver.FallbackApplier).ApplyWithFallback(ctx, sha, clean, spec)
		}
		if errors.Is(e, gwdriver.ErrOffline) {
			rec["error"] = gwdriver.ErrOffline.Error()
			return rec
		}
		if e != nil {
			rec["status"] = "out_of_sync"
			rec["error"] = "备用网关拒绝了配置，请检查版本和配置后重新发布"
			return rec
		}
		rec["ok"], rec["status"] = true, "synced"
		if !validate {
			rec["applied_at"] = api.Now()
		}
		return rec
	})
	failure := ""
	for i, g := range s.peers {
		results[g.ID] = rows[i]
		if rows[i]["status"] == "out_of_sync" {
			failure = g.Name + "（" + g.ID + "）" + api.S(rows[i], "error")
		}
	}
	return results, failure
}

func (s *Service) liveBase(m api.M) ([]byte, error) {
	s.Live.RLock()
	var raw []byte
	if s.PrivateIsolation() {
		raw = remoteaccess.StandbyArtifact(s.State, m)
	} else {
		raw = subdelivery.Verified(s.State, m, "singbox")
	}
	s.Live.RUnlock()
	if raw == nil {
		return nil, os.ErrInvalid
	}
	raw, err := devices.Overlay(s.State, raw)
	if err != nil {
		return nil, err
	}
	return remoteaccess.RecheckGateway(raw, s.Kernel)
}

func (s *Service) recordPeers(m, peers api.M, primaryHash string) error {
	s.Live.Lock()
	defer s.Live.Unlock()
	live := s.Manifest()
	if live == nil || live["commit_sha"] != m["commit_sha"] || !s.validSelectorGeneration() {
		return os.ErrInvalid
	}
	syncs := api.Obj(live["gateway_syncs"])
	if syncs == nil {
		syncs = api.M{}
	}
	if primaryHash != "" {
		primary := maps.Clone(api.Obj(live["gateway_sync"]))
		if primary == nil {
			return os.ErrInvalid
		}
		primary["config_sha256"] = primaryHash
		live["gateway_sync"] = primary
	}
	syncs[gwdriver.PrimaryID] = live["gateway_sync"]
	for k, v := range peers {
		syncs[k] = v
	}
	live["gateway_syncs"] = syncs
	return s.SaveSync(live)
}

func (s *Service) ReapplyStandby(ctx context.Context, g gwdriver.GatewayEntry) error {
	s = s.bound()
	if s.busy != nil {
		if !s.busy.CompareAndSwap(false, true) {
			return os.ErrInvalid
		}
		defer s.busy.Store(false)
	}
	if s.AdminLocked() || !g.Enabled || g.Maintenance || g.Role != "standby" {
		return os.ErrInvalid
	}
	m := s.Manifest()
	raw, err := s.liveBase(m)
	if err != nil {
		return err
	}
	s.peers = []gwdriver.GatewayEntry{g}
	sha := api.S(m, "commit_sha")
	if check, why := s.standbys(ctx, sha, raw, nil, true, s.PrivateIsolation()); why != "" || api.Obj(check[g.ID])["ok"] != true {
		return os.ErrInvalid
	}
	res, why := s.standbys(ctx, sha, raw, s.loadLiveFallbackSpec(raw), false, s.PrivateIsolation())
	if s.recordPeers(m, res, "") != nil || why != "" || api.Obj(res[g.ID])["ok"] != true {
		return os.ErrInvalid
	}
	return nil
}
