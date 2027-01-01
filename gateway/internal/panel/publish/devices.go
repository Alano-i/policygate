package publish

import (
	"context"
	"maps"
	"net/http"
	"os"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
	"policygate/gateway/pkg/render"
)

// Bind edits to the same generation and driver as a normal reapply. Never
// compile the draft here: it may contain unrelated, unpublished changes.
func (s *Service) DeviceCenter(registry *devices.DeviceRegistry) *devices.Center {
	return &devices.Center{Drivers: s.Drivers, DeviceRegistry: registry, Publishing: s.busy, Gateway: s.boostGateway}
}

func (s *Service) boostGateway() devices.Gateway {
	s = s.bound()
	s.Live.RLock()
	defer s.Live.RUnlock()
	m := s.Manifest()
	private := s.PrivateIsolation()
	g := devices.Gateway{}
	var raw []byte
	if private {
		g.Options = remoteaccess.DeviceTargets(s.State, m)
	} else {
		raw = subdelivery.Verified(s.State, m, "singbox")
		g.Options = render.DeviceTargets(raw)
	}
	switch {
	case s.Runtime().DeploymentMode == "client_only":
		g.Unsupported = "仅客户端模式不支持局域网设备临时分流"
	case s.Controller == nil:
		g.Unsupported = "请先配置网关控制端"
	case m == nil || len(g.Options) == 0:
		g.Unsupported = "请先发布有效的网关配置"
	case !s.synced(m):
		g.Unsupported = "请先将已发布配置同步到网关"
	}
	g.Apply = func(ctx context.Context) error {
		if s.poolError != nil || s.AdminLocked() || s.PrivateIsolation() != private || s.Drivers != nil && s.Settings.Generation() != s.generation {
			return os.ErrInvalid
		}
		if private {
			if _, f := s.reapplyPrivate(ctx, m); f != nil {
				return os.ErrInvalid
			}
			return nil
		}
		data, err := devices.Overlay(s.State, raw)
		if err == nil {
			data, err = remoteaccess.RecheckGateway(data, s.Kernel)
		}
		if err != nil || s.Validator != nil && s.Validator.Validate(ctx, data) != nil {
			return os.ErrInvalid
		}
		if s.Drivers != nil && s.Settings.Generation() != s.generation {
			return os.ErrInvalid
		}
		ts, _ := remoteaccess.LoadTailscale(s.SecretsDir)
		data, err = remoteaccess.GatewayConfig(data, ts, api.Obj(m["singbox_compat"]))
		if err != nil {
			return err
		}
		fbSpec := s.loadLiveFallbackSpec(data)
		sha := api.S(m, "commit_sha")
		peers, why := s.standbys(ctx, sha, data, fbSpec, false, false)
		if why != "" {
			return os.ErrInvalid
		}
		if err := s.applyToGateway(ctx, sha, data, fbSpec); err != nil {
			return err
		}
		if len(peers) == 0 {
			return nil
		}
		return s.recordPeers(m, peers, digest(data))
	}
	return g
}

func (s *Service) reapplyPrivate(ctx context.Context, m api.M) (api.M, *api.Failure) {
	s.Live.RLock()
	live, err := store.ReadFile(s.DataDir, "live/policy.yaml")
	s.Live.RUnlock()
	var policy api.M
	if s.Remote == nil || err != nil || yaml.Unmarshal(live, &policy) != nil {
		return api.Fail(http.StatusConflict, "RA_PUBLISH_UNCERTAIN_LOCKED")
	}
	if len(s.peers) > 0 {
		raw, e := s.liveBase(m)
		if e != nil {
			return api.Bad("读取线上配置失败，请重新发布")
		}
		peers, why := s.standbys(ctx, api.S(m, "commit_sha"), raw, s.loadLiveFallbackSpec(raw), false, true)
		if why != "" {
			return api.Fail(502, why)
		}
		// Remote.Reapply commits both records after verifying the primary.
		syncs := api.Obj(m["gateway_syncs"])
		if syncs == nil {
			syncs = api.M{}
		}
		maps.Copy(syncs, peers)
		m["gateway_syncs"] = syncs
	}
	return s.Remote.Reapply(ctx, m, policy)
}
