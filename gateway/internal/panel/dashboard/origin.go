package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/routetrace"
)

func (s *Service) setOrigin(r *http.Request, body api.M) (api.M, *api.Failure) {
	lat, latOK := body["lat"].(float64)
	lng, lngOK := body["lng"].(float64)
	g := entry{key: origin, code: strings.ToUpper(api.S(body, "country_code")), country: api.S(body, "country"),
		city: api.S(body, "city"), lat: &lat, lng: &lng, source: "manual"}
	var validation api.Validation
	validation.String(body, "city", true, 1, 64)
	validation.String(body, "country", false, 0, 64)
	validation.String(body, "country_code", false, 0, 2)
	if len(validation) > 0 || !latOK || !lngOK || !validCoords(g.lat, g.lng) || g.city == "" || !safeGeo(g) {
		return api.Fail(422, "请提供有效的城市和起点坐标")
	}
	updated, err := s.write(r.Context(), nil, []entry{g})
	if err != nil {
		return api.Fail(503, "无法保存网关起点")
	}
	return g.view(updated), nil
}

func (s *Service) clearOrigin(ctx, panel context.Context) (api.M, *api.Failure) {
	if s.db == nil {
		return api.Fail(503, "网关起点缓存不可用")
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM node_geo_cache WHERE cache_key=?", origin); err != nil {
		return api.Fail(503, "无法清除网关起点")
	}
	s.calibrationMu.Lock()
	s.lastAttempt = time.Time{}
	s.calibrationMu.Unlock()
	return api.M{"cleared": true, "recalibrating": s.EnsureOriginCalibrated(panel)}, nil
}

func (s *Service) traceAvailable(rt config.Runtime) bool {
	return s.Kernel != nil && rt.DeploymentMode != "client_only" && rt.GatewayDriver == "native_agent" &&
		s.For(rt).Metadata()["control_available"] == true && s.Kernel.NextTraceAvailable()
}

// EnsureOriginCalibrated schedules at most one trace, owned by the panel
// lifetime rather than the HTTP request that noticed the missing origin.
func (s *Service) EnsureOriginCalibrated(ctx context.Context) bool {
	rt, _ := s.Select("")
	return s.traceAvailable(rt) && s.startCalibration(ctx, rt)
}

func (s *Service) startCalibration(ctx context.Context, rt config.Runtime) bool {
	if s.db == nil || ctx.Err() != nil {
		return false
	}
	s.calibrationMu.Lock()
	defer s.calibrationMu.Unlock()
	if s.calibrating != nil {
		return true
	}
	if time.Since(s.lastAttempt) < 30*time.Minute {
		return false
	}
	s.calibrating = make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		failed := s.needsOrigin(ctx) && !s.calibrate(ctx, rt)
		s.calibrationMu.Lock()
		if failed {
			s.lastAttempt = time.Now()
		}
		close(s.calibrating)
		s.calibrating = nil
		s.calibrationMu.Unlock()
	}()
	return true
}

func (s *Service) calibrate(ctx context.Context, rt config.Runtime) bool {
	// Use only the gateway's existing hop metadata. No separate location lookup.
	reply, err := s.ForCurrent(rt).Call(ctx, "POST", "/v1/probe/trace", api.M{
		"target": "223.5.5.5", "protocol": "icmp", "max_hops": 6, "queries": 1,
	})
	if err != nil || ctx.Err() != nil {
		return false
	}
	var trace routetrace.RouteTraceResult
	raw, err := json.Marshal(reply)
	if err != nil || json.Unmarshal(raw, &trace) != nil || len(trace.Hops) > 6 {
		return false
	}
	return s.recordTrace(ctx, "", trace)
}
