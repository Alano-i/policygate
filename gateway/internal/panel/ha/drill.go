package ha

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
)

type DrillRequest struct {
	Target  string `json:"target_gateway_id"`
	Revert  *bool  `json:"revert_after_verify"`
	Timeout int    `json:"verify_timeout_sec"`
}
type DrillResult struct {
	OK           bool   `json:"ok"`
	Passed       bool   `json:"drill_passed"`
	Reverted     bool   `json:"reverted"`
	FailoverMS   int64  `json:"failover_ms"`
	SwitchbackMS int64  `json:"switchback_ms"`
	Error        string `json:"error,omitempty"`
}

// Round elapsed drill steps up to whole milliseconds. Zero is reserved
// for a step that was never reached, even on sub-millisecond LAN handoffs.
func drillMillis(elapsed time.Duration) int64 {
	return (elapsed + time.Millisecond - time.Nanosecond).Milliseconds()
}

func probeDNS(ctx context.Context, ip string) error {
	code, answers, e := gateway.LookupDNS(ctx, net.JoinHostPort(ip, "53"), "example.com", false)
	if e != nil || code != "NOERROR" || len(answers) == 0 {
		return errors.New("浮动 VIP DNS 查询失败")
	}
	fake := netip.MustParsePrefix("198.18.0.0/15")
	for _, a := range answers {
		if fake.Contains(netip.MustParseAddr(a)) {
			return errors.New("浮动 VIP DNS 返回了 FakeIP")
		}
	}
	return nil
}
func (s *Service) verify(ctx context.Context, c Config, g gwdriver.GatewayEntry, clash bool) error {
	lan := false
	for _, v := range c.VIPBindings {
		if v.Role == "lan" {
			lan = true
			ip, _, _ := strings.Cut(v.VIPCIDR, "/")
			if e := s.ProbeDNS(ctx, ip); e != nil {
				return errors.New("LAN 浮动 VIP DNS 验证失败")
			}
		}
	}
	if !lan {
		return errors.New("演练需要配置 LAN 浮动 VIP")
	}
	if clash && g.APIURL != "" {
		req, e := gwdriver.Request(ctx, "GET", g.APIURL+"/version", nil)
		var version api.M
		if e == nil {
			req.Header = gwdriver.Bearer(g.APISecret)
			e = gwdriver.JSON(gwdriver.Client(3*time.Second), req, &version)
		}
		if e != nil || api.S(version, "version") == "" {
			return errors.New("备用网关监控接口探测失败")
		}
	}
	return nil
}
func (s *Service) waitOwner(ctx context.Context, c Config, g gwdriver.GatewayEntry) error {
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		if n := s.node(ctx, g); n.owns(c) && n.LocalHealthy {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("等待浮动 VIP 绑定超时")
		case <-ticker.C:
		}
	}
}
func (s *Service) recoverPrimary(c Config, p []gwdriver.GatewayEntry, verify bool) (bool, error) {
	// Recovery must survive a lost Panel HTTP client. Never force an owner
	// when the standby has not acknowledged release.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n := s.node(ctx, p[0])
	if verify && n.owns(c) && n.LocalHealthy {
		return true, s.verify(ctx, c, p[0], false)
	}
	// A healthy shadow cannot promote. Do not release the only live owner.
	if !n.ready(c) || (n.State != "standby" && !(verify && n.State == "failover_test")) {
		return false, errors.New("主网关未就绪，已保留当前承载节点")
	}
	if e := s.action(ctx, p[1], "yield"); e != nil {
		return false, errors.New("备用网关未确认释放 VIP，请检查两端状态")
	}
	// If the release datagram was lost, the next standby heartbeat can
	// still clear the primary's peer-active check during the recovery window.
	for s.action(ctx, p[0], "promote") != nil {
		select {
		case <-ctx.Done():
			return false, errors.New("等待主网关接管 VIP 超时，请检查两端状态")
		case <-time.After(200 * time.Millisecond):
		}
	}
	if e := s.waitOwner(ctx, c, p[0]); e != nil {
		return false, e
	}
	if verify {
		return true, s.verify(ctx, c, p[0], false)
	}
	return true, nil
}
func (s *Service) drill(ctx context.Context, c Config, p []gwdriver.GatewayEntry, req DrillRequest) (DrillResult, int) {
	var result DrillResult
	if req.Timeout == 0 {
		req.Timeout = 8
	}
	if req.Timeout < 1 || req.Timeout > 15 || req.Target != "" && req.Target != p[1].ID {
		result.Error = "演练目标或验证时限无效"
		return result, 400
	}
	if !slices.ContainsFunc(c.VIPBindings, func(v gateway.VIPBinding) bool { return v.Role == "lan" }) {
		result.Error = "演练需要配置 LAN 浮动 VIP"
		return result, 409
	}
	snaps := s.snapshots(ctx, p)
	primary, standby := snaps[0].node, snaps[1].node
	if !c.Enabled || !primary.owns(c) || !primary.LocalHealthy || !primary.WitnessOK || primary.ReloadHold || standby.State != "standby" || !standby.ready(c) || !synced(c, snaps[0], snaps[1]) {
		result.Error = "请确认主网关持有全部 VIP，且备机健康、策略与 DNS 已同步"
		return result, 409
	}
	id := uint64(time.Now().UnixNano()) & ((1 << 53) - 1)
	start := time.Now()
	verify, cancel := context.WithTimeout(ctx, time.Duration(req.Timeout)*time.Second)
	defer cancel()
	err := s.call(verify, p[0], "POST", "ha/action", gateway.HAAction{Action: "drill_yield", DrillID: id, AutoRevertSec: 20}, nil)
	if err != nil {
		err = errors.New("主网关演练交接失败")
	} else if err = s.waitOwner(verify, c, p[1]); err == nil {
		result.FailoverMS = drillMillis(time.Since(start))
		err = s.verify(verify, c, p[1], true)
	}
	if err == nil && req.Revert != nil && !*req.Revert {
		commit, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		if s.call(commit, p[0], "POST", "ha/action", gateway.HAAction{Action: "drill_commit", DrillID: id}, nil) == nil {
			result.OK = true
			result.Passed = true
			return result, 200
		}
		err = errors.New("演练提交失败")
	}
	start = time.Now()
	reverted, recoveryErr := s.recoverPrimary(c, p, true)
	result.Reverted = reverted
	result.SwitchbackMS = drillMillis(time.Since(start))
	if e := errors.Join(err, recoveryErr); e != nil {
		result.Error = e.Error()
		return result, 200
	}
	result.OK = true
	result.Passed = true
	return result, 200
}
