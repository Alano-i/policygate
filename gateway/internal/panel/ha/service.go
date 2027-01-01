package ha

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

type Node struct {
	GatewayID string `json:"gateway_id"`
	Online    bool   `json:"online"`
	gateway.HAStatus
}
type Status struct {
	Config           Config     `json:"config"`
	ActiveID         string     `json:"active_gateway_id"`
	Gateways         []Node     `json:"gateways"`
	Degraded         bool       `json:"degraded"`
	DegradedReason   string     `json:"degraded_reason"`
	FlapDamped       bool       `json:"flap_damped"`
	LastTransitionAt *time.Time `json:"last_transition_at"`
}
type Service struct {
	manager    *gwdriver.Manager
	ctx        context.Context
	op         sync.Mutex
	once       sync.Once
	config     atomic.Pointer[Config]
	cache      atomic.Pointer[Status]
	activating atomic.Bool
	Begin      func() (func(), bool)
	Notify     func(cluster, event, message string)
	ProbeDNS   func(context.Context, string) error
}

func (s *Service) ProtectsGateway(id string) bool {
	activating := s.activating.Load()
	c := s.config.Load()
	return (activating || c.Enabled) && (id == gwdriver.PrimaryID || id == c.StandbyID)
}

func New(ctx context.Context, m *gwdriver.Manager, notify func(string, string, string)) *Service {
	s := &Service{manager: m, Notify: notify, ctx: ctx, ProbeDNS: probeDNS}
	m.SetActiveResolver(func() string {
		st := s.cache.Load()
		if st != nil && st.Config.Enabled {
			return st.ActiveID
		}
		return ""
	})
	s.Reload()
	return s
}
func (s *Service) Reload() {
	s.op.Lock()
	defer s.op.Unlock()
	var c Config
	e := store.ReadJSON(s.manager.SecretsDir, fileName, &c)
	bad := !os.IsNotExist(e) && (e != nil || c.validate() != nil)
	if e != nil || bad {
		c = Config{}
		c.defaults()
	}
	s.config.Store(&c)
	st := Status{Config: c.public(), Gateways: []Node{}, Degraded: bad}
	if bad {
		st.DegradedReason = "高可用配置损坏，请检查备份。"
	}
	s.cache.Store(&st)
	if c.Revision != 0 {
		s.start()
	}
}

// No background work or remote requests until a cluster has been saved.
func (s *Service) start() {
	s.once.Do(func() {
		go func() {
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-s.ctx.Done():
					return
				case <-t.C:
					s.refresh(s.ctx)
				}
			}
		}()
	})
}
func object(v any) api.M {
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(v)
	var m api.M
	_ = json.Unmarshal(b, &m)
	return m
}
func (s *Service) call(ctx context.Context, g gwdriver.GatewayEntry, method, path string, body, out any) error {
	d := s.manager.ForCurrent(g.Runtime(s.manager.Runtime()))
	m, e := d.Call(ctx, method, "/v1/"+path, object(body))
	if e != nil {
		return e
	}
	if out == nil {
		return nil
	}
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, out)
}
func (s *Service) node(ctx context.Context, g gwdriver.GatewayEntry) Node {
	n := Node{GatewayID: g.ID}
	n.Online = s.call(ctx, g, "GET", "ha/status", nil, &n.HAStatus) == nil && n.State != ""
	if n.VIPBindings == nil {
		n.VIPBindings = []gateway.BoundVIP{}
	}
	return n
}
func (n Node) matches(c Config, bound bool) bool {
	if !n.Online || n.NodeID != n.GatewayID || n.ConfigGen != c.Revision || len(n.VIPBindings) != len(c.VIPBindings) || len(c.VIPBindings) == 0 {
		return false
	}
	want := make(map[gateway.VIPBinding]bool, len(c.VIPBindings))
	for _, v := range c.VIPBindings {
		want[v] = true
	}
	for _, v := range n.VIPBindings {
		if v.Bound != bound || !want[v.VIPBinding] {
			return false
		}
		delete(want, v.VIPBinding)
	}
	return true
}
func (n Node) owns(c Config) bool { return n.State == "active" && n.matches(c, true) }
func (n Node) ready(c Config) bool {
	return n.LocalHealthy && n.WitnessOK && !n.ReloadHold && !strings.Contains(n.LastError, "HA_CONFIG_MISMATCH") && n.matches(c, false)
}
func (s *Service) refresh(ctx context.Context) {
	previous := s.cache.Load()
	cfg := s.config.Load()
	c := *cfg
	if c.Revision == 0 {
		return
	}
	p, e := s.members(c)
	st := Status{Config: c.public(), Gateways: []Node{}}
	var owners int
	if e != nil {
		st.DegradedReason = e.Error()
	} else {
		st.Gateways = gwdriver.Each(ctx, p, 1500*time.Millisecond, s.node)
		for _, n := range st.Gateways {
			st.FlapDamped = st.FlapDamped || n.FlapDamped
			if n.LastTransitionAt != nil && (st.LastTransitionAt == nil || n.LastTransitionAt.After(*st.LastTransitionAt)) {
				st.LastTransitionAt = n.LastTransitionAt
			}
			if !n.Online {
				st.DegradedReason = n.GatewayID + " 控制口离线，请检查网络。"
			} else if !n.LocalHealthy || !n.WitnessOK || n.ConfigGen != c.Revision {
				st.DegradedReason = n.GatewayID + " 服务健康、主路由仲裁或配置版本异常，请运行预检。"
			} else if c.Enabled && n.State == "shadow_standby" {
				st.DegradedReason = n.GatewayID + " 仍处于待命热备，请停用后重新预检。"
			} else if n.State == "maintenance_drain" {
				st.DegradedReason = n.Warning
			}
			if c.Enabled && n.owns(c) {
				st.ActiveID = n.GatewayID
				owners++
			}
		}
		if c.Enabled && owners != 1 {
			st.ActiveID = ""
			st.DegradedReason = "无法确认哪台网关持有浮动 VIP，请检查两端状态。"
		}
		if len(p) < 2 {
			st.DegradedReason = "网关池缺少备用网关 " + c.StandbyID + "，请先恢复网关池配置。"
		}
	}
	st.Degraded = st.DegradedReason != ""
	// An older poll must never overwrite a new configuration or action result.
	if s.config.Load() != cfg || !s.cache.CompareAndSwap(previous, &st) {
		return
	}
	old := previous
	if !c.Enabled || s.Notify == nil {
		return
	}
	if st.ActiveID != "" && old != nil && old.ActiveID != st.ActiveID && (old.ActiveID != "" || st.ActiveID != gwdriver.PrimaryID) {
		s.Notify(c.ClusterID, "ha_failover", "浮动 VIP 已切至 "+st.ActiveID+"。")
	}
	if st.FlapDamped {
		s.Notify(c.ClusterID, "ha_flapping", "近期切换频繁，已暂停自动抢回，可手动切回主网关。")
	}
	if len(st.Gateways) < 2 || !st.Gateways[1].Online {
		s.Notify(c.ClusterID, "ha_standby_offline", "备用网关离线，请检查控制口连接。")
	}
}
func (s *Service) action(ctx context.Context, g gwdriver.GatewayEntry, action string) error {
	return s.call(ctx, g, "POST", "ha/action", gateway.HAAction{Action: action}, nil)
}
func (s *Service) configure(ctx context.Context, c Config) error {
	old := s.config.Load()
	if old.Enabled {
		return errors.New("请先停用高可用再改配置")
	}
	p, e := s.candidates(c)
	if e != nil {
		return e
	}
	c.defaults()
	c.Enabled = false
	c.Revision = old.Revision + 1
	c.StandbyID = p[1].ID
	if c.ClusterID == "" {
		c.ClusterID = old.ClusterID
	}
	if c.ClusterID == "" {
		c.ClusterID = randomHex(16)
	}
	if c.ClusterPSK == "" {
		c.ClusterPSK = old.ClusterPSK
	}
	if c.ClusterPSK == "" {
		c.ClusterPSK = randomHex(32)
	}
	if e = c.validate(); e != nil {
		return e
	}
	ips := gwdriver.Each(ctx, p, 3*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) string {
		var info api.M
		if s.call(ctx, g, "GET", "info", nil, &info) != nil {
			return ""
		}
		return address(info, g)
	})
	if ips[0] == "" || ips[1] == "" || ips[0] == ips[1] {
		return errors.New("请检查两端控制口，并确保主备使用不同的固定局域网 IP")
	}
	if e = s.save(c); e != nil {
		return e
	}
	for i, g := range p {
		if s.call(ctx, g, "PUT", "ha/config", nodeConfig(c, g, ips[1-i]), nil) != nil {
			return errors.New("配置已保存，但同步到网关未完成，检查连接后请重新保存")
		}
	}
	return nil
}
