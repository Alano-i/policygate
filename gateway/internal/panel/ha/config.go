// Package ha orchestrates a pair of gateway agents. VIP ownership and
// emergency takeover never depend on a live Panel.
package ha

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

const fileName = "ha_cluster.json"

type Config struct {
	Schema              int                  `json:"schema_version"`
	ClusterID           string               `json:"cluster_id"`
	ClusterPSK          string               `json:"cluster_psk,omitempty"`
	Enabled             bool                 `json:"enabled"`
	StandbyID           string               `json:"standby_gateway_id"`
	VIPBindings         []gateway.VIPBinding `json:"vip_bindings"`
	WitnessIPs          []string             `json:"witness_ips"`
	HeartbeatPort       int                  `json:"heartbeat_port"`
	AdvertiseIntervalMS int                  `json:"advertise_interval_ms"`
	DeadIntervalMS      int                  `json:"dead_interval_ms"`
	ReloadHoldSec       int                  `json:"reload_hold_sec"`
	Preempt             bool                 `json:"preempt"`
	PreemptDelaySec     int                  `json:"preempt_delay_sec"`
	Revision            uint64               `json:"revision"`
}

func (c Config) public() Config { c.ClusterPSK = ""; return c }
func (c Config) agent() gateway.HAConfig {
	return gateway.HAConfig{ClusterID: c.ClusterID, ClusterPSK: c.ClusterPSK, Enabled: true, Mode: gateway.HAModeShadow, VIPBindings: c.VIPBindings, WitnessIPs: c.WitnessIPs, ListenAddr: fmt.Sprintf(":%d", c.HeartbeatPort), AdvertiseIntervalMS: c.AdvertiseIntervalMS, DeadIntervalMS: c.DeadIntervalMS, ReloadHoldSec: c.ReloadHoldSec, Preempt: c.Preempt, PreemptDelaySec: c.PreemptDelaySec, ConfigGen: c.Revision}
}
func (c *Config) defaults() {
	c.Schema = 1
	if c.HeartbeatPort == 0 {
		c.HeartbeatPort = 5394
	}
	if c.VIPBindings == nil {
		c.VIPBindings = []gateway.VIPBinding{}
	}
	if c.WitnessIPs == nil {
		c.WitnessIPs = []string{}
	}
	a := c.agent()
	a.Defaults()
	c.AdvertiseIntervalMS, c.DeadIntervalMS, c.ReloadHoldSec, c.PreemptDelaySec = a.AdvertiseIntervalMS, a.DeadIntervalMS, a.ReloadHoldSec, a.PreemptDelaySec
}
func randomHex(size int) string {
	b := make([]byte, size)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func (c Config) validate() error {
	if c.Schema != 1 || c.Revision == 0 || strings.TrimSpace(c.ClusterID) == "" || len(c.ClusterID) > 128 || len(strings.TrimSpace(c.ClusterPSK)) < 32 || c.HeartbeatPort < 1 || c.HeartbeatPort > 65535 || !strings.HasPrefix(c.StandbyID, "gw-") || c.StandbyID == gwdriver.PrimaryID {
		return errors.New("请检查集群标识、备用网关、密钥与心跳端口")
	}
	return c.agent().ValidateGroup()
}
func Validate(raw []byte) bool {
	var c Config
	return json.Unmarshal(raw, &c) == nil && c.validate() == nil
}
func (s *Service) save(c Config) error {
	if e := c.validate(); e != nil {
		return e
	}
	if e := store.WriteJSON(filepath.Join(s.manager.SecretsDir, fileName), c); e != nil {
		return errors.New("无法保存高可用配置，请检查目录权限")
	}
	s.config.Store(&c)
	s.cache.Store(&Status{Config: c.public(), Gateways: []Node{}, Degraded: c.Enabled, DegradedReason: "等待网关状态刷新"})
	s.start()
	return nil
}
func (s *Service) candidates(c Config) ([]gwdriver.GatewayEntry, error) {
	p, e := s.manager.Inventory()
	if e != nil {
		return nil, e
	}
	for _, g := range p.Gateways {
		if g.Role == "standby" && g.Enabled && !g.Maintenance && (c.StandbyID == "" || g.ID == c.StandbyID) {
			return []gwdriver.GatewayEntry{p.Gateways[0], g}, nil
		}
	}
	return nil, errors.New("请先在网关池启用一个可用的备用网关")
}

// Keep managing configured agents even if their pool flags drift. Never
// substitute another standby for a missing member of an existing cluster.
func (s *Service) members(c Config) ([]gwdriver.GatewayEntry, error) {
	p, err := s.manager.Inventory()
	if err != nil {
		return nil, err
	}
	for _, g := range p.Gateways {
		if g.Role == "standby" && g.ID == c.StandbyID {
			return []gwdriver.GatewayEntry{p.Gateways[0], g}, nil
		}
	}
	return p.Gateways[:1], nil
}
func address(info api.M, g gwdriver.GatewayEntry) string {
	ip := api.S(api.Obj(info["network_topology"]), "lan_ip")
	if a, e := netip.ParseAddr(ip); e == nil && a.Is4() && !a.IsLoopback() && !a.IsUnspecified() {
		return ip
	}
	u, e := url.Parse(g.CtlURL)
	if e == nil {
		return u.Hostname()
	}
	return ""
}
func nodeConfig(c Config, g gwdriver.GatewayEntry, peer string) gateway.HAConfig {
	a := c.agent()
	a.NodeID, a.Role, a.Priority = g.ID, g.Role, g.Priority
	a.PeerAddr = net.JoinHostPort(peer, strconv.Itoa(c.HeartbeatPort))
	return a
}
