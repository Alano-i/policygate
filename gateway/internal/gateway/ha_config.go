package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	HAModeDisabled = "disabled"
	HAModeShadow   = "shadow_standby"
	HAModeActive   = "active_standby"
)

type VIPBinding struct {
	Iface   string `json:"iface"`
	VIPCIDR string `json:"vip_cidr"`
	Role    string `json:"role"`
}

func (v VIPBinding) ip() netip.Addr { p, _ := netip.ParsePrefix(v.VIPCIDR); return p.Addr() }

type HAConfig struct {
	MaintenanceDrain    bool         `json:"maintenance_drain,omitempty"`
	Enabled             bool         `json:"enabled"`
	Mode                string       `json:"mode"`
	ClusterID           string       `json:"cluster_id"`
	ClusterPSK          string       `json:"cluster_psk,omitempty"`
	NodeID              string       `json:"node_id"`
	Role                string       `json:"role"`
	Priority            int          `json:"priority"`
	ListenAddr          string       `json:"listen_addr"`
	PeerAddr            string       `json:"peer_addr"`
	VIPBindings         []VIPBinding `json:"vip_bindings"`
	WitnessIPs          []string     `json:"witness_ips"`
	AdvertiseIntervalMS int          `json:"advertise_interval_ms"`
	DeadIntervalMS      int          `json:"dead_interval_ms"`
	ReloadHoldSec       int          `json:"reload_hold_sec"`
	Preempt             bool         `json:"preempt"`
	PreemptDelaySec     int          `json:"preempt_delay_sec"`
	ConfigGen           uint64       `json:"config_gen"`
}

func (c *HAConfig) Defaults() {
	if c.Mode == "" {
		c.Mode = HAModeDisabled
		if c.Enabled {
			c.Mode = HAModeShadow
		}
	}
	if c.ListenAddr == "" {
		c.ListenAddr = ":5394"
	}
	if c.AdvertiseIntervalMS == 0 {
		c.AdvertiseIntervalMS = 1000
	}
	if c.DeadIntervalMS == 0 {
		c.DeadIntervalMS = 3000
	}
	if c.ReloadHoldSec == 0 {
		c.ReloadHoldSec = 10
	}
	if c.PreemptDelaySec == 0 {
		c.PreemptDelaySec = 300
	}
}
func (c HAConfig) dead() time.Duration { return time.Duration(c.DeadIntervalMS) * time.Millisecond }
func (c HAConfig) hold() time.Duration { return time.Duration(c.ReloadHoldSec) * time.Second }

// Leave room for missed heartbeats, but let the kernel evict a dead owner's VIPs.
func vipLeaseSeconds(c HAConfig) uint32 {
	deadSec := (c.DeadIntervalMS + 999) / 1000
	advSec := max(1, (c.AdvertiseIntervalMS+999)/1000)
	return uint32(max(8, deadSec*2+2, advSec*4))
}

var haIface = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)

func validHAIP(ip netip.Addr) bool { return ip.Is4() && ip.IsGlobalUnicast() && ip.As4()[0] != 0 }
func (c HAConfig) ValidateGroup() error {
	if len(c.VIPBindings) == 0 {
		return errors.New("至少配置一个浮动 VIP")
	}
	seen := map[netip.Addr]bool{}
	for _, v := range c.VIPBindings {
		p, e := netip.ParsePrefix(v.VIPCIDR)
		if e != nil || !validHAIP(p.Addr()) || p.Bits() == 0 || seen[p.Addr()] || !haIface.MatchString(v.Iface) || v.Role != "lan" && v.Role != "transit" {
			return errors.New("请检查 VIP、网卡名和角色，地址需为不重复的 IPv4 CIDR")
		}
		if p.Bits() < 31 {
			mask := uint32(0xffffffff) >> p.Bits()
			host := binary.BigEndian.Uint32(p.Addr().AsSlice()) & mask
			if host == 0 || host == mask {
				return errors.New("浮动 VIP 不能是网段地址或广播地址")
			}
		}
		seen[p.Addr()] = true
	}
	for _, w := range c.WitnessIPs {
		ip, e := netip.ParseAddr(w)
		if e != nil || !validHAIP(ip) || seen[ip] {
			return errors.New("请填独立且有效的 IPv4 主路由仲裁地址")
		}
		seen[ip] = true
	}
	if c.AdvertiseIntervalMS < 250 || c.AdvertiseIntervalMS > 5000 || c.DeadIntervalMS < 1000 || c.DeadIntervalMS > 30000 || c.DeadIntervalMS <= c.AdvertiseIntervalMS || c.ReloadHoldSec < 3 || c.ReloadHoldSec > 15 || c.PreemptDelaySec < 10 || c.PreemptDelaySec > 3600 || c.ConfigGen > 1<<32-1 {
		return errors.New("请检查心跳间隔、超时、重载保护、抢回延时和配置版本")
	}
	return nil
}
func (c HAConfig) Validate() error {
	if !c.Enabled && c.Mode == HAModeDisabled {
		return nil
	}
	if !c.Enabled || c.Mode != HAModeActive && c.Mode != HAModeShadow || strings.TrimSpace(c.ClusterID) == "" || strings.TrimSpace(c.NodeID) == "" || len(strings.TrimSpace(c.ClusterPSK)) < 32 || c.Priority < 1 || c.Priority > 254 || c.Role != "primary" && c.Role != "standby" {
		return errors.New("请检查高可用模式、集群标识、密钥、节点标识、角色与优先级")
	}
	for i, a := range []string{c.ListenAddr, c.PeerAddr} {
		host, port, e := net.SplitHostPort(a)
		n, err := strconv.ParseUint(port, 10, 16)
		if e != nil || err != nil || n == 0 || i == 1 && host == "" {
			return errors.New("请配置有效的心跳监听与对端地址")
		}
	}
	return c.ValidateGroup()
}
func haHash(s string) uint64 { h := sha256.Sum256([]byte(s)); return binary.BigEndian.Uint64(h[:8]) }
func (c HAConfig) VIPGroupHash() uint64 {
	var keys []string
	for _, v := range c.VIPBindings {
		keys = append(keys, v.Iface+"@"+v.VIPCIDR)
	}
	slices.Sort(keys)
	return haHash(strings.Join(keys, "\n"))
}
func haPath(cfg Config) string { return filepath.Join(filepath.Dir(cfg.ConfigPath), "ha-config.json") }
func loadHA(path string) (HAConfig, error) {
	var c HAConfig
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	c.Defaults()
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("读取高可用配置失败: %w", err)
	}
	return c, c.Validate()
}
func saveHA(path string, c HAConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, b, 0600)
}

type VIPBinder interface {
	AddIP(iface, cidr string, validSec uint32) error
	DelIP(iface, cidr string) error
	HasIP(iface, cidr string) (bool, error)
	ListInterfaceIPs(iface string) ([]netip.Prefix, error)
}
type L2Announcer interface {
	AnnounceVIP(iface string, ip netip.Addr) error
	ProbeConflict(ctx context.Context, iface string, ip netip.Addr, ignoreMACs []net.HardwareAddr) (bool, string, error)
	ProbeWitness(ctx context.Context, iface string, targetIP netip.Addr) (bool, error)
}
type vipBinder struct{}
type arpAnnouncer struct{ ctx context.Context }

func (vipBinder) ListInterfaceIPs(name string) ([]netip.Prefix, error) {
	nic, e := net.InterfaceByName(name)
	if e != nil {
		return nil, e
	}
	ips, e := nic.Addrs()
	var out []netip.Prefix
	for _, a := range ips {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out, e
}
func (b vipBinder) HasIP(name, cidr string) (bool, error) {
	ips, e := b.ListInterfaceIPs(name)
	if e != nil {
		return false, e
	}
	p, e := netip.ParsePrefix(cidr)
	if e != nil {
		return false, e
	}
	for _, have := range ips {
		if have.Addr() == p.Addr() && have != p {
			return false, errors.New("同一地址已配置不同前缀长度")
		}
	}
	return slices.Contains(ips, p), nil
}
