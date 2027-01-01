package devices

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

const boostFile = "device_boosts.json"
const maxBoosts = 64
const clientOnly = "当前为仅客户端模式，无法对局域网设备下发临时分流规则"

type DeviceBoost struct {
	ID         string    `json:"id"`
	SourceIP   string    `json:"source_ip"`
	DisplayIP  string    `json:"display_ip"`
	MAC        string    `json:"mac,omitempty"`
	DeviceName string    `json:"device_name,omitempty"`
	Target     string    `json:"target_outbound"`
	Minutes    int       `json:"duration_minutes"`
	Note       string    `json:"note"`
	Created    time.Time `json:"created_at"`
	Expires    time.Time `json:"expires_at"`
}

type Gateway struct {
	Options     []string
	Unsupported string
	Apply       func(context.Context) error
}

type Center struct {
	Drivers *gwdriver.Manager
	*DeviceRegistry
	Gateway    func() Gateway
	Publishing *atomic.Bool // shared with publish, rollback and reapply
	Enrich     func(context.Context, map[string]M) M
	Closed     func(string)
	mu         sync.RWMutex // overview never observes an unconfirmed edit
}

func (c *Center) Register(m *http.ServeMux) {
	api.Bind(m, "GET /api/devices/overview", c.overview)
	for _, pattern := range []string{"POST /api/devices/boosts", "PATCH /api/devices/boosts/{id}", "DELETE /api/devices/boosts/{id}"} {
		api.Bind(m, pattern, c.change)
	}
}

func prefix(s string) netip.Prefix {
	if a, e := netip.ParseAddr(s); e == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen())
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

func displayIP(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

func readBoosts(root string) ([]DeviceBoost, error) {
	var list []DeviceBoost
	err := store.ReadJSON(root, boostFile, &list)
	if errors.Is(err, os.ErrNotExist) {
		return []DeviceBoost{}, nil
	}
	if err != nil || list == nil || len(list) > maxBoosts {
		return nil, os.ErrInvalid
	}
	for _, b := range list {
		p := prefix(b.SourceIP)
		if p.Bits() <= 0 || b.ID == "" || b.Expires.IsZero() || b.Target == "" {
			return nil, os.ErrInvalid
		}
	}
	return list, nil
}

func active(list []DeviceBoost, now time.Time) []DeviceBoost {
	out := make([]DeviceBoost, 0, len(list))
	for _, b := range list {
		if b.Expires.After(now) {
			out = append(out, b)
		}
	}
	return out
}

// Overlay is also used by the SSH gateway pulling its config during reload.
// It must not acquire the edit lock held by that very same reload.
func Overlay(s *api.State, raw []byte) ([]byte, error) {
	// Leftover gateway state must not affect client-only validation or delivery.
	if s.Runtime().DeploymentMode == "client_only" {
		return raw, nil
	}
	list, e := readBoosts(s.SecretsDir)
	if e != nil {
		return nil, e
	}
	var routes []render.DeviceRoute
	for _, b := range active(list, time.Now()) {
		routes = append(routes, render.DeviceRoute{Source: prefix(b.SourceIP), Target: b.Target})
	}
	return render.WithDeviceRoutes(raw, routes)
}

func minuteValue(v any) int {
	n, ok := v.(float64)
	if !ok || n < 1 || n > 1440 || float64(int(n)) != n {
		return 0
	}
	return int(n)
}

func edit(r *http.Request, body M, list []DeviceBoost, options []string, now time.Time) ([]DeviceBoost, DeviceBoost, bool, *api.Failure) {
	bad := func(msg string) ([]DeviceBoost, DeviceBoost, bool, *api.Failure) {
		return nil, DeviceBoost{}, false, &api.Failure{Status: 400, Detail: msg}
	}
	var b DeviceBoost
	var reload bool
	if r.Method == http.MethodPost {
		p := prefix(api.S(body, "source_ip"))
		if p.Bits() <= 0 {
			return bad("请填写有效的 IP 或非零前缀网段")
		}
		n := minuteValue(body["duration_minutes"])
		if n < 5 {
			return bad("时长应为 5 至 1440 分钟")
		}
		b = DeviceBoost{
			ID: "boost_" + api.ID(), SourceIP: p.String(), DisplayIP: displayIP(p),
			DeviceName: api.S(body, "device_name"), Target: api.S(body, "target_outbound"),
			Minutes: n, Created: now, Expires: now.Add(time.Duration(n) * time.Minute),
		}
		if mac := api.S(body, "mac"); mac != "" {
			a, e := net.ParseMAC(mac)
			if e != nil || len(a) != 6 {
				return bad("MAC 地址无效")
			}
			b.MAC = a.String()
		}
		list = slices.DeleteFunc(list, func(old DeviceBoost) bool { return old.SourceIP == b.SourceIP })
		if len(list) >= maxBoosts {
			return bad("最多同时加速 64 个地址")
		}
		reload = true
	} else {
		i := slices.IndexFunc(list, func(v DeviceBoost) bool { return v.ID == r.PathValue("id") })
		if i < 0 {
			return nil, b, false, &api.Failure{Status: 404, Detail: "临时加速已到期或不存在"}
		}
		b = list[i]
		list = slices.Delete(list, i, i+1)
		if r.Method == http.MethodDelete {
			return list, b, true, nil
		}
		if v, ok := body["extend_minutes"]; ok {
			n := minuteValue(v)
			if n == 0 {
				return bad("续期时长应为 1 至 1440 分钟")
			}
			b.Expires = b.Expires.Add(time.Duration(n) * time.Minute)
			if limit := now.Add(24 * time.Hour); b.Expires.After(limit) {
				b.Expires = limit
			}
		}
		if _, ok := body["target_outbound"]; ok {
			next := api.S(body, "target_outbound")
			reload = b.Target != next
			b.Target = next
		}
	}
	if !slices.Contains(options, b.Target) {
		return bad("请选择已发布策略中的有效出口")
	}
	if v, ok := body["note"]; ok {
		if _, ok := v.(string); !ok {
			return bad("备注格式无效")
		}
		b.Note = api.Str(v)
	}
	if utf8.RuneCountInString(b.Note) > 64 || utf8.RuneCountInString(b.DeviceName) > 80 {
		return bad("备注最多 64 个字符，设备名最多 80 个字符")
	}
	return append(list, b), b, reload, nil
}

func (c *Center) change(r *http.Request, body M) (M, *api.Failure) {
	closeOld := true
	if v, ok := body["close_connections"]; ok {
		if _, ok := v.(bool); !ok {
			return api.Bad("断开连接参数无效")
		}
		closeOld = v == true
	}
	if q := r.URL.Query(); r.Method == http.MethodDelete && q.Has("close_connections") {
		v, err := strconv.ParseBool(q.Get("close_connections"))
		if err != nil {
			return api.Bad("断开连接参数无效")
		}
		closeOld = v
	}
	if !c.Publishing.CompareAndSwap(false, true) {
		return api.Fail(409, "网关配置更新中，请稍后重试")
	}
	defer c.Publishing.Store(false)
	generation := c.Settings.Generation()
	rt := c.Runtime()
	localOnly := rt.DeploymentMode == "client_only"
	var gateway Gateway
	if localOnly {
		if r.Method != http.MethodDelete {
			return api.Bad(clientOnly)
		}
	} else {
		gateway = c.Gateway()
	}
	if generation != c.Settings.Generation() {
		return api.Fail(409, "网关配置已变更，请重试")
	}
	if gateway.Unsupported != "" {
		return api.Bad(gateway.Unsupported)
	}
	prev, e := readBoosts(c.SecretsDir)
	if e != nil {
		return api.Fail(503, "读取临时加速失败")
	}
	now := time.Now().UTC()
	// A pending expiry is still removable. Keep prev intact for rollback.
	list := slices.Clone(prev)
	if r.Method != http.MethodDelete {
		list = active(prev, now)
	}
	expired := len(prev) != len(list)
	next, b, reload, f := edit(r, body, list, gateway.Options, now)
	if f != nil {
		return nil, f
	}
	if r.Method == http.MethodDelete && !localOnly {
		next = active(next, now)
	}
	if f = c.save(r.Context(), gateway, prev, next, !localOnly && (reload || expired)); f != nil {
		return nil, f
	}
	closed := 0
	if !localOnly && reload && closeOld && generation == c.Settings.Generation() {
		closed = c.disconnect(r.Context(), rt, []DeviceBoost{b})
	}
	return M{"ok": true, "boost": b, "boosts": next, "closed_connections": closed}, nil
}

func (c *Center) save(ctx context.Context, gateway Gateway, prev, next []DeviceBoost, reload bool) *api.Failure {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := filepath.Join(c.SecretsDir, boostFile)
	_, statErr := os.Lstat(path)
	if store.WriteJSON(path, next) != nil {
		return &api.Failure{Status: 503, Detail: "写入临时加速失败"}
	}
	if reload && gateway.Apply(ctx) != nil {
		var restoreErr error
		if errors.Is(statErr, os.ErrNotExist) {
			restoreErr = os.Remove(path)
		} else {
			restoreErr = store.WriteJSON(path, prev)
		}
		if restoreErr != nil {
			return &api.Failure{Status: 503, Detail: "网关应用失败，恢复临时加速记录失败"}
		}
		return &api.Failure{Status: 502, Detail: "网关应用失败，已恢复原有临时加速记录"}
	}
	return nil
}

// Expire leaves expired records on disk until the gateway has confirmed the
// filtered config. A failed or interrupted reload is retried on the next tick.
func (c *Center) Expire(ctx context.Context) error {
	if !c.Publishing.CompareAndSwap(false, true) {
		return nil
	}
	defer c.Publishing.Store(false)
	list, e := readBoosts(c.SecretsDir)
	if e != nil {
		return e
	}
	now := time.Now()
	keep := active(list, now)
	if len(list) == len(keep) {
		return nil
	}
	generation := c.Settings.Generation()
	rt := c.Runtime()
	g := c.Gateway()
	if g.Unsupported != "" || generation != c.Settings.Generation() || g.Apply(ctx) != nil {
		return gwdriver.ErrUnavailable
	}
	if err := store.WriteJSON(filepath.Join(c.SecretsDir, boostFile), keep); err != nil {
		return err
	}
	expired := slices.DeleteFunc(list, func(b DeviceBoost) bool { return b.Expires.After(now) })
	if generation == c.Settings.Generation() {
		c.disconnect(ctx, rt, expired)
	}
	return nil
}

func (c *Center) disconnect(ctx context.Context, rt config.Runtime, list []DeviceBoost) int {
	if c.Drivers == nil || len(c.Drivers.Pool()) == 1 {
		return c.disconnectOne(ctx, rt, list, "")
	}
	counts := gwdriver.Each(ctx, c.Drivers.Online(), 4*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) int {
		return c.disconnectOne(ctx, g.Runtime(rt), list, g.ID+":")
	})
	n := 0
	for _, count := range counts {
		n += count
	}
	return n
}
func (c *Center) disconnectOne(ctx context.Context, rt config.Runtime, list []DeviceBoost, namespace string) int {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshot, e := runtime.Clash(ctx, rt, "connections", 2*time.Second)
	if e != nil {
		return 0
	}
	var ranges []netip.Prefix
	for _, b := range list {
		ranges = append(ranges, prefix(b.SourceIP))
	}
	client := gwdriver.Client(2 * time.Second)
	n := 0
	for _, raw := range api.Arr(snapshot["connections"]) {
		row := api.Obj(raw)
		id := api.S(row, "id")
		addr, e := netip.ParseAddr(api.S(api.Obj(row["metadata"]), "sourceIP"))
		if e != nil || !api.Device(id) || !slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		req, e := http.NewRequestWithContext(ctx, "DELETE", strings.TrimRight(rt.GatewayAPIURL, "/")+"/connections/"+id, nil)
		if e != nil {
			continue
		}
		req.Header = gwdriver.Bearer(rt.GatewayAPISecret)
		if gwdriver.JSON(client, req, nil) == nil {
			n++
			if c.Closed != nil {
				c.Closed(namespace + id)
			}
		}
	}
	return n
}
