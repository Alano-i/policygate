package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/vps"
)

type tracked struct {
	container
	last                                    M
	closed                                  bool
	ip, root, sample, rule, scene, outbound string
	proxy                                   int
	up, down                                int64
}

type TrafficCollector struct {
	*api.State
	devices                         *devices.DeviceRegistry
	deviceSnapshot                  func() devices.Snapshot
	monitors                        *vps.Service
	index                           *rulesets.Service
	db                              *sql.DB
	readDB                          *sql.DB
	started                         time.Time
	flushMu                         sync.Mutex
	lastPrune                       time.Time
	mu                              sync.Mutex
	active                          map[string]tracked
	history                         closedHistory
	histGen                         uint64
	direct                          map[string]container
	pending                         buffer
	connected                       bool
	lastError, lastEvent, lastFlush any
	flushes                         int
	readers                         int
	reconnect, resync               chan struct{}
}

func New(state *api.State, d *devices.DeviceRegistry, v *vps.Service, index *rulesets.Service) (*TrafficCollector, error) {
	db, readDB, e := openDB(state.DataDir)
	if e != nil {
		return nil, e
	}
	if d == nil {
		d = devices.New(state)
	}
	return &TrafficCollector{
		State:          state,
		devices:        d,
		deviceSnapshot: d.Snapshot,
		monitors:       v,
		index:          index,
		db:             db,
		readDB:         readDB,
		started:        time.Now(),
		active:         map[string]tracked{},
		pending:        newBuffer(),
		reconnect:      make(chan struct{}, 1),
		resync:         make(chan struct{}, 1),
	}, nil
}

func (c *TrafficCollector) reader() *sql.DB {
	if c.readDB != nil {
		return c.readDB
	}
	return c.db
}

func (c *TrafficCollector) Close() error {
	err := c.flush(time.Now())
	if c.readDB != nil {
		err = errors.Join(err, c.readDB.Close())
	}
	if c.db != nil {
		err = errors.Join(err, c.db.Close())
	}
	return err
}

func (c *TrafficCollector) status() M {
	var size int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if info, e := os.Stat(filepath.Join(c.DataDir, filename+suffix)); e == nil {
			size += info.Size()
		}
	}
	n := len(c.Runtime().ConnAgents)
	c.mu.Lock()
	defer c.mu.Unlock()
	return M{
		"enabled":            c.Config.TrafficCollectorEnabled,
		"connected":          c.connected,
		"active_connections": len(c.active),
		"last_event_at":      c.lastEvent,
		"last_flush_at":      c.lastFlush,
		"total_flushes":      c.flushes,
		"db_size_bytes":      size,
		"agents_configured":  n,
		"last_error":         c.lastError,
	}
}

var suffixes = strings.Fields("co.jp ne.jp or.jp ac.jp go.jp com.cn net.cn org.cn gov.cn edu.cn co.uk org.uk ac.uk gov.uk com.hk org.hk edu.hk com.tw org.tw edu.tw net.tw com.au net.au org.au edu.au com.sg org.sg co.kr or.kr com.br co.nz co.in com.my com.mx co.id com.tr com.vn com.ph co.th")

func isIP(host string) bool { _, e := netip.ParseAddr(strings.Trim(host, "[]")); return e == nil }

func domain(m M) (string, string) {
	host := strings.TrimRight(strings.ToLower(api.S(m, "host")), ".")
	if host == "" {
		v := api.Or(api.S(m, "destinationIP"), "unknown")
		return v, v
	}
	if isIP(host) {
		v := strings.Trim(host, "[]")
		return v, v
	}
	parts := strings.FieldsFunc(host, func(r rune) bool { return r == '.' })
	n := len(parts)
	if n <= 2 {
		return host, host
	}
	root := strings.Join(parts[n-2:], ".")
	if slices.Contains(suffixes, root) {
		root = parts[n-3] + "." + root
	}
	return root, host
}

func track(m, item M, v container) tracked {
	tr := tracked{container: v, ip: api.S(m, "sourceIP"), rule: api.Or(api.S(item, "rule"), "final"), scene: "DIRECT", outbound: "DIRECT"}
	tr.root, tr.sample = domain(m)
	if p := api.S(item, "rulePayload"); p != "" && api.S(item, "rule") != "" && !strings.Contains(tr.rule, p) {
		tr.rule += ":" + p
	}
	if chains := api.Strings(item["chains"]); len(chains) > 0 {
		tr.outbound = chains[0]
		tr.scene = chains[len(chains)-1]
		u := strings.ToUpper(tr.outbound)
		if u != "BLOCK" && u != "DNS" && u != "DNS-OUT" && !strings.Contains(u, "DIRECT") && !strings.Contains(u, "REJECT") && !strings.Contains(u, "直连") && !strings.Contains(u, "拦截") && !strings.Contains(u, "屏蔽") {
			tr.proxy = 1
		}
	}
	return tr
}

// process is called serially by the WebSocket reader. Existing connections
// retain their baseline across reconnects and are evicted on disappearance.
func (c *TrafficCollector) process(ctx context.Context, items []any, now time.Time) {
	c.processGateway(ctx, "", items, now)
}
func (c *TrafficCollector) processGateway(ctx context.Context, namespace string, items []any, now time.Time) {
	meta := map[string]M{}
	for _, raw := range items {
		v := api.Obj(raw)
		if id := api.S(v, "id"); id != "" {
			meta[namespace+id] = api.Obj(v["metadata"])
		}
	}
	resolved := c.resolve(ctx, meta, nil)
	c.mu.Lock()
	next := make(map[string]tracked, len(meta))
	for _, raw := range items {
		item := api.Obj(raw)
		id := api.S(item, "id")
		if id == "" {
			continue
		}
		id = namespace + id
		if _, ok := next[id]; ok {
			continue
		}
		tr, exists := c.active[id]
		var inc int64
		if !exists {
			tr = track(meta[id], item, resolved[id])
			inc = 1
		}
		up, down := int64(max(0, api.Int(item["upload"]))), int64(max(0, api.Int(item["download"])))
		v := delta{tr.proxy, tr.ip, tr.host, tr.name, tr.sample, max(0, up-tr.up), max(0, down-tr.down), inc}
		tr.up, tr.down = up, down
		tr.last = item
		next[id] = tr
		if !exists {
			if t, e := time.Parse(time.RFC3339Nano, api.S(item, "start")); e == nil && t.Before(c.started.Add(-5*time.Second)) {
				continue
			}
		}
		if v.up == 0 && v.down == 0 && inc == 0 {
			continue
		}
		client := "ip:" + api.Or(tr.ip, "unknown")
		if tr.host != "" && tr.name != "" {
			client = "container:" + tr.host + ":" + tr.name
		}
		add(c.pending.short, bucket{now.Unix() / 300 * 300, tr.outbound}, v)
		add(c.pending.hourly, hour{now.Unix() / 3600 * 3600, client, tr.root, tr.rule, tr.scene, tr.outbound}, v)
	}
	var closed []tracked
	for id, tr := range c.active {
		if !strings.HasPrefix(id, namespace) {
			next[id] = tr
			continue
		}
		if _, present := next[id]; !present && !tr.closed {
			closed = append(closed, tr)
		}
	}
	c.active = next
	c.lastEvent = api.Now()
	gen := c.histGen
	c.mu.Unlock()
	c.recordClosed(closed, gen, now)
}

func (c *TrafficCollector) Reconnect() {
	c.mu.Lock()
	c.direct = nil
	c.mu.Unlock()

	select {
	case c.reconnect <- struct{}{}:
	default:
	}
	select {
	case c.resync <- struct{}{}:
	default:
	}
}

func (c *TrafficCollector) subscribe(ctx context.Context, v config.Runtime, namespace string) bool {
	if !gwdriver.ValidURL(v.GatewayAPIURL) {
		return false
	}
	ws, _, e := websocket.Dial(ctx, gwdriver.WebSocketURL(v.GatewayAPIURL)+"/connections", &websocket.DialOptions{
		HTTPClient: gwdriver.Client(10 * time.Second),
		HTTPHeader: gwdriver.Bearer(v.GatewayAPISecret),
	})
	if e != nil {
		return false
	}
	defer ws.CloseNow()
	ws.SetReadLimit(32 << 20)
	c.mu.Lock()
	c.readers++
	defer func() { c.mu.Lock(); c.readers--; c.connected = c.readers > 0; c.mu.Unlock() }()
	c.connected = true
	c.lastError = nil
	c.mu.Unlock()
	for {
		_, data, e := ws.Read(ctx)
		if e != nil {
			return true
		}
		var frame M
		if json.Unmarshal(data, &frame) != nil || frame == nil {
			continue
		}
		api.Redact(frame, v.GatewayAPISecret, c.Config.AdminToken)
		if items, ok := frame["connections"]; ok && (items == nil || api.Arr(items) != nil) {
			c.processGateway(ctx, namespace, api.Arr(items), time.Now())
		}
	}
}

func (c *TrafficCollector) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				c.flush(now)
			}
		}
	}()
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			c.syncContainers(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-c.resync:
			}
		}
	}()
	defer wg.Wait()
	type reader struct {
		entry  gwdriver.GatewayEntry
		cancel context.CancelFunc
		done   chan struct{}
	}
	readers := map[string]reader{}
	m := gwdriver.Manager{State: c.State}
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	force := false
	for ctx.Err() == nil {
		rt := m.Runtime()
		targets := m.Targets(false)
		wanted := map[string]gwdriver.GatewayEntry{}
		for _, g := range targets {
			if g.APIURL != "" && rt.DeploymentMode != "client_only" {
				ns := ""
				if g.Driver == "native_agent" {
					ns = g.ID + ":"
				}
				wanted[ns] = g
			}
		}
		for ns, old := range readers {
			g, ok := wanted[ns]
			if !force && ok && old.entry == g {
				continue
			}
			old.cancel()
			<-old.done
			delete(readers, ns)
			if !ok {
				c.processGateway(ctx, ns, nil, time.Now())
			}
		}
		for ns, g := range wanted {
			if _, exists := readers[ns]; exists {
				continue
			}
			child, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			readers[ns] = reader{g, cancel, done}
			wg.Add(1)
			go func() { defer wg.Done(); defer close(done); c.readGateway(child, g.Runtime(rt), ns) }()
		}
		force = false
		select {
		case <-ctx.Done():
			return
		case <-c.reconnect:
			force = true
		case <-tick.C:
		}
	}
}

func (c *TrafficCollector) readGateway(ctx context.Context, v config.Runtime, ns string) {
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		if c.subscribe(ctx, v, ns) {
			backoff = 2 * time.Second
		}
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		c.lastError = ns + "网关连接已断开，正在重试"
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			backoff = min(15*time.Second, backoff*18/10)
		}
	}
}

// LiveSummary combines persisted counters with unflushed deltas. Serialize
// with flush (not process) so a bucket cannot be counted twice or missed.
func (c *TrafficCollector) LiveSummary(ctx context.Context) M {
	out := M{}
	if !c.Config.TrafficCollectorEnabled {
		return out
	}
	now := time.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	c.mu.Lock()
	if c.connected && c.lastEvent != nil {
		sources := map[string]bool{}
		n := 0
		for _, tr := range c.active {
			if tr.closed {
				continue
			}
			n++
			if tr.ip != "" {
				sources[tr.ip] = true
			}
		}
		out["active_connections"], out["active_devices"] = n, len(sources)
	}
	// Hour buckets follow UTC. Use the shorter buckets in fractional zones.
	table := "traffic_hourly WHERE hour_ts >= ?"
	var up, down int64
	pending := false
	if midnight%3600 == 0 {
		for k, v := range c.pending.hourly {
			if k.ts >= midnight {
				up += v.up
				down += v.down
				pending = true
			}
		}
	} else {
		table = "traffic_5m WHERE bucket_ts >= ?"
		for k, v := range c.pending.short {
			if k.ts >= midnight {
				up += v.up
				down += v.down
				pending = true
			}
		}
	}
	c.mu.Unlock()
	var u, d sql.NullInt64
	if c.reader().QueryRowContext(ctx, "SELECT SUM(upload_bytes),SUM(download_bytes) FROM "+table, midnight).Scan(&u, &d) == nil && (u.Valid || pending) {
		up += u.Int64
		down += d.Int64
		out["today_source"] = "collector_today"
		out["today_upload_bytes"], out["today_download_bytes"], out["today_bytes"] = up, down, up+down
	}
	return out
}
