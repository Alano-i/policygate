package notify

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/runtime"
)

type entry struct {
	Result
	Event     string `json:"event"`
	Timestamp string `json:"timestamp"`
}
type key struct{ event, id string }

type Engine struct {
	state       *api.State
	testClient  *http.Client
	write       sync.Mutex
	mu          sync.Mutex
	config      M
	cooldown    map[key]time.Time
	queue       chan Event
	history     [100]entry
	next, count int
}

func New(state *api.State) *Engine {
	e := &Engine{state: state, cooldown: make(map[key]time.Time), queue: make(chan Event, 100)}
	e.config, _ = e.load()
	return e
}

func (e *Engine) snapshot() M {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.config
}

func (e *Engine) record(row entry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.history[e.next] = row
	e.next = (e.next + 1) % len(e.history)
	e.count = min(e.count+1, len(e.history))
}

func (e *Engine) recent(limit int) []entry {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]entry, min(limit, e.count))
	for i := range out {
		out[i] = e.history[(e.next-1-i+len(e.history))%len(e.history)]
	}
	return out
}

func (e *Engine) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-e.queue:
			c := e.snapshot()
			if api.Obj(c["events"])[event.Event] == true {
				e.deliver(ctx, c, event, "all")
			}
		}
	}
}

// Emit reserves the cooldown and queues work without waiting for any network I/O.
// A preview checks the same settings without reserving or clearing anything.
func (e *Engine) Emit(id string, event Event, preview bool) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.config
	restore := event.Event == "vps_quota_restore"
	if restore && !preview {
		delete(e.cooldown, key{"vps_quota_warn", id})
		delete(e.cooldown, key{"vps_quota_offload", id})
	}
	if api.Obj(c["events"])[event.Event] != true || !slices.ContainsFunc(channels, func(name string) bool { return api.Obj(c[name])["enabled"] == true }) {
		return false
	}
	k := key{event.Event, id}
	now := time.Now()
	cooldown := time.Duration(api.Int(c["cooldown_minutes"])) * time.Minute
	if !restore && now.Sub(e.cooldown[k]) < cooldown {
		return false
	}
	if preview {
		return true
	}
	event.Timestamp = api.Now()
	if event.Details == nil {
		event.Details = M{}
	}
	select {
	case e.queue <- event:
		for k, t := range e.cooldown {
			if now.Sub(t) >= cooldown {
				delete(e.cooldown, k)
			}
		}
		if !restore {
			e.cooldown[k] = now
		}
		return true
	default:
		return false
	}
}

// HA events use the same per-event, per-cluster cooldown as gateway health.
func (e *Engine) HA(cluster, event, message string) {
	e.Emit(cluster, Event{Event: event, Severity: "warning", Title: "网关高可用提醒", Message: message}, false)
}

func (e *Engine) CheckGateway(ctx context.Context) {
	m := gwdriver.Manager{State: e.state}
	if targets := m.Targets(false); len(targets) > 1 && !e.state.AdminLocked() {
		gwdriver.Each(ctx, targets, 4*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) bool {
			key := "gateway:" + g.ID
			if g.Maintenance || g.APIURL == "" || !e.Emit(key, Event{Event: "gateway_health"}, true) {
				return false
			}
			if _, err := runtime.Clash(ctx, g.Runtime(e.state.Runtime()), "version", 3*time.Second); err != nil && ctx.Err() == nil {
				e.Emit(key, Event{Event: "gateway_health", Severity: "error", Title: "网关健康检查异常", Message: g.Name + " 无法连接网关核心，请检查运行状态与 API 配置后重试测试。", Details: M{"gateway_id": g.ID}}, false)
			}
			return true
		})
		return
	}
	if !e.Emit("gateway", Event{Event: "gateway_health"}, true) {
		return
	}
	rt := e.state.Runtime()
	if rt.DeploymentMode == "client_only" || rt.GatewayAPIURL == "" || e.state.AdminLocked() {
		return
	}
	if _, err := runtime.Clash(ctx, rt, "version", 3*time.Second); err != nil && ctx.Err() == nil {
		e.Emit("gateway", Event{Event: "gateway_health", Severity: "error", Title: "网关健康检查异常", Message: "无法连接网关核心，请检查运行状态与 API 配置。"}, false)
	}
}

func (e *Engine) Register(m *http.ServeMux) {
	api.Bind(m, "GET /api/notifications/config", func(*http.Request, M) (M, *api.Failure) {
		c := e.snapshot()
		if c == nil {
			return api.Fail(500, "通知配置读取失败")
		}
		return public(c), nil
	})
	api.Bind(m, "PUT /api/notifications/config", func(_ *http.Request, b M) (M, *api.Failure) { return e.save(b) })
	api.Bind(m, "GET /api/notifications/history", func(r *http.Request, _ M) (M, *api.Failure) {
		limit, err := strconv.Atoi(api.Or(r.URL.Query().Get("limit"), "100"))
		if err != nil || limit < 1 {
			return api.Bad("记录数量无效")
		}
		return M{"history": e.recent(limit)}, nil
	})
	api.Bind(m, "POST /api/notifications/test", func(r *http.Request, b M) (M, *api.Failure) {
		name := api.S(b, "channel")
		if name != "all" && !slices.Contains(channels, name) {
			return api.Bad("未知通知渠道")
		}
		results := e.deliver(r.Context(), e.snapshot(), Event{Event: "test", Severity: "info", Title: "PolicyGate 测试通知", Message: "通知渠道连接成功，您可以接收异常提醒了。", Timestamp: api.Now(), Details: M{}}, name)
		if len(results) == 0 {
			return api.Bad("请先保存并启用通知渠道")
		}
		return M{"results": results}, nil
	})
}
