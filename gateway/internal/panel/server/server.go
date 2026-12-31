package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/backup"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/dashboard"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/diagnostics"
	"policygate/gateway/internal/panel/dns"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/iptv"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/publish"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/settings"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
	"policygate/gateway/internal/panel/subscriptions"
	"policygate/gateway/internal/panel/sysupdate"
	"policygate/gateway/internal/panel/traffic"
	"policygate/gateway/internal/panel/vps"
)

type Panel struct {
	http.Handler
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	collector *traffic.TrafficCollector
	dashboard *dashboard.Service
	catalog   *devices.IconCatalog
}

func (p *Panel) Close() error {
	p.cancel()
	if p.catalog != nil {
		p.catalog.Close()
	}
	p.wg.Wait()
	return errors.Join(p.dashboard.Close(), p.collector.Close())
}

func (p *Panel) launch(f func()) {
	p.wg.Add(1)
	go func() { defer p.wg.Done(); f() }()
}

func loop(ctx context.Context, delay, interval time.Duration, f func()) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			f()
			timer.Reset(interval)
		}
	}
}

// Open starts the panel-owned background tasks. Close it after draining HTTP
// and before stopping the embedded gateway.
func Open(cfg config.Settings, st *store.PolicyStore, rt *config.RuntimeSettingsStore, core ...*gateway.Server) (*Panel, error) {
	m := http.NewServeMux()
	a := auth.Auth{Config: cfg}
	a.Register(m)
	m.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ready") == "1" && len(core) > 0 && core[0] != nil && !core[0].Ready(r.Context()) {
			auth.WriteJSON(w, 503, map[string]string{"status": "degraded"})
			return
		}
		auth.WriteJSON(w, 200, map[string]string{"status": "ok"})
	})
	// Keep the v1 discovery URLs live during the staged route migration.
	m.HandleFunc("GET /openapi.json", func(w http.ResponseWriter, r *http.Request) {
		auth.WriteJSON(w, 200, map[string]any{"openapi": "3.1.0", "info": map[string]string{"title": "PolicyGate", "version": "2.0"}, "paths": map[string]any{}})
	})
	for _, p := range []string{"/docs", "/redoc"} {
		m.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><title>PolicyGate API</title><a href="/openapi.json">OpenAPI</a>`)
		})
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: rt}
	nodeparser.Register(m, state, compiler.NodeDetours)
	drivers := &gwdriver.Manager{State: state}
	if len(core) > 0 {
		drivers.Local = core[0]
	}

	idx := rulesets.Register(m, state, drivers)
	kernel := kernelcaps.Register(m, state)
	kernel.Drivers = drivers
	live := &runtime.Service{Manager: drivers, Kernel: kernel}
	live.Register(m)
	registry := devices.New(state)
	registry.RegisterIcons(m)
	monitors := &vps.Service{State: state}
	monitors.Register(m)
	collector, err := traffic.New(state, registry, monitors, idx)
	if err != nil {
		return nil, err
	}
	collector.Register(m)
	live.ConnectionsClosed = collector.ConnectionsClosed
	resolver := &dns.Manager{
		Manager:        drivers,
		DeviceSnapshot: func() func(string) (string, string) { return registry.Snapshot().Resolve },
		DeviceLookup: func() (func(string) (string, string), func(string) string) {
			snap := registry.Snapshot()
			return snap.Resolve, snap.IconURL
		},
	}
	resolver.Register(m)
	prefs := &settings.Service{Devices: registry, Reconnect: collector.Reconnect, Manager: drivers, Kernel: kernel, AGHConfigured: func() bool { return resolver.URL() != "" }}
	prefs.Register(m)
	pub := &publish.Service{State: state, Kernel: kernel, Drivers: drivers, Features: func(ctx context.Context) api.M {
		f := prefs.Features()
		if provider := resolver.EffectiveProvider(ctx); provider != "" {
			f["effective_dns_provider"] = provider
		}
		f["vps_monitors_count"] = len(monitors.List())
		return f
	}}
	ra, err := remoteaccess.New(state, drivers)
	if err != nil {
		collector.Close()
		return nil, err
	}
	ra.Nodes = nodeparser.Snapshot
	ra.Install = pub.InstallPrivate
	ra.SaveSync = pub.SaveSync
	pub.Remote = ra
	compiler.Register(m, state, idx, ra.DraftChanged)
	checks := diagnostics.Register(m, resolver, ra.CachedDiagnostics)
	dash, err := dashboard.New(live, collector, resolver, monitors, checks, ra.DraftChanged)
	if err != nil {
		log.Print("态势大屏本地缓存不可用")
	}
	ctx, cancel := context.WithCancel(context.Background())
	dash.Register(ctx, m)
	live.OnDelaySample = dash.RecordDelaySamples
	registerExitProbe(m, drivers, dash.RecordExitProbe)
	registerRouteTrace(m, drivers, dash.RecordRouteTrace)
	diagnostics.RegisterDomain(m, drivers, idx, collector)
	ra.Register(m)
	ra.Kernel = kernel
	ra.RegisterTailscale(m)
	pub.Register(m)
	center := pub.DeviceCenter(registry)
	center.Enrich = collector.Enrich
	center.Closed = collector.ConnectionsClosed
	center.Register(m)
	alerts := notify.New(state)
	alerts.Register(m)
	snapshots := &backup.Service{
		State:               state,
		Version:             gateway.Version,
		Begin:               pub.BeginRestore,
		PauseFuses:          monitors.PauseFuses,
		ReloadNotifications: alerts.Reload,
		Reconnect:           collector.Reconnect,
		ClearDevices: func() {
			registry.Clear()
			registry.ClearIkuai()
			registry.ClearOpenWrt()
			registry.ClearASUS()
		},
	}
	snapshots.Register(m)
	updater := &sysupdate.Service{
		State:           state,
		CurrentVersion:  gateway.Version,
		Alerts:          alerts,
		ExportBackup:    snapshots.ExportSnapshot,
		Kernel:          kernel,
		OnKernelChanged: func() { _ = kernel.InvalidateAndRefresh() },
	}
	updater.Register(m)
	monitors.Alerts = alerts
	guard := vps.NewGuard(monitors, alerts)
	guard.Register(m)
	subs := subscriptions.Register(m, state, pub.Auto)
	subs.NotifyFailure = func(id string, publish bool) {
		message := "外部订阅同步失败，请在节点与订阅中查看详情。"
		if publish {
			message = "订阅同步后自动发布校验失败，请检查草稿。"
		}
		alerts.Emit(id, notify.Event{Event: "sub_sync_failed", Severity: "error", Title: "订阅更新异常", Message: message, Details: api.M{"subscription_id": id, "auto_publish": publish}}, false)
	}
	ra.CertAlert = func(fq string, failed bool) {
		message := "托管证书已进入续签期，请检查远程接入状态。"
		if failed {
			message = "托管证书续签或交付失败，请检查远程接入状态。"
		}
		alerts.Emit(fq, notify.Event{Event: "cert_expiring", Severity: "warning", Title: "远程接入证书提醒", Message: message}, false)
	}
	subdelivery.Register(m, state, iptv.Register(m, state, spa(cfg.FrontendDistDir)))
	handler := a.Middleware(cors(m))
	p := &Panel{cancel: cancel, collector: collector, dashboard: dash, catalog: registry.IconCatalog()}
	p.launch(func() {
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
			registry.IconCatalog().Warmup(ctx)
		}
	})
	p.launch(func() {
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			dash.EnsureOriginCalibrated(ctx)
		}
	})
	p.launch(func() { loop(ctx, 45*time.Second, 15*time.Minute, func() { dash.SampleLatency(ctx) }) })
	ra.Reconcile(ctx)
	p.launch(func() {
		failed := false
		loop(ctx, time.Second, 30*time.Second, func() {
			err := center.Expire(ctx)
			if err != nil && !failed && ctx.Err() == nil {
				log.Print("设备临时加速恢复失败，将在下一次检查重试")
			}
			failed = err != nil
		})
	})
	p.launch(func() { alerts.Run(ctx) })
	p.launch(func() { loop(ctx, 15*time.Second, 5*time.Minute, func() { guard.Check(ctx) }) })
	p.launch(func() { loop(ctx, 20*time.Second, 5*time.Minute, func() { monitors.CheckFuses(ctx) }) })
	p.launch(func() { loop(ctx, time.Minute, 5*time.Minute, func() { alerts.CheckGateway(ctx) }) })
	if cfg.SubAutoRefresh {
		p.launch(func() { loop(ctx, time.Minute, 5*time.Minute, func() { subs.RefreshDue(ctx) }) })
	}
	p.launch(func() { idx.Run(ctx) })
	p.launch(func() { loop(ctx, 30*time.Second, time.Minute, func() { ra.BackgroundDNS(ctx) }) })
	p.launch(func() { loop(ctx, time.Minute, time.Hour, func() { ra.BackgroundACME(ctx) }) })
	if cfg.TrafficCollectorEnabled {
		p.launch(func() { collector.Run(ctx) })
	}
	p.launch(func() {
		loop(ctx, 3*time.Second, 10*time.Minute, func() {
			for _, fn := range []func(context.Context){
				func(c context.Context) { registry.Sync(c, false) },
				func(c context.Context) { registry.SyncIkuai(c, false) },
				func(c context.Context) { registry.SyncOpenWrt(c, false) },
				func(c context.Context) { registry.SyncASUS(c, false) },
			} {
				syncCtx, syncCancel := context.WithTimeout(ctx, 10*time.Second)
				fn(syncCtx)
				syncCancel()
			}
		})
	})
	if cfg.VPSAutoRefresh {
		p.launch(func() { loop(ctx, 5*time.Second, 30*time.Minute, func() { monitors.Refresh(ctx, "", false) }) })
	}
	p.launch(func() { loop(ctx, 30*time.Second, 10*time.Minute, func() { updater.RunTick(ctx) }) })
	p.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject dot segments before ServeMux can redirect them onto another route.
		checked := r.URL.Path
		// Escaped slashes are data inside Clash group names.
		if strings.HasPrefix(r.URL.EscapedPath(), "/api/clash/") {
			checked = r.URL.EscapedPath()
		}
		if strings.Contains(checked, "//") || (checked != "/" && path.Clean(checked) != strings.TrimSuffix(checked, "/")) {
			setSecurityHeaders(w)
			notFound(w)
			return
		}
		if live.Upgrade(w, r, &a) {
			return
		}
		setSecurityHeaders(w)
		handler.ServeHTTP(w, r)
	})
	return p, nil
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
}

func cors(next http.Handler) http.Handler {
	const methods = "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", "*")
			if method := r.Header.Get("Access-Control-Request-Method"); r.Method == "OPTIONS" && method != "" {
				h.Set("Access-Control-Allow-Methods", methods)
				h.Set("Access-Control-Max-Age", "600")
				if headers := r.Header.Get("Access-Control-Request-Headers"); headers != "" {
					h.Set("Access-Control-Allow-Headers", headers)
				}
				h.Set("Content-Type", "text/plain; charset=utf-8")
				switch method {
				case "GET", "POST", "HEAD", "OPTIONS", "DELETE", "PATCH", "PUT":
					fmt.Fprint(w, "OK")
				default:
					w.WriteHeader(400)
					fmt.Fprint(w, "Disallowed CORS method")
				}
				return
			}
			if r.Header.Get("Cookie") != "" {
				h.Set("Access-Control-Allow-Origin", origin)
				h.Add("Vary", "Origin")
			}
		}
		next.ServeHTTP(w, r)
	})
}
