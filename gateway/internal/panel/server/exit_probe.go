package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/exitprobe"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/pkg/render"
)

type cachedExit struct {
	result  exitprobe.Result
	expires time.Time
}
type exitCache struct {
	mu      sync.Mutex
	entries map[string]cachedExit
}

func (c *exitCache) snapshot(now time.Time) map[string]exitprobe.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]exitprobe.Result, len(c.entries))
	for name, entry := range c.entries {
		if !entry.expires.After(now) {
			delete(c.entries, name)
			continue
		}
		out[name] = entry.result
	}
	return out
}

func (c *exitCache) put(name string, result exitprobe.Result, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[name] = cachedExit{result, now.Add(30 * time.Minute)}
	if len(c.entries) > 200 {
		oldest := name
		for key, entry := range c.entries {
			if entry.expires.Before(c.entries[oldest].expires) {
				oldest = key
			}
		}
		delete(c.entries, oldest)
	}
}

// Discovery and execution share a single immutable driver snapshot. The
// embedded driver dispatches locally without any network listener.
func exitRuntime(ctx context.Context, m *gwdriver.Manager, id string) (gwdriver.GatewayController, string) {
	rt, ok := m.Select(id)
	if !ok {
		return nil, ""
	}
	if rt.DeploymentMode == "client_only" || rt.GatewayDriver != "native_agent" {
		return nil, ""
	}
	d := m.ForCurrent(rt)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	info, err := d.Call(ctx, "GET", "/v1/info", nil)
	if err != nil || info["exit_probe_supported"] != true {
		return nil, ""
	}
	version := api.S(api.Obj(info["singbox"]), "version")
	return d, api.Or(version, rt.TargetSingBoxVersion)
}

func registerExitProbe(mux *http.ServeMux, m *gwdriver.Manager, onResult func(string, exitprobe.Result)) {
	cache := exitCache{entries: map[string]cachedExit{}}
	mux.HandleFunc("GET /api/nodes/probe-exit/cache", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := api.Or(r.URL.Query().Get("gateway_id"), m.ActiveID())
		driver, _ := exitRuntime(r.Context(), m, id)
		results := map[string]exitprobe.Result{}
		for key, v := range cache.snapshot(time.Now()) {
			if name, ok := strings.CutPrefix(key, id+":"); ok {
				results[name] = v
			}
		}
		reason := ""
		if driver == nil {
			reason = exitprobe.ErrUnsupported.Error()
		}
		auth.WriteJSON(w, 200, api.M{"supported": driver != nil, "reason": reason, "results": results})
	})
	mux.HandleFunc("POST /api/nodes/probe-exit", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fail := func(code int, err error) {
			auth.WriteJSON(w, code, api.M{"supported": code != 501, "error": err.Error(), "detail": err.Error()})
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		b, ok := api.Body(w, r)
		if !ok {
			return
		}
		name := api.S(b, "node_name")
		speed, isBool := b["include_speedtest"].(bool)
		_, provided := b["include_speedtest"]
		if name == "" || provided && !isBool || len(b) != len(api.Copy(b, "node_name", "include_speedtest", "gateway_id")) {
			fail(400, exitprobe.ErrInvalid)
			return
		}
		id := api.Or(r.URL.Query().Get("gateway_id"), api.S(b, "gateway_id"), m.ActiveID())
		driver, version := exitRuntime(r.Context(), m, id)
		if driver == nil {
			fail(501, exitprobe.ErrUnsupported)
			return
		}
		nodes, err := nodeparser.ProbeSnapshot(m.State, name)
		if err != nil {
			fail(500, exitprobe.ErrInvalid)
			return
		}
		policy, _, err := m.Policy()
		if err != nil {
			fail(400, exitprobe.ErrInvalid)
			return
		}
		chain, err := render.ExitOutbounds(compiler.Compile(policy).Rules, nodes, name, version)
		if err != nil {
			fail(400, err)
			return
		}
		payload := api.M{"target_tag": name, "outbounds": chain, "include_speedtest": speed}
		if overlay, err := m.LoadOverlay(); err == nil {
			mark := api.Default(overlay["default_mark"], api.Default(overlay["route_default_mark"], api.Obj(overlay["route"])["default_mark"]))
			n, _ := strconv.ParseUint(fmt.Sprint(mark), 0, 32)
			if n&exitprobe.DefaultMark != 0 {
				payload["routing_mark"] = n
			}
		}
		reply, err := driver.Call(r.Context(), "POST", "/v1/probe/exit", payload)
		switch err {
		case nil:
		case exitprobe.ErrBusy:
			fail(429, err)
			return
		case exitprobe.ErrInvalid:
			fail(400, err)
			return
		case exitprobe.ErrUnsupported:
			fail(501, err)
			return
		default:
			fail(502, exitprobe.ErrProbe)
			return
		}
		// Whitelist the public response schema, even for older control agents.
		var result exitprobe.Result
		data, err := json.Marshal(reply)
		if err != nil || json.Unmarshal(data, &result) != nil || !result.OK || result.IP == "" || len(result.Services) == 0 || len(result.Path) == 0 {
			fail(502, exitprobe.ErrProbe)
			return
		}
		cache.put(id+":"+name, result, time.Now())
		if onResult != nil && id == m.ActiveID() {
			onResult(name, result)
		}
		auth.WriteJSON(w, 200, result)
	})
}
