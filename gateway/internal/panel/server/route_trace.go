package server

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/routetrace"
)

type traceKey struct {
	generation           uint64
	source, tag, gateway string
	request              routetrace.Request
}

type cachedTrace struct {
	result  routetrace.RouteTraceResult
	expires time.Time
}

type traceCache struct {
	mu      sync.Mutex
	entries map[traceKey]cachedTrace
}

func (c *traceCache) get(key traceKey, now time.Time) (routetrace.RouteTraceResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	return entry.result, ok && now.Before(entry.expires)
}

func (c *traceCache) put(key traceKey, result routetrace.RouteTraceResult, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = cachedTrace{result, now.Add(5 * time.Minute)}
	if len(c.entries) > 200 {
		oldest := key
		for k, v := range c.entries {
			if v.expires.Before(c.entries[oldest].expires) {
				oldest = k
			}
		}
		delete(c.entries, oldest)
	}
}

type traceOptions struct {
	Gateway      string `json:"gateway_id"`
	Protocol     string `json:"protocol"`
	MaxHops      int    `json:"max_hops"`
	DisableGeoIP bool   `json:"disable_geoip"`
}

func readTrace(w http.ResponseWriter, r *http.Request, m *gwdriver.Manager) (traceKey, bool, error) {
	key := traceKey{request: routetrace.DefaultRequest()}
	q := &key.request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if r.URL.Path == "/api/diagnostics/trace" {
		input := struct {
			traceOptions
			Target string `json:"target"`
			Port   int    `json:"port"`
		}{traceOptions: traceOptions{Protocol: q.Protocol, MaxHops: q.MaxHops}, Port: q.Port}
		if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || input.Target == "" {
			return key, false, routetrace.ErrInvalid
		}
		q.Target, q.Port = input.Target, input.Port
		key.gateway = api.Or(r.URL.Query().Get("gateway_id"), input.Gateway, m.ActiveID())
		q.Protocol, q.MaxHops, q.DisableGeoIP = input.Protocol, input.MaxHops, input.DisableGeoIP
		return key, false, nil
	}
	input := struct {
		traceOptions
		Source  string `json:"source"`
		Tag     string `json:"tag"`
		Refresh bool   `json:"refresh"`
	}{traceOptions: traceOptions{Protocol: "tcp", MaxHops: q.MaxHops}}
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || input.Tag == "" || (input.Source != "manual" && input.Source != "subscription") {
		return key, false, routetrace.ErrInvalid
	}
	inv, err := nodeparser.ProbeInventory(m.State, input.Tag)
	if err != nil || inv.Subscribed[input.Tag] != (input.Source == "subscription") {
		return key, false, routetrace.ErrInvalid
	}
	for _, node := range inv.Nodes {
		if api.S(node, "tag") == input.Tag {
			key.source, key.tag = input.Source, input.Tag
			key.gateway = api.Or(r.URL.Query().Get("gateway_id"), input.Gateway, m.ActiveID())
			q.Protocol, q.MaxHops, q.DisableGeoIP = input.Protocol, input.MaxHops, input.DisableGeoIP
			q.Target, _ = node["server"].(string)
			if q.Protocol != "icmp" {
				q.Port = api.Int(node["server_port"])
			}
			return key, input.Refresh, nil
		}
	}
	return key, false, routetrace.ErrInvalid
}

func registerRouteTrace(mux *http.ServeMux, m *gwdriver.Manager, onResult func(string, routetrace.RouteTraceResult)) {
	cache := traceCache{entries: make(map[traceKey]cachedTrace)}
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fail := func(err error) { auth.WriteJSON(w, routetrace.Status(err), api.M{"detail": err.Error()}) }
		generation := m.Settings.Generation()
		rt := m.Runtime()
		if rt.GatewayDriver != "native_agent" || rt.DeploymentMode == "client_only" {
			fail(routetrace.ErrUnsupported)
			return
		}
		key, refresh, err := readTrace(w, r, m)
		if err != nil {
			fail(err)
			return
		}
		rt, ok := m.Select(key.gateway)
		if !ok {
			fail(routetrace.ErrInvalid)
			return
		}
		key.generation = generation
		if key.tag != "" && !refresh {
			if result, ok := cache.get(key, time.Now()); ok {
				auth.WriteJSON(w, 200, result)
				return
			}
		}
		q := key.request
		payload := api.M{"target": q.Target, "protocol": q.Protocol, "port": q.Port, "max_hops": q.MaxHops, "disable_geoip": q.DisableGeoIP}
		reply, err := m.ForCurrent(rt).Call(r.Context(), "POST", "/v1/probe/trace", payload)
		if err != nil {
			if routetrace.Status(err) == 502 {
				err = routetrace.ErrProbe
			}
			fail(err)
			return
		}
		// Keep only the public fields from the control response.
		var result routetrace.RouteTraceResult
		raw, err := json.Marshal(reply)
		if err != nil || json.Unmarshal(raw, &result) != nil || len(result.Hops) == 0 || len(result.Hops) > 30 {
			fail(routetrace.ErrProbe)
			return
		}
		if key.tag != "" {
			cache.put(key, result, time.Now())
		}
		if onResult != nil && key.gateway == m.ActiveID() {
			onResult(key.tag, result)
		}
		auth.WriteJSON(w, 200, result)
	}
	mux.HandleFunc("POST /api/nodes/trace", handler)
	mux.HandleFunc("POST /api/diagnostics/trace", handler)
}
