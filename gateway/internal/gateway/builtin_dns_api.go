package gateway

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

func (s *Server) registerDNSRoutes() {
	d := s.dns
	s.mux.HandleFunc("GET /v1/dns/status", func(w http.ResponseWriter, r *http.Request) {
		status := d.log.stats()
		snap := d.currentUpstreams()
		status["enabled"], status["running"] = d.cfg.Enabled, d.running.Load()
		status["listen"], status["upstream"] = d.cfg.Listen, snap.Upstream
		fallbacks := make([]string, len(snap.FallbackUpstreams))
		copy(fallbacks, snap.FallbackUpstreams)
		status["fallback_upstreams"] = fallbacks
		status["upstreams_source"] = snap.Source
		status["max_fallback_upstreams"] = maxBuiltinDNSFallbackUpstreams
		status["primary_degraded"] = d.primaryDegraded()
		if d.tcp != nil {
			status["listen"] = d.tcp.Addr().String()
		}
		status["log_capacity"] = d.cfg.LogCapacity
		status["cache_entries"] = d.cache.size()
		status["upstreams_sha256"] = DNSDigest(snap)
		status["rewrites_sha256"] = DNSDigest([]dnsRewrite{})
		status["rewrites_count"] = 0
		if rules := d.rules.current.Load(); rules != nil {
			status["rewrites_count"] = len(rules.list)
			status["rewrites_sha256"] = DNSDigest(rules.list)
		}
		writeJSON(w, 200, status)
	})
	requireDNS := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if !d.running.Load() {
				writeJSON(w, 503, map[string]any{"ok": false, "error": "built-in DNS is disabled or stopped"})
				return
			}
			handler(w, r)
		}
	}
	s.mux.HandleFunc("GET /v1/dns/querylog", requireDNS(func(w http.ResponseWriter, r *http.Request) {
		params := r.URL.Query()
		limit, err := strconv.Atoi(params.Get("limit"))
		if err != nil || limit <= 0 {
			limit = 100
		}
		status := params.Get("status")
		if status == "" {
			status = params.Get("response_status")
		}
		before, _ := time.Parse(time.RFC3339Nano, params.Get("older_than"))
		items, total := d.log.query(params.Get("search"), status, min(limit, 1000), before)
		writeJSON(w, 200, map[string]any{"items": items, "total": total})
	}))
	s.mux.HandleFunc("GET /v1/dns/rewrites", requireDNS(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"items": d.rules.current.Load().list})
	}))
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		s.mux.HandleFunc(method+" /v1/dns/rewrites", requireDNS(s.changeDNSRewrite))
	}
	s.mux.HandleFunc("POST /v1/dns/cache/clear", requireDNS(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			var empty struct{}
			if err := s.decodeStrictJSONBody(w, r, &empty); err != nil && err != io.EOF {
				writeDecodeError(w, err)
				return
			}
		}
		d.cache.clear()
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	s.mux.HandleFunc("PUT /v1/dns/rewrites/sync", requireDNS(s.syncDNSRewrites))
	s.mux.HandleFunc("PUT /v1/dns/upstreams", requireDNS(s.updateDNSUpstreams))
	s.mux.HandleFunc("DELETE /v1/dns/upstreams", requireDNS(s.resetDNSUpstreams))
}

func (s *Server) updateDNSUpstreams(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Upstream          string   `json:"upstream"`
		FallbackUpstreams []string `json:"fallback_upstreams"`
	}
	if err := s.decodeStrictJSONBody(w, r, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	snap, err := s.dns.setUpstreams(body.Upstream, body.FallbackUpstreams)
	if err != nil {
		code := 400
		if errors.Is(err, errDNSUpstreamsPersist) {
			code = 500
		}
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                 true,
		"upstream":           snap.Upstream,
		"fallback_upstreams": snap.FallbackUpstreams,
		"upstreams_source":   snap.Source,
	})
}

func (s *Server) resetDNSUpstreams(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var empty struct{}
		if err := s.decodeStrictJSONBody(w, r, &empty); err != nil && err != io.EOF {
			writeDecodeError(w, err)
			return
		}
	}
	snap, err := s.dns.resetUpstreams()
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                 true,
		"upstream":           snap.Upstream,
		"fallback_upstreams": snap.FallbackUpstreams,
		"upstreams_source":   snap.Source,
	})
}

func (s *Server) changeDNSRewrite(w http.ResponseWriter, r *http.Request) {
	var pair struct {
		Target dnsRewrite `json:"target"`
		Update dnsRewrite `json:"update"`
	}
	var body any = &pair
	target, update := &pair.Target, &pair.Update
	switch r.Method {
	case http.MethodPost:
		body, target = update, nil
	case http.MethodDelete:
		body, update = target, nil
	}
	if err := s.decodeStrictJSONBody(w, r, body); err != nil {
		writeDecodeError(w, err)
		return
	}
	if err := s.dns.rules.change(target, update); err != nil {
		code := 400
		if err == errDNSPersist {
			code = 500
		}
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.dns.cache.clear()
	result := map[string]any{"ok": true}
	if update != nil {
		result["item"] = update
	}
	writeJSON(w, 200, result)
}
