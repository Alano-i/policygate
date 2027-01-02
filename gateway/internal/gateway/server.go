package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/routetrace"
)

// Server wires all /v1/* HTTP/UDS endpoints for gateway-ctl.
type Server struct {
	ha             *HAController
	localUDS       *http.Server
	localUDSSocket string
	stopLifecycle  func() bool
	dns            *builtinDNS
	cfg            Config
	supervisor     *Supervisor
	logs           *LogBuffer
	dataplane      *DataplaneHook
	auth           *AuthMiddleware
	wanProber      *WANProber
	routeTrace     *routetrace.Runner
	agentVersion   string
	mux            *http.ServeMux
}

func NewServer(cfg Config, sup *Supervisor, logs *LogBuffer, dataplane *DataplaneHook, agentVersion string) *Server {
	s := &Server{
		dns:          newBuiltinDNS(cfg.DNS),
		cfg:          cfg,
		supervisor:   sup,
		logs:         logs,
		dataplane:    dataplane,
		auth:         NewAuthMiddleware(cfg.Tokens()),
		wanProber:    NewWANProber(cfg),
		routeTrace:   routetrace.NewRunner(),
		agentVersion: agentVersion,
		mux:          http.NewServeMux(),
	}
	s.ha = newHA(haPath(cfg), s.haHealth)
	if sup != nil {
		sup.reloadObserver = s.ha
	}
	s.registerRoutes()
	return s
}

type ctxKey string

const ctxTransportKindKey ctxKey = "transport_kind"

func transportKindFromContext(ctx context.Context) transportKind {
	if kind, ok := ctx.Value(ctxTransportKindKey).(transportKind); ok {
		return kind
	}
	return transportHTTP
}

func (s *Server) Handler(kind transportKind) http.Handler {
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), ctxTransportKindKey, kind)
		s.mux.ServeHTTP(w, r.WithContext(ctx))
	})
	return s.auth.Wrap(kind, wrapped)
}

func (s *Server) registerRoutes() {
	s.registerDNSRoutes()
	s.registerHA()
	s.mux.HandleFunc("/v1/probe/exit", s.handleExitProbe)
	s.mux.HandleFunc("/v1/probe/trace", s.handleRouteTrace)
	s.mux.HandleFunc("/v1/readyz", s.handleHealthz)
	s.mux.HandleFunc("/v1/healthz", s.handleHealthz)
	s.mux.HandleFunc("/v1/health", s.handleHealthz)
	s.mux.HandleFunc("/v1/info", s.handleInfo)
	s.mux.HandleFunc("/v1/status", s.handleInfo)
	s.mux.HandleFunc("/v1/remote-access/status", s.handleRemoteAccessStatus)
	s.mux.HandleFunc("/v1/remote-access/preflight", s.handleRemoteAccessPreflight)
	s.mux.HandleFunc("/v1/remote-access/probe", s.handleRemoteAccessProbe)
	s.mux.HandleFunc("/v1/remote-access/cert-refresh", s.handleRemoteAccessCertRefresh)
	s.mux.HandleFunc("/v1/remote-access/certs/stage-managed", s.handleRemoteAccessStageManagedCert)
	s.mux.HandleFunc("/v1/remote-access/certs/install-managed", s.handleRemoteAccessInstallManagedCert)
	s.mux.HandleFunc("/v1/remote-access/wan-probe", s.handleRemoteAccessWANProbe)
	s.mux.HandleFunc("/v1/validate", s.handleValidate)
	s.mux.HandleFunc("/v1/config/check", s.handleValidate)
	s.mux.HandleFunc("/v1/apply", s.handleApply)
	s.mux.HandleFunc("/v1/reload", s.handleReload)
	s.mux.HandleFunc("/v1/service/reload", s.handleReload)
	s.mux.HandleFunc("/v1/rollback", s.handleRollback)
	s.mux.HandleFunc("/v1/logs", s.handleLogs)
	s.mux.HandleFunc("/v1/logs/failover", s.handleFailoverLogs)
	s.mux.HandleFunc("/v1/fallback/status", s.handleFallbackStatus)
	s.mux.HandleFunc("/v1/fallback/resume", s.handleFallbackResume)
	s.mux.HandleFunc("/v1/diagnostics", s.handleDiagnostics)
	s.mux.HandleFunc("/v1/diagnostics/pbr-return", s.handleDiagnostics)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	payload := s.supervisor.HealthSnapshot(r.Context())
	if r.URL.Path == "/v1/readyz" {
		payload["ok"] = payload["status"] == "ready"
	}
	status := http.StatusOK
	if ok, _ := payload["ok"].(bool); !ok {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, payload)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	info := s.supervisor.InfoSnapshot(s.agentVersion, runtime.GOARCH)
	info["exit_probe_supported"] = s.exitProbeSupported()
	info["nexttrace"] = s.routeTrace.Info
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleRemoteAccessStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access status requires local Unix domain socket transport",
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.supervisor.RemoteAccessStatusSnapshot())
}

func (s *Server) decodeStrictJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	limit := s.cfg.MaxRequestBytes
	if limit <= 0 {
		limit = defaultMaxRequestBytes
	}
	return s.decodeStrictBoundedJSONBody(w, r, dst, limit)
}

func (s *Server) decodeStrictBoundedJSONBody(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	if limit <= 0 {
		limit = defaultMaxRequestBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func writeManagedCertDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"ok":         false,
			"error_code": "RA_CERT_PAYLOAD_TOO_LARGE",
			"error":      fmt.Sprintf("managed certificate request exceeds strict limit of %d bytes", maxBytesErr.Limit),
		})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"ok":         false,
		"error_code": "RA_REQUEST_INVALID",
		"error":      "invalid JSON payload for managed certificate endpoint",
	})
}

func (s *Server) handleRemoteAccessPreflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access preflight requires local Unix domain socket transport",
		})
		return
	}
	var req RemoteAccessPreflightRequest
	if err := s.decodeStrictJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	res := s.supervisor.certManager.Preflight(r.Context(), req)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRemoteAccessProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access probe requires local Unix domain socket transport",
		})
		return
	}
	var req RemoteAccessProbeRequest
	if err := s.decodeStrictJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	res, status := s.supervisor.certManager.ProbeEndpoint(r.Context(), req.EndpointID)
	writeJSON(w, status, res)
}

func (s *Server) handleRemoteAccessCertRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access cert-refresh requires local Unix domain socket transport",
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	res := s.supervisor.certManager.RefreshOnce(r.Context(), true)
	status := http.StatusOK
	if res.ErrorCode == "RA_CERT_INTENT_PENDING" {
		status = http.StatusConflict
	}
	writeJSON(w, status, res)
}

func (s *Server) handleRemoteAccessStageManagedCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access stage-managed requires local Unix domain socket transport",
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var req StageManagedCertRequest
	if err := s.decodeStrictBoundedJSONBody(w, r, &req, maxManagedCertRequestBytes); err != nil {
		writeManagedCertDecodeError(w, err)
		return
	}
	res, status := s.supervisor.certManager.StageManagedCert(r.Context(), req)
	writeJSON(w, status, res)
}

func (s *Server) handleRemoteAccessInstallManagedCert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access install-managed requires local Unix domain socket transport",
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var req InstallManagedCertRequest
	if err := s.decodeStrictBoundedJSONBody(w, r, &req, maxManagedCertRequestBytes); err != nil {
		writeManagedCertDecodeError(w, err)
		return
	}
	res, status := s.supervisor.certManager.InstallManagedCert(r.Context(), req)
	writeJSON(w, status, res)
}

func (s *Server) handleRemoteAccessWANProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	if transportKindFromContext(r.Context()) != transportUDS {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":         false,
			"error_code": "RA_UDS_ONLY",
			"error":      "remote-access wan-probe requires local Unix domain socket transport",
		})
		return
	}
	if r.URL.RawQuery != "" {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":         false,
			"error_code": "RA_WAN_PROBE_PARAMS_FORBIDDEN",
			"error":      "wan-probe does not accept query parameters (arbitrary URL or host forbidden)",
		})
		return
	}
	if allowed, retryAfter := s.wanProber.AllowRequest(); !allowed {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"ok":          false,
			"error_code":  "RA_WAN_PROBE_RATE_LIMITED",
			"retry_after": retryAfter,
			"error":       "wan-probe rate limit exceeded",
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	res := s.wanProber.Probe(r.Context())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req ValidateRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	subCerts := true
	if req.SubstituteMissingCerts != nil {
		subCerts = *req.SubstituteMissingCerts
	}
	res := s.supervisor.ValidateConfigWithBinding(r.Context(), req.ConfigJSON, subCerts, req.ManagedRemoteAccess, req.RevokedUsers, req.CertBinding)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req ApplyRequest
	if err := s.decodeJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	var verifyTimeout time.Duration
	if req.VerifyTimeoutSec > 0 {
		verifyTimeout = time.Duration(req.VerifyTimeoutSec) * time.Second
	}
	res, status := s.supervisor.ApplyConfigWithOptions(r.Context(), req, verifyTimeout)
	writeJSON(w, status, res)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		VerifyTimeoutSec int `json:"verify_timeout_sec"`
	}
	if r.ContentLength != 0 {
		if err := s.decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeDecodeError(w, err)
			return
		}
	}
	var verifyTimeout time.Duration
	if req.VerifyTimeoutSec > 0 {
		verifyTimeout = time.Duration(req.VerifyTimeoutSec) * time.Second
	}
	res, status := s.supervisor.Reload(r.Context(), verifyTimeout)
	writeJSON(w, status, res)
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		VerifyTimeoutSec int `json:"verify_timeout_sec"`
	}
	if r.ContentLength != 0 {
		if err := s.decodeJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeDecodeError(w, err)
			return
		}
	}
	var verifyTimeout time.Duration
	if req.VerifyTimeoutSec > 0 {
		verifyTimeout = time.Duration(req.VerifyTimeoutSec) * time.Second
	}
	res, status := s.supervisor.Rollback(r.Context(), verifyTimeout)
	writeJSON(w, status, res)
}

func (s *Server) handleFailoverLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("source") == "" {
		q.Set("source", "failover")
	}
	if q.Get("tail") == "" && q.Get("limit") != "" {
		q.Set("tail", q.Get("limit"))
	}
	r.URL.RawQuery = q.Encode()
	s.handleLogs(w, r)
}

func (s *Server) handleFallbackStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.supervisor.FallbackStatus())
}

func (s *Server) handleFallbackResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	type resumeReq struct {
		Group json.RawMessage `json:"group"`
	}
	var req *resumeReq
	if err := s.decodeStrictJSONBody(w, r, &req); err != nil {
		if !errors.Is(err, io.EOF) {
			writeDecodeError(w, err)
			return
		}
	} else if req == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": "invalid JSON request body: expected JSON object",
		})
		return
	}
	groupTag := ""
	if req != nil && len(req.Group) > 0 {
		trimmedRaw := strings.TrimSpace(string(req.Group))
		if trimmedRaw == "null" {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "group must be a non-empty string when provided",
			})
			return
		}
		var parsed string
		if err := json.Unmarshal(req.Group, &parsed); err != nil || strings.TrimSpace(parsed) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "group must be a non-empty string when provided",
			})
			return
		}
		groupTag = strings.TrimSpace(parsed)
	}
	resumed, err := s.supervisor.ResumeFallback(r.Context(), groupTag)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		} else if strings.Contains(err.Error(), "not enabled") || errors.Is(err, context.Canceled) {
			status = http.StatusConflict
		} else if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		writeJSON(w, status, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"resumed": resumed,
		"status":  s.supervisor.FallbackStatus(),
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	q := r.URL.Query()
	source := strings.ToLower(strings.TrimSpace(q.Get("source")))
	if source == "" {
		source = "all"
	}
	level := strings.ToLower(strings.TrimSpace(q.Get("level")))
	tail := 100
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		if n, err := strconv.Atoi(rawTail); err == nil && n > 0 {
			tail = n
		}
	} else if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		if n, err := strconv.Atoi(rawLimit); err == nil && n > 0 {
			tail = n
		}
	}
	if tail > maxLogTailLimit {
		tail = maxLogTailLimit
	}

	streamMode := strings.ToLower(strings.TrimSpace(q.Get("stream")))
	if streamMode == "sse" || streamMode == "true" {
		s.serveLogsSSE(s.supervisor.lifecycle, w, r, source, level, tail)
		return
	}

	entries := s.logs.Query(source, level, tail)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"source":  source,
		"level":   level,
		"count":   len(entries),
		"entries": entries,
	})
}

func (s *Server) serveLogsSSE(shutdown context.Context, w http.ResponseWriter, r *http.Request, source, level string, tail int) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "streaming unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Subscribe before reading history to avoid gaps.
	ch, cancel := s.logs.Subscribe()
	defer cancel()

	for _, e := range s.logs.Query(source, level, tail) {
		if shutdown.Err() != nil {
			return
		}
		if err := writeSSEEvent(w, "log", e); err != nil {
			return
		}
	}
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-shutdown.Done():
			return
		case <-r.Context().Done():
			return
		case entry, open := <-ch:
			if !open {
				return
			}
			if !entryMatchesFilter(entry, source, level) {
				continue
			}
			if err := writeSSEEvent(w, "log", entry); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w io.Writer, event string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, string(b))
	return err
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	diag := CollectDiagnostics(r.Context(), s.cfg, s.supervisor.CurrentOverlay(), s.dataplane)
	writeJSON(w, http.StatusOK, diag)
}

func (s *Server) decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	limit := s.cfg.MaxRequestBytes
	if limit <= 0 {
		limit = defaultMaxRequestBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("request body exceeds limit of %d bytes", maxBytesErr.Limit),
		})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"ok":    false,
		"error": fmt.Sprintf("invalid JSON request body: %v", err),
	})
}

func writeMethodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{
		"ok":    false,
		"error": fmt.Sprintf("method not allowed; use %s", allowed),
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
