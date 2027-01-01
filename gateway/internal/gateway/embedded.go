package gateway

import (
	"context"
	"net/http"
	"os"
	"time"
)

// StartEmbedded starts the same control core without requiring a listener.
func StartEmbedded(ctx context.Context, cfg Config) (*Server, error) {
	if os.Getenv("GATEWAY_BUILTIN_DNS_ENABLED") == "" {
		cfg.DNS.Enabled = true
	}
	if cfg.SocketPath == "" && cfg.HTTPListen == "" {
		cfg.SocketPath = defaultSocketPath
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	logs := NewLogBuffer(defaultLogRingCapacity, cfg.Tokens()...)
	dp := NewDataplaneHook(cfg.DataplaneScript, logs)
	dp.NetworkMode = cfg.NetworkMode
	sup := NewSupervisor(cfg, logs, dp)
	stop := context.AfterFunc(ctx, sup.BeginShutdown)
	defer stop()
	initCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := sup.Initialize(initCtx); err != nil {
		return nil, err
	}
	if err := sup.startGateway(); err != nil {
		return nil, err
	}
	s := NewServer(cfg, sup, logs, dp, Version)
	if sup.certManager != nil {
		sup.certManager.StartWatcher()
	}
	sup.StartDataplaneWatcher()
	if err := s.dns.Start(); err != nil {
		sup.Shutdown(context.Background())
		return nil, err
	}
	stop()
	s.startHA()
	context.AfterFunc(ctx, func() { s.ha.GracefulHandoff(2 * time.Second) })
	if os.Getenv("GATEWAY_CTL_SOCKET") != "" && cfg.SocketPath != "" && os.Getenv("GATEWAY_CTL_SOCKET") == cfg.SocketPath {
		ln, e := listenUnixSocket(cfg.SocketPath)
		if e != nil {
			s.StopEmbedded()
			return nil, e
		}
		s.localUDS = &http.Server{Handler: s.Handler(transportUDS), ReadHeaderTimeout: 10 * time.Second}
		go s.localUDS.Serve(ln)
	}
	return s, nil
}

// DispatchLocal is a trusted call boundary. Never mount it on a listener.
func (s *Server) DispatchLocal(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxTransportKindKey, transportUDS)))
}
func (s *Server) StopEmbedded() {
	s.ha.GracefulHandoff(2 * time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if s.localUDS != nil {
		_ = s.localUDS.Shutdown(ctx)
	}
	s.supervisor.BeginShutdown()
	_ = s.dns.Shutdown(ctx)
	s.supervisor.Shutdown(ctx)
}

func (s *Server) Ready(ctx context.Context) bool {
	return s.supervisor.HealthSnapshot(ctx)["status"] == "ready"
}
