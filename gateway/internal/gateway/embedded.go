package gateway

import (
	"context"
	"net"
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
	stopInit := context.AfterFunc(ctx, sup.BeginShutdown)
	defer stopInit()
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
		s.StopEmbedded()
		return nil, err
	}
	stopInit()
	s.startHA()
	s.stopLifecycle = context.AfterFunc(ctx, func() {
		s.ha.GracefulHandoff(2 * time.Second)
		sup.BeginShutdown()
	})
	if os.Getenv("GATEWAY_CTL_SOCKET") != "" && cfg.SocketPath != "" && os.Getenv("GATEWAY_CTL_SOCKET") == cfg.SocketPath {
		ln, e := listenUnixSocket(cfg.SocketPath)
		if e != nil {
			s.StopEmbedded()
			return nil, e
		}
		s.localUDSSocket = cfg.SocketPath
		s.localUDS = &http.Server{
			BaseContext:       func(net.Listener) context.Context { return sup.lifecycle },
			Handler:           s.Handler(transportUDS),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go s.localUDS.Serve(ln)
	}
	return s, nil
}

// DispatchLocal is a trusted call boundary. Never mount it on a listener.
func (s *Server) DispatchLocal(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxTransportKindKey, transportUDS)))
}
func (s *Server) StopEmbedded() {
	if s.stopLifecycle != nil {
		s.stopLifecycle()
	}
	s.ha.GracefulHandoff(2 * time.Second)
	// Cancel lifecycle first so SSE streams and BaseContext-bound UDS handlers unwind immediately.
	s.supervisor.BeginShutdown()
	if s.localUDS != nil {
		udsCtx, udsCancel := context.WithTimeout(context.Background(), 4*time.Second)
		if err := s.localUDS.Shutdown(udsCtx); err != nil {
			_ = s.localUDS.Close()
		}
		udsCancel()
	}
	if s.localUDSSocket != "" {
		_ = os.Remove(s.localUDSSocket)
	}
	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), 4*time.Second)
	_ = s.dns.Shutdown(dnsCtx)
	dnsCancel()

	supCtx, supCancel := context.WithTimeout(context.Background(), 8*time.Second)
	s.supervisor.Shutdown(supCtx)
	supCancel()
}

func (s *Server) Ready(ctx context.Context) bool {
	return s.supervisor.HealthSnapshot(ctx)["status"] == "ready"
}
