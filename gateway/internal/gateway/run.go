package gateway

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Version can be overridden at build time via -ldflags "-X main.version=...".
var Version = "2.7.0"

type cliMode int

const (
	cliModeServe cliMode = iota
	cliModeVersion
	cliModeHealthcheck
	cliModeHelp
)

func quoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = strconv.Quote(arg)
	}
	return strings.Join(quoted, " ")
}

func parseCLIArgs(args []string, stderr io.Writer) (cliMode, error) {
	flags := flag.NewFlagSet("gateway-ctl", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		out := flags.Output()
		fmt.Fprintf(out, "Usage: gateway-ctl [flags] [healthcheck|version]\n\n")
		fmt.Fprintf(out, "Runs the gateway-ctl control daemon when invoked with no subcommand or action flag.\n\n")
		fmt.Fprintf(out, "Flags:\n")
		flags.PrintDefaults()
	}

	showVersion := flags.Bool("version", false, "print gateway-ctl version and exit")
	runHealthcheck := flags.Bool("healthcheck", false, "probe local /v1/readyz over UDS or HTTP and exit 0/1")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if *showVersion || *runHealthcheck {
				err := errors.New("gateway-ctl: -help cannot be combined with other action flags")
				fmt.Fprintln(stderr, err)
				return 0, err
			}
			if extra := flags.Args(); len(extra) > 0 {
				err := fmt.Errorf("gateway-ctl: unexpected arguments with -help: %s", quoteArgs(extra))
				fmt.Fprintln(stderr, err)
				return 0, err
			}
			return cliModeHelp, nil
		}
		return 0, err
	}

	if *showVersion && *runHealthcheck {
		err := errors.New("gateway-ctl: -version and -healthcheck cannot be used together")
		fmt.Fprintln(stderr, err)
		flags.Usage()
		return 0, err
	}

	pos := flags.Args()
	if *showVersion {
		if len(pos) > 0 {
			err := fmt.Errorf("gateway-ctl: unexpected arguments with -version: %s", quoteArgs(pos))
			fmt.Fprintln(stderr, err)
			flags.Usage()
			return 0, err
		}
		return cliModeVersion, nil
	}

	if *runHealthcheck {
		if len(pos) > 0 {
			err := fmt.Errorf("gateway-ctl: unexpected arguments with -healthcheck: %s", quoteArgs(pos))
			fmt.Fprintln(stderr, err)
			flags.Usage()
			return 0, err
		}
		return cliModeHealthcheck, nil
	}

	switch len(pos) {
	case 0:
		return cliModeServe, nil
	case 1:
		switch pos[0] {
		case "healthcheck":
			return cliModeHealthcheck, nil
		case "version":
			return cliModeVersion, nil
		default:
			err := fmt.Errorf("gateway-ctl: unknown command %q", pos[0])
			fmt.Fprintln(stderr, err)
			flags.Usage()
			return 0, err
		}
	default:
		switch pos[0] {
		case "healthcheck", "version":
			err := fmt.Errorf("gateway-ctl: unexpected arguments for %q: %s", pos[0], quoteArgs(pos[1:]))
			fmt.Fprintln(stderr, err)
			flags.Usage()
			return 0, err
		default:
			err := fmt.Errorf("gateway-ctl: unknown command %q (unexpected arguments: %s)", pos[0], quoteArgs(pos))
			fmt.Fprintln(stderr, err)
			flags.Usage()
			return 0, err
		}
	}
}

func Run(args []string) int {
	signals, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return RunContext(signals, args)
}

// RunContext lets a host coordinate gateway shutdown with other services.
func RunContext(signals context.Context, args []string) int {
	return runContext(signals, args, os.Stdout, os.Stderr)
}

func runContext(signals context.Context, args []string, stdout, stderr io.Writer) int {
	mode, err := parseCLIArgs(args, stderr)
	if err != nil {
		return 2
	}

	switch mode {
	case cliModeHelp:
		return 0
	case cliModeVersion:
		fmt.Fprintf(stdout, "gateway-ctl %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	case cliModeHealthcheck:
		return Healthcheck(LoadConfig())
	}

	cfg := LoadConfig()
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "gateway-ctl startup error: %v\n", err)
		return 1
	}

	logs := NewLogBuffer(defaultLogRingCapacity, cfg.Tokens()...)
	dataplane := NewDataplaneHook(cfg.DataplaneScript, logs)
	dataplane.NetworkMode = cfg.NetworkMode
	sup := NewSupervisor(cfg, logs, dataplane)

	stopShutdown := context.AfterFunc(signals, sup.BeginShutdown)
	defer stopShutdown()
	initCtx, initCancel := context.WithTimeout(sup.lifecycle, 20*time.Second)
	if err := sup.Initialize(initCtx); err != nil {
		initCancel()
		fmt.Fprintf(stderr, "gateway-ctl initialization error: %v\n", err)
		return 1
	}
	initCancel()

	if err := sup.startGateway(); err != nil {
		fmt.Fprintf(stderr, "gateway-ctl startup failed: %v\n", err)
		return 1
	}
	srv := NewServer(cfg, sup, logs, dataplane, Version)
	if sup.certManager != nil {
		sup.certManager.StartWatcher()
	}
	sup.StartDataplaneWatcher()

	if err := srv.dns.Start(); err != nil {
		sup.Shutdown(context.Background())
		fmt.Fprintf(stderr, "gateway-ctl DNS startup failed: %v\n", err)
		return 1
	}

	stopShutdown()
	srv.startHA()
	var httpServers []*http.Server
	errCh := make(chan error, 2)

	if cfg.SocketPath != "" {
		udsLn, err := listenUnixSocket(cfg.SocketPath)
		if err != nil {
			srv.ha.GracefulHandoff(2 * time.Second)
			sup.Shutdown(context.Background())
			fmt.Fprintf(stderr, "gateway-ctl UDS listen error (%s): %v\n", cfg.SocketPath, err)
			return 1
		}
		udsSrv := &http.Server{
			BaseContext:       func(net.Listener) context.Context { return sup.lifecycle },
			Handler:           srv.Handler(transportUDS),
			ReadHeaderTimeout: 10 * time.Second,
		}
		httpServers = append(httpServers, udsSrv)
		logs.Append("agent", "info", fmt.Sprintf("listening on unix://%s", cfg.SocketPath))
		go func() {
			if err := udsSrv.Serve(udsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("UDS server: %w", err)
			}
		}()
	}

	if cfg.HTTPListen != "" {
		tcpLn, err := net.Listen("tcp", cfg.HTTPListen)
		if err != nil {
			srv.ha.GracefulHandoff(2 * time.Second)
			sup.BeginShutdown()
			cleanupListeners(httpServers, cfg.SocketPath)
			sup.Shutdown(context.Background())
			fmt.Fprintf(stderr, "gateway-ctl HTTP listen error (%s): %v\n", cfg.HTTPListen, err)
			return 1
		}
		tcpSrv := &http.Server{
			BaseContext:       func(net.Listener) context.Context { return sup.lifecycle },
			Handler:           srv.Handler(transportHTTP),
			ReadHeaderTimeout: 10 * time.Second,
		}
		httpServers = append(httpServers, tcpSrv)
		logs.Append("agent", "info", fmt.Sprintf("listening on http://%s", cfg.HTTPListen))
		go func() {
			if err := tcpSrv.Serve(tcpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("HTTP server: %w", err)
			}
		}()
	}

	select {
	case <-signals.Done():
		logs.Append("agent", "info", "shutting down gracefully")
	case srvErr := <-errCh:
		logs.Append("agent", "error", fmt.Sprintf("control server error: %v", srvErr))
		fmt.Fprintf(stderr, "gateway-ctl control server error: %v\n", srvErr)
	}

	srv.ha.GracefulHandoff(2 * time.Second)
	sup.BeginShutdown()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer shutdownCancel()

	// Stop accepting new HTTP/UDS requests first, then stop sing-box and clear dataplane.
	for _, hs := range httpServers {
		_ = hs.Shutdown(shutdownCtx)
	}
	_ = srv.dns.Shutdown(shutdownCtx)
	sup.Shutdown(shutdownCtx)
	if cfg.SocketPath != "" {
		_ = os.Remove(cfg.SocketPath)
	}
	return 0
}

// A failed apply may already have installed rules. Always unwind on startup failure.
func (s *Supervisor) startGateway() error {
	ctx, cancel := context.WithTimeout(s.lifecycle, 20*time.Second)
	defer cancel()
	if err := s.dataplane.Run(ctx, "apply"); err != nil {
		s.Shutdown(ctx)
		return err
	}
	if err := s.Start(); err != nil {
		s.Shutdown(ctx)
		return err
	}
	return nil
}

func listenUnixSocket(socketPath string) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create socket directory %s: %w", dir, err)
	}
	// Clean stale socket file from previous abnormal termination.
	if st, err := os.Lstat(socketPath); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket file at %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", socketPath, err)
		}
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod socket %s: %w", socketPath, err)
	}
	return ln, nil
}

func cleanupListeners(servers []*http.Server, socketPath string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, hs := range servers {
		_ = hs.Shutdown(ctx)
	}
	if socketPath != "" {
		_ = os.Remove(socketPath)
	}
}

func Healthcheck(cfg Config) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var client *http.Client
	var url string

	if cfg.SocketPath != "" {
		client = &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", cfg.SocketPath)
				},
			},
		}
		url = "http://gateway-ctl.local/v1/readyz"
	} else if cfg.HTTPListen != "" {
		client = &http.Client{Timeout: 3 * time.Second}
		host, port, err := net.SplitHostPort(cfg.HTTPListen)
		if err != nil {
			return 1
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		url = "http://" + net.JoinHostPort(host, port) + "/v1/readyz"
	} else {
		return 1
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 1
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return 0
	}
	return 1
}
