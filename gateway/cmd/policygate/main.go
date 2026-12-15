package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/server"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

var version = "dev"

func main() { os.Exit(run(filepath.Base(os.Args[0]), os.Args[1:])) }

func run(name string, args []string) int {
	gateway.Version = version
	switch name {
	case "policygate-render":
		return renderCLI()
	case "gateway-ctl":
		if len(args) > 0 && args[0] == "version" {
			args[0] = "-version"
		}
		return gateway.Run(args)
	}
	role := strings.TrimSpace(os.Getenv("POLICYGATE_ROLE"))
	if role == "" {
		role = "aio"
	}
	var listen, command string
	var health, showVersion bool
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("policygate", flag.ContinueOnError)
	flags.StringVar(&role, "role", role, "aio, panel or gateway")
	flags.StringVar(&listen, "listen", "", "panel HTTP address")
	flags.BoolVar(&showVersion, "version", false, "print version")
	flags.BoolVar(&health, "healthcheck", false, "probe enabled services")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if command == "" {
		command = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return 2
	}
	if flags.NArg() > 1 {
		return 2
	}
	if command == "render" {
		return renderCLI()
	}
	if role != "panel" && role != "gateway" && role != "aio" {
		fmt.Fprintln(os.Stderr, "invalid policygate role")
		return 2
	}
	if showVersion || command == "version" {
		fmt.Printf("policygate %s (%s/%s) role=%s\n", version, runtime.GOOS, runtime.GOARCH, role)
		return 0
	}
	if command != "" && command != "healthcheck" {
		flags.Usage()
		return 2
	}
	health = health || command == "healthcheck"
	if role == "gateway" {
		if health {
			return gateway.Healthcheck(gateway.LoadConfig())
		}
		return gateway.Run(nil)
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid panel configuration:", err)
		return 1
	}
	if listen != "" {
		cfg.Listen = listen
	}
	if health {
		if !panelHealthy(cfg.Listen) {
			return 1
		}
		if role == "aio" {
			return gateway.Healthcheck(gateway.LoadConfig())
		}
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err = serve(ctx, cfg, role == "aio"); err != nil {
		fmt.Fprintln(os.Stderr, "policygate:", cfg.CollectSecrets()(err.Error()))
		return 1
	}
	return 0
}

func renderCLI() int {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot read render request")
		return 1
	}
	data, err := render.Render(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if _, err = os.Stdout.Write(data); err != nil {
		fmt.Fprintln(os.Stderr, "cannot write render response")
		return 1
	}
	return 0
}

func panelHealthy(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/health")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

type safeLog struct{ settings config.Settings }

func (l safeLog) Write(b []byte) (int, error) {
	_, err := io.WriteString(os.Stderr, l.settings.CollectSecrets()(string(b)))
	return len(b), err
}

func serve(parent context.Context, cfg config.Settings, aio bool) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s, err := store.New(cfg.DataDir, cfg.SecretsDir)
	if err != nil {
		return err
	}
	settings := config.NewRuntimeSettingsStore(cfg, s)
	if _, err = settings.Snapshot(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	panel := &http.Server{Handler: server.Handler(cfg), ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(safeLog{cfg}, "", 0)}
	done := make(chan error, 2)
	go func() {
		e := panel.Serve(ln)
		if errors.Is(e, http.ErrServerClosed) {
			e = nil
		}
		done <- e
		cancel()
	}()
	if aio {
		go func() {
			var e error
			if gateway.RunContext(ctx, nil) != 0 {
				e = errors.New("gateway stopped with error")
			}
			done <- e
			cancel()
		}()
	}
	<-ctx.Done()
	timeout, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	if err = panel.Shutdown(timeout); err != nil {
		panel.Close()
	}
	err = errors.Join(err, <-done)
	if aio {
		err = errors.Join(err, <-done)
	}
	return err
}
