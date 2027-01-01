package main

import (
	"context"
	"encoding/json"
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
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/server"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

var (
	version   = "dev"
	commit    = "unknown"
	buildTime = "unknown"
)

func main() { os.Exit(run(filepath.Base(os.Args[0]), os.Args[1:])) }

func run(name string, args []string) int {
	gateway.Version = version
	if len(args) > 0 && (args[0] == "ha-preflight" || args[0] == "ha-status") {
		return gateway.HACLI(args[0], args[1:], os.Stdout, os.Stderr)
	}
	if len(args) >= 2 && args[0] == "gateway" && args[1] == "join" {
		return gateway.JoinCLI(args[2:], os.Stdin, os.Stdout, os.Stderr)
	}
	switch name {
	case "policygate-render":
		return renderCLI()
	case "gateway-ctl":
		return gateway.Run(args)
	}
	if len(args) >= 2 && args[0] == "remote-access" && args[1] == "emergency-disable" {
		f := flag.NewFlagSet("emergency-disable", flag.ContinueOnError)
		dir := f.String("secrets-dir", os.Getenv("SECRETS_DIR"), "private volume")
		if f.Parse(args[2:]) != nil || f.NArg() != 0 {
			return 2
		}
		if *dir == "" {
			*dir = "/secrets"
		}
		out, e := remoteaccess.Emergency(*dir)
		if e != nil {
			fmt.Fprintln(os.Stderr, "remote access emergency disable failed")
			return 1
		}
		json.NewEncoder(os.Stdout).Encode(out)
		return 0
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
		fmt.Printf("policygate %s (%s/%s) role=%s commit=%s built=%s\n", version, runtime.GOOS, runtime.GOARCH, role, commit, buildTime)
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

func probeURL(addr string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", false
	}
	if ip := net.ParseIP(host); host == "" || ip.IsUnspecified() {
		if host == "" || ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}
	return "http://" + net.JoinHostPort(host, port) + "/health?ready=1", true
}

func panelHealthy(addr string) bool {
	url, ok := probeURL(addr)
	if !ok {
		return false
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var health struct{ Status string }
	return resp.StatusCode == http.StatusOK &&
		json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&health) == nil &&
		health.Status == "ok"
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
	cfg.Embedded = aio
	settings := config.NewRuntimeSettingsStore(cfg, s)
	if _, err = settings.Snapshot(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	var core *gateway.Server
	if aio {
		core, err = gateway.StartEmbedded(ctx, gateway.LoadConfig())
		if err != nil {
			return err
		}
		defer core.StopEmbedded()
	}
	app, err := server.Open(cfg, s, settings, core)
	if err != nil {
		return err
	}
	panel := &http.Server{BaseContext: func(net.Listener) context.Context { return ctx }, Handler: app, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(safeLog{cfg}, "", 0)}
	done := make(chan error, 1)
	go func() {
		e := panel.Serve(ln)
		if errors.Is(e, http.ErrServerClosed) {
			e = nil
		}
		done <- e
		cancel()
	}()
	<-ctx.Done()
	timeout, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	if err = panel.Shutdown(timeout); err != nil {
		panel.Close()
	}
	return errors.Join(err, <-done, app.Close())
}
