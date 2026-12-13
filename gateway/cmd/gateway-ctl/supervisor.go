package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// LastApplyStatus records metadata from the most recent /v1/apply, /v1/reload, or /v1/rollback operation.
type LastApplyStatus struct {
	At         string `json:"at"`
	OK         bool   `json:"ok"`
	CommitSHA  string `json:"commit_sha"`
	RolledBack bool   `json:"rolled_back"`
	Error      string `json:"error,omitempty"`
}

// SingBoxProcessStatus summarizes current managed sing-box process health.
type SingBoxProcessStatus struct {
	Running       bool  `json:"running"`
	PID           int   `json:"pid"`
	UptimeSec     int64 `json:"uptime_sec"`
	Restarts      int   `json:"restarts"`
	ClashAPIReady bool  `json:"clash_api_ready"`
}

// ActiveConfigInfo summarizes the currently active sing-box configuration without secrets.
type ActiveConfigInfo struct {
	Path         string               `json:"path"`
	SHA256       string               `json:"sha256"`
	CommitSHA    string               `json:"commit_sha"`
	LKGAvailable bool                 `json:"lkg_available"`
	Overlay      ConfigOverlaySummary `json:"overlay"`
}

// Supervisor manages the sing-box child process lifecycle, config state, and health probing.
type Supervisor struct {
	cfg        Config
	logs       *LogBuffer
	dataplane  *DataplaneHook
	httpClient *http.Client

	applyMu sync.Mutex

	mu                 sync.Mutex
	cmd                *exec.Cmd
	doneCh             chan struct{}
	pid                int
	running            bool
	startedAt          time.Time
	restarts           int
	consecutiveCrashes int
	managedPause       bool
	stopped            bool
	shuttingDown       bool

	activePath   string
	activeSHA256 string
	commitSHA    string
	overlay      ConfigOverlaySummary
	clashInfo    clashAPIInfo
	lastApply    *LastApplyStatus
	versionInfo  SingBoxVersionInfo
}

func NewSupervisor(cfg Config, logs *LogBuffer, dataplane *DataplaneHook) *Supervisor {
	return &Supervisor{
		cfg:       cfg,
		logs:      logs,
		dataplane: dataplane,
		httpClient: &http.Client{
			Timeout: 1500 * time.Millisecond,
		},
	}
}

// Initialize resolves sing-box version metadata, loads persisted commit SHA, and determines startup config.
func (s *Supervisor) Initialize(ctx context.Context) error {
	s.versionInfo = ProbeSingBoxVersion(ctx, s.cfg.SingBoxBin)

	if err := os.MkdirAll(filepath.Dir(s.cfg.ConfigPath), 0o750); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	if raw, err := os.ReadFile(s.cfg.CommitMetaPath()); err == nil {
		s.mu.Lock()
		s.commitSHA = strings.TrimSpace(string(raw))
		s.mu.Unlock()
	}

	targetPath, err := s.resolveStartupConfigPath()
	if err != nil {
		return err
	}
	if err := s.loadConfigMetadata(targetPath); err != nil {
		return err
	}
	return nil
}

func (s *Supervisor) resolveStartupConfigPath() (string, error) {
	if st, err := os.Stat(s.cfg.ConfigPath); err == nil && !st.IsDir() {
		return s.cfg.ConfigPath, nil
	}
	if s.cfg.BootstrapConfig != "" {
		if st, err := os.Stat(s.cfg.BootstrapConfig); err == nil && !st.IsDir() {
			s.logs.Append("agent", "info", fmt.Sprintf("config %s missing; falling back to bootstrap config %s", s.cfg.ConfigPath, s.cfg.BootstrapConfig))
			if s.cfg.NetworkMode == "none" {
				if sanitizedPath, sanErr := s.prepareUnprivilegedBootstrap(s.cfg.BootstrapConfig); sanErr == nil {
					return sanitizedPath, nil
				}
			}
			return s.cfg.BootstrapConfig, nil
		}
	}
	return "", fmt.Errorf("neither config %q nor bootstrap config %q exists", s.cfg.ConfigPath, s.cfg.BootstrapConfig)
}

// prepareUnprivilegedBootstrap removes CAP_NET_ADMIN-requiring fields (tproxy/tun inbounds
// and route.default_mark) from the fallback bootstrap config when network_mode=none,
// allowing unprivileged containers to boot cleanly and pass healthchecks.
func (s *Supervisor) prepareUnprivilegedBootstrap(srcPath string) (string, error) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return "", err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if rawInbounds, ok := doc["inbounds"].([]any); ok {
		kept := make([]any, 0, len(rawInbounds))
		for _, item := range rawInbounds {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			t, _ := m["type"].(string)
			if strings.EqualFold(t, "tproxy") || strings.EqualFold(t, "tun") {
				continue
			}
			kept = append(kept, m)
		}
		doc["inbounds"] = kept
	}
	if routeObj, ok := doc["route"].(map[string]any); ok {
		delete(routeObj, "default_mark")
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	dst := filepath.Join(filepath.Dir(s.cfg.ConfigPath), ".bootstrap-none.json")
	if err := os.WriteFile(dst, encoded, 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

func (s *Supervisor) loadConfigMetadata(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read active config %s: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	overlay, clashInfo := ParseConfigOverlay(raw)
	if clashInfo.Secret != "" {
		s.logs.AddSecret(clashInfo.Secret)
	}

	s.mu.Lock()
	s.activePath = path
	s.activeSHA256 = hex.EncodeToString(sum[:])
	s.overlay = overlay
	s.clashInfo = clashInfo
	s.mu.Unlock()
	return nil
}

// Start launches the managed sing-box child process.
func (s *Supervisor) Start() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return errors.New("supervisor already stopped")
	}
	if s.running {
		s.mu.Unlock()
		return nil
	}
	cfgPath := s.activePath
	s.mu.Unlock()

	if cfgPath == "" {
		var err error
		cfgPath, err = s.resolveStartupConfigPath()
		if err != nil {
			return err
		}
		if err := s.loadConfigMetadata(cfgPath); err != nil {
			return err
		}
	}

	return s.spawnLockedStart(cfgPath)
}

func (s *Supervisor) spawnLockedStart(cfgPath string) error {
	cmd := exec.Command(s.cfg.SingBoxBin, "run", "-c", cfgPath)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start sing-box: %w", err)
	}

	doneCh := make(chan struct{})
	pid := cmd.Process.Pid

	s.mu.Lock()
	s.cmd = cmd
	s.doneCh = doneCh
	s.pid = pid
	s.running = true
	s.startedAt = time.Now()
	s.mu.Unlock()

	s.logs.Append("agent", "info", fmt.Sprintf("started sing-box (pid=%d, config=%s)", pid, cfgPath))

	go s.streamOutput(stdout, "singbox", "info")
	go s.streamOutput(stderr, "singbox", "warn")
	go s.watchChild(cmd, doneCh, pid, cfgPath)
	return nil
}

func (s *Supervisor) streamOutput(r io.Reader, source, defaultLevel string) {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		s.logs.Append(source, normalizeLogLevel("", line), line)
	}
}

func (s *Supervisor) watchChild(cmd *exec.Cmd, doneCh chan struct{}, pid int, cfgPath string) {
	waitErr := cmd.Wait()
	close(doneCh)

	s.mu.Lock()
	isCurrent := s.cmd == cmd
	if isCurrent {
		s.running = false
		s.pid = 0
	}
	shouldRestart := isCurrent && !s.stopped && !s.managedPause
	var backoff time.Duration
	if shouldRestart {
		s.restarts++
		if time.Since(s.startedAt) > 15*time.Second {
			s.consecutiveCrashes = 1
		} else {
			s.consecutiveCrashes++
		}
		shift := s.consecutiveCrashes - 1
		if shift > 4 {
			shift = 4
		}
		backoff = (500 * time.Millisecond) << shift
		if backoff > 5*time.Second {
			backoff = 5 * time.Second
		}
	}
	s.mu.Unlock()

	if waitErr != nil {
		s.logs.Append("agent", "error", fmt.Sprintf("sing-box (pid=%d) exited with error: %v", pid, waitErr))
	} else {
		s.logs.Append("agent", "info", fmt.Sprintf("sing-box (pid=%d) exited cleanly", pid))
	}

	if shouldRestart {
		s.logs.Append("agent", "warn", fmt.Sprintf("scheduling sing-box restart in %s (config=%s)", backoff, cfgPath))
		go func() {
			timer := time.NewTimer(backoff)
			defer timer.Stop()
			<-timer.C

			s.mu.Lock()
			if s.stopped || s.managedPause || s.running {
				s.mu.Unlock()
				return
			}
			activePath := s.activePath
			s.mu.Unlock()

			if activePath == "" {
				activePath = cfgPath
			}
			if err := s.spawnLockedStart(activePath); err != nil {
				s.logs.Append("agent", "error", fmt.Sprintf("failed to restart sing-box: %v", err))
			}
		}()
	}
}

// StopCurrent gracefully terminates the currently running sing-box process.
func (s *Supervisor) StopCurrent(grace time.Duration) {
	if grace <= 0 {
		grace = defaultStopGraceTimeout
	}

	s.mu.Lock()
	cmd := s.cmd
	doneCh := s.doneCh
	running := s.running
	pid := s.pid
	s.mu.Unlock()

	if !running || cmd == nil || cmd.Process == nil {
		return
	}

	s.logs.Append("agent", "info", fmt.Sprintf("sending SIGTERM to sing-box (pid=%d)", pid))
	_ = cmd.Process.Signal(syscall.SIGTERM)

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-doneCh:
		return
	case <-timer.C:
		s.logs.Append("agent", "warn", fmt.Sprintf("sing-box (pid=%d) did not exit within %s; sending SIGKILL", pid, grace))
		_ = cmd.Process.Kill()
		<-doneCh
	}
}

// Shutdown stops accepting new apply operations, terminates sing-box, and invokes dataplane clear.
func (s *Supervisor) Shutdown(ctx context.Context) {
	s.mu.Lock()
	s.shuttingDown = true
	s.stopped = true
	s.managedPause = true
	s.mu.Unlock()

	s.StopCurrent(s.cfg.StopGraceTimeout)
	if s.dataplane != nil {
		_ = s.dataplane.Run(ctx, "clear")
	}
}

// ProbeClashAPI verifies that the local Clash API /version endpoint responds with HTTP 200.
// If no Clash API controller is configured, returns true when sing-box is running.
func (s *Supervisor) ProbeClashAPI(ctx context.Context) bool {
	probeURL, secret := s.clashProbeTarget()
	if probeURL == "" {
		s.mu.Lock()
		running := s.running
		s.mu.Unlock()
		return running
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return false
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (s *Supervisor) clashProbeTarget() (string, string) {
	s.mu.Lock()
	info := s.clashInfo
	s.mu.Unlock()

	if s.cfg.ClashProbeURL != "" {
		return s.cfg.ClashProbeURL, info.Secret
	}
	if info.Listen == "" {
		return "", ""
	}
	return normalizeClashProbeURL(info.Listen), info.Secret
}

func normalizeClashProbeURL(listen string) string {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return ""
	}
	if strings.HasPrefix(listen, "http://") || strings.HasPrefix(listen, "https://") {
		return strings.TrimRight(listen, "/") + "/version"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen + "/version"
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/version"
}

func (s *Supervisor) HealthSnapshot(ctx context.Context) map[string]any {
	s.mu.Lock()
	running := s.running
	pid := s.pid
	var uptime int64
	if running && !s.startedAt.IsZero() {
		uptime = int64(time.Since(s.startedAt).Seconds())
	}
	restarts := s.restarts
	var lastApply *LastApplyStatus
	if s.lastApply != nil {
		cp := *s.lastApply
		lastApply = &cp
	}
	s.mu.Unlock()

	clashReady := running && s.ProbeClashAPI(ctx)
	status := "starting"
	ok := false
	if running && clashReady {
		status = "ready"
		ok = true
	} else if running {
		status = "degraded"
		ok = true
	} else {
		status = "degraded"
		ok = false
	}

	return map[string]any{
		"ok":     ok,
		"status": status,
		"singbox": SingBoxProcessStatus{
			Running:       running,
			PID:           pid,
			UptimeSec:     uptime,
			Restarts:      restarts,
			ClashAPIReady: clashReady,
		},
		"last_apply": lastApply,
	}
}

func (s *Supervisor) InfoSnapshot(agentVersion, arch string) map[string]any {
	s.mu.Lock()
	activePath := s.activePath
	activeSHA := s.activeSHA256
	commitSHA := s.commitSHA
	overlay := s.overlay
	verInfo := s.versionInfo
	s.mu.Unlock()

	// Refresh per request because mounts and the active config may change after startup.
	var hints SingBoxRuntimeHints
	if verInfo.Runtime != nil {
		hints = *verInfo.Runtime
	}
	hints.DHCPLeaseFilesReady = dhcpLeaseFilesReady(activePath)
	verInfo.Runtime = &hints

	lkgAvailable := false
	if st, err := os.Stat(s.cfg.LKGPath()); err == nil && !st.IsDir() {
		lkgAvailable = true
	}

	return map[string]any{
		"agent_version": agentVersion,
		"arch":          arch,
		"network_mode":  s.cfg.NetworkMode,
		"proxy_engine":  s.cfg.ProxyEngine,
		"singbox":       verInfo,
		"active_config": ActiveConfigInfo{
			Path:         activePath,
			SHA256:       activeSHA,
			CommitSHA:    commitSHA,
			LKGAvailable: lkgAvailable,
			Overlay:      overlay,
		},
	}
}

func (s *Supervisor) CurrentOverlay() ConfigOverlaySummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.overlay
}

func (s *Supervisor) IsShuttingDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shuttingDown
}

func (s *Supervisor) CurrentPID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid
}
