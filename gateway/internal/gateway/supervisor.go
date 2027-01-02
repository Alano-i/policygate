package gateway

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
type ReloadObserver interface {
	BeginPlannedReload(maxHold time.Duration)
	EndPlannedReload(healthy bool)
}

// The observer spans the entire operation including any LKG recovery.
// restartAndProbe stops the candidate on every failed readiness check.
func (s *Supervisor) plannedReload(timeout time.Duration) func() {
	o := s.reloadObserver
	if o == nil {
		return func() {}
	}
	if timeout <= 0 {
		timeout = defaultVerifyTimeout
	}
	o.BeginPlannedReload(min(timeout+5*time.Second, 15*time.Second))
	return func() {
		s.mu.Lock()
		healthy := s.running && !s.stopped
		s.mu.Unlock()
		o.EndPlannedReload(healthy)
	}
}

type Supervisor struct {
	reloadObserver ReloadObserver
	cfg            Config
	logs           *LogBuffer
	dataplane      *DataplaneHook
	httpClient     *http.Client

	// applyMu serializes every start and stop, including timer callbacks.
	// The waiter uses only mu so a stop can wait for it while holding applyMu.
	applyMu      sync.Mutex
	lifecycle    context.Context
	cancel       context.CancelFunc
	generation   uint64
	restartTimer *time.Timer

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

	activePath       string
	activeSHA256     string
	commitSHA        string
	activeGeneration string
	appliedAt        string
	raListeners      []ManagedInboundSummary
	allListeners     []ManagedInboundSummary
	// Committed status fields are updated ONLY after startup or restartAndProbe succeeds,
	// so /v1/remote-access/status never exposes an unprobed candidate generation/SHA.
	committedSHA256       string
	committedCommitSHA    string
	committedGeneration   string
	committedAppliedAt    string
	committedListeners    []ManagedInboundSummary
	committedAllListeners []ManagedInboundSummary
	// In-memory running process snapshot captured on every spawnLockedStart and cleared on exit,
	// so live revocation eviction never relies solely on potentially deleted or mutated disk files.
	runningHasManagedInbounds bool
	runningManagedUsers       []string
	runningConfigSHA256       string
	applyInProgress           bool
	raErrorCode               string
	revokedUsers              map[string]string
	overlay                   ConfigOverlaySummary
	clashInfo                 clashAPIInfo
	lastApply                 *LastApplyStatus
	versionInfo               SingBoxVersionInfo
	certManager               *CertManager
	fallback                  *FallbackController
	lkgMetaWriteFn            func(metaPath string, raw []byte, generation, appliedAt, certGen string, watchCfg *CertWatchConfig) error
	dataplaneWatchStarted     bool
	watchWg                   sync.WaitGroup
	dataplaneReadyFn          func(context.Context, Config) bool
}

func NewSupervisor(cfg Config, logs *LogBuffer, dataplane *DataplaneHook) *Supervisor {
	life, cancel := context.WithCancel(context.Background())
	sup := &Supervisor{
		lifecycle: life,
		cancel:    cancel,
		cfg:       cfg,
		logs:      logs,
		dataplane: dataplane,
		httpClient: &http.Client{
			Timeout: 1500 * time.Millisecond,
		},
	}
	sup.certManager = NewCertManager(sup)
	sup.fallback = NewFallbackController(logs)
	return sup
}

// Initialize resolves sing-box version metadata, loads persisted commit SHA, and determines startup config.
func (s *Supervisor) Initialize(ctx context.Context) error {
	s.versionInfo = ProbeSingBoxVersion(ctx, s.cfg.SingBoxBin)

	if err := os.MkdirAll(filepath.Dir(s.cfg.ConfigPath), 0o750); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	// Reconcile any interrupted certificate/config apply transaction BEFORE opening ConfigPath.
	if s.certManager != nil {
		s.certManager.ReloadPersistedState()
	}

	targetPath, err := s.resolveStartupConfigPath()
	if err != nil {
		return err
	}
	safePath, degraded, err := s.enforceRevocationGuardOnPath(targetPath)
	if err != nil {
		return err
	}
	if err := s.loadConfigMetadata(safePath); err != nil {
		return err
	}
	if degraded {
		s.commitAppliedMetadata("", "", false)
	} else {
		s.commitLoadedMetadata(false)
	}
	s.reconfigureFallback(false)
	return nil
}

func (s *Supervisor) resolveStartupConfigPath() (string, error) {
	if st, err := os.Stat(s.cfg.ConfigPath); err == nil && !st.IsDir() {
		return s.cfg.ConfigPath, nil
	}
	if s.cfg.BootstrapConfig != "" {
		if st, err := os.Stat(s.cfg.BootstrapConfig); err == nil && !st.IsDir() {
			s.logs.Append("agent", "info", fmt.Sprintf("config %s missing; falling back to bootstrap config %s", s.cfg.ConfigPath, s.cfg.BootstrapConfig))
			if s.cfg.NetworkMode == "none" || s.cfg.ProxyEngine == "tun" {
				return s.prepareBootstrap(s.cfg.BootstrapConfig)
			}
			return s.cfg.BootstrapConfig, nil
		}
	}
	return "", fmt.Errorf("neither config %q nor bootstrap config %q exists", s.cfg.ConfigPath, s.cfg.BootstrapConfig)
}

// prepareBootstrap adapts the bundled TProxy bootstrap without changing the source.
func (s *Supervisor) prepareBootstrap(srcPath string) (string, error) {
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
	mode := "none"
	if s.cfg.NetworkMode != "none" {
		mode = "tun"
		kept, _ := doc["inbounds"].([]any)
		doc["inbounds"] = append(kept, map[string]any{
			"type": "tun", "tag": "tun-in", "interface_name": s.cfg.TunIface,
			"address": []string{"198.18.0.1/30"}, "auto_route": false, "stack": "mixed",
		})
	} else if routeObj, ok := doc["route"].(map[string]any); ok {
		delete(routeObj, "default_mark")
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	dst := filepath.Join(filepath.Dir(s.cfg.ConfigPath), ".bootstrap-"+mode+".json")
	if err := atomicWriteFile(dst, encoded, 0o600); err != nil {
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
	allListeners := extractAllInboundSummaries(raw)
	listeners := make([]ManagedInboundSummary, 0)
	for _, item := range allListeners {
		if isReservedRAInboundTag(item.Tag) {
			listeners = append(listeners, item)
		}
	}
	var doc map[string]any
	var extraSecrets []string
	if json.Unmarshal(raw, &doc) == nil && doc != nil {
		extraSecrets = extractManagedInboundSecrets(doc)
		if endpoints, ok := doc["endpoints"].([]any); ok {
			for _, entry := range endpoints {
				if ep, ok := entry.(map[string]any); ok && ep["type"] == "tailscale" {
					extraSecrets = append(extraSecrets, asString(ep["auth_key"]))
				}
			}
		}
	}
	commit := ""
	gen := ""
	appliedAt := ""
	if path == s.cfg.ConfigPath {
		commit, err = readCommit(s.cfg.CommitMetaPath(), raw)
		if err != nil {
			return err
		}
		gen, appliedAt = readGenerationMeta(s.cfg.GenerationMetaPath(), raw)
	}
	s.mu.Lock()
	s.logs.rotateSecrets(clashInfo.Secret, s.clashInfo.Secret, extraSecrets...)
	s.commitSHA = commit
	s.activeGeneration = gen
	s.appliedAt = appliedAt
	s.raListeners = listeners
	s.allListeners = allListeners
	s.activePath = path
	s.activeSHA256 = hex.EncodeToString(sum[:])
	s.overlay = overlay
	s.clashInfo = clashInfo
	s.mu.Unlock()
	return nil
}

// Start launches the managed sing-box child process.
func (s *Supervisor) Start() error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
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
	}
	safePath, degraded, err := s.enforceRevocationGuardOnPath(cfgPath)
	if err != nil {
		return err
	}
	if degraded || safePath != cfgPath || s.currentActiveSHA256() == "" {
		if err := s.loadConfigMetadata(safePath); err != nil {
			return err
		}
	}
	if err := s.spawnLockedStart(s.lifecycle, safePath, true); err != nil {
		return err
	}
	s.reconfigureFallback(false)
	return nil
}

func (s *Supervisor) spawnLockedStart(ctx context.Context, cfgPath string, commitOnStart bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.lifecycle.Err() != nil {
		return ErrShuttingDown
	}
	launchRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		return fmt.Errorf("read launch config %s: %w", cfgPath, err)
	}
	launchSum := sha256.Sum256(launchRaw)
	launchSHA := hex.EncodeToString(launchSum[:])
	launchHasManaged, parseErr := hasManagedInboundInRaw(launchRaw)
	var launchUsers []string
	if parseErr == nil && launchHasManaged {
		var launchDoc map[string]any
		if json.Unmarshal(launchRaw, &launchDoc) == nil && launchDoc != nil {
			launchUsers = extractManagedInboundUsers(launchDoc)
		}
	} else if parseErr != nil {
		launchHasManaged = true
	}

	cmd := exec.Command(s.cfg.SingBoxBin, "run", "-c", cfgPath)
	stdoutR, stdoutW := io.Pipe()
	stderrR, stderrW := io.Pipe()
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	pipesHandedOff := false
	defer func() {
		if !pipesHandedOff {
			_ = stdoutW.Close()
			_ = stdoutR.Close()
			_ = stderrW.Close()
			_ = stderrR.Close()
		}
	}()

	s.mu.Lock()
	if s.stopped || s.running {
		s.mu.Unlock()
		return errors.New("cannot start a stopped supervisor or duplicate child")
	}
	s.cancelRestartLocked()
	s.generation++
	generation := s.generation
	if err := cmd.Start(); err != nil {
		s.mu.Unlock()
		return fmt.Errorf("start sing-box: %w", err)
	}
	pipesHandedOff = true

	doneCh := make(chan struct{})
	pid := cmd.Process.Pid
	s.cmd = cmd
	s.doneCh = doneCh
	s.pid = pid
	s.running = true
	s.runningHasManagedInbounds = launchHasManaged
	s.runningManagedUsers = launchUsers
	s.runningConfigSHA256 = launchSHA
	s.startedAt = time.Now()
	// Publish startup metadata with the PID. Apply candidates must pass probes first.
	if commitOnStart {
		s.commitLoadedMetadataLocked(false)
	}
	s.mu.Unlock()

	s.logs.Append("agent", "info", fmt.Sprintf("started sing-box (pid=%d, config=%s)", pid, cfgPath))

	var streamWg sync.WaitGroup
	streamWg.Add(2)
	go func() {
		defer streamWg.Done()
		defer stdoutR.Close()
		s.streamOutput(stdoutR, "singbox", "info")
	}()
	go func() {
		defer streamWg.Done()
		defer stderrR.Close()
		s.streamOutput(stderrR, "singbox", "warn")
	}()
	go s.watchChild(cmd, doneCh, pid, generation, stdoutW, stderrW, &streamWg)
	if s.cfg.ProxyEngine == "tun" && s.cfg.NetworkMode == "side_router" {
		if err := s.ensureTunRoute(ctx, doneCh); err != nil {
			s.stopCurrent(s.cfg.StopGraceTimeout)
			return err
		}
	}
	return nil
}

const maxSingBoxLogLineBytes = 512 * 1024

func (s *Supervisor) streamOutput(r io.Reader, source, defaultLevel string) {
	reader := bufio.NewReaderSize(r, 64*1024)
	var lineBuf []byte
	truncated := false
	flushLine := func() {
		if len(lineBuf) == 0 && !truncated {
			return
		}
		line := strings.TrimSpace(string(lineBuf))
		if truncated {
			if line != "" {
				line += " [truncated]"
			} else {
				line = "[truncated]"
			}
		}
		if line != "" {
			s.logs.Append(source, normalizeLogLevel("", line), line)
		}
		if cap(lineBuf) > 64*1024 {
			lineBuf = nil
		} else {
			lineBuf = lineBuf[:0]
		}
		truncated = false
	}

	for {
		fragment, isPrefix, err := reader.ReadLine()
		if len(fragment) > 0 && !truncated {
			remaining := maxSingBoxLogLineBytes - len(lineBuf)
			if remaining > 0 {
				if len(fragment) <= remaining {
					lineBuf = append(lineBuf, fragment...)
				} else {
					lineBuf = append(lineBuf, fragment[:remaining]...)
					truncated = true
				}
			} else {
				truncated = true
			}
		} else if len(fragment) > 0 {
			truncated = true
		}

		if isPrefix {
			if err != nil {
				flushLine()
				return
			}
			continue
		}
		flushLine()
		if err != nil {
			return
		}
	}
}

func (s *Supervisor) ensureTunRoute(ctx context.Context, done <-chan struct{}) error {
	if !s.dataplane.Available() {
		return errors.New("TUN requires the dataplane hook")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.lifecycle, cancel)
	defer stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for !probeTunInterfaceUp(s.cfg.TunIface) {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for TUN interface %s: %w", s.cfg.TunIface, ctx.Err())
		case <-done:
			return errors.New("child exited before creating TUN interface")
		case <-ticker.C:
		}
	}
	if err := s.dataplane.Run(ctx, "tun-route"); err != nil {
		return err
	}
	if !dataplaneReady(ctx, s.cfg) {
		return fmt.Errorf("TUN rule or default route via %s missing in table %s", s.cfg.TunIface, tunPolicy(s.cfg).table)
	}
	select {
	case <-done:
		return errors.New("child exited during TUN setup")
	default:
		return ctx.Err()
	}
}

func (s *Supervisor) watchChild(cmd *exec.Cmd, doneCh chan struct{}, pid int, generation uint64, stdoutW, stderrW *io.PipeWriter, streamWg *sync.WaitGroup) {
	waitErr := cmd.Wait()
	if stdoutW != nil {
		_ = stdoutW.Close()
	}
	if stderrW != nil {
		_ = stderrW.Close()
	}
	if streamWg != nil {
		streamWg.Wait()
	}
	s.mu.Lock()
	if s.generation == generation && s.cmd == cmd {
		s.running = false
		s.pid = 0
		s.runningHasManagedInbounds = false
		s.runningManagedUsers = nil
		s.runningConfigSHA256 = ""
		if time.Since(s.startedAt) > 15*time.Second {
			s.consecutiveCrashes = 0
		}
		s.scheduleRestartLocked()
	}
	close(doneCh)
	s.mu.Unlock()
	if waitErr != nil {
		s.logs.Append("agent", "error", fmt.Sprintf("sing-box (pid=%d) exited with error: %v", pid, waitErr))
	} else {
		s.logs.Append("agent", "info", fmt.Sprintf("sing-box (pid=%d) exited cleanly", pid))
	}
}

func (s *Supervisor) cancelRestartLocked() {
	if s.restartTimer != nil {
		s.restartTimer.Stop()
		s.restartTimer = nil
		// A callback may already be waiting for applyMu. Invalidate its ticket.
		s.generation++
	}
}

func (s *Supervisor) scheduleRestartLocked() {
	if s.stopped || s.running || s.managedPause || s.restartTimer != nil {
		return
	}
	s.restarts++
	backoff := min(5*time.Second, 500*time.Millisecond<<min(s.consecutiveCrashes, 4))
	s.consecutiveCrashes++
	generation := s.generation
	s.logs.Append("agent", "warn", fmt.Sprintf("scheduling sing-box restart in %s", backoff))
	s.restartTimer = time.AfterFunc(backoff, func() { s.restartGeneration(generation) })
}

func (s *Supervisor) restartGeneration(generation uint64) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	if s.stopped || s.managedPause || s.running || s.generation != generation || s.restartTimer == nil {
		s.mu.Unlock()
		return
	}
	s.cancelRestartLocked()
	path := s.activePath
	s.mu.Unlock()
	s.setManagedPause(true)
	defer s.setManagedPause(false)
	safePath, _, err := s.enforceRevocationGuardOnPath(path)
	if err != nil {
		s.logs.Append("agent", "error", fmt.Sprintf("restart blocked by revocation guard: %v", err))
		return
	}
	if err := s.loadConfigMetadata(safePath); err != nil {
		s.logs.Append("agent", "error", fmt.Sprintf("failed to reload restart config: %v", err))
		return
	}
	if err := s.spawnLockedStart(s.lifecycle, safePath, true); err != nil {
		s.logs.Append("agent", "error", fmt.Sprintf("failed to restart sing-box: %v", err))
		return
	}
	s.reconfigureFallback(false)
}

// stopCurrent requires applyMu. watchChild publishes the exit before closing doneCh.
func (s *Supervisor) stopCurrent(grace time.Duration) {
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

// BeginShutdown cancels streams, route work and queued retries before HTTP drain.
func (s *Supervisor) BeginShutdown() {
	s.cancel()
	s.mu.Lock()
	s.shuttingDown = true
	s.stopped = true
	s.cancelRestartLocked()
	s.mu.Unlock()
}

func (s *Supervisor) Shutdown(ctx context.Context) {
	s.BeginShutdown()
	if s.fallback != nil {
		s.fallback.Stop()
	}
	if s.certManager != nil {
		s.certManager.WaitWatcherStopped()
	}
	s.WaitDataplaneWatcherStopped(ctx)
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.stopCurrent(s.cfg.StopGraceTimeout)
	if s.dataplane != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.dataplane.Run(ctx, "clear"); err != nil {
			msg := fmt.Sprintf("gateway-ctl dataplane cleanup failed: %v", err)
			s.logs.Append("agent", "error", msg)
			fmt.Fprintln(os.Stderr, msg)
		}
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
	generation := s.generation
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
	routeReady := running && dataplaneReady(ctx, s.cfg)
	status := "degraded"
	s.mu.Lock()
	running = running && s.running && generation == s.generation && !s.stopped
	if running && clashReady && routeReady && !s.managedPause && time.Since(s.startedAt) >= s.cfg.StabilityWindow {
		status = "ready"
	}
	s.mu.Unlock()

	return map[string]any{
		"ok":              running,
		"dataplane_ready": routeReady,
		"status":          status,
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
	hints.RulesetSeeds = rulesetSeeds(filepath.Join(filepath.Dir(s.cfg.ConfigPath), "rulesets"))
	configured := []string{}
	var bound []string
	if h, ok := s.reloadObserver.(*HAController); ok {
		for _, v := range h.Status().VIPBindings {
			ip := v.ip().String()
			configured = append(configured, ip)
			if v.Bound {
				bound = append(bound, ip)
			}
		}
	}
	topology := networkTopology(s.cfg, bound...)
	topology.HAVIPs = configured
	hints.LANPrefix = topology.LANSubnet
	verInfo.Runtime = &hints

	lkgAvailable := false
	if st, err := os.Stat(s.cfg.LKGPath()); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		lkgAvailable = true
	}

	return map[string]any{
		"network_topology": topology,
		"ha_vips":          topology.HAVIPs,
		"agent_version":    agentVersion,
		"arch":             arch,
		"network_mode":     s.cfg.NetworkMode,
		"proxy_engine":     s.cfg.ProxyEngine,
		"singbox":          verInfo,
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

func (s *Supervisor) reconfigureFallback(resetForNewConfig bool) {
	if s.fallback == nil {
		return
	}
	s.mu.Lock()
	activePath := s.activePath
	activeSHA := s.activeSHA256
	clashInfo := s.clashInfo
	s.mu.Unlock()

	if activePath != s.cfg.ConfigPath {
		s.fallback.Apply(s.lifecycle, nil, activeSHA, clashInfo, false)
		return
	}
	spec := loadFallbackSpec(s.cfg.FallbackSpecPath(), activeSHA)
	s.fallback.Apply(s.lifecycle, spec, activeSHA, clashInfo, resetForNewConfig)
}

func (s *Supervisor) FallbackStatus() FallbackStatusSnapshot {
	if s.fallback == nil {
		return FallbackStatusSnapshot{Enabled: false, Reason: "controller_uninitialized", Groups: []FallbackGroupStatus{}}
	}
	return s.fallback.StatusSnapshot()
}

func (s *Supervisor) ResumeFallback(ctx context.Context, groupTag string) (int, error) {
	if s.fallback == nil {
		return 0, errors.New("fallback controller not initialized")
	}
	return s.fallback.Resume(ctx, groupTag)
}
