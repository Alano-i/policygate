package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrApplyInProgress = errors.New("another apply/reload operation is already in progress")
	ErrShuttingDown    = errors.New("gateway-ctl is shutting down")
	ErrValidationFail  = errors.New("sing-box config validation failed")
	ErrLKGNotFound     = errors.New("no Last-Known-Good backup configuration available")
)

type ValidateRequest struct {
	ConfigJSON             string `json:"config_json"`
	SubstituteMissingCerts *bool  `json:"substitute_missing_certs,omitempty"`
}

type ValidateResponse struct {
	OK             bool     `json:"ok"`
	SingBoxVersion string   `json:"singbox_version"`
	DurationMS     int64    `json:"duration_ms"`
	Warnings       []string `json:"warnings"`
	Error          *string  `json:"error"`
}

type ApplyRequest struct {
	ConfigJSON       string `json:"config_json"`
	CommitSHA        string `json:"commit_sha"`
	VerifyTimeoutSec int    `json:"verify_timeout_sec"`
}

type ApplyResponse struct {
	OK           bool    `json:"ok"`
	Applied      bool    `json:"applied"`
	RolledBack   bool    `json:"rolled_back"`
	ActiveSHA256 string  `json:"active_sha256"`
	PID          int     `json:"pid"`
	DurationMS   int64   `json:"duration_ms"`
	Error        *string `json:"error"`
}

// validationSecrets also covers unstructured checker output that echoes a
// credential without its key. Never publish the candidate to the log ring.
func validationSecrets(doc map[string]any) []string {
	var values []string
	var visit func(any)
	visit = func(node any) {
		switch v := node.(type) {
		case []any:
			for _, item := range v {
				visit(item)
			}
		case map[string]any:
			for key, item := range v {
				switch strings.ToLower(key) {
				case "secret", "password", "token", "authorization", "private_key", "uuid":
					if str, ok := item.(string); ok && str != "" {
						values = append(values, str)
					}
				}
				visit(item)
			}
		}
	}
	visit(doc)
	return values
}

// ValidateConfig writes candidate sing-box JSON into a 0700 temp directory and runs `sing-box check`.
func (s *Supervisor) ValidateConfig(ctx context.Context, rawJSON string, substituteMissingCerts bool) ValidateResponse {
	start := time.Now()
	ver := s.versionInfo.Version
	if ver == "" {
		ver = "unknown"
	}
	resp := ValidateResponse{
		OK:             false,
		SingBoxVersion: ver,
		Warnings:       []string{},
	}

	if strings.TrimSpace(rawJSON) == "" {
		errMsg := "config_json is empty"
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		errMsg := s.logs.Redact(fmt.Sprintf("invalid JSON: %v", err))
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	// Candidate credentials live only for this check, including diagnostic output.
	redact := s.logs.scopedRedactor(validationSecrets(parsed))

	tmpDir, err := os.MkdirTemp("", "pg-check-")
	if err != nil {
		errMsg := fmt.Sprintf("failed to create temp validation directory: %v", err)
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	payloadBytes := []byte(rawJSON)
	if substituteMissingCerts {
		subCount, updatedBytes, subErr := substituteMissingInboundCerts(parsed, tmpDir)
		if subErr != nil {
			resp.Warnings = append(resp.Warnings, redact(fmt.Sprintf("ephemeral cert substitution warning: %v", subErr)))
		} else if subCount > 0 {
			payloadBytes = updatedBytes
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("substituted %d missing inbound TLS certificate path(s) with ephemeral cert for check", subCount))
		}
	}

	tmpCfg := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(tmpCfg, payloadBytes, 0o600); err != nil {
		errMsg := fmt.Sprintf("failed to write temp config: %v", err)
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	timeout := s.cfg.ValidateTimeout
	if timeout <= 0 {
		timeout = defaultValidateTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, s.cfg.SingBoxBin, "check", "-c", tmpCfg)
	cmd.WaitDelay = 250 * time.Millisecond
	out, runErr := cmd.CombinedOutput()
	resp.DurationMS = time.Since(start).Milliseconds()
	if runErr != nil {
		detail := strings.TrimSpace(string(out))
		if detail == "" {
			detail = runErr.Error()
		}
		if tctx.Err() == context.DeadlineExceeded {
			detail = fmt.Sprintf("sing-box check timed out after %s", timeout)
		}
		redacted := redact(detail)
		resp.Error = &redacted
		return resp
	}

	if checkOut := strings.TrimSpace(string(out)); checkOut != "" {
		for _, line := range strings.Split(checkOut, "\n") {
			ln := strings.TrimSpace(line)
			if ln == "" {
				continue
			}
			upper := strings.ToUpper(ln)
			if strings.Contains(upper, "WARN") || strings.Contains(upper, "DEPRECATED") {
				resp.Warnings = append(resp.Warnings, redact(ln))
			}
		}
	}

	resp.OK = true
	return resp
}

// ApplyConfig executes the 6-step atomic apply & auto-rollback state machine.
func (s *Supervisor) ApplyConfig(ctx context.Context, rawJSON, commitSHA string, verifyTimeout time.Duration) (ApplyResponse, int) {
	start := time.Now()
	if s.IsShuttingDown() {
		msg := ErrShuttingDown.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 503
	}
	if !s.applyMu.TryLock() {
		msg := ErrApplyInProgress.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 409
	}
	defer s.applyMu.Unlock()

	if verifyTimeout <= 0 {
		verifyTimeout = s.cfg.VerifyTimeout
	}
	if verifyTimeout <= 0 {
		verifyTimeout = defaultVerifyTimeout
	}

	// Step 1: Pre-validate candidate configuration without touching the running process.
	valRes := s.ValidateConfig(ctx, rawJSON, false)
	if !valRes.OK {
		errText := "validation failed"
		if valRes.Error != nil && *valRes.Error != "" {
			errText = *valRes.Error
		}
		s.logs.Append("agent", "warn", fmt.Sprintf("apply rejected by pre-check (commit=%s): %s", commitSHA, errText))
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &errText,
		}, 422
	}

	// Steps 2–3: verify a recoverable snapshot before replacing any active bytes.
	s.setManagedPause(true)
	defer s.setManagedPause(false)
	backup, err := s.backupActive(ctx)
	if err != nil || ctx.Err() != nil {
		if err == nil {
			err = ctx.Err()
		}
		msg := fmt.Sprintf("failed to secure LKG backup: %v", err)
		s.logs.Append("agent", "error", msg)
		return ApplyResponse{ActiveSHA256: s.currentActiveSHA256(), PID: s.CurrentPID(), DurationMS: time.Since(start).Milliseconds(), Error: &msg}, 500
	}

	// Steps 4–5: publish the candidate, then restart and verify.
	probeErr := writeSnapshot(s.cfg.ConfigPath, s.cfg.CommitMetaPath(), configSnapshot{[]byte(rawJSON), commitSHA})
	if probeErr == nil {
		probeErr = s.restartAndProbe(ctx, s.cfg.ConfigPath, verifyTimeout)
	}
	if probeErr == nil {
		s.recordLastApply(true, commitSHA, false, "")
		s.logs.Append("agent", "info", fmt.Sprintf("applied config successfully (commit=%s, pid=%d)", commitSHA, s.CurrentPID()))
		return ApplyResponse{
			OK:           true,
			Applied:      true,
			RolledBack:   false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        nil,
		}, 200
	}

	// Step 6: Automatic rollback to LKG on runtime crash or readiness timeout.
	s.logs.Append("agent", "error", fmt.Sprintf("candidate config failed readiness probe (%v); initiating automatic rollback to LKG", probeErr))
	rolledBack := false
	rollbackNote := ""

	if backup != nil {
		// A disconnected HTTP client must not interrupt recovery.
		if err := s.restoreSnapshot(*backup, s.cfg.VerifyTimeout); err != nil {
			rollbackNote = fmt.Sprintf("; LKG recovery failed: %v", err)
			s.logs.Append("agent", "error", rollbackNote)
		} else {
			rolledBack = true
			s.logs.Append("agent", "warn", fmt.Sprintf("automatic rollback to LKG succeeded (pid=%d)", s.CurrentPID()))
		}
	} else {
		rollbackNote = "; no LKG backup existed"
		s.logs.Append("agent", "error", rollbackNote)
	}

	errText := s.logs.Redact(fmt.Sprintf("new config failed runtime verification: %v%s", probeErr, rollbackNote))
	s.recordLastApply(false, commitSHA, rolledBack, errText)
	return ApplyResponse{
		OK:           false,
		Applied:      false,
		RolledBack:   rolledBack,
		ActiveSHA256: s.currentActiveSHA256(),
		PID:          s.CurrentPID(),
		DurationMS:   time.Since(start).Milliseconds(),
		Error:        &errText,
	}, 500
}

// Reload validates and restarts sing-box using the active configuration on disk.
func (s *Supervisor) Reload(ctx context.Context, verifyTimeout time.Duration) (ApplyResponse, int) {
	start := time.Now()
	if s.IsShuttingDown() {
		msg := ErrShuttingDown.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 503
	}
	if !s.applyMu.TryLock() {
		msg := ErrApplyInProgress.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 409
	}
	defer s.applyMu.Unlock()

	if verifyTimeout <= 0 {
		verifyTimeout = s.cfg.VerifyTimeout
	}
	target := s.currentActivePath()
	if target == "" {
		target = s.cfg.ConfigPath
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		msg := fmt.Sprintf("failed to read active config %s: %v", target, err)
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 500
	}
	valRes := s.ValidateConfig(ctx, string(raw), false)
	if !valRes.OK {
		msg := "active config failed validation"
		if valRes.Error != nil {
			msg = *valRes.Error
		}
		return ApplyResponse{OK: false, ActiveSHA256: s.currentActiveSHA256(), PID: s.CurrentPID(), Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 422
	}

	s.setManagedPause(true)
	defer s.setManagedPause(false)

	if err := s.restartAndProbe(ctx, target, verifyTimeout); err != nil {
		msg := s.logs.Redact(fmt.Sprintf("reload failed: %v", err))
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &msg,
		}, 500
	}
	return ApplyResponse{
		OK:           true,
		Applied:      true,
		RolledBack:   false,
		ActiveSHA256: s.currentActiveSHA256(),
		PID:          s.CurrentPID(),
		DurationMS:   time.Since(start).Milliseconds(),
		Error:        nil,
	}, 200
}

// Rollback restores config.json.lkg to config.json and restarts sing-box.
func (s *Supervisor) Rollback(ctx context.Context, verifyTimeout time.Duration) (ApplyResponse, int) {
	start := time.Now()
	if s.IsShuttingDown() {
		msg := ErrShuttingDown.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 503
	}
	if !s.applyMu.TryLock() {
		msg := ErrApplyInProgress.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 409
	}
	defer s.applyMu.Unlock()

	if verifyTimeout <= 0 {
		verifyTimeout = s.cfg.VerifyTimeout
	}
	backup, err := s.verifiedLKG(ctx)
	if err != nil {
		status := 500
		if errors.Is(err, os.ErrNotExist) {
			status = 404
		} else if errors.Is(err, ErrValidationFail) {
			status = 422
		}
		msg := s.logs.Redact(fmt.Sprintf("cannot restore LKG: %v", err))
		return ApplyResponse{ActiveSHA256: s.currentActiveSHA256(), PID: s.CurrentPID(), DurationMS: time.Since(start).Milliseconds(), Error: &msg}, status
	}
	s.setManagedPause(true)
	defer s.setManagedPause(false)
	if err := s.restoreSnapshot(*backup, verifyTimeout); err != nil {
		msg := s.logs.Redact(fmt.Sprintf("rollback failed: %v", err))
		s.logs.Append("agent", "error", msg)
		s.recordLastApply(false, backup.commit, false, msg)
		return ApplyResponse{ActiveSHA256: s.currentActiveSHA256(), PID: s.CurrentPID(), DurationMS: time.Since(start).Milliseconds(), Error: &msg}, 500
	}

	s.logs.Append("agent", "warn", fmt.Sprintf("manual rollback to LKG succeeded (pid=%d)", s.CurrentPID()))
	s.recordLastApply(true, backup.commit, true, "")
	return ApplyResponse{
		OK:           true,
		Applied:      true,
		RolledBack:   true,
		ActiveSHA256: s.currentActiveSHA256(),
		PID:          s.CurrentPID(),
		DurationMS:   time.Since(start).Milliseconds(),
		Error:        nil,
	}, 200
}

func (s *Supervisor) restartAndProbe(ctx context.Context, configPath string, verifyTimeout time.Duration) error {
	s.stopCurrent(s.cfg.StopGraceTimeout)
	if verifyTimeout <= 0 {
		verifyTimeout = defaultVerifyTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	stop := context.AfterFunc(s.lifecycle, cancel)
	defer stop()

	if err := s.loadConfigMetadata(configPath); err != nil {
		return err
	}
	if err := s.spawnLockedStart(ctx, configPath); err != nil {
		return err
	}

	verified := false
	defer func() {
		if !verified {
			s.stopCurrent(s.cfg.StopGraceTimeout)
		}
	}()
	s.mu.Lock()
	doneCh := s.doneCh
	startedAt := s.startedAt
	s.mu.Unlock()

	interval := s.cfg.ProbeInterval
	if interval <= 0 {
		interval = defaultProbeInterval
	}
	stability := s.cfg.StabilityWindow

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-doneCh:
			return errors.New("sing-box process exited prematurely during startup verification")
		default:
		}

		clashReady := s.ProbeClashAPI(ctx)
		if clashReady && time.Since(startedAt) >= stability && ctx.Err() == nil {
			if !dataplaneReady(ctx, s.cfg) {
				return errors.New("required dataplane rule or route missing")
			}
			// Final liveness double-check after stability window.
			select {
			case <-doneCh:
				return errors.New("sing-box process exited during stability window")
			default:
				verified = true
				return nil
			}
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-doneCh:
			timer.Stop()
			return errors.New("sing-box process exited prematurely during startup verification")
		case <-timer.C:
		}
	}
}

func (s *Supervisor) setManagedPause(paused bool) {
	s.mu.Lock()
	s.managedPause = paused
	if paused {
		s.cancelRestartLocked()
	} else {
		s.scheduleRestartLocked()
	}
	s.mu.Unlock()
}

func (s *Supervisor) currentActivePath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activePath
}

func (s *Supervisor) currentActiveSHA256() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeSHA256
}

type configSnapshot struct {
	raw    []byte
	commit string
}

func (s *Supervisor) backupActive(ctx context.Context) (*configSnapshot, error) {
	s.mu.Lock()
	path, digest, commit := s.activePath, s.activeSHA256, s.commitSHA
	running := s.running
	s.mu.Unlock()
	if path == "" && !running && !fileExists(s.cfg.ConfigPath) {
		return nil, nil
	}
	if path == "" {
		path = s.cfg.ConfigPath
	}
	raw, err := os.ReadFile(path)
	// A crashed, statically valid generation must not evict a working backup.
	if !running {
		if backup, checkErr := s.verifiedLKG(ctx); checkErr == nil {
			return backup, nil
		}
	}
	if err == nil && len(raw) > 0 && fmt.Sprintf("%x", sha256.Sum256(raw)) == digest && s.ValidateConfig(ctx, string(raw), false).OK {
		snap := configSnapshot{raw, commit}
		if err := writeSnapshot(s.cfg.LKGPath(), s.cfg.LKGPath()+".commit", snap); err != nil {
			return nil, err
		}
		return &snap, nil
	}
	// Missing, edited or invalid active bytes cannot replace an older good backup.
	if err == nil {
		err = errors.New("active config empty, changed or invalid")
	}
	backup, lkgErr := s.verifiedLKG(ctx)
	if lkgErr != nil {
		return nil, fmt.Errorf("active snapshot: %v; existing LKG: %w", err, lkgErr)
	}
	s.logs.Append("agent", "warn", "active snapshot unavailable; retaining validated LKG")
	return backup, nil
}

func (s *Supervisor) verifiedLKG(ctx context.Context) (*configSnapshot, error) {
	path := s.cfg.LKGPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if val := s.ValidateConfig(ctx, string(raw), false); !val.OK {
		return nil, fmt.Errorf("%w: %s", ErrValidationFail, *val.Error)
	}
	commit, err := readCommit(path+".commit", raw)
	if err != nil {
		return nil, err
	}
	return &configSnapshot{raw, commit}, nil
}

func (s *Supervisor) restoreSnapshot(snap configSnapshot, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(s.lifecycle, 30*time.Second)
	defer cancel()
	if err := writeSnapshot(s.cfg.ConfigPath, s.cfg.CommitMetaPath(), snap); err != nil {
		return fmt.Errorf("restore files: %w", err)
	}
	return s.restartAndProbe(ctx, s.cfg.ConfigPath, timeout)
}

// A rename of the config is the commit point. Persist a digest-bound intent first
// so a crash between the two renames can never attach an old SHA to new bytes.
// Reads and writes of the pair are serialized by applyMu (or during Initialize).
type commitIntent struct {
	Digest string
	Commit string
}

func writeSnapshot(path, meta string, snap configSnapshot) error {
	intent, _ := json.Marshal(commitIntent{fmt.Sprintf("%x", sha256.Sum256(snap.raw)), strings.TrimSpace(snap.commit)})
	if err := atomicWriteFile(meta+".pending", intent, 0600); err != nil {
		return err
	}
	if err := atomicWriteFile(path, snap.raw, 0600); err != nil {
		return errors.Join(err, os.Remove(meta+".pending"))
	}
	return finishCommit(meta, strings.TrimSpace(snap.commit))
}

func finishCommit(meta, commit string) error {
	if commit == "" {
		if err := os.Remove(meta); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := atomicWriteFile(meta, []byte(commit+"\n"), 0600); err != nil {
		return err
	}
	return os.Remove(meta + ".pending")
}

func readCommit(meta string, raw []byte) (string, error) {
	pending, err := os.ReadFile(meta + ".pending")
	if err == nil {
		var intent commitIntent
		if err := json.Unmarshal(pending, &intent); err != nil {
			return "", err
		}
		if intent.Digest == fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return intent.Commit, finishCommit(meta, intent.Commit)
		}
		if err := os.Remove(meta + ".pending"); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	data, err := os.ReadFile(meta)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(data)), err
}

func (s *Supervisor) recordLastApply(ok bool, commitSHA string, rolledBack bool, errText string) {
	s.mu.Lock()
	s.lastApply = &LastApplyStatus{
		At:         time.Now().UTC().Format(time.RFC3339),
		OK:         ok,
		CommitSHA:  commitSHA,
		RolledBack: rolledBack,
		Error:      errText,
	}
	s.mu.Unlock()
}

// atomicWriteFile writes data to <path>.tmp with perm, calls fsync, renames atomically, and fsyncs parent dir.
func atomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func substituteMissingInboundCerts(doc map[string]any, tmpDir string) (int, []byte, error) {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return 0, nil, nil
	}
	var certPath, keyPath string
	substituted := 0
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tlsCfg, ok := ib["tls"].(map[string]any)
		if !ok {
			continue
		}
		cp, _ := tlsCfg["certificate_path"].(string)
		kp, _ := tlsCfg["key_path"].(string)
		missingCP := cp != "" && !fileExists(cp)
		missingKP := kp != "" && !fileExists(kp)
		if !missingCP && !missingKP {
			continue
		}
		if certPath == "" {
			var err error
			certPath, keyPath, err = generateEphemeralTLSPair(tmpDir)
			if err != nil {
				return 0, nil, err
			}
		}
		if missingCP {
			tlsCfg["certificate_path"] = certPath
		}
		if missingKP {
			tlsCfg["key_path"] = keyPath
		}
		substituted++
	}
	if substituted == 0 {
		return 0, nil, nil
	}
	updated, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return 0, nil, err
	}
	return substituted, updated, nil
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func generateEphemeralTLSPair(dir string) (string, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return "", "", err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", err
	}

	certPath := filepath.Join(dir, "ephemeral.crt")
	keyPath := filepath.Join(dir, "ephemeral.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}
