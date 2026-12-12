package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

	// Register candidate Clash API secret for log redaction if present.
	_, candClash := ParseConfigOverlay([]byte(rawJSON))
	if candClash.Secret != "" {
		s.logs.AddSecret(candClash.Secret)
	}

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
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("ephemeral cert substitution warning: %v", subErr))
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
		redacted := s.logs.Redact(detail)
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
				resp.Warnings = append(resp.Warnings, s.logs.Redact(ln))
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

	// Step 2: Atomic backup of current active config to config.json.lkg (0600 + fsync).
	lkgCreated := false
	currentSource := s.currentActivePath()
	if currentSource == "" {
		if _, err := os.Stat(s.cfg.ConfigPath); err == nil {
			currentSource = s.cfg.ConfigPath
		} else if s.cfg.BootstrapConfig != "" {
			if _, err := os.Stat(s.cfg.BootstrapConfig); err == nil {
				currentSource = s.cfg.BootstrapConfig
			}
		}
	}
	if currentSource != "" {
		if curBytes, err := os.ReadFile(currentSource); err == nil && len(curBytes) > 0 {
			if err := atomicWriteFile(s.cfg.LKGPath(), curBytes, 0o600); err != nil {
				errText := fmt.Sprintf("failed to write LKG backup: %v", err)
				s.logs.Append("agent", "error", errText)
				return ApplyResponse{
					OK:           false,
					Applied:      false,
					RolledBack:   false,
					ActiveSHA256: s.currentActiveSHA256(),
					PID:          s.CurrentPID(),
					DurationMS:   time.Since(start).Milliseconds(),
					Error:        &errText,
				}, 500
			}
			lkgCreated = true
		}
	}

	// Step 3: Atomic write of candidate config to config.json (0600 + fsync + os.Rename).
	if err := atomicWriteFile(s.cfg.ConfigPath, []byte(rawJSON), 0o600); err != nil {
		errText := fmt.Sprintf("failed to write candidate config: %v", err)
		s.logs.Append("agent", "error", errText)
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &errText,
		}, 500
	}

	// Step 4 & 5: Pause supervisor auto-restart, gracefully restart sing-box, and probe health.
	s.setManagedPause(true)
	defer s.setManagedPause(false)

	probeErr := s.restartAndProbe(ctx, s.cfg.ConfigPath, verifyTimeout)
	if probeErr == nil {
		s.persistCommitSHA(commitSHA)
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

	if lkgCreated {
		if lkgBytes, err := os.ReadFile(s.cfg.LKGPath()); err == nil {
			if err := atomicWriteFile(s.cfg.ConfigPath, lkgBytes, 0o600); err == nil {
				if rbErr := s.restartAndProbe(ctx, s.cfg.ConfigPath, verifyTimeout); rbErr == nil {
					rolledBack = true
					s.logs.Append("agent", "warn", fmt.Sprintf("automatic rollback to LKG succeeded (pid=%d)", s.CurrentPID()))
				} else {
					rollbackNote = fmt.Sprintf("; LKG restart probe also failed: %v", rbErr)
					s.logs.Append("agent", "error", fmt.Sprintf("automatic rollback restart probe failed: %v", rbErr))
				}
			} else {
				rollbackNote = fmt.Sprintf("; LKG restore write failed: %v", err)
			}
		} else {
			rollbackNote = fmt.Sprintf("; LKG read failed: %v", err)
		}
	} else {
		rollbackNote = "; no LKG backup existed"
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
	lkgBytes, err := os.ReadFile(s.cfg.LKGPath())
	if err != nil {
		msg := ErrLKGNotFound.Error()
		return ApplyResponse{
			OK:           false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &msg,
		}, 404
	}

	valRes := s.ValidateConfig(ctx, string(lkgBytes), false)
	if !valRes.OK {
		msg := "LKG backup failed validation"
		if valRes.Error != nil {
			msg = *valRes.Error
		}
		return ApplyResponse{
			OK:           false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &msg,
		}, 422
	}

	if err := atomicWriteFile(s.cfg.ConfigPath, lkgBytes, 0o600); err != nil {
		msg := fmt.Sprintf("failed to restore LKG backup: %v", err)
		return ApplyResponse{
			OK:           false,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &msg,
		}, 500
	}

	s.setManagedPause(true)
	defer s.setManagedPause(false)

	if err := s.restartAndProbe(ctx, s.cfg.ConfigPath, verifyTimeout); err != nil {
		msg := s.logs.Redact(fmt.Sprintf("rollback restart failed: %v", err))
		s.recordLastApply(false, "", true, msg)
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   true,
			ActiveSHA256: s.currentActiveSHA256(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &msg,
		}, 500
	}

	s.logs.Append("agent", "warn", fmt.Sprintf("manual rollback to LKG succeeded (pid=%d)", s.CurrentPID()))
	s.recordLastApply(true, "", true, "")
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
	s.StopCurrent(s.cfg.StopGraceTimeout)

	if err := s.loadConfigMetadata(configPath); err != nil {
		return err
	}
	if err := s.spawnLockedStart(configPath); err != nil {
		return err
	}

	s.mu.Lock()
	doneCh := s.doneCh
	startedAt := s.startedAt
	s.mu.Unlock()

	interval := s.cfg.ProbeInterval
	if interval <= 0 {
		interval = defaultProbeInterval
	}
	deadline := time.Now().Add(verifyTimeout)
	stability := s.cfg.StabilityWindow

	var clashReady bool
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-doneCh:
			return errors.New("sing-box process exited prematurely during startup verification")
		default:
		}

		if !clashReady {
			if s.ProbeClashAPI(ctx) {
				clashReady = true
			}
		}

		if clashReady && time.Since(startedAt) >= stability {
			// Final liveness double-check after stability window.
			select {
			case <-doneCh:
				return errors.New("sing-box process exited during stability window")
			default:
				return nil
			}
		}

		if time.Now().After(deadline) {
			if !clashReady {
				return fmt.Errorf("clash API readiness probe timed out after %s", verifyTimeout)
			}
			return fmt.Errorf("process stability window timed out after %s", verifyTimeout)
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

func (s *Supervisor) persistCommitSHA(commitSHA string) {
	s.mu.Lock()
	s.commitSHA = commitSHA
	s.mu.Unlock()
	if commitSHA != "" {
		_ = atomicWriteFile(s.cfg.CommitMetaPath(), []byte(commitSHA+"\n"), 0o600)
	}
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
