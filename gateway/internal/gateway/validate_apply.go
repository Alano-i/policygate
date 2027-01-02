package gateway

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

	"policygate/gateway/internal/fallbackspec"
)

var (
	ErrApplyInProgress = errors.New("another apply/reload operation is already in progress")
	ErrShuttingDown    = errors.New("gateway-ctl is shutting down")
	ErrValidationFail  = errors.New("sing-box config validation failed")
	ErrLKGNotFound     = errors.New("no Last-Known-Good backup configuration available")
)

type ValidateRequest struct {
	ConfigJSON             string                   `json:"config_json"`
	SubstituteMissingCerts *bool                    `json:"substitute_missing_certs,omitempty"`
	ManagedRemoteAccess    bool                     `json:"managed_remote_access,omitempty"`
	RevokedUsers           []string                 `json:"revoked_users,omitempty"`
	CertBinding            *RemoteAccessCertBinding `json:"cert_binding,omitempty"`
}

type ValidateResponse struct {
	OK             bool     `json:"ok"`
	SingBoxVersion string   `json:"singbox_version"`
	DurationMS     int64    `json:"duration_ms"`
	Warnings       []string `json:"warnings"`
	ErrorCode      string   `json:"error_code,omitempty"`
	Error          *string  `json:"error"`
}

type ApplyRequest struct {
	ConfigJSON           string                   `json:"config_json"`
	CommitSHA            string                   `json:"commit_sha"`
	VerifyTimeoutSec     int                      `json:"verify_timeout_sec"`
	Generation           string                   `json:"generation,omitempty"`
	ExpectedActiveSHA256 string                   `json:"expected_active_sha256,omitempty"`
	ManagedRemoteAccess  bool                     `json:"managed_remote_access,omitempty"`
	RevokedUsers         []string                 `json:"revoked_users,omitempty"`
	CertBinding          *RemoteAccessCertBinding `json:"cert_binding,omitempty"`
	FallbackSpec         *fallbackspec.Spec       `json:"fallback_spec,omitempty"`
}

type ApplyResponse struct {
	OK           bool    `json:"ok"`
	Applied      bool    `json:"applied"`
	RolledBack   bool    `json:"rolled_back"`
	ActiveSHA256 string  `json:"active_sha256"`
	Generation   string  `json:"generation,omitempty"`
	AppliedAt    string  `json:"applied_at,omitempty"`
	PID          int     `json:"pid"`
	DurationMS   int64   `json:"duration_ms"`
	ErrorCode    string  `json:"error_code,omitempty"`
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
				case "auth_key", "secret", "password", "token", "authorization", "private_key", "uuid", "psk", "userkey":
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

// ValidateConfig writes candidate sing-box JSON into a 0700 private temp directory and runs `sing-box check`.
func (s *Supervisor) ValidateConfig(ctx context.Context, rawJSON string, substituteMissingCerts bool) ValidateResponse {
	return s.ValidateConfigWithOptions(ctx, rawJSON, substituteMissingCerts, false, nil)
}

// ValidateConfigWithOptions enforces managed remote-access certificate and revocation guards.
func (s *Supervisor) ValidateConfigWithOptions(
	ctx context.Context,
	rawJSON string,
	substituteMissingCerts bool,
	managedRemoteAccess bool,
	extraRevokedUsers []string,
) ValidateResponse {
	return s.ValidateConfigWithBinding(ctx, rawJSON, substituteMissingCerts, managedRemoteAccess, extraRevokedUsers, nil)
}

func hasManagedTLSUsingActiveCertPaths(doc map[string]any, activeChainPath, activeKeyPath string) bool {
	if activeChainPath == "" && activeKeyPath == "" {
		return false
	}
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return false
	}
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok || !isReservedRAInboundTag(asString(ib["tag"])) {
			continue
		}
		tlsCfg, ok := ib["tls"].(map[string]any)
		if !ok {
			continue
		}
		enabled, _ := tlsCfg["enabled"].(bool)
		if !enabled {
			continue
		}
		cp := strings.TrimSpace(asString(tlsCfg["certificate_path"]))
		kp := strings.TrimSpace(asString(tlsCfg["key_path"]))
		if (activeChainPath != "" && cp == activeChainPath) || (activeKeyPath != "" && kp == activeKeyPath) {
			return true
		}
	}
	return false
}

func rewriteManagedInboundCertPathsForValidation(doc map[string]any, activeChainPath, activeKeyPath, stagedChainPath, stagedKeyPath string) bool {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return false
	}
	rewrote := false
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok || !isReservedRAInboundTag(asString(ib["tag"])) {
			continue
		}
		tlsCfg, ok := ib["tls"].(map[string]any)
		if !ok {
			continue
		}
		enabled, _ := tlsCfg["enabled"].(bool)
		if !enabled {
			continue
		}
		cp := strings.TrimSpace(asString(tlsCfg["certificate_path"]))
		kp := strings.TrimSpace(asString(tlsCfg["key_path"]))
		if cp == activeChainPath && kp == activeKeyPath {
			tlsCfg["certificate_path"] = stagedChainPath
			tlsCfg["key_path"] = stagedKeyPath
			rewrote = true
		}
	}
	return rewrote
}

// ValidateConfigWithBinding validates candidate sing-box JSON, optionally substituting active TLS paths
// ONLY inside the private temp validation copy with the verified staged certificate generation files.
func (s *Supervisor) ValidateConfigWithBinding(
	ctx context.Context,
	rawJSON string,
	substituteMissingCerts bool,
	managedRemoteAccess bool,
	extraRevokedUsers []string,
	certBinding *RemoteAccessCertBinding,
) ValidateResponse {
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
		resp.ErrorCode = "VAL_SINGBOX_FAILED"
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		errMsg := s.logs.Redact(fmt.Sprintf("invalid JSON: %v", err))
		resp.ErrorCode = "VAL_SINGBOX_FAILED"
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	// Candidate credentials live only for this check, including diagnostic output.
	redact := s.logs.scopedRedactor(validationSecrets(parsed))

	payloadBytes := []byte(rawJSON)

	// Phase 1A/1B Guard: force-disable substitute_missing_certs whenever managed or containing ra-* inbounds,
	// verify staged cert binding (without mutating active/), verify certificate files exist, and enforce with_quic.
	isManaged := managedRemoteAccess || hasManagedRemoteAccessInbound(parsed)
	if isManaged {
		substituteMissingCerts = false
		usesActiveCertPaths := hasManagedTLSUsingActiveCertPaths(parsed, s.cfg.TLSActiveChainPath(), s.cfg.TLSActiveKeyPath())
		if certBinding != nil && strings.TrimSpace(certBinding.Generation) == "" {
			errMsg := "cert_binding.generation must not be empty when cert_binding is supplied"
			resp.ErrorCode = "RA_CERT_BINDING_REQUIRED"
			resp.Error = &errMsg
			resp.DurationMS = time.Since(start).Milliseconds()
			return resp
		}
		if certBinding != nil && strings.TrimSpace(certBinding.Generation) != "" && s.certManager != nil {
			stagedChain, stagedKey, errCode, bindErr := s.certManager.stagedCertPathsForValidation(certBinding)
			if bindErr != nil {
				errMsg := redact(bindErr.Error())
				if errCode == "" {
					errCode = "RA_CERT_STAGED_MISMATCH"
				}
				resp.ErrorCode = errCode
				resp.Error = &errMsg
				resp.DurationMS = time.Since(start).Milliseconds()
				return resp
			}
			if rewriteManagedInboundCertPathsForValidation(
				parsed,
				s.cfg.TLSActiveChainPath(),
				s.cfg.TLSActiveKeyPath(),
				stagedChain,
				stagedKey,
			) {
				if reEncoded, mErr := json.Marshal(parsed); mErr == nil {
					payloadBytes = reEncoded
				}
			}
		} else if managedRemoteAccess && usesActiveCertPaths {
			// Managed TLS active certificate paths require an explicit cert_binding on validate/apply
			// so an old domain's active certificate can never be silently reused for a new domain.
			errMsg := "managed TLS inbound requires an explicit staged cert_binding"
			resp.ErrorCode = "RA_CERT_BINDING_REQUIRED"
			resp.Error = &errMsg
			resp.DurationMS = time.Since(start).Milliseconds()
			return resp
		}
		if certErr := validateManagedInboundCertPaths(parsed); certErr != nil {
			errMsg := "managed remote-access inbound certificate or key missing"
			resp.ErrorCode = "RA_CERT_MISSING"
			resp.Error = &errMsg
			resp.DurationMS = time.Since(start).Milliseconds()
			return resp
		}
		if hasManagedHysteria2Inbound(parsed) {
			s.mu.Lock()
			sbTags := append([]string(nil), s.versionInfo.Tags...)
			s.mu.Unlock()
			if len(sbTags) > 0 && !hasBuildTagInList(sbTags, "with_quic") {
				errMsg := "gateway sing-box binary is missing required with_quic build tag for Hysteria2"
				resp.ErrorCode = "RA_QUIC_TAG_MISSING"
				resp.Error = &errMsg
				resp.DurationMS = time.Since(start).Milliseconds()
				return resp
			}
		}
		if hasManagedAnyTLSInbound(parsed) {
			s.mu.Lock()
			verInfo := s.versionInfo
			s.mu.Unlock()
			if known, supported := singBoxSupportsAnyTLS(verInfo); known && !supported {
				errMsg := "gateway sing-box version is below 1.12.0, which is required for AnyTLS"
				resp.ErrorCode = "RA_ANYTLS_VERSION_UNSUPPORTED"
				resp.Error = &errMsg
				resp.DurationMS = time.Since(start).Milliseconds()
				return resp
			}
		}
		if hasManagedExitDomainResolveRule(parsed) {
			s.mu.Lock()
			verInfo := s.versionInfo
			s.mu.Unlock()
			if known, supported := singBoxSupportsExitDomain(verInfo); !known || !supported {
				errMsg := "gateway sing-box version is unknown or below 1.12.0, which is required for allow_domain_targets"
				resp.ErrorCode = "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED"
				resp.Error = &errMsg
				resp.DurationMS = time.Since(start).Milliseconds()
				return resp
			}
		}
	}

	// Reject any config when revocations cannot be read (Fail-Closed) or if it contains revoked users.
	revoked, revErr := loadPersistedRevocations(s.cfg.RevocationsPath())
	if revErr != nil {
		s.mu.Lock()
		s.raErrorCode = "RA_REVOCATIONS_UNREADABLE"
		s.mu.Unlock()
		errMsg := "persisted remote-access revocations file is unreadable or corrupt"
		resp.ErrorCode = "RA_REVOCATIONS_UNREADABLE"
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}
	if hits := findRevokedUsersInDoc(parsed, revoked, extraRevokedUsers); len(hits) > 0 {
		errMsg := "configuration contains revoked remote-access user"
		resp.ErrorCode = "RA_REVOKED_USER_REJECTED"
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}

	tmpDir, err := ensurePrivateTempDir(s.cfg.PrivateTempRoot(), "pg-check-")
	if err != nil {
		errMsg := "failed to create private temp validation directory"
		resp.ErrorCode = "VAL_SINGBOX_FAILED"
		resp.Error = &errMsg
		resp.DurationMS = time.Since(start).Milliseconds()
		return resp
	}
	defer os.RemoveAll(tmpDir)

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
		errMsg := "failed to write private temp config"
		resp.ErrorCode = "VAL_SINGBOX_FAILED"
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
		resp.ErrorCode = "VAL_SINGBOX_FAILED"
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

// ApplyConfig executes the backward-compatible atomic apply & auto-rollback state machine.
func (s *Supervisor) ApplyConfig(ctx context.Context, rawJSON, commitSHA string, verifyTimeout time.Duration) (ApplyResponse, int) {
	return s.ApplyConfigWithOptions(ctx, ApplyRequest{
		ConfigJSON: rawJSON,
		CommitSHA:  commitSHA,
	}, verifyTimeout)
}

// ApplyConfigWithOptions executes the Phase 1A managed apply state machine with generation/SHA binding and irreversible revocations.
func (s *Supervisor) ApplyConfigWithOptions(ctx context.Context, req ApplyRequest, verifyTimeout time.Duration) (ApplyResponse, int) {
	start := time.Now()
	rawJSON := req.ConfigJSON
	commitSHA := strings.TrimSpace(req.CommitSHA)
	generation := strings.TrimSpace(req.Generation)

	if s.IsShuttingDown() {
		msg := ErrShuttingDown.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 503
	}
	if !s.applyMu.TryLock() {
		msg := ErrApplyInProgress.Error()
		return ApplyResponse{OK: false, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 409
	}
	defer s.applyMu.Unlock()
	s.setApplyInProgress(true)
	defer s.setApplyInProgress(false)

	if verifyTimeout <= 0 {
		verifyTimeout = s.cfg.VerifyTimeout
	}
	if verifyTimeout <= 0 {
		verifyTimeout = defaultVerifyTimeout
	}

	// Optimistic active SHA precondition if caller bound expected_active_sha256.
	if expectedSHA := strings.TrimSpace(req.ExpectedActiveSHA256); expectedSHA != "" {
		currentSHA := s.currentCommittedSHA256()
		if currentSHA != "" && !strings.EqualFold(expectedSHA, currentSHA) {
			msg := "active configuration SHA256 mismatch"
			return ApplyResponse{
				OK:           false,
				Applied:      false,
				RolledBack:   false,
				ActiveSHA256: currentSHA,
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "RA_EXPECTED_SHA_MISMATCH",
				Error:        &msg,
			}, 409
		}
	}

	// Persist or load revocations BEFORE candidate validation or apply (Fail-Closed on unreadable/corrupt file).
	var persistedRevoked map[string]string
	if len(req.RevokedUsers) > 0 {
		revoked, err := persistRevocations(s.cfg.RevocationsPath(), req.RevokedUsers)
		if err != nil {
			s.mu.Lock()
			s.raErrorCode = "RA_REVOCATIONS_UNREADABLE"
			s.mu.Unlock()
			msg := "failed to persist remote-access revocations"
			return ApplyResponse{
				OK:           false,
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "RA_REVOCATIONS_UNREADABLE",
				Error:        &msg,
			}, 500
		}
		persistedRevoked = revoked
		s.mu.Lock()
		s.revokedUsers = revoked
		s.mu.Unlock()
	} else {
		revoked, err := loadPersistedRevocations(s.cfg.RevocationsPath())
		if err != nil {
			s.mu.Lock()
			s.raErrorCode = "RA_REVOCATIONS_UNREADABLE"
			s.mu.Unlock()
			msg := "persisted remote-access revocations file is unreadable or corrupt"
			return ApplyResponse{
				OK:           false,
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "RA_REVOCATIONS_UNREADABLE",
				Error:        &msg,
			}, 500
		}
		persistedRevoked = revoked
		s.mu.Lock()
		s.revokedUsers = revoked
		s.mu.Unlock()
	}

	// Step 1: Pre-validate candidate configuration (with optional bound staged cert generation, never mutating active/).
	// If revocations were persisted and pre-check fails, immediately enforce revocations against any running process.
	var candFallbackSpec *fallbackspec.Spec
	if req.FallbackSpec != nil {
		candFallbackSpec = req.FallbackSpec.BindConfig([]byte(rawJSON))
		candFallbackSpec.Normalize()
		if err := candFallbackSpec.Validate(); err != nil {
			if len(persistedRevoked) > 0 {
				s.enforceRevocationsOnRunningProcess(ctx, persistedRevoked, verifyTimeout)
			}
			errText := s.logs.Redact(fmt.Sprintf("invalid fallback_spec: %v", err))
			s.logs.Append("agent", "warn", fmt.Sprintf("apply rejected by fallback_spec validation (commit=%s): %s", commitSHA, errText))
			return ApplyResponse{
				OK:           false,
				Applied:      false,
				RolledBack:   false,
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "VAL_FALLBACK_SPEC_INVALID",
				Error:        &errText,
			}, 422
		}
	}
	valRes := s.ValidateConfigWithBinding(ctx, rawJSON, false, req.ManagedRemoteAccess, req.RevokedUsers, req.CertBinding)
	if !valRes.OK {
		if len(persistedRevoked) > 0 {
			s.enforceRevocationsOnRunningProcess(ctx, persistedRevoked, verifyTimeout)
		}
		errText := "validation failed"
		if valRes.Error != nil && *valRes.Error != "" {
			errText = *valRes.Error
		}
		errCode := valRes.ErrorCode
		if errCode == "" {
			errCode = "VAL_SINGBOX_FAILED"
		}
		s.logs.Append("agent", "warn", fmt.Sprintf("apply rejected by pre-check (commit=%s, code=%s): %s", commitSHA, errCode, errText))
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   false,
			ActiveSHA256: s.currentCommittedSHA256(),
			Generation:   s.currentCommittedGeneration(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			ErrorCode:    errCode,
			Error:        &errText,
		}, 422
	}

	// Steps 2–3: verify a recoverable snapshot before replacing any active bytes.
	defer s.plannedReload(verifyTimeout)()
	s.setManagedPause(true)
	defer s.setManagedPause(false)
	hadConfigFile := fileExists(s.cfg.ConfigPath)
	backup, err := s.backupActive(ctx)
	if err != nil || ctx.Err() != nil {
		if err == nil {
			err = ctx.Err()
		}
		if len(persistedRevoked) > 0 {
			s.enforceRevocationsOnRunningProcess(ctx, persistedRevoked, verifyTimeout)
		}
		errCode := ""
		if errors.Is(err, ErrRevocationsCorrupted) {
			errCode = "RA_REVOCATIONS_UNREADABLE"
		}
		msg := fmt.Sprintf("failed to secure LKG backup: %v", err)
		s.logs.Append("agent", "error", msg)
		return ApplyResponse{ActiveSHA256: s.currentCommittedSHA256(), Generation: s.currentCommittedGeneration(), PID: s.CurrentPID(), DurationMS: time.Since(start).Milliseconds(), ErrorCode: errCode, Error: &msg}, 500
	}

	// Steps 4–5: Activate bound staged certificate (if any), write candidate bytes, restart and probe.
	// Decouple from caller HTTP/UDS request ctx once entering disk mutation + process restart critical section.
	opCtx, opCancel := context.WithTimeout(s.lifecycle, verifyTimeout+15*time.Second)
	defer opCancel()

	var certSnap *CertActivationSnapshot
	var parsedCand map[string]any
	_ = json.Unmarshal([]byte(rawJSON), &parsedCand)
	needsCertActivation := req.ManagedRemoteAccess && s.certManager != nil && (req.CertBinding != nil || hasManagedTLSUsingActiveCertPaths(parsedCand, s.cfg.TLSActiveChainPath(), s.cfg.TLSActiveKeyPath()))
	if needsCertActivation {
		if req.CertBinding == nil || strings.TrimSpace(req.CertBinding.Generation) == "" || strings.TrimSpace(req.CertBinding.FQDN) == "" {
			msg := "managed apply with active TLS certificate paths requires cert_binding with generation and fqdn"
			s.logs.Append("agent", "error", msg)
			return ApplyResponse{
				OK:           false,
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "RA_CERT_BINDING_REQUIRED",
				Error:        &msg,
			}, 422
		}
		var certErrCode string
		var certErr error
		certSnap, certErrCode, certErr = s.certManager.PrepareApplyCertActivation(req.CertBinding, backup, hadConfigFile)
		if certErr != nil {
			if certErrCode == "" {
				certErrCode = "RA_CERT_INSTALL_FAILED"
			}
			msg := s.logs.Redact(fmt.Sprintf("failed to activate staged certificate: %v", certErr))
			s.logs.Append("agent", "error", msg)
			status := 500
			if certErrCode == "RA_CERT_INTENT_PENDING" {
				status = 409
			} else if certErrCode == "RA_CERT_STAGED_MISMATCH" || certErrCode == "RA_CERT_MISSING" || certErrCode == "RA_CERT_BINDING_REQUIRED" {
				status = 422
			}
			return ApplyResponse{
				OK:           false,
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    certErrCode,
				Error:        &msg,
			}, status
		}
	}

	appliedAt := time.Now().UTC().Format(time.RFC3339)
	candBytes := []byte(rawJSON)
	prevActiveSHA := s.currentActiveSHA256()
	candSHA := fallbackspec.ConfigDigest(candBytes)
	isNewConfig := !strings.EqualFold(prevActiveSHA, candSHA)
	probeErr := writeSnapshot(s.cfg.ConfigPath, s.cfg.CommitMetaPath(), configSnapshot{raw: candBytes, commit: commitSHA})
	if probeErr != nil && len(persistedRevoked) > 0 {
		s.enforceRevocationsOnRunningProcess(opCtx, persistedRevoked, verifyTimeout)
	}
	if probeErr == nil {
		probeErr = s.restartAndProbe(opCtx, s.cfg.ConfigPath, verifyTimeout)
	}
	if probeErr == nil {
		probeErr = writeGenerationMeta(s.cfg.GenerationMetaPath(), candBytes, generation, appliedAt)
	}
	if probeErr == nil {
		probeErr = writeFallbackSpec(s.cfg.FallbackSpecPath(), candFallbackSpec)
	}
	if probeErr == nil && certSnap != nil && s.certManager != nil {
		probeErr = s.certManager.CommitApplyCertActivation(certSnap)
	}
	if probeErr == nil {
		s.commitAppliedAndFinish(generation, appliedAt, true)
		s.reconfigureFallback(isNewConfig)
		s.recordLastApply(true, commitSHA, false, "")
		s.logs.Append("agent", "info", fmt.Sprintf("applied config successfully (commit=%s, generation=%s, pid=%d)", commitSHA, generation, s.CurrentPID()))
		return ApplyResponse{
			OK:           true,
			Applied:      true,
			RolledBack:   false,
			ActiveSHA256: s.currentCommittedSHA256(),
			Generation:   s.currentCommittedGeneration(),
			AppliedAt:    s.currentCommittedAppliedAt(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        nil,
		}, 200
	}

	// Step 6: Automatic dual rollback (certificate + LKG config) on runtime crash, probe failure, or commit error.
	s.logs.Append("agent", "error", fmt.Sprintf("candidate config failed readiness probe (%v); initiating automatic rollback to LKG", probeErr))
	rolledBack := false
	rollbackNote := ""
	errCode := "RA_GATEWAY_APPLY_FAILED"

	certRollbackOK := true
	if certSnap != nil && s.certManager != nil {
		certRollbackOK = s.certManager.RollbackApplyCertActivation(certSnap)
		if !certRollbackOK {
			rollbackNote = "; active certificate rollback incomplete"
			s.logs.Append("agent", "error", "RA_CERT_ROLLBACK_FAILED: certificate rollback incomplete during /v1/apply auto-rollback")
		}
	}

	if backup != nil {
		revoked, revErr := loadPersistedRevocations(s.cfg.RevocationsPath())
		if revErr != nil {
			errCode = "RA_REVOCATIONS_UNREADABLE"
			rollbackNote += "; revocations file unreadable during auto-rollback; blocking managed inbounds"
			s.logs.Append("agent", "error", "RA_REVOCATIONS_UNREADABLE: refused to restore managed inbounds during auto-rollback")
			s.mu.Lock()
			s.raErrorCode = errCode
			s.mu.Unlock()
			if stripped, _, stripErr := stripManagedRemoteAccessInbounds(backup.raw); stripErr == nil {
				degradedSnap := configSnapshot{raw: stripped, commit: backup.commit, generation: "", appliedAt: ""}
				if s.restoreSnapshot(degradedSnap, s.cfg.VerifyTimeout, false) == nil && certRollbackOK && certSnap != nil && s.certManager != nil {
					_ = s.certManager.FinalizeApplyCertRollback(certSnap, degradedSnap.raw, "")
				}
			}
		} else if hits := findRevokedUsersInRaw(backup.raw, revoked, req.RevokedUsers); len(hits) > 0 {
			errCode = "RA_LKG_CONTAINS_REVOKED_USER"
			rollbackNote += "; LKG blocked because it contains revoked remote-access user"
			s.logs.Append("agent", "error", "RA_LKG_CONTAINS_REVOKED_USER: refused to resurrect revoked user during auto-rollback")
			s.mu.Lock()
			s.raErrorCode = errCode
			s.mu.Unlock()
			// Safe degradation: strip ra-* inbounds from backup so base gateway can recover without revoked user.
			if stripped, _, stripErr := stripManagedRemoteAccessInbounds(backup.raw); stripErr == nil {
				degradedSnap := configSnapshot{raw: stripped, commit: backup.commit, generation: "", appliedAt: ""}
				if s.restoreSnapshot(degradedSnap, s.cfg.VerifyTimeout, false) == nil && certRollbackOK && certSnap != nil && s.certManager != nil {
					_ = s.certManager.FinalizeApplyCertRollback(certSnap, degradedSnap.raw, "")
				}
			}
		} else if err := s.restoreSnapshot(*backup, s.cfg.VerifyTimeout, false); err != nil {
			rollbackNote += fmt.Sprintf("; LKG recovery failed: %v", err)
			s.logs.Append("agent", "error", rollbackNote)
		} else {
			certFinalized := true
			if certSnap != nil && s.certManager != nil {
				if certRollbackOK {
					certFinalized = s.certManager.FinalizeApplyCertRollback(certSnap, backup.raw, backup.generation)
				} else {
					certFinalized = false
				}
			}
			rolledBack = certRollbackOK && certFinalized
			if !rolledBack {
				errCode = "RA_CERT_ROLLBACK_FAILED"
				s.mu.Lock()
				s.raErrorCode = errCode
				s.mu.Unlock()
				if certRollbackOK && !certFinalized {
					rollbackNote += "; rollback consistency verification or intent cleanup failed"
				}
			}
			s.logs.Append("agent", "warn", fmt.Sprintf("automatic rollback to LKG succeeded (pid=%d, cert_ok=%v, finalized=%v)", s.CurrentPID(), certRollbackOK, certFinalized))
		}
	} else {
		rollbackNote += "; no LKG backup existed"
		s.logs.Append("agent", "error", rollbackNote)
	}

	errText := s.logs.Redact(fmt.Sprintf("new config failed runtime verification: %v%s", probeErr, rollbackNote))
	s.recordLastApply(false, commitSHA, rolledBack, errText)
	return ApplyResponse{
		OK:           false,
		Applied:      false,
		RolledBack:   rolledBack,
		ActiveSHA256: s.currentCommittedSHA256(),
		Generation:   s.currentCommittedGeneration(),
		AppliedAt:    s.currentCommittedAppliedAt(),
		PID:          s.CurrentPID(),
		DurationMS:   time.Since(start).Milliseconds(),
		ErrorCode:    errCode,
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
	s.setApplyInProgress(true)
	defer s.setApplyInProgress(false)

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
		return ApplyResponse{OK: false, ActiveSHA256: s.currentCommittedSHA256(), Generation: s.currentCommittedGeneration(), PID: s.CurrentPID(), ErrorCode: valRes.ErrorCode, Error: &msg, DurationMS: time.Since(start).Milliseconds()}, 422
	}

	defer s.plannedReload(verifyTimeout)()
	s.setManagedPause(true)
	defer s.setManagedPause(false)

	// Decouple restart/probe from caller HTTP/UDS ctx so client disconnect never kills a healthy new sing-box child.
	opCtx, opCancel := context.WithTimeout(s.lifecycle, verifyTimeout+s.cfg.StopGraceTimeout+5*time.Second)
	defer opCancel()

	if err := s.restartAndProbe(opCtx, target, verifyTimeout); err != nil {
		msg := s.logs.Redact(fmt.Sprintf("reload failed: %v", err))
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   false,
			ActiveSHA256: s.currentCommittedSHA256(),
			Generation:   s.currentCommittedGeneration(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			Error:        &msg,
		}, 500
	}
	s.commitLoadedMetadata(true)
	s.reconfigureFallback(false)
	return ApplyResponse{
		OK:           true,
		Applied:      true,
		RolledBack:   false,
		ActiveSHA256: s.currentCommittedSHA256(),
		Generation:   s.currentCommittedGeneration(),
		AppliedAt:    s.currentCommittedAppliedAt(),
		PID:          s.CurrentPID(),
		DurationMS:   time.Since(start).Milliseconds(),
		Error:        nil,
	}, 200
}

func isCertValidationRejectCode(code string) bool {
	switch code {
	case "RA_CERT_MISSING",
		"RA_CERT_STAGED_MISMATCH",
		"RA_CERT_INVALID",
		"RA_CERT_EXPIRED",
		"RA_CERT_NOT_YET_VALID",
		"RA_CERT_SAN_MISMATCH",
		"RA_CERT_EKU_INVALID",
		"RA_CERT_CHAIN_INVALID",
		"RA_CERT_KEY_MISMATCH",
		"RA_CERT_PEM_INVALID",
		"RA_CERT_PARSE_FAILED",
		"RA_CERT_KEY_INVALID",
		"RA_CERT_FQDN_INVALID",
		"RA_LKG_CERT_META_MISSING":
		return true
	default:
		return false
	}
}

func (s *Supervisor) writeLKGMeta(metaPath string, raw []byte, generation, appliedAt, certGen string, watchCfg *CertWatchConfig) error {
	s.mu.Lock()
	fn := s.lkgMetaWriteFn
	s.mu.Unlock()
	if fn != nil {
		return fn(metaPath, raw, generation, appliedAt, certGen, watchCfg)
	}
	return writeGenerationMetaWithCert(metaPath, raw, generation, appliedAt, certGen, watchCfg)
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
	s.setApplyInProgress(true)
	defer s.setApplyInProgress(false)

	if verifyTimeout <= 0 {
		verifyTimeout = s.cfg.VerifyTimeout
	}
	backup, err := s.verifiedLKG(ctx)
	if err != nil {
		status := 500
		errCode := ""
		if errors.Is(err, os.ErrNotExist) {
			status = 404
		} else if errors.Is(err, ErrRevocationsCorrupted) {
			status = 500
			errCode = "RA_REVOCATIONS_UNREADABLE"
		} else if errors.Is(err, ErrRevokedUser) {
			status = 422
			errCode = "RA_LKG_CONTAINS_REVOKED_USER"
		} else if errors.Is(err, ErrValidationFail) {
			status = 422
			errCode = "VAL_SINGBOX_FAILED"
		}
		msg := s.logs.Redact(fmt.Sprintf("cannot restore LKG: %v", err))
		return ApplyResponse{ActiveSHA256: s.currentCommittedSHA256(), Generation: s.currentCommittedGeneration(), PID: s.CurrentPID(), DurationMS: time.Since(start).Milliseconds(), ErrorCode: errCode, Error: &msg}, status
	}

	// Strict P1-06 gate: if target LKG config depends on managed TLS active paths, REQUIRE valid LKG
	// metadata binding both `cert_generation` and a valid `watch_config` BEFORE mutating anything!
	var parsedLKG map[string]any
	lkgUsesManagedTLS := json.Unmarshal(backup.raw, &parsedLKG) == nil &&
		hasManagedTLSUsingActiveCertPaths(parsedLKG, s.cfg.TLSActiveChainPath(), s.cfg.TLSActiveKeyPath())
	if s.certManager != nil && lkgUsesManagedTLS {
		if !backup.metaValid || backup.certGeneration == "" || !isValidWatchConfig(backup.watchConfig) {
			msg := "cannot rollback to TLS-enabled LKG: missing or invalid LKG certificate generation / watch_config metadata"
			s.logs.Append("agent", "error", "RA_LKG_CERT_META_MISSING: "+msg)
			s.recordLastApply(false, backup.commit, false, msg)
			return ApplyResponse{
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "RA_LKG_CERT_META_MISSING",
				Error:        &msg,
			}, 422
		}
	}

	defer s.plannedReload(verifyTimeout)()
	s.setManagedPause(true)
	defer s.setManagedPause(false)

	// Capture FULL current active config + cert snapshot BEFORE mutating so manual rollback failure/timeout
	// atomically restores original config + original active cert + original watch_config + live process!
	hadCurCfg := fileExists(s.cfg.ConfigPath)
	var curActiveSnap *configSnapshot
	if curRaw, curErr := os.ReadFile(s.cfg.ConfigPath); curErr == nil && len(curRaw) > 0 {
		s.mu.Lock()
		curCommit := s.commitSHA
		curGen := s.activeGeneration
		curApplied := s.appliedAt
		s.mu.Unlock()
		var curCertGen string
		var curWatchCfg *CertWatchConfig
		if s.certManager != nil {
			curCertGen, curWatchCfg = s.certManager.SnapshotActiveCertMeta()
		}
		curActiveSnap = &configSnapshot{
			raw:            curRaw,
			commit:         curCommit,
			generation:     curGen,
			appliedAt:      curApplied,
			certGeneration: curCertGen,
			watchConfig:    curWatchCfg,
			fallbackSpec:   loadFallbackSpec(s.cfg.FallbackSpecPath(), fallbackspec.ConfigDigest(curRaw)),
		}
	}

	// If LKG binds a prior certificate generation (e.g. rolling back Mode B -> Mode A), validate the target LKG
	// certificate against current time (`validateCertKeyPair`) and atomically swap active cert pair BEFORE restarting!
	var rbCertSnap *CertActivationSnapshot
	if s.certManager != nil && backup.certGeneration != "" {
		var certErrCode string
		var certErr error
		rbCertSnap, certErrCode, certErr = s.certManager.PrepareManualRollbackCert(
			backup.certGeneration,
			backup.watchConfig,
			curActiveSnap,
			hadCurCfg,
		)
		if certErr != nil {
			if certErrCode == "" {
				certErrCode = "RA_CERT_INSTALL_FAILED"
			}
			msg := s.logs.Redact(fmt.Sprintf("rollback failed to prepare LKG certificate %s: %v", backup.certGeneration, certErr))
			s.logs.Append("agent", "error", msg)
			s.recordLastApply(false, backup.commit, false, msg)
			status := 500
			if certErrCode == "RA_CERT_INTENT_PENDING" {
				status = 409
			} else if isCertValidationRejectCode(certErrCode) {
				status = 422
			}
			return ApplyResponse{
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    certErrCode,
				Error:        &msg,
			}, status
		}
	}

	if err := s.restoreSnapshot(*backup, verifyTimeout, true); err != nil {
		// P1-07 atomic rollback recovery: LKG restart/probe failed -> restore ORIGINAL active cert,
		// watch_config, config.json, AND restart/probe original process so we NEVER leave Config A + Cert B + PID 0!
		certRollbackOK := true
		if rbCertSnap != nil && s.certManager != nil {
			certRollbackOK = s.certManager.RollbackApplyCertActivation(rbCertSnap)
		}
		recoveryNote := ""
		recoveryOK := false
		if curActiveSnap != nil && len(curActiveSnap.raw) > 0 {
			recTimeout := s.cfg.VerifyTimeout
			if recTimeout <= 0 {
				recTimeout = defaultVerifyTimeout
			}
			if recErr := s.restoreSnapshot(*curActiveSnap, recTimeout, false); recErr != nil {
				recoveryNote = fmt.Sprintf("; failed to restore previous active config/process: %v", recErr)
			} else if rbCertSnap != nil && s.certManager != nil {
				if certRollbackOK && s.certManager.FinalizeApplyCertRollback(rbCertSnap, curActiveSnap.raw, curActiveSnap.generation) {
					recoveryOK = true
				} else {
					recoveryNote = "; previous active certificate consistency check or intent cleanup failed"
				}
			} else {
				recoveryOK = certRollbackOK
			}
		} else {
			recoveryNote = "; no previous active config snapshot available for recovery"
		}
		errCode := "RA_ROLLBACK_FAILED"
		if !recoveryOK {
			errCode = "RA_ROLLBACK_RECOVERY_FAILED"
			s.mu.Lock()
			s.raErrorCode = errCode
			s.mu.Unlock()
		}
		msg := s.logs.Redact(fmt.Sprintf("rollback failed: %v%s", err, recoveryNote))
		s.logs.Append("agent", "error", msg)
		s.recordLastApply(false, backup.commit, false, msg)
		return ApplyResponse{
			OK:           false,
			Applied:      false,
			RolledBack:   false,
			ActiveSHA256: s.currentCommittedSHA256(),
			Generation:   s.currentCommittedGeneration(),
			PID:          s.CurrentPID(),
			DurationMS:   time.Since(start).Milliseconds(),
			ErrorCode:    errCode,
			Error:        &msg,
		}, 500
	}

	if rbCertSnap != nil && s.certManager != nil {
		if err := s.certManager.CommitApplyCertActivation(rbCertSnap); err != nil {
			// P1-07 post-commit metadata failure: retain `.install_intent.json` AND mark gateway NOT ready!
			s.mu.Lock()
			s.raErrorCode = "RA_CERT_COMMIT_FAILED"
			s.mu.Unlock()
			s.certManager.SetLastError("RA_CERT_COMMIT_FAILED")
			msg := s.logs.Redact(fmt.Sprintf("rollback restored config but failed committing LKG certificate metadata: %v", err))
			s.logs.Append("agent", "error", msg)
			s.recordLastApply(false, backup.commit, false, msg)
			return ApplyResponse{
				ActiveSHA256: s.currentCommittedSHA256(),
				Generation:   s.currentCommittedGeneration(),
				PID:          s.CurrentPID(),
				DurationMS:   time.Since(start).Milliseconds(),
				ErrorCode:    "RA_CERT_COMMIT_FAILED",
				Error:        &msg,
			}, 500
		}
	} else if s.certManager != nil {
		if backup.watchConfig != nil {
			if err := s.certManager.restoreWatchConfig(backup.watchConfig); err != nil {
				s.mu.Lock()
				s.raErrorCode = "RA_CERT_COMMIT_FAILED"
				s.mu.Unlock()
				s.certManager.SetLastError("RA_CERT_COMMIT_FAILED")
				msg := s.logs.Redact(fmt.Sprintf("rollback restored config but failed restoring watch_config: %v", err))
				s.logs.Append("agent", "error", msg)
				s.recordLastApply(false, backup.commit, false, msg)
				return ApplyResponse{
					ActiveSHA256: s.currentCommittedSHA256(),
					Generation:   s.currentCommittedGeneration(),
					PID:          s.CurrentPID(),
					DurationMS:   time.Since(start).Milliseconds(),
					ErrorCode:    "RA_CERT_COMMIT_FAILED",
					Error:        &msg,
				}, 500
			}
		} else if !lkgUsesManagedTLS {
			if err := s.certManager.restoreWatchConfig(nil); err != nil {
				s.mu.Lock()
				s.raErrorCode = "RA_CERT_COMMIT_FAILED"
				s.mu.Unlock()
				s.certManager.SetLastError("RA_CERT_COMMIT_FAILED")
				msg := s.logs.Redact(fmt.Sprintf("rollback restored non-TLS config but failed clearing watch_config: %v", err))
				s.logs.Append("agent", "error", msg)
				s.recordLastApply(false, backup.commit, false, msg)
				return ApplyResponse{
					ActiveSHA256: s.currentCommittedSHA256(),
					Generation:   s.currentCommittedGeneration(),
					PID:          s.CurrentPID(),
					DurationMS:   time.Since(start).Milliseconds(),
					ErrorCode:    "RA_CERT_COMMIT_FAILED",
					Error:        &msg,
				}, 500
			}
		}
	}

	s.logs.Append("agent", "warn", fmt.Sprintf("manual rollback to LKG succeeded (pid=%d)", s.CurrentPID()))
	s.recordLastApply(true, backup.commit, true, "")
	return ApplyResponse{
		OK:           true,
		Applied:      true,
		RolledBack:   true,
		ActiveSHA256: s.currentCommittedSHA256(),
		Generation:   s.currentCommittedGeneration(),
		AppliedAt:    s.currentCommittedAppliedAt(),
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
	if err := s.spawnLockedStart(ctx, configPath, false); err != nil {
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

func (s *Supervisor) swapManagedPause(paused bool) bool {
	s.mu.Lock()
	prev := s.managedPause
	s.managedPause = paused
	if paused {
		s.cancelRestartLocked()
	} else {
		s.scheduleRestartLocked()
	}
	s.mu.Unlock()
	return prev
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

func (s *Supervisor) currentGeneration() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeGeneration
}

func (s *Supervisor) currentAppliedAt() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appliedAt
}

type configSnapshot struct {
	raw            []byte
	commit         string
	generation     string
	appliedAt      string
	certGeneration string
	watchConfig    *CertWatchConfig
	fallbackSpec   *fallbackspec.Spec
	metaValid      bool
}

func (s *Supervisor) backupActive(ctx context.Context) (*configSnapshot, error) {
	s.mu.Lock()
	path, digest, commit, gen, appliedAt := s.activePath, s.activeSHA256, s.commitSHA, s.activeGeneration, s.appliedAt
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
	if err == nil && len(raw) > 0 && fmt.Sprintf("%x", sha256.Sum256(raw)) == digest {
		revoked, revErr := loadPersistedRevocations(s.cfg.RevocationsPath())
		if revErr != nil {
			s.mu.Lock()
			s.raErrorCode = "RA_REVOCATIONS_UNREADABLE"
			s.mu.Unlock()
			return nil, fmt.Errorf("load persisted revocations: %w", revErr)
		}
		if hits := findRevokedUsersInRaw(raw, revoked, nil); len(hits) > 0 {
			// Active config contains a newly revoked user (e.g., we are currently applying the revocation update).
			// Never abort the revocation apply, and never persist a revoked user as a restorable LKG.
			if stripped, changed, stripErr := stripManagedRemoteAccessInbounds(raw); stripErr == nil && changed && s.ValidateConfig(ctx, string(stripped), false).OK {
				s.logs.Append("agent", "warn", "active config contains revoked remote-access user; securing degraded LKG without managed inbounds")
				return &configSnapshot{raw: stripped, commit: commit, generation: "", appliedAt: ""}, nil
			}
			if backup, lkgErr := s.verifiedLKG(ctx); lkgErr == nil {
				return backup, nil
			}
			return nil, nil
		}
		if s.ValidateConfig(ctx, string(raw), false).OK {
			var snapCertGen string
			var snapWatchCfg *CertWatchConfig
			if s.certManager != nil {
				var parsedActive map[string]any
				if json.Unmarshal(raw, &parsedActive) == nil &&
					hasManagedTLSUsingActiveCertPaths(parsedActive, s.cfg.TLSActiveChainPath(), s.cfg.TLSActiveKeyPath()) {
					snapCertGen, snapWatchCfg = s.certManager.SnapshotActiveCertMeta()
					if snapCertGen == "" || !isValidWatchConfig(snapWatchCfg) {
						return nil, errors.New("active TLS config lacks committed cert_generation or watch_config metadata for LKG snapshot")
					}
				}
			}
			snap := configSnapshot{
				raw:            raw,
				commit:         commit,
				generation:     gen,
				appliedAt:      appliedAt,
				certGeneration: snapCertGen,
				watchConfig:    snapWatchCfg,
				fallbackSpec:   loadFallbackSpec(s.cfg.FallbackSpecPath(), digest),
				metaValid:      true,
			}
			if err := writeSnapshot(s.cfg.LKGPath(), s.cfg.LKGPath()+".commit", snap); err != nil {
				return nil, err
			}
			if err := s.writeLKGMeta(s.cfg.LKGPath()+".generation.json", raw, gen, appliedAt, snapCertGen, snapWatchCfg); err != nil {
				return nil, fmt.Errorf("write LKG generation metadata: %w", err)
			}
			if err := writeFallbackSpec(s.cfg.FallbackSpecLKGPath(), snap.fallbackSpec); err != nil {
				return nil, fmt.Errorf("write LKG fallback spec: %w", err)
			}
			return &snap, nil
		}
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
	revoked, revErr := loadPersistedRevocations(s.cfg.RevocationsPath())
	if revErr != nil {
		return nil, fmt.Errorf("load persisted revocations: %w", revErr)
	}
	if hits := findRevokedUsersInRaw(raw, revoked, nil); len(hits) > 0 {
		return nil, ErrRevokedUser
	}
	if val := s.ValidateConfig(ctx, string(raw), false); !val.OK {
		if val.ErrorCode == "RA_REVOKED_USER_REJECTED" {
			return nil, ErrRevokedUser
		}
		return nil, fmt.Errorf("%w: %s", ErrValidationFail, *val.Error)
	}
	commit, err := readCommit(path+".commit", raw)
	if err != nil {
		return nil, err
	}
	lkgMeta, metaValid := readGenerationMetaFull(path+".generation.json", raw)
	lkgSHA := fallbackspec.ConfigDigest(raw)
	return &configSnapshot{
		raw:            raw,
		commit:         commit,
		generation:     lkgMeta.Generation,
		appliedAt:      lkgMeta.AppliedAt,
		certGeneration: lkgMeta.CertGeneration,
		watchConfig:    lkgMeta.WatchConfig,
		fallbackSpec:   loadFallbackSpec(s.cfg.FallbackSpecLKGPath(), lkgSHA),
		metaValid:      metaValid,
	}, nil
}

func (s *Supervisor) restoreSnapshot(snap configSnapshot, timeout time.Duration, clearErrCode bool) error {
	ctx, cancel := context.WithTimeout(s.lifecycle, 30*time.Second)
	defer cancel()
	if err := writeSnapshot(s.cfg.ConfigPath, s.cfg.CommitMetaPath(), snap); err != nil {
		return fmt.Errorf("restore files: %w", err)
	}
	if err := s.restartAndProbe(ctx, s.cfg.ConfigPath, timeout); err != nil {
		return err
	}
	if err := writeGenerationMetaWithCert(s.cfg.GenerationMetaPath(), snap.raw, snap.generation, snap.appliedAt, snap.certGeneration, snap.watchConfig); err != nil {
		return fmt.Errorf("restore generation metadata: %w", err)
	}
	if err := writeFallbackSpec(s.cfg.FallbackSpecPath(), snap.fallbackSpec); err != nil {
		return fmt.Errorf("restore fallback spec: %w", err)
	}
	s.commitAppliedMetadata(snap.generation, snap.appliedAt, clearErrCode)
	s.reconfigureFallback(true)
	return nil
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

// PrepareCheckCertificates substitutes missing inbound certs in a temporary
// validation copy. The caller owns both doc and the private scratch directory.
func PrepareCheckCertificates(doc map[string]any, dir string) ([]byte, error) {
	_, data, err := substituteMissingInboundCerts(doc, dir)
	return data, err
}
