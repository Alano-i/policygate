package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	raInboundPrefix   = "ra-"
	raContractVersion = "phase1b"
)

var (
	ErrRevokedUser          = errors.New("configuration contains revoked remote-access user")
	ErrRevocationsCorrupted = errors.New("persisted remote-access revocations file is unreadable or corrupt")
)

// ManagedInboundSummary summarizes a single managed `ra-*` inbound without exposing credentials.
type ManagedInboundSummary struct {
	Tag        string `json:"tag"`
	Type       string `json:"type"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
	UserCount  int    `json:"user_count"`
}

// RemoteAccessStatusResponse is returned by UDS+Bearer read-only GET /v1/remote-access/status.
type RemoteAccessStatusResponse struct {
	OK                           bool                    `json:"ok"`
	ContractVersion              string                  `json:"contract_version"`
	ManagedRemoteAccessSupported bool                    `json:"managed_remote_access_supported"`
	ManagedCertsSupported        bool                    `json:"managed_certs_supported"`
	Ready                        bool                    `json:"ready"`
	ApplyInProgress              bool                    `json:"apply_in_progress"`
	Generation                   string                  `json:"generation"`
	ActiveSHA256                 string                  `json:"active_sha256"`
	CommitSHA                    string                  `json:"commit_sha"`
	AppliedAt                    string                  `json:"applied_at,omitempty"`
	ManagedEnabled               bool                    `json:"managed_enabled"`
	Listeners                    []ManagedInboundSummary `json:"listeners"`
	RevokedUserCount             int                     `json:"revoked_user_count"`
	ErrorCode                    string                  `json:"error_code"`
	SingBoxRunning               bool                    `json:"singbox_running"`
	SingBoxTags                  []string                `json:"singbox_tags"`
	InstalledChainPath           string                  `json:"installed_chain_path,omitempty"`
	InstalledKeyPath             string                  `json:"installed_key_path,omitempty"`
	CertStatus                   *CertStatusSummary      `json:"cert_status,omitempty"`
	OS                           string                  `json:"os"`
}

type persistedRevocations struct {
	SchemaVersion int               `json:"schema_version"`
	RevokedUsers  map[string]string `json:"revoked_users"`
}

type persistedRevocationsStrict struct {
	SchemaVersion *int                `json:"schema_version"`
	RevokedUsers  *map[string]*string `json:"revoked_users"`
}

type generationMeta struct {
	Digest         string           `json:"digest"`
	Generation     string           `json:"generation"`
	AppliedAt      string           `json:"applied_at"`
	CertGeneration string           `json:"cert_generation,omitempty"`
	WatchConfig    *CertWatchConfig `json:"watch_config,omitempty"`
}

func isReservedRAInboundTag(tag string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(tag)), raInboundPrefix)
}

func isReservedRAOutboundTag(tag string) bool {
	lower := strings.ToLower(strings.TrimSpace(tag))
	return lower == "ra-lan" || lower == "ra-exit" || strings.HasPrefix(lower, raInboundPrefix)
}

func hasManagedRemoteAccessInbound(doc map[string]any) bool {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return false
	}
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if isReservedRAInboundTag(asString(ib["tag"])) {
			return true
		}
	}
	return false
}

func extractManagedInboundUsers(doc map[string]any) []string {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return nil
	}
	seen := make(map[string]struct{})
	var users []string
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok || !isReservedRAInboundTag(asString(ib["tag"])) {
			continue
		}
		rawUsers, ok := ib["users"].([]any)
		if !ok {
			continue
		}
		for _, u := range rawUsers {
			um, ok := u.(map[string]any)
			if !ok {
				continue
			}
			name := strings.TrimSpace(asString(um["name"]))
			if name != "" {
				if _, dup := seen[name]; !dup {
					seen[name] = struct{}{}
					users = append(users, name)
				}
			}
		}
	}
	sort.Strings(users)
	return users
}

func extractAllInboundSummaries(raw []byte) []ManagedInboundSummary {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return []ManagedInboundSummary{}
	}
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return []ManagedInboundSummary{}
	}
	summaries := make([]ManagedInboundSummary, 0, len(inbounds))
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag := strings.TrimSpace(asString(ib["tag"]))
		port, _ := asPort(ib["listen_port"])
		userCount := 0
		if rawUsers, ok := ib["users"].([]any); ok {
			userCount = len(rawUsers)
		}
		summaries = append(summaries, ManagedInboundSummary{
			Tag:        tag,
			Type:       strings.ToLower(strings.TrimSpace(asString(ib["type"]))),
			Listen:     strings.TrimSpace(asString(ib["listen"])),
			ListenPort: port,
			UserCount:  userCount,
		})
	}
	return summaries
}

func extractManagedInboundSummaries(raw []byte) []ManagedInboundSummary {
	all := extractAllInboundSummaries(raw)
	summaries := make([]ManagedInboundSummary, 0)
	for _, item := range all {
		if !isReservedRAInboundTag(item.Tag) {
			continue
		}
		summaries = append(summaries, item)
	}
	return summaries
}

func validateManagedInboundCertPaths(doc map[string]any) error {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return nil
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
		if cp == "" || kp == "" || !fileExists(cp) || !fileExists(kp) {
			return fmt.Errorf("managed inbound %s requires existing TLS certificate_path and key_path", asString(ib["tag"]))
		}
	}
	return nil
}

func loadPersistedRevocations(path string) (map[string]string, error) {
	revoked := make(map[string]string)
	if strings.TrimSpace(path) == "" {
		return revoked, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return revoked, nil
		}
		return nil, fmt.Errorf("%w: %v", ErrRevocationsCorrupted, err)
	}
	var doc persistedRevocationsStrict
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRevocationsCorrupted, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after revocations JSON object", ErrRevocationsCorrupted)
	}
	if doc.SchemaVersion == nil || *doc.SchemaVersion != 1 {
		return nil, fmt.Errorf("%w: missing or unsupported schema_version", ErrRevocationsCorrupted)
	}
	if doc.RevokedUsers == nil || *doc.RevokedUsers == nil {
		return nil, fmt.Errorf("%w: missing or null revoked_users", ErrRevocationsCorrupted)
	}
	for user, tsPtr := range *doc.RevokedUsers {
		if tsPtr == nil {
			return nil, fmt.Errorf("%w: null timestamp entry in revoked_users", ErrRevocationsCorrupted)
		}
		u := strings.TrimSpace(user)
		if u != "" {
			revoked[u] = *tsPtr
		}
	}
	return revoked, nil
}

func hasManagedInboundInRaw(raw []byte) (bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return false, fmt.Errorf("invalid config JSON")
	}
	return hasManagedRemoteAccessInbound(doc), nil
}

func persistRevocations(path string, extraUsers []string) (map[string]string, error) {
	revoked, err := loadPersistedRevocations(path)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	changed := false
	for _, rawUser := range extraUsers {
		u := strings.TrimSpace(rawUser)
		if u == "" {
			continue
		}
		if _, exists := revoked[u]; !exists {
			revoked[u] = now
			changed = true
		}
	}
	if !changed {
		return revoked, nil
	}
	encoded, err := json.MarshalIndent(persistedRevocations{
		SchemaVersion: 1,
		RevokedUsers:  revoked,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(path, append(encoded, '\n'), 0o600); err != nil {
		return nil, err
	}
	return revoked, nil
}

func findRevokedUsersInDoc(doc map[string]any, revoked map[string]string, extra []string) []string {
	if len(revoked) == 0 && len(extra) == 0 {
		return nil
	}
	revSet := make(map[string]struct{}, len(revoked)+len(extra))
	for u := range revoked {
		revSet[u] = struct{}{}
	}
	for _, u := range extra {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			revSet[trimmed] = struct{}{}
		}
	}
	if len(revSet) == 0 {
		return nil
	}
	var hits []string
	for _, u := range extractManagedInboundUsers(doc) {
		if _, isRev := revSet[u]; isRev {
			hits = append(hits, u)
		}
	}
	return hits
}

func findRevokedUsersInRaw(raw []byte, revoked map[string]string, extra []string) []string {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil
	}
	return findRevokedUsersInDoc(doc, revoked, extra)
}

// stripManagedRemoteAccessInbounds removes all `ra-*` inbounds, `ra-lan`/`ra-exit` outbounds,
// and route rules referencing them to safely degrade a config without resurrecting revoked users.
func stripManagedRemoteAccessInbounds(raw []byte) ([]byte, bool, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, false, err
	}
	changed := false

	if inbounds, ok := doc["inbounds"].([]any); ok {
		kept := make([]any, 0, len(inbounds))
		for _, item := range inbounds {
			ib, ok := item.(map[string]any)
			if ok && isReservedRAInboundTag(asString(ib["tag"])) {
				changed = true
				continue
			}
			kept = append(kept, item)
		}
		doc["inbounds"] = kept
	}

	if outbounds, ok := doc["outbounds"].([]any); ok {
		kept := make([]any, 0, len(outbounds))
		for _, item := range outbounds {
			ob, ok := item.(map[string]any)
			if ok && isReservedRAOutboundTag(asString(ob["tag"])) {
				changed = true
				continue
			}
			kept = append(kept, item)
		}
		doc["outbounds"] = kept
	}

	if routeObj, ok := doc["route"].(map[string]any); ok {
		if rules, ok := routeObj["rules"].([]any); ok {
			kept := make([]any, 0, len(rules))
			for _, item := range rules {
				rule, ok := item.(map[string]any)
				if ok && ruleReferencesManagedRA(rule) {
					changed = true
					continue
				}
				kept = append(kept, item)
			}
			routeObj["rules"] = kept
		}
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, changed, err
	}
	return append(encoded, '\n'), changed, nil
}

func ruleReferencesManagedRA(rule map[string]any) bool {
	if isReservedRAOutboundTag(asString(rule["outbound"])) {
		return true
	}
	switch v := rule["inbound"].(type) {
	case string:
		if isReservedRAInboundTag(v) {
			return true
		}
	case []any:
		for _, elem := range v {
			if isReservedRAInboundTag(asString(elem)) {
				return true
			}
		}
	}
	return false
}

func writeGenerationMeta(metaPath string, raw []byte, generation, appliedAt string) error {
	return writeGenerationMetaWithCert(metaPath, raw, generation, appliedAt, "", nil)
}

func writeGenerationMetaWithCert(metaPath string, raw []byte, generation, appliedAt, certGen string, watchCfg *CertWatchConfig) error {
	gen := strings.TrimSpace(generation)
	cGen := strings.TrimSpace(certGen)
	if gen == "" && cGen == "" && watchCfg == nil {
		if err := os.Remove(metaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	var wcCopy *CertWatchConfig
	if watchCfg != nil {
		cp := *watchCfg
		wcCopy = &cp
	}
	meta := generationMeta{
		Digest:         fmt.Sprintf("%x", sha256.Sum256(raw)),
		Generation:     gen,
		AppliedAt:      strings.TrimSpace(appliedAt),
		CertGeneration: cGen,
		WatchConfig:    wcCopy,
	}
	encoded, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(metaPath, append(encoded, '\n'), 0o600)
}

func readGenerationMetaFull(metaPath string, raw []byte) (generationMeta, bool) {
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return generationMeta{}, false
	}
	var meta generationMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return generationMeta{}, false
	}
	if len(raw) > 0 {
		if strings.TrimSpace(meta.Digest) == "" || meta.Digest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
			return generationMeta{}, false
		}
	}
	meta.Generation = strings.TrimSpace(meta.Generation)
	meta.AppliedAt = strings.TrimSpace(meta.AppliedAt)
	meta.CertGeneration = strings.TrimSpace(meta.CertGeneration)
	return meta, true
}

func readGenerationMeta(metaPath string, raw []byte) (string, string) {
	meta, ok := readGenerationMetaFull(metaPath, raw)
	if !ok {
		return "", ""
	}
	return meta.Generation, meta.AppliedAt
}

func extractManagedInboundSecrets(doc map[string]any) []string {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return nil
	}
	seen := make(map[string]struct{})
	var vals []string
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok || !isReservedRAInboundTag(asString(ib["tag"])) {
			continue
		}
		rawUsers, ok := ib["users"].([]any)
		if !ok {
			continue
		}
		for _, u := range rawUsers {
			um, ok := u.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range []string{"password", "uuid"} {
				if val := strings.TrimSpace(asString(um[field])); val != "" {
					if _, dup := seen[val]; !dup {
						seen[val] = struct{}{}
						vals = append(vals, val)
					}
				}
			}
		}
	}
	return vals
}

func ensurePrivateTempDir(baseRoot, prefix string) (string, error) {
	if strings.TrimSpace(baseRoot) == "" {
		dir, err := os.MkdirTemp("", prefix)
		if err != nil {
			return "", err
		}
		_ = os.Chmod(dir, 0o700)
		return dir, nil
	}
	if err := os.MkdirAll(baseRoot, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(baseRoot, 0o700)
	dir, err := os.MkdirTemp(baseRoot, prefix)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func (s *Supervisor) setApplyInProgress(inProgress bool) {
	s.mu.Lock()
	s.applyInProgress = inProgress
	s.mu.Unlock()
}

func (s *Supervisor) commitLoadedMetadata(clearErrCode bool) {
	s.mu.Lock()
	s.commitLoadedMetadataLocked(clearErrCode)
	s.mu.Unlock()
}

func (s *Supervisor) commitLoadedMetadataLocked(clearErrCode bool) {
	s.committedSHA256 = s.activeSHA256
	s.committedCommitSHA = s.commitSHA
	s.committedGeneration = s.activeGeneration
	s.committedAppliedAt = s.appliedAt
	s.committedListeners = append([]ManagedInboundSummary(nil), s.raListeners...)
	s.committedAllListeners = append([]ManagedInboundSummary(nil), s.allListeners...)
	if clearErrCode {
		s.raErrorCode = ""
	}
}

func (s *Supervisor) commitAppliedMetadata(generation, appliedAt string, clearErrCode bool) {
	s.mu.Lock()
	s.activeGeneration = generation
	s.appliedAt = appliedAt
	s.committedSHA256 = s.activeSHA256
	s.committedCommitSHA = s.commitSHA
	s.committedGeneration = generation
	s.committedAppliedAt = appliedAt
	s.committedListeners = append([]ManagedInboundSummary(nil), s.raListeners...)
	s.committedAllListeners = append([]ManagedInboundSummary(nil), s.allListeners...)
	if clearErrCode {
		s.raErrorCode = ""
	}
	s.mu.Unlock()
}

func (s *Supervisor) commitAppliedAndFinish(generation, appliedAt string, clearErrCode bool) {
	s.mu.Lock()
	s.activeGeneration = generation
	s.appliedAt = appliedAt
	s.committedSHA256 = s.activeSHA256
	s.committedCommitSHA = s.commitSHA
	s.committedGeneration = generation
	s.committedAppliedAt = appliedAt
	s.committedListeners = append([]ManagedInboundSummary(nil), s.raListeners...)
	s.committedAllListeners = append([]ManagedInboundSummary(nil), s.allListeners...)
	if clearErrCode {
		s.raErrorCode = ""
	}
	s.applyInProgress = false
	s.mu.Unlock()
}

func (s *Supervisor) currentCommittedSHA256() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.committedSHA256 != "" {
		return s.committedSHA256
	}
	return s.activeSHA256
}

func (s *Supervisor) currentCommittedGeneration() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.committedGeneration
}

func (s *Supervisor) currentCommittedAppliedAt() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.committedAppliedAt
}

func (s *Supervisor) RemoteAccessStatusSnapshot() RemoteAccessStatusResponse {
	s.mu.Lock()
	running := s.running
	stopped := s.stopped
	shuttingDown := s.shuttingDown
	applyInProgress := s.applyInProgress
	activeSHA := s.committedSHA256
	if activeSHA == "" && !applyInProgress {
		activeSHA = s.activeSHA256
	}
	commitSHA := s.committedCommitSHA
	gen := s.committedGeneration
	appliedAt := s.committedAppliedAt
	listeners := append([]ManagedInboundSummary(nil), s.committedListeners...)
	raErrCode := s.raErrorCode
	revCount := len(s.revokedUsers)
	sbTags := append([]string(nil), s.versionInfo.Tags...)
	s.mu.Unlock()

	if listeners == nil {
		listeners = []ManagedInboundSummary{}
	}
	if sbTags == nil {
		sbTags = []string{}
	}
	var certSummary *CertStatusSummary
	certDrift := false
	certDriftCode := ""
	if s.certManager != nil {
		cs, drift, driftCode := s.certManager.StatusSummaryWithVerification(running, applyInProgress, listeners)
		certSummary = &cs
		certDrift = drift
		certDriftCode = driftCode
	}
	if certDrift && raErrCode == "" && certDriftCode != "" {
		raErrCode = certDriftCode
	}
	ready := running && !stopped && !shuttingDown && !applyInProgress && raErrCode == "" && !certDrift
	return RemoteAccessStatusResponse{
		OK:                           true,
		ContractVersion:              raContractVersion,
		ManagedRemoteAccessSupported: true,
		ManagedCertsSupported:        true,
		Ready:                        ready,
		ApplyInProgress:              applyInProgress,
		Generation:                   gen,
		ActiveSHA256:                 activeSHA,
		CommitSHA:                    commitSHA,
		AppliedAt:                    appliedAt,
		ManagedEnabled:               len(listeners) > 0,
		Listeners:                    listeners,
		RevokedUserCount:             revCount,
		ErrorCode:                    raErrCode,
		SingBoxRunning:               running,
		SingBoxTags:                  sbTags,
		InstalledChainPath:           s.cfg.TLSActiveChainPath(),
		InstalledKeyPath:             s.cfg.TLSActiveKeyPath(),
		CertStatus:                   certSummary,
		OS:                           runtime.GOOS,
	}
}

func (s *Supervisor) writeDegradedStartupConfig(raw []byte) (string, error) {
	stripped, _, stripErr := stripManagedRemoteAccessInbounds(raw)
	if stripErr == nil {
		degradedPath := filepath.Join(filepath.Dir(s.cfg.ConfigPath), ".ra-degraded-startup.json")
		if writeErr := atomicWriteFile(degradedPath, stripped, 0o600); writeErr == nil {
			return degradedPath, nil
		}
	}
	if s.cfg.BootstrapConfig != "" && fileExists(s.cfg.BootstrapConfig) {
		if bootRaw, err := os.ReadFile(s.cfg.BootstrapConfig); err == nil {
			if hasManaged, parseErr := hasManagedInboundInRaw(bootRaw); parseErr == nil && !hasManaged {
				return s.cfg.BootstrapConfig, nil
			}
		}
	}
	return "", errors.New("unable to produce degraded startup configuration without managed remote-access inbounds")
}

func (s *Supervisor) enforceRevocationGuardOnPath(targetPath string) (string, bool, error) {
	raw, err := os.ReadFile(targetPath)
	if err != nil {
		return "", false, err
	}
	revoked, revErr := loadPersistedRevocations(s.cfg.RevocationsPath())
	if revErr != nil {
		s.mu.Lock()
		s.raErrorCode = "RA_REVOCATIONS_UNREADABLE"
		s.mu.Unlock()
		hasManaged, parseErr := hasManagedInboundInRaw(raw)
		if parseErr != nil {
			s.logs.Append("agent", "error", "RA_REVOCATIONS_UNREADABLE: revocations file unreadable and config JSON invalid; refusing to start")
			return "", false, fmt.Errorf("%w: startup config invalid while revocations unreadable", ErrRevocationsCorrupted)
		}
		if hasManaged {
			s.logs.Append("agent", "error", "RA_REVOCATIONS_UNREADABLE: revocations file unreadable/corrupt; blocking managed inbounds")
			degradedPath, degErr := s.writeDegradedStartupConfig(raw)
			if degErr != nil {
				return "", false, fmt.Errorf("%w: %v", ErrRevocationsCorrupted, degErr)
			}
			return degradedPath, true, nil
		}
		s.logs.Append("agent", "warn", "RA_REVOCATIONS_UNREADABLE: revocations file unreadable/corrupt (no managed inbounds present)")
		return targetPath, false, nil
	}
	s.mu.Lock()
	s.revokedUsers = revoked
	s.mu.Unlock()

	hits := findRevokedUsersInRaw(raw, revoked, nil)
	if len(hits) == 0 {
		return targetPath, false, nil
	}

	s.logs.Append("agent", "warn", "RA_STARTUP_REVOKED_USER_BLOCKED: config contains revoked remote-access user; blocking managed inbounds")
	s.mu.Lock()
	s.raErrorCode = "RA_STARTUP_REVOKED_USER_BLOCKED"
	s.mu.Unlock()

	degradedPath, degErr := s.writeDegradedStartupConfig(raw)
	if degErr != nil {
		return "", false, fmt.Errorf("%w: refused to start with revoked user", ErrRevokedUser)
	}
	return degradedPath, true, nil
}

// enforceRevocationsOnRunningProcess must be called while holding s.applyMu.
// It inspects the in-memory running process user snapshot FIRST (so missing or mutated disk
// config files cannot hide a live revoked user). Whenever the running process contains a
// revoked user or its managed state cannot be confirmed safe against disk, it immediately
// degrades without ra-* inbounds or stops the running sing-box process fail-closed.
func (s *Supervisor) enforceRevocationsOnRunningProcess(ctx context.Context, revoked map[string]string, verifyTimeout time.Duration) {
	if len(revoked) == 0 {
		return
	}
	s.mu.Lock()
	activePath := s.activePath
	curCommit := s.commitSHA
	running := s.running
	runHasManaged := s.runningHasManagedInbounds
	runUsers := append([]string(nil), s.runningManagedUsers...)
	runSHA := s.runningConfigSHA256
	s.mu.Unlock()

	if activePath == "" {
		activePath = s.cfg.ConfigPath
	}

	// 1. Check in-memory running process snapshot first.
	runningHitsRevoked := false
	for _, u := range runUsers {
		if _, isRev := revoked[u]; isRev {
			runningHitsRevoked = true
			break
		}
	}

	// 2. Inspect disk config (activePath / ConfigPath) to check if degraded restart is possible
	// and whether disk still matches the running process bytes.
	raw, readErr := os.ReadFile(activePath)
	if readErr != nil && activePath != s.cfg.ConfigPath {
		raw, readErr = os.ReadFile(s.cfg.ConfigPath)
	}
	diskValid := false
	diskHasManaged := false
	diskHitsRevoked := false
	diskMatchesRunning := false
	if readErr == nil {
		diskSum := sha256.Sum256(raw)
		diskMatchesRunning = (runSHA != "" && hex.EncodeToString(diskSum[:]) == runSHA)
		if hm, pErr := hasManagedInboundInRaw(raw); pErr == nil {
			diskValid = true
			diskHasManaged = hm
			if len(findRevokedUsersInRaw(raw, revoked, nil)) > 0 {
				diskHitsRevoked = true
			}
		}
	}

	if !running {
		if diskRaw, rErr := os.ReadFile(s.cfg.ConfigPath); rErr == nil && len(findRevokedUsersInRaw(diskRaw, revoked, nil)) > 0 {
			if stripped, changed, sErr := stripManagedRemoteAccessInbounds(diskRaw); sErr == nil && changed {
				_ = writeSnapshot(s.cfg.ConfigPath, s.cfg.CommitMetaPath(), configSnapshot{raw: stripped, commit: curCommit})
				_ = writeGenerationMeta(s.cfg.GenerationMetaPath(), stripped, "", "")
			}
		}
		return
	}

	cannotConfirmSafe := runHasManaged && (!diskValid || !diskMatchesRunning)
	if !runningHitsRevoked && !diskHitsRevoked && !cannotConfirmSafe {
		return
	}

	s.logs.Append("agent", "warn", "RA_LIVE_REVOCATION_ENFORCED: evicting running sing-box process due to persisted revocation or unverifiable managed state")
	prevPaused := s.swapManagedPause(true)

	if verifyTimeout <= 0 {
		verifyTimeout = s.cfg.VerifyTimeout
	}
	if verifyTimeout <= 0 {
		verifyTimeout = defaultVerifyTimeout
	}

	// Attempt degraded restart ONLY when disk config matches the running config (or cleanly contains
	// the managed inbounds to strip); if disk is missing/corrupt/drifted, fail-closed stop immediately!
	if diskValid && diskMatchesRunning && (diskHasManaged || diskHitsRevoked) {
		stripped, changed, stripErr := stripManagedRemoteAccessInbounds(raw)
		if stripErr == nil && changed {
			if writeErr := writeSnapshot(s.cfg.ConfigPath, s.cfg.CommitMetaPath(), configSnapshot{raw: stripped, commit: curCommit}); writeErr == nil {
				_ = writeGenerationMeta(s.cfg.GenerationMetaPath(), stripped, "", "")
				_ = writeFallbackSpec(s.cfg.FallbackSpecPath(), nil)
				evictCtx, cancel := context.WithTimeout(s.lifecycle, verifyTimeout)
				defer cancel()
				if probeErr := s.restartAndProbe(evictCtx, s.cfg.ConfigPath, verifyTimeout); probeErr == nil {
					s.mu.Lock()
					s.raErrorCode = "RA_LIVE_REVOCATION_DEGRADED"
					s.mu.Unlock()
					s.commitAppliedMetadata("", "", false)
					s.reconfigureFallback(true)
					s.setManagedPause(prevPaused)
					return
				}
			}
		}
	}

	// Hard fail-closed fallback: stop the running process IMMEDIATELY without scheduling auto-restart
	// so the revoked user is disconnected and an unverified/missing disk file cannot be respawned.
	s.stopCurrent(s.cfg.StopGraceTimeout)
	if s.fallback != nil {
		s.fallback.Stop()
	}
	s.mu.Lock()
	s.managedPause = prevPaused
	s.cancelRestartLocked()
	s.raErrorCode = "RA_LIVE_REVOCATION_STOPPED"
	s.activeGeneration = ""
	s.appliedAt = ""
	s.raListeners = []ManagedInboundSummary{}
	s.committedGeneration = ""
	s.committedAppliedAt = ""
	s.committedListeners = []ManagedInboundSummary{}
	s.mu.Unlock()
}
