package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxCertFileBytes           = 256 * 1024
	maxManagedCertRequestBytes = 256 * 1024
	defaultCertSettleDelay     = 25 * time.Millisecond
	defaultCertProbeTimeout    = 4 * time.Second
	defaultCertMaxRetention    = 6
	defaultCertBackoffBase     = 1 * time.Minute
	defaultCertBackoffCap      = 30 * time.Minute
	defaultCertPollJitterMax   = 10 * time.Second
)

// CertValidationResult holds full X.509 validation metadata without exposing private keys.
type CertValidationResult struct {
	Valid         bool     `json:"valid"`
	ErrorCode     string   `json:"error_code,omitempty"`
	Error         string   `json:"error,omitempty"`
	LeafSHA256    string   `json:"leaf_sha256,omitempty"`
	BundleSHA256  string   `json:"bundle_sha256,omitempty"`
	SubjectCN     string   `json:"subject_cn,omitempty"`
	SANDNS        []string `json:"san_dns,omitempty"`
	ChainLength   int      `json:"chain_length,omitempty"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	DaysRemaining int      `json:"days_remaining"`
	Status        string   `json:"status"` // ok | renew_soon | expiring | expired | invalid
}

// CertGenerationRecord is persisted in SECRETS_DIR/tls/current.json and <gen>/meta.json.
type CertGenerationRecord struct {
	SchemaVersion      int      `json:"schema_version"`
	Mode               string   `json:"mode,omitempty"`
	Generation         string   `json:"generation"`
	SourceGeneration   string   `json:"source_generation,omitempty"`
	FQDN               string   `json:"fqdn"`
	SourceChainRelpath string   `json:"source_chain_relpath,omitempty"`
	SourceKeyRelpath   string   `json:"source_key_relpath,omitempty"`
	LeafSHA256         string   `json:"leaf_sha256"`
	BundleSHA256       string   `json:"bundle_sha256"`
	SubjectCN          string   `json:"subject_cn,omitempty"`
	SANDNS             []string `json:"san_dns,omitempty"`
	NotBefore          string   `json:"not_before,omitempty"`
	NotAfter           string   `json:"not_after,omitempty"`
	DaysRemaining      int      `json:"days_remaining"`
	Status             string   `json:"status"`
	InstalledChainPath string   `json:"installed_chain_path"`
	InstalledKeyPath   string   `json:"installed_key_path"`
	InstalledAt        string   `json:"installed_at"`
}

// RemoteAccessCertBinding binds a staged candidate certificate generation to a validate/apply request.
type RemoteAccessCertBinding struct {
	Mode                 string `json:"mode,omitempty"`
	Generation           string `json:"generation,omitempty"`
	SourceGeneration     string `json:"source_generation,omitempty"`
	FQDN                 string `json:"fqdn,omitempty"`
	ExternalChainRelpath string `json:"external_chain_relpath,omitempty"`
	ExternalKeyRelpath   string `json:"external_key_relpath,omitempty"`
}

// RemoteAccessPreflightLegacyTakeover identifies a running legacy inbound being replaced on the same port.
type RemoteAccessPreflightLegacyTakeover struct {
	TakenOver             bool   `json:"taken_over"`
	SourceTag             string `json:"source_tag,omitempty"`
	SourceProtocol        string `json:"source_protocol,omitempty"`
	SourceBindAddress     string `json:"source_bind_address,omitempty"`
	SourceListenPort      int    `json:"source_listen_port,omitempty"`
	SuppressLegacyInbound bool   `json:"suppress_legacy_inbound"`
}

// CertWatchConfig persists Mode A external certificate watch parameters under SECRETS_DIR/tls/watch_config.json.
type CertWatchConfig struct {
	SchemaVersion        int    `json:"schema_version"`
	Mode                 string `json:"mode"`
	FQDN                 string `json:"fqdn"`
	ExternalChainRelpath string `json:"external_chain_relpath"`
	ExternalKeyRelpath   string `json:"external_key_relpath"`
	UpdatedAt            string `json:"updated_at"`
}

// CertStatusSummary is exposed via GET /v1/remote-access/status without any secret bytes.
type CertStatusSummary struct {
	Configured          bool   `json:"configured"`
	Mode                string `json:"mode,omitempty"`
	Generation          string `json:"generation,omitempty"`
	SourceGeneration    string `json:"source_generation,omitempty"`
	FQDN                string `json:"fqdn,omitempty"`
	LeafSHA256          string `json:"leaf_sha256,omitempty"`
	DiskLeafSHA256      string `json:"disk_leaf_sha256,omitempty"`
	PresentedLeafSHA256 string `json:"presented_leaf_sha256,omitempty"`
	NotBefore           string `json:"not_before,omitempty"`
	NotAfter            string `json:"not_after,omitempty"`
	DaysRemaining       int    `json:"days_remaining"`
	Status              string `json:"status"`
	InstalledChainPath  string `json:"installed_chain_path,omitempty"`
	InstalledKeyPath    string `json:"installed_key_path,omitempty"`
	LastReloadMode      string `json:"last_reload_mode,omitempty"`
	LastReloadAt        string `json:"last_reload_at,omitempty"`
	VerificationStatus  string `json:"verification_status,omitempty"`
	LastErrorCode       string `json:"last_error_code,omitempty"`
	ConsecutiveFails    int    `json:"consecutive_failures"`
	BackoffUntil        string `json:"backoff_until,omitempty"`
}

// LocalTLSProbeResult captures a real fresh TLS/SNI handshake against a local managed listener.
type LocalTLSProbeResult struct {
	HandshakeOK  bool   `json:"handshake_ok"`
	LeafSHA256   string `json:"leaf_sha256,omitempty"`
	TLSVersion   string `json:"tls_version,omitempty"`
	LatencyMS    int64  `json:"latency_ms"`
	ErrorCode    string `json:"error_code,omitempty"`
	Error        string `json:"error,omitempty"`
	QuicUnproven bool   `json:"quic_unproven,omitempty"`
}

// RemoteAccessPreflightEndpoint describes a candidate endpoint for /v1/remote-access/preflight.
type RemoteAccessPreflightEndpoint struct {
	ID                 string `json:"id"`
	Protocol           string `json:"protocol"`
	BindAddress        string `json:"bind_address"`
	ListenPort         int    `json:"listen_port"`
	Family             string `json:"family"`
	Scope              string `json:"scope,omitempty"`
	AllowDomainTargets bool   `json:"allow_domain_targets,omitempty"`
}

// RemoteAccessPreflightRequest is the strict JSON payload for POST /v1/remote-access/preflight.
type RemoteAccessPreflightRequest struct {
	Mode                 string                               `json:"mode"`
	FQDN                 string                               `json:"fqdn"`
	ExternalChainRelpath string                               `json:"external_chain_relpath"`
	ExternalKeyRelpath   string                               `json:"external_key_relpath"`
	Endpoints            []RemoteAccessPreflightEndpoint      `json:"endpoints"`
	InstallCert          *bool                                `json:"install_cert,omitempty"`
	LegacyTakeover       *RemoteAccessPreflightLegacyTakeover `json:"legacy_takeover,omitempty"`
}

// PreflightPortResult reports bindability for a single managed endpoint port.
type PreflightPortResult struct {
	EndpointID            string `json:"endpoint_id"`
	Tag                   string `json:"tag"`
	Protocol              string `json:"protocol"`
	Transport             string `json:"transport"`
	Bind                  string `json:"bind_address"`
	Port                  int    `json:"listen_port"`
	Available             bool   `json:"available"`
	OwnedByRA             bool   `json:"owned_by_ra"`
	OwnedByLegacyTakeover bool   `json:"owned_by_legacy_takeover,omitempty"`
	ErrorCode             string `json:"error_code,omitempty"`
	Detail                string `json:"detail,omitempty"`
}

// RemoteAccessPreflightResponse is returned by POST /v1/remote-access/preflight.
type RemoteAccessPreflightResponse struct {
	OK                 bool                  `json:"ok"`
	ErrorCode          string                `json:"error_code,omitempty"`
	Error              string                `json:"error,omitempty"`
	SingBoxVersion     string                `json:"singbox_version"`
	SingBoxTags        []string              `json:"singbox_tags"`
	QuicSupported      bool                  `json:"quic_supported"`
	QuicRequired       bool                  `json:"quic_required"`
	CertSourceDir      string                `json:"cert_source_dir"`
	Cert               CertValidationResult  `json:"cert"`
	Staged             bool                  `json:"staged,omitempty"`
	StagedChainPath    string                `json:"staged_chain_path,omitempty"`
	StagedKeyPath      string                `json:"staged_key_path,omitempty"`
	InstalledChainPath string                `json:"installed_chain_path,omitempty"`
	InstalledKeyPath   string                `json:"installed_key_path,omitempty"`
	CertGeneration     string                `json:"cert_generation,omitempty"`
	Ports              []PreflightPortResult `json:"ports"`
}

// RemoteAccessProbeRequest strictly accepts ONLY a published endpoint_id (prevents arbitrary SSRF).
type RemoteAccessProbeRequest struct {
	EndpointID string `json:"endpoint_id"`
}

// RemoteAccessProbeResponse is returned by POST /v1/remote-access/probe.
type RemoteAccessProbeResponse struct {
	OK             bool   `json:"ok"`
	EndpointID     string `json:"endpoint_id"`
	Tag            string `json:"tag"`
	Protocol       string `json:"protocol"`
	Listen         string `json:"listen"`
	ListenPort     int    `json:"listen_port"`
	FQDN           string `json:"fqdn"`
	HandshakeOK    bool   `json:"handshake_ok"`
	LeafSHA256     string `json:"leaf_sha256,omitempty"`
	DiskLeafSHA256 string `json:"disk_leaf_sha256,omitempty"`
	MatchesDisk    bool   `json:"matches_disk"`
	TLSVersion     string `json:"tls_version,omitempty"`
	LatencyMS      int64  `json:"latency_ms"`
	ErrorCode      string `json:"error_code,omitempty"`
	Error          string `json:"error,omitempty"`
}

// CertRefreshOutcome reports the result of a background or manual certificate refresh/install cycle.
type CertRefreshOutcome struct {
	Changed            bool   `json:"changed"`
	OK                 bool   `json:"ok"`
	Mode               string `json:"mode"` // noop | unchanged | skipped_backoff | stale_discarded | canceled | hot_reload | controlled_restart | rolled_back | failed
	Restarted          bool   `json:"restarted"`
	RolledBack         bool   `json:"rolled_back"`
	Generation         string `json:"generation,omitempty"`
	SourceGeneration   string `json:"source_generation,omitempty"`
	LeafSHA256         string `json:"leaf_sha256,omitempty"`
	VerificationStatus string `json:"verification_status,omitempty"`
	ErrorCode          string `json:"error_code,omitempty"`
	Error              string `json:"error,omitempty"`
	BackoffUntil       string `json:"backoff_until,omitempty"`
}

// StageManagedCertRequest is the strict JSON payload for UDS-only POST /v1/remote-access/certs/stage-managed.
// Unknown fields (including external_chain_relpath / external_key_relpath) are rejected by DisallowUnknownFields.
type StageManagedCertRequest struct {
	FQDN             string                               `json:"fqdn"`
	ChainPEM         string                               `json:"chain_pem"`
	KeyPEM           string                               `json:"key_pem"`
	SourceGeneration string                               `json:"source_generation,omitempty"`
	Endpoints        []RemoteAccessPreflightEndpoint      `json:"endpoints,omitempty"`
	LegacyTakeover   *RemoteAccessPreflightLegacyTakeover `json:"legacy_takeover,omitempty"`
}

// StageManagedCertResponse is returned by POST /v1/remote-access/certs/stage-managed.
type StageManagedCertResponse struct {
	OK                  bool                  `json:"ok"`
	ErrorCode           string                `json:"error_code,omitempty"`
	Error               string                `json:"error,omitempty"`
	CandidateGeneration string                `json:"candidate_generation,omitempty"`
	CertGeneration      string                `json:"cert_generation,omitempty"`
	SourceGeneration    string                `json:"source_generation,omitempty"`
	LeafSHA256          string                `json:"leaf_sha256,omitempty"`
	BundleSHA256        string                `json:"bundle_sha256,omitempty"`
	NotBefore           string                `json:"not_before,omitempty"`
	NotAfter            string                `json:"not_after,omitempty"`
	DaysRemaining       int                   `json:"days_remaining"`
	Status              string                `json:"status"`
	Cert                CertValidationResult  `json:"cert"`
	Staged              bool                  `json:"staged,omitempty"`
	StagedChainPath     string                `json:"staged_chain_path,omitempty"`
	StagedKeyPath       string                `json:"staged_key_path,omitempty"`
	InstalledChainPath  string                `json:"installed_chain_path,omitempty"`
	InstalledKeyPath    string                `json:"installed_key_path,omitempty"`
	SingBoxVersion      string                `json:"singbox_version,omitempty"`
	SingBoxTags         []string              `json:"singbox_tags,omitempty"`
	QuicSupported       bool                  `json:"quic_supported"`
	QuicRequired        bool                  `json:"quic_required"`
	Ports               []PreflightPortResult `json:"ports,omitempty"`
}

// InstallManagedCertRequest is the strict JSON payload for UDS-only POST /v1/remote-access/certs/install-managed.
type InstallManagedCertRequest struct {
	FQDN             string `json:"fqdn"`
	ChainPEM         string `json:"chain_pem"`
	KeyPEM           string `json:"key_pem"`
	SourceGeneration string `json:"source_generation,omitempty"`
}

func validateControlledRelPath(rel string) ([]string, error) {
	if rel == "" {
		return nil, errors.New("certificate relative path must not be empty")
	}
	if strings.ContainsRune(rel, 0) || strings.Contains(rel, "\\") {
		return nil, errors.New("certificate relative path contains forbidden NUL or backslash")
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return nil, errors.New("certificate relative path contains control or whitespace character")
		}
	}
	if strings.HasPrefix(rel, "/") {
		return nil, errors.New("certificate path must be relative to controlled source directory")
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, errors.New("certificate relative path contains empty or traversal segment")
		}
	}
	return parts, nil
}

func readBoundedOnce(rootDir, relPath string) ([]byte, uint64, uint64, int64, string, error) {
	f, fi, err := openRelFileBeneath(rootDir, relPath)
	if err != nil {
		return nil, 0, 0, 0, "", err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxCertFileBytes+1))
	if err != nil {
		return nil, 0, 0, 0, "", fmt.Errorf("read certificate file: %w", err)
	}
	if len(data) == 0 || len(data) > maxCertFileBytes {
		return nil, 0, 0, 0, "", fmt.Errorf("certificate file byte count %d out of bounds", len(data))
	}
	dev, ino := fileDevIno(fi)
	sum := sha256.Sum256(data)
	return data, dev, ino, int64(len(data)), hex.EncodeToString(sum[:]), nil
}

// readStableBoundedRelFile performs two bounded reads with a short settle delay and verifies
// inode/device, size, and SHA-256 stability to avoid colliding with external half-writes.
func readStableBoundedRelFile(rootDir, relPath string, settleDelay time.Duration) ([]byte, string, error) {
	if settleDelay < 0 {
		settleDelay = 0
	}
	for attempt := 0; attempt < 3; attempt++ {
		b1, dev1, ino1, sz1, h1, err := readBoundedOnce(rootDir, relPath)
		if err != nil {
			return nil, "", err
		}
		if settleDelay > 0 {
			time.Sleep(settleDelay)
		}
		b2, dev2, ino2, sz2, h2, err := readBoundedOnce(rootDir, relPath)
		if err != nil {
			return nil, "", err
		}
		if dev1 == dev2 && ino1 == ino2 && sz1 == sz2 && h1 == h2 && bytes.Equal(b1, b2) {
			return b2, h2, nil
		}
		if settleDelay > 0 {
			time.Sleep(settleDelay)
		}
	}
	return nil, "", errors.New("certificate file changed concurrently during bounded stability read")
}

func classifyCertExpiry(notBefore, notAfter, now time.Time) (int, string, string) {
	if now.Before(notBefore) {
		return 0, "invalid", "RA_CERT_NOT_YET_VALID"
	}
	remainingHours := notAfter.Sub(now).Hours()
	daysRemaining := int(math.Floor(remainingHours / 24.0))
	if !now.Before(notAfter) {
		if daysRemaining > 0 {
			daysRemaining = 0
		}
		return daysRemaining, "expired", "RA_CERT_EXPIRED"
	}
	if daysRemaining <= 7 {
		return daysRemaining, "expiring", ""
	}
	if daysRemaining <= 30 {
		return daysRemaining, "renew_soon", ""
	}
	return daysRemaining, "ok", ""
}

// validateCertKeyPair enforces strict X.509 validation:
// - Valid PEM blocks (leaf certificate first, full chain, unencrypted private key)
// - tls.X509KeyPair leaf/key cryptographic match
// - Explicit SAN DNSNames (rejects CN-only certificates) + VerifyHostname(fqdn)
// - Explicit ExtKeyUsageServerAuth
// - NotBefore/NotAfter validity + days_remaining classification
// - Chain verification via x509.Certificate.Verify
func validateCertKeyPair(chainPEM, keyPEM []byte, fqdn string, now time.Time, roots *x509.CertPool) CertValidationResult {
	res := CertValidationResult{Valid: false, Status: "invalid"}
	normFQDN := strings.ToLower(strings.TrimSpace(fqdn))
	if normFQDN == "" || strings.ContainsAny(normFQDN, " \t\r\n/\\:?#@") {
		res.ErrorCode = "RA_CERT_FQDN_INVALID"
		res.Error = "invalid target FQDN for certificate validation"
		return res
	}

	// Parse chain PEM blocks strictly
	var certs []*x509.Certificate
	rest := chainPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				res.ErrorCode = "RA_CERT_PEM_INVALID"
				res.Error = "certificate chain contains trailing non-PEM data"
				return res
			}
			break
		}
		if blk.Type != "CERTIFICATE" {
			res.ErrorCode = "RA_CERT_PEM_INVALID"
			res.Error = fmt.Sprintf("unexpected PEM block %q in certificate chain", blk.Type)
			return res
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			res.ErrorCode = "RA_CERT_PARSE_FAILED"
			res.Error = fmt.Sprintf("failed to parse X.509 certificate: %v", err)
			return res
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		res.ErrorCode = "RA_CERT_PEM_INVALID"
		res.Error = "certificate chain contains no CERTIFICATE PEM blocks"
		return res
	}

	// Parse private key PEM strictly (reject encrypted or non-key PEM)
	keyBlk, keyRest := pem.Decode(keyPEM)
	if keyBlk == nil {
		res.ErrorCode = "RA_CERT_KEY_INVALID"
		res.Error = "private key is not valid PEM"
		return res
	}
	if strings.Contains(strings.ToUpper(keyBlk.Type), "ENCRYPTED") ||
		strings.Contains(strings.ToUpper(keyBlk.Headers["Proc-Type"]), "ENCRYPTED") {
		res.ErrorCode = "RA_CERT_KEY_ENCRYPTED"
		res.Error = "encrypted private keys are not supported"
		return res
	}
	if !strings.HasSuffix(keyBlk.Type, "PRIVATE KEY") {
		res.ErrorCode = "RA_CERT_KEY_INVALID"
		res.Error = fmt.Sprintf("unexpected PEM block %q in private key file", keyBlk.Type)
		return res
	}
	if len(bytes.TrimSpace(keyRest)) > 0 {
		if extra, _ := pem.Decode(keyRest); extra != nil {
			res.ErrorCode = "RA_CERT_KEY_INVALID"
			res.Error = "private key file must contain exactly one private key block"
			return res
		}
	}

	// Verify cryptographic keypair match (also requires leaf certificate to be first in chain)
	if _, err := tls.X509KeyPair(chainPEM, keyPEM); err != nil {
		res.ErrorCode = "RA_CERT_KEY_MISMATCH"
		res.Error = fmt.Sprintf("certificate and private key mismatch or leaf not first: %v", err)
		return res
	}

	leaf := certs[0]
	leafSum := sha256.Sum256(leaf.Raw)
	bundleHash := sha256.New()
	_, _ = bundleHash.Write(chainPEM)
	_, _ = bundleHash.Write([]byte{'\n'})
	_, _ = bundleHash.Write(keyPEM)

	res.LeafSHA256 = hex.EncodeToString(leafSum[:])
	res.BundleSHA256 = hex.EncodeToString(bundleHash.Sum(nil))
	res.SubjectCN = leaf.Subject.CommonName
	res.SANDNS = append([]string(nil), leaf.DNSNames...)
	res.ChainLength = len(certs)
	res.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	res.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)

	daysRem, status, expCode := classifyCertExpiry(leaf.NotBefore, leaf.NotAfter, now)
	res.DaysRemaining = daysRem
	res.Status = status

	// Reject CA certs accidentally placed in leaf slot
	if leaf.IsCA {
		res.ErrorCode = "RA_CERT_LEAF_IS_CA"
		res.Error = "first certificate in chain must be a leaf server certificate, not a CA"
		res.Status = "invalid"
		return res
	}

	// Strict SAN requirement: NEVER accept CN-only certificates
	if len(leaf.DNSNames) == 0 {
		res.ErrorCode = "RA_CERT_SAN_MISSING"
		res.Error = "leaf certificate has no DNS SAN entries (CN-only certificates are forbidden)"
		res.Status = "invalid"
		return res
	}
	if err := leaf.VerifyHostname(normFQDN); err != nil {
		res.ErrorCode = "RA_CERT_HOSTNAME_MISMATCH"
		res.Error = fmt.Sprintf("certificate SAN does not match %s", normFQDN)
		res.Status = "invalid"
		return res
	}

	// Strict ExtKeyUsageServerAuth requirement
	hasServerAuth := false
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
			break
		}
	}
	if !hasServerAuth {
		res.ErrorCode = "RA_CERT_EKU_INVALID"
		res.Error = "leaf certificate missing required ExtKeyUsageServerAuth"
		res.Status = "invalid"
		return res
	}

	if expCode != "" {
		res.ErrorCode = expCode
		if expCode == "RA_CERT_EXPIRED" {
			res.Error = "certificate has expired"
		} else {
			res.Error = "certificate is not yet valid"
		}
		return res
	}

	// Full chain verification against intermediates and root pool (system roots when roots == nil)
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	verifyOpts := x509.VerifyOptions{
		DNSName:       normFQDN,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := leaf.Verify(verifyOpts); err != nil {
		res.ErrorCode = "RA_CERT_CHAIN_INVALID"
		res.Error = fmt.Sprintf("certificate chain verification failed: %v", err)
		res.Status = "invalid"
		return res
	}

	res.Valid = true
	return res
}

func fsyncDirPath(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func atomicWritePrivateFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write through symlink %s", path)
	}
	tmp, err := os.CreateTemp(dir, ".ra-tls-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	success = true
	_ = fsyncDirPath(dir)
	return nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// probeLocalTLSHandshake executes a fresh local TLS/SNI handshake (session resumption disabled)
// against addr with ServerName=fqdn, returning the actual presented leaf SHA-256 and verification verdict.
func probeLocalTLSHandshake(ctx context.Context, addr, fqdn string, roots *x509.CertPool, now time.Time) LocalTLSProbeResult {
	start := time.Now()
	pctx, cancel := context.WithTimeout(ctx, defaultCertProbeTimeout)
	defer cancel()

	var dialer net.Dialer
	rawConn, err := dialer.DialContext(pctx, "tcp", addr)
	if err != nil {
		return LocalTLSProbeResult{
			HandshakeOK: false,
			LatencyMS:   time.Since(start).Milliseconds(),
			ErrorCode:   "RA_PROBE_CONNECT_FAILED",
			Error:       fmt.Sprintf("local dial failed: %v", err),
		}
	}
	defer rawConn.Close()

	// Disable session tickets/cache so every probe forces a full handshake and sees hot-reloaded certs.
	// Use InsecureSkipVerify=true only so we can ALWAYS inspect PeerCertificates[0] SHA-256, then
	// perform full strict x509 chain + SAN + EKU + time verification explicitly below.
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:             fqdn,
		ClientSessionCache:     nil,
		SessionTicketsDisabled: true,
		InsecureSkipVerify:     true,
		MinVersion:             tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		return LocalTLSProbeResult{
			HandshakeOK: false,
			LatencyMS:   time.Since(start).Milliseconds(),
			ErrorCode:   "RA_PROBE_TLS_HANDSHAKE_FAILED",
			Error:       fmt.Sprintf("TLS handshake failed: %v", err),
		}
	}

	state := tlsConn.ConnectionState()
	latency := time.Since(start).Milliseconds()
	if len(state.PeerCertificates) == 0 {
		return LocalTLSProbeResult{
			HandshakeOK: false,
			TLSVersion:  tlsVersionName(state.Version),
			LatencyMS:   latency,
			ErrorCode:   "RA_PROBE_NO_PEER_CERT",
			Error:       "peer presented no TLS certificate",
		}
	}

	leaf := state.PeerCertificates[0]
	leafSum := sha256.Sum256(leaf.Raw)
	leafSHA := hex.EncodeToString(leafSum[:])

	if len(leaf.DNSNames) == 0 || leaf.VerifyHostname(fqdn) != nil {
		return LocalTLSProbeResult{
			HandshakeOK: false,
			LeafSHA256:  leafSHA,
			TLSVersion:  tlsVersionName(state.Version),
			LatencyMS:   latency,
			ErrorCode:   "RA_CERT_HOSTNAME_MISMATCH",
			Error:       "presented certificate SAN does not match FQDN",
		}
	}
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       fqdn,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return LocalTLSProbeResult{
			HandshakeOK: false,
			LeafSHA256:  leafSHA,
			TLSVersion:  tlsVersionName(state.Version),
			LatencyMS:   latency,
			ErrorCode:   "RA_CERT_CHAIN_INVALID",
			Error:       fmt.Sprintf("presented certificate failed chain verification: %v", err),
		}
	}

	return LocalTLSProbeResult{
		HandshakeOK: true,
		LeafSHA256:  leafSHA,
		TLSVersion:  tlsVersionName(state.Version),
		LatencyMS:   latency,
	}
}

// CertManager handles Mode A external certificate validation, staged generation activation,
// 60s+jitter polling, zero-downtime hot-reload verification, controlled single restart, and dual rollback.
type CertManager struct {
	sup *Supervisor

	mu                 sync.Mutex
	rootCAs            *x509.CertPool
	settleDelay        time.Duration
	pollInterval       time.Duration
	pollJitterMax      time.Duration
	hotReloadWindow    time.Duration
	backoffBase        time.Duration
	backoffCap         time.Duration
	nowFunc            func() time.Time
	probeFunc          func(ctx context.Context, listener ManagedInboundSummary, fqdn string) LocalTLSProbeResult
	writeFileFn        func(path string, data []byte, perm os.FileMode) error
	restoreWriteFileFn func(path string, data []byte, perm os.FileMode) error
	currentGen         *CertGenerationRecord
	watchCfg           *CertWatchConfig
	lastReloadMode     string
	lastReloadAt       string
	verificationStatus string
	lastErrorCode      string
	consecutiveFails   int
	backoffUntil       time.Time
	watcherStarted     bool
	watcherDone        chan struct{}
}

func NewCertManager(sup *Supervisor) *CertManager {
	pollInt := sup.cfg.CertPollInterval
	if pollInt <= 0 {
		pollInt = 60 * time.Second
	}
	hotWin := sup.cfg.CertHotReloadWindow
	if hotWin <= 0 {
		hotWin = 1500 * time.Millisecond
	}
	cm := &CertManager{
		sup:             sup,
		settleDelay:     defaultCertSettleDelay,
		pollInterval:    pollInt,
		pollJitterMax:   defaultCertPollJitterMax,
		hotReloadWindow: hotWin,
		backoffBase:     defaultCertBackoffBase,
		backoffCap:      defaultCertBackoffCap,
		nowFunc:         func() time.Time { return time.Now().UTC() },
	}
	cm.loadPersistedState()
	return cm
}

func (m *CertManager) now() time.Time {
	m.mu.Lock()
	fn := m.nowFunc
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now().UTC()
}

// CertInstallIntent persists both pre-state and target-state for unified crash recovery
// anchored on current.json as the single commit point.
type CertInstallIntent struct {
	SchemaVersion        int              `json:"schema_version"`
	Operation            string           `json:"operation"` // "apply" | "refresh"
	NewCertGen           string           `json:"new_cert_gen"`
	NewWatchCfg          *CertWatchConfig `json:"new_watch_cfg,omitempty"`
	PrevCertGen          string           `json:"prev_cert_gen,omitempty"`
	PrevWatchCfg         *CertWatchConfig `json:"prev_watch_cfg,omitempty"`
	PrevConfigBackupPath string           `json:"prev_config_backup_path,omitempty"`
	PrevConfigExisted    bool             `json:"prev_config_existed"`
	PrevCommitSHA        string           `json:"prev_commit_sha,omitempty"`
	PrevRAGeneration     string           `json:"prev_ra_generation,omitempty"`
	PrevRAAppliedAt      string           `json:"prev_ra_applied_at,omitempty"`
	StartedAt            string           `json:"started_at"`
}

func (m *CertManager) readDiskCurrentGen() *CertGenerationRecord {
	p := m.sup.cfg.TLSCurrentPointerPath()
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var rec CertGenerationRecord
	if json.Unmarshal(raw, &rec) == nil && rec.Generation != "" {
		return &rec
	}
	return nil
}

func (m *CertManager) readDiskWatchConfig() *CertWatchConfig {
	p := m.sup.cfg.TLSWatchConfigPath()
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var wc CertWatchConfig
	if json.Unmarshal(raw, &wc) == nil && wc.FQDN != "" {
		return &wc
	}
	return nil
}

// ReloadPersistedState reloads current.json/watch_config.json from disk and runs startup crash recovery.
func (m *CertManager) ReloadPersistedState() {
	m.loadPersistedState()
}

func (m *CertManager) loadPersistedState() {
	diskGen := m.readDiskCurrentGen()
	diskWatch := m.readDiskWatchConfig()
	m.mu.Lock()
	m.currentGen = diskGen
	m.watchCfg = diskWatch
	m.mu.Unlock()
	// Repair any interrupted active cert/config installation intent before startup
	m.repairIncompleteInstallIntent()
}

func (m *CertManager) writePrivateFile(path string, data []byte, perm os.FileMode) error {
	m.mu.Lock()
	fn := m.writeFileFn
	m.mu.Unlock()
	if fn != nil {
		return fn(path, data, perm)
	}
	return atomicWritePrivateFile(path, data, perm)
}

func (m *CertManager) writeRestorePrivateFile(path string, data []byte, perm os.FileMode) error {
	m.mu.Lock()
	fn := m.restoreWriteFileFn
	m.mu.Unlock()
	if fn != nil {
		return fn(path, data, perm)
	}
	return atomicWritePrivateFile(path, data, perm)
}

func (m *CertManager) activeInstallIntentPath() string {
	activeDir := m.sup.cfg.TLSActiveDir()
	if activeDir == "" {
		return ""
	}
	return filepath.Join(activeDir, ".install_intent.json")
}

func (m *CertManager) hasPendingInstallIntent() bool {
	p := m.activeInstallIntentPath()
	return p != "" && fileExists(p)
}

func (m *CertManager) prevConfigBackupPath() string {
	activeDir := m.sup.cfg.TLSActiveDir()
	if activeDir == "" {
		return ""
	}
	return filepath.Join(activeDir, ".prev_config.backup.json")
}

func (m *CertManager) beginActiveInstallIntent(intent CertInstallIntent) error {
	activeDir := m.sup.cfg.TLSActiveDir()
	if activeDir == "" {
		return errors.New("TLS active dir unavailable")
	}
	if m.hasPendingInstallIntent() {
		return errors.New("RA_CERT_INTENT_PENDING: refusing to overwrite unconverged .install_intent.json")
	}
	if err := os.MkdirAll(activeDir, 0o700); err != nil {
		return err
	}
	intent.SchemaVersion = 1
	if intent.StartedAt == "" {
		intent.StartedAt = m.now().UTC().Format(time.RFC3339)
	}
	intentBytes, err := json.MarshalIndent(intent, "", "  ")
	if err != nil {
		return err
	}
	return atomicWritePrivateFile(m.activeInstallIntentPath(), append(intentBytes, '\n'), 0o600)
}

func (m *CertManager) clearActiveInstallIntent() error {
	intentPath := m.activeInstallIntentPath()
	if intentPath == "" {
		return nil
	}
	// Delete intentPath FIRST (atomic completion of cleanup), and ONLY THEN delete the backup snapshot
	// so a crash or error mid-cleanup can never leave .install_intent.json without its backup file.
	if err := os.Remove(intentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if bp := m.prevConfigBackupPath(); bp != "" {
		_ = os.Remove(bp)
	}
	_ = fsyncDirPath(filepath.Dir(intentPath))
	return nil
}

func verifyDiskCertPairMatches(chainPath, keyPath string, expectedChain, expectedKey []byte) error {
	diskChain, err := os.ReadFile(chainPath)
	if err != nil {
		return fmt.Errorf("read back chain.pem: %w", err)
	}
	diskKey, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read back key.pem: %w", err)
	}
	if !bytes.Equal(diskChain, expectedChain) || !bytes.Equal(diskKey, expectedKey) {
		return errors.New("restored active certificate pair bytes do not match expected snapshot")
	}
	if _, err := tls.X509KeyPair(diskChain, diskKey); err != nil {
		return fmt.Errorf("restored active certificate pair failed X509KeyPair check: %w", err)
	}
	return nil
}

func (m *CertManager) verifyActiveDiskCertLeaf(expectedLeafSHA string) bool {
	if expectedLeafSHA == "" {
		return false
	}
	chainBytes, err1 := os.ReadFile(m.sup.cfg.TLSActiveChainPath())
	keyBytes, err2 := os.ReadFile(m.sup.cfg.TLSActiveKeyPath())
	if err1 != nil || err2 != nil {
		return false
	}
	if _, err := tls.X509KeyPair(chainBytes, keyBytes); err != nil {
		return false
	}
	blk, _ := pem.Decode(chainBytes)
	if blk == nil {
		return false
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(leaf.Raw)
	return strings.EqualFold(hex.EncodeToString(sum[:]), expectedLeafSHA)
}

func (m *CertManager) repairIncompleteInstallIntent() {
	intentPath := m.activeInstallIntentPath()
	if intentPath == "" || !fileExists(intentPath) {
		return
	}

	rawIntent, err := os.ReadFile(intentPath)
	if err != nil {
		return
	}
	var intent CertInstallIntent
	_ = json.Unmarshal(rawIntent, &intent)

	// Re-read authoritative single commit point (current.json) from disk.
	diskCurGen := m.readDiskCurrentGen()
	m.mu.Lock()
	m.currentGen = diskCurGen
	m.mu.Unlock()

	// Case A: Crash occurred AFTER current.json committed new_cert_gen (e.g. before watch_config.json write).
	// Roll forward so config.json, active/{chain,key}.pem, current.json, and watch_config.json are all aligned!
	if diskCurGen != nil && intent.NewCertGen != "" && diskCurGen.Generation == intent.NewCertGen {
		genDir := m.resolveCertGenDir(intent.NewCertGen, "")
		chainBytes, err1 := os.ReadFile(filepath.Join(genDir, "chain.pem"))
		keyBytes, err2 := os.ReadFile(filepath.Join(genDir, "key.pem"))
		if err1 != nil || err2 != nil {
			return
		}
		if _, err := tls.X509KeyPair(chainBytes, keyBytes); err != nil {
			return
		}
		if err := m.writeRestorePrivateFile(m.sup.cfg.TLSActiveChainPath(), chainBytes, 0o600); err != nil {
			return
		}
		if err := m.writeRestorePrivateFile(m.sup.cfg.TLSActiveKeyPath(), keyBytes, 0o600); err != nil {
			return
		}
		if err := verifyDiskCertPairMatches(m.sup.cfg.TLSActiveChainPath(), m.sup.cfg.TLSActiveKeyPath(), chainBytes, keyBytes); err != nil {
			return
		}
		if intent.NewWatchCfg == nil {
			if err := m.restoreWatchConfig(nil); err != nil {
				return
			}
		} else if (intent.NewWatchCfg.Mode == "external" && intent.NewWatchCfg.FQDN != "" && intent.NewWatchCfg.ExternalChainRelpath != "" && intent.NewWatchCfg.ExternalKeyRelpath != "") ||
			(intent.NewWatchCfg.Mode == "managed" && intent.NewWatchCfg.FQDN != "") {
			if err := m.restoreWatchConfig(intent.NewWatchCfg); err != nil {
				return
			}
			diskWatch := m.readDiskWatchConfig()
			if !watchConfigIdentityMatches(diskWatch, intent.NewWatchCfg) {
				return
			}
		}
		if intent.Operation == "apply" {
			cfgRaw, cfgErr := os.ReadFile(m.sup.cfg.ConfigPath)
			if cfgErr != nil || !json.Valid(cfgRaw) {
				return
			}
		}
		if err := m.clearActiveInstallIntent(); err == nil {
			m.mu.Lock()
			if m.lastErrorCode == "RA_CERT_COMMIT_FAILED" || m.lastErrorCode == "RA_CERT_INTENT_PENDING" {
				m.lastErrorCode = ""
			}
			m.mu.Unlock()
			m.sup.mu.Lock()
			if m.sup.raErrorCode == "RA_CERT_COMMIT_FAILED" || m.sup.raErrorCode == "RA_CERT_INTENT_PENDING" {
				m.sup.raErrorCode = ""
			}
			m.sup.mu.Unlock()
		}
		return
	}

	// Case B: Crash occurred BEFORE current.json committed new_cert_gen.
	// Synchronously roll back BOTH config.json (for apply) AND active cert pair + watch_config.json
	// so startup never loads a new config referencing uncommitted/deleted active certs!
	if intent.Operation == "apply" {
		if intent.PrevConfigExisted {
			if intent.PrevConfigBackupPath == "" || !fileExists(intent.PrevConfigBackupPath) {
				// Cannot safely restore prior config: keep intent on disk.
				return
			}
			prevRaw, readErr := os.ReadFile(intent.PrevConfigBackupPath)
			if readErr != nil || !json.Valid(prevRaw) {
				return
			}
			if err := writeSnapshot(m.sup.cfg.ConfigPath, m.sup.cfg.CommitMetaPath(), configSnapshot{
				raw:        prevRaw,
				commit:     intent.PrevCommitSHA,
				generation: intent.PrevRAGeneration,
				appliedAt:  intent.PrevRAAppliedAt,
			}); err != nil {
				return
			}
			if err := writeGenerationMeta(m.sup.cfg.GenerationMetaPath(), prevRaw, intent.PrevRAGeneration, intent.PrevRAAppliedAt); err != nil {
				return
			}
		} else {
			// First enable crashed before commit when ConfigPath did not previously exist:
			// remove uncommitted ConfigPath if BootstrapConfig exists, or restore clean backup snapshot.
			if m.sup.cfg.BootstrapConfig != "" && fileExists(m.sup.cfg.BootstrapConfig) {
				if err := os.Remove(m.sup.cfg.ConfigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return
				}
				_ = os.Remove(m.sup.cfg.CommitMetaPath())
				_ = os.Remove(m.sup.cfg.CommitMetaPath() + ".pending")
				_ = os.Remove(m.sup.cfg.GenerationMetaPath())
			} else if intent.PrevConfigBackupPath != "" && fileExists(intent.PrevConfigBackupPath) {
				prevRaw, readErr := os.ReadFile(intent.PrevConfigBackupPath)
				if readErr != nil || !json.Valid(prevRaw) {
					return
				}
				if err := writeSnapshot(m.sup.cfg.ConfigPath, m.sup.cfg.CommitMetaPath(), configSnapshot{
					raw:        prevRaw,
					commit:     intent.PrevCommitSHA,
					generation: intent.PrevRAGeneration,
					appliedAt:  intent.PrevRAAppliedAt,
				}); err != nil {
					return
				}
				_ = writeGenerationMeta(m.sup.cfg.GenerationMetaPath(), prevRaw, intent.PrevRAGeneration, intent.PrevRAAppliedAt)
			} else {
				// No bootstrap & no backup: strip any uncommitted ra-* inbounds from ConfigPath so startup doesn't fail RA_CERT_MISSING.
				if curRaw, readErr := os.ReadFile(m.sup.cfg.ConfigPath); readErr == nil {
					if stripped, _, stripErr := stripManagedRemoteAccessInbounds(curRaw); stripErr == nil {
						if err := writeSnapshot(m.sup.cfg.ConfigPath, m.sup.cfg.CommitMetaPath(), configSnapshot{raw: stripped}); err != nil {
							return
						}
					}
				}
			}
		}
	}

	rollbackGen := ""
	if diskCurGen != nil && diskCurGen.Generation != "" {
		rollbackGen = diskCurGen.Generation
	} else if intent.PrevCertGen != "" {
		rollbackGen = intent.PrevCertGen
	}

	if rollbackGen != "" {
		genDir := m.resolveCertGenDir(rollbackGen, "")
		chainBytes, err1 := os.ReadFile(filepath.Join(genDir, "chain.pem"))
		keyBytes, err2 := os.ReadFile(filepath.Join(genDir, "key.pem"))
		if err1 != nil || err2 != nil {
			// Keep intent on disk so retry/operator inspection can see incomplete recovery.
			return
		}
		if _, err := tls.X509KeyPair(chainBytes, keyBytes); err != nil {
			return
		}
		if err := m.writeRestorePrivateFile(m.sup.cfg.TLSActiveChainPath(), chainBytes, 0o600); err != nil {
			return
		}
		if err := m.writeRestorePrivateFile(m.sup.cfg.TLSActiveKeyPath(), keyBytes, 0o600); err != nil {
			return
		}
		if err := verifyDiskCertPairMatches(m.sup.cfg.TLSActiveChainPath(), m.sup.cfg.TLSActiveKeyPath(), chainBytes, keyBytes); err != nil {
			return
		}
		if intent.PrevWatchCfg != nil {
			if err := m.restoreWatchConfig(intent.PrevWatchCfg); err != nil {
				return
			}
		}
		if err := m.clearActiveInstallIntent(); err == nil {
			m.mu.Lock()
			if m.lastErrorCode == "RA_CERT_COMMIT_FAILED" || m.lastErrorCode == "RA_CERT_INTENT_PENDING" {
				m.lastErrorCode = ""
			}
			m.mu.Unlock()
			m.sup.mu.Lock()
			if m.sup.raErrorCode == "RA_CERT_COMMIT_FAILED" || m.sup.raErrorCode == "RA_CERT_INTENT_PENDING" {
				m.sup.raErrorCode = ""
			}
			m.sup.mu.Unlock()
		}
		return
	}

	// No committed currentGen existed prior to crash (first enable): clean up uncommitted active pair & watch_config.
	if err := os.Remove(m.sup.cfg.TLSActiveChainPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := os.Remove(m.sup.cfg.TLSActiveKeyPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := m.restoreWatchConfig(nil); err != nil {
		return
	}
	_ = m.clearActiveInstallIntent()
}

func newCertGenerationID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("cert-%s-%s", now.UTC().Format("20060102150405"), hex.EncodeToString(b[:]))
}

func validateCertGenID(genID string) bool {
	if !strings.HasPrefix(genID, "cert-") || len(genID) < 10 || len(genID) > 64 {
		return false
	}
	for _, r := range genID {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return false
		}
	}
	return true
}

func validateManagedSourceGeneration(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > 64 || strings.Contains(trimmed, "..") {
		return "", errors.New("invalid source_generation format")
	}
	for _, r := range trimmed {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return "", errors.New("source_generation contains forbidden character")
		}
	}
	return trimmed, nil
}

func isForbiddenStagingSourceGen(sourceGen string) bool {
	low := strings.ToLower(strings.TrimSpace(sourceGen))
	if low == "" {
		return false
	}
	return strings.HasPrefix(low, "acme-stg-") || strings.HasPrefix(low, "staging") || strings.Contains(low, "-staging-")
}

func (m *CertManager) resolveCertGenDir(genID, mode string) string {
	tlsBase := m.sup.cfg.TLSBaseDir()
	stagedBase := m.sup.cfg.TLSStagedDir()
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode == "managed" {
		if stagedBase != "" && fileExists(filepath.Join(stagedBase, genID, "meta.json")) {
			return filepath.Join(stagedBase, genID)
		}
		if tlsBase != "" && fileExists(filepath.Join(tlsBase, genID, "meta.json")) {
			return filepath.Join(tlsBase, genID)
		}
		if stagedBase != "" {
			return filepath.Join(stagedBase, genID)
		}
	}
	if normMode == "external" {
		return filepath.Join(tlsBase, genID)
	}
	if tlsBase != "" && fileExists(filepath.Join(tlsBase, genID, "meta.json")) {
		return filepath.Join(tlsBase, genID)
	}
	if stagedBase != "" && fileExists(filepath.Join(stagedBase, genID, "meta.json")) {
		return filepath.Join(stagedBase, genID)
	}
	return filepath.Join(tlsBase, genID)
}

func (m *CertManager) writeGenerationDir(
	baseDir string,
	genID string,
	mode string,
	chainPEM, keyPEM []byte,
	fqdn, chainRel, keyRel, sourceGen string,
	val CertValidationResult,
	now time.Time,
) (CertGenerationRecord, error) {
	if baseDir == "" {
		return CertGenerationRecord{}, errors.New("gateway TLS secrets directory unavailable")
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return CertGenerationRecord{}, err
	}
	if err := os.Chmod(baseDir, 0o700); err != nil {
		return CertGenerationRecord{}, err
	}
	genDir := filepath.Join(baseDir, genID)
	if err := os.MkdirAll(genDir, 0o700); err != nil {
		return CertGenerationRecord{}, err
	}
	if err := os.Chmod(genDir, 0o700); err != nil {
		return CertGenerationRecord{}, err
	}
	if err := atomicWritePrivateFile(filepath.Join(genDir, "chain.pem"), chainPEM, 0o600); err != nil {
		return CertGenerationRecord{}, err
	}
	if err := atomicWritePrivateFile(filepath.Join(genDir, "key.pem"), keyPEM, 0o600); err != nil {
		return CertGenerationRecord{}, err
	}
	rec := CertGenerationRecord{
		SchemaVersion:      1,
		Mode:               strings.ToLower(strings.TrimSpace(mode)),
		Generation:         genID,
		SourceGeneration:   strings.TrimSpace(sourceGen),
		FQDN:               strings.ToLower(strings.TrimSpace(fqdn)),
		SourceChainRelpath: strings.TrimSpace(chainRel),
		SourceKeyRelpath:   strings.TrimSpace(keyRel),
		LeafSHA256:         val.LeafSHA256,
		BundleSHA256:       val.BundleSHA256,
		SubjectCN:          val.SubjectCN,
		SANDNS:             append([]string(nil), val.SANDNS...),
		NotBefore:          val.NotBefore,
		NotAfter:           val.NotAfter,
		DaysRemaining:      val.DaysRemaining,
		Status:             val.Status,
		InstalledChainPath: m.sup.cfg.TLSActiveChainPath(),
		InstalledKeyPath:   m.sup.cfg.TLSActiveKeyPath(),
		InstalledAt:        now.UTC().Format(time.RFC3339),
	}
	metaBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return CertGenerationRecord{}, err
	}
	if err := atomicWritePrivateFile(filepath.Join(genDir, "meta.json"), append(metaBytes, '\n'), 0o600); err != nil {
		return CertGenerationRecord{}, err
	}
	_ = fsyncDirPath(baseDir)
	return rec, nil
}

func (m *CertManager) stageGenerationFiles(chainPEM, keyPEM []byte, fqdn, chainRel, keyRel string, val CertValidationResult) (CertGenerationRecord, error) {
	tlsBase := m.sup.cfg.TLSBaseDir()
	now := m.now()
	genID := newCertGenerationID(now)
	rec, err := m.writeGenerationDir(tlsBase, genID, "external", chainPEM, keyPEM, fqdn, chainRel, keyRel, "", val, now)
	if err != nil {
		return CertGenerationRecord{}, err
	}
	m.mu.Lock()
	activeGen := ""
	if m.currentGen != nil {
		activeGen = m.currentGen.Generation
	}
	m.mu.Unlock()
	m.pruneOldCertGenerations(activeGen, genID)
	return rec, nil
}

func (m *CertManager) stageManagedGenerationFiles(chainPEM, keyPEM []byte, fqdn, sourceGen string, val CertValidationResult) (CertGenerationRecord, error) {
	stagedBase := m.sup.cfg.TLSStagedDir()
	now := m.now()
	genID := newCertGenerationID(now)
	rec, err := m.writeGenerationDir(stagedBase, genID, "managed", chainPEM, keyPEM, fqdn, "", "", sourceGen, val, now)
	if err != nil {
		return CertGenerationRecord{}, err
	}
	m.mu.Lock()
	activeGen := ""
	if m.currentGen != nil {
		activeGen = m.currentGen.Generation
	}
	m.mu.Unlock()
	m.pruneOldStagedCertGenerations(activeGen, genID)
	return rec, nil
}

func (m *CertManager) stageCommittedManagedGenerationFiles(chainPEM, keyPEM []byte, fqdn, sourceGen string, val CertValidationResult) (CertGenerationRecord, error) {
	tlsBase := m.sup.cfg.TLSBaseDir()
	now := m.now()
	genID := newCertGenerationID(now)
	rec, err := m.writeGenerationDir(tlsBase, genID, "managed", chainPEM, keyPEM, fqdn, "", "", sourceGen, val, now)
	if err != nil {
		return CertGenerationRecord{}, err
	}
	m.mu.Lock()
	activeGen := ""
	if m.currentGen != nil {
		activeGen = m.currentGen.Generation
	}
	m.mu.Unlock()
	m.pruneOldCertGenerations(activeGen, genID)
	return rec, nil
}

func (m *CertManager) persistGenerationCopyToBase(rec CertGenerationRecord, chainPEM, keyPEM []byte) error {
	tlsBase := m.sup.cfg.TLSBaseDir()
	if tlsBase == "" || rec.Generation == "" {
		return errors.New("gateway TLS secrets directory unavailable")
	}
	genDir := filepath.Join(tlsBase, rec.Generation)
	if fileExists(filepath.Join(genDir, "meta.json")) &&
		fileExists(filepath.Join(genDir, "chain.pem")) &&
		fileExists(filepath.Join(genDir, "key.pem")) {
		return nil
	}
	if err := os.MkdirAll(genDir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(genDir, 0o700); err != nil {
		return err
	}
	if err := atomicWritePrivateFile(filepath.Join(genDir, "chain.pem"), chainPEM, 0o600); err != nil {
		return err
	}
	if err := atomicWritePrivateFile(filepath.Join(genDir, "key.pem"), keyPEM, 0o600); err != nil {
		return err
	}
	metaBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicWritePrivateFile(filepath.Join(genDir, "meta.json"), append(metaBytes, '\n'), 0o600); err != nil {
		return err
	}
	_ = fsyncDirPath(tlsBase)
	return nil
}

func verifyCertBytesPairAndOptionalLeaf(chainPEM, keyPEM []byte, expectedLeafSHA string) error {
	if len(chainPEM) == 0 || len(keyPEM) == 0 {
		return errors.New("certificate chain or private key snapshot is empty")
	}
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("certificate/key snapshot pair invalid: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return errors.New("certificate snapshot has no leaf certificate")
	}
	if want := strings.TrimSpace(expectedLeafSHA); want != "" {
		sum := sha256.Sum256(pair.Certificate[0])
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, want) {
			return fmt.Errorf("certificate snapshot leaf SHA-256 mismatch (got=%s want=%s)", got, want)
		}
	}
	return nil
}

// snapshotActiveCertPairForRollback reads and cryptographically verifies the previous active cert/key pair
// BEFORE any mutation to active/{chain,key}.pem. If active files are unreadable/corrupt while an active cert
// exists, it falls back to the immutable generation backup under SECRETS_DIR/tls/<prevGen>/.
// If neither yields a verified pair when an active cert exists, it returns an error so the caller aborts
// BEFORE touching active/ (preventing ever deleting active dual files on a subsequent write failure).
func (m *CertManager) snapshotActiveCertPairForRollback(prevGen *CertGenerationRecord, requireExisting bool) ([]byte, []byte, bool, error) {
	chainPath := m.sup.cfg.TLSActiveChainPath()
	keyPath := m.sup.cfg.TLSActiveKeyPath()
	_, cStatErr := os.Stat(chainPath)
	_, kStatErr := os.Stat(keyPath)
	chainPresent := cStatErr == nil || !errors.Is(cStatErr, os.ErrNotExist)
	keyPresent := kStatErr == nil || !errors.Is(kStatErr, os.ErrNotExist)
	hadExisting := requireExisting || prevGen != nil || chainPresent || keyPresent
	if !hadExisting {
		return nil, nil, false, nil
	}

	expectedLeaf := ""
	if prevGen != nil {
		expectedLeaf = strings.TrimSpace(prevGen.LeafSHA256)
	}

	// 1. Prefer verified bytes currently installed in active/
	cBytes, cErr := os.ReadFile(chainPath)
	kBytes, kErr := os.ReadFile(keyPath)
	if cErr == nil && kErr == nil {
		if vErr := verifyCertBytesPairAndOptionalLeaf(cBytes, kBytes, expectedLeaf); vErr == nil {
			return cBytes, kBytes, true, nil
		}
	}

	// 2. Fallback to immutable generation directory backup for prevGen
	if prevGen != nil && validateCertGenID(prevGen.Generation) {
		if tlsBase := m.sup.cfg.TLSBaseDir(); tlsBase != "" {
			genDir := filepath.Join(tlsBase, prevGen.Generation)
			gChain, gcErr := os.ReadFile(filepath.Join(genDir, "chain.pem"))
			gKey, gkErr := os.ReadFile(filepath.Join(genDir, "key.pem"))
			if gcErr == nil && gkErr == nil {
				if vErr := verifyCertBytesPairAndOptionalLeaf(gChain, gKey, expectedLeaf); vErr == nil {
					return gChain, gKey, true, nil
				}
			}
		}
	}

	return nil, nil, true, fmt.Errorf("cannot verify rollback snapshot of active certificate before mutation (chain_err=%v, key_err=%v)", cErr, kErr)
}

// SnapshotActiveCertMeta returns the currently committed certificate generation ID and watch config copy
// for binding into LKG config snapshots so manual `/v1/rollback` restores both config and certificate mode.
func (m *CertManager) SnapshotActiveCertMeta() (string, *CertWatchConfig) {
	curGen := m.readDiskCurrentGen()
	wc := m.readDiskWatchConfig()
	m.mu.Lock()
	if curGen == nil && m.currentGen != nil {
		cp := *m.currentGen
		curGen = &cp
	}
	if wc == nil && m.watchCfg != nil {
		cp := *m.watchCfg
		wc = &cp
	}
	m.mu.Unlock()
	genID := ""
	if curGen != nil && validateCertGenID(curGen.Generation) {
		genID = curGen.Generation
	}
	return genID, wc
}

// loadCommittedGeneration loads and verifies a committed certificate generation from SECRETS_DIR/tls/<genID>/.
func (m *CertManager) loadCommittedGeneration(genID string) (CertGenerationRecord, []byte, []byte, string, error) {
	cleanID := strings.TrimSpace(genID)
	if !validateCertGenID(cleanID) {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("invalid committed cert generation id: %q", genID)
	}
	tlsBase := m.sup.cfg.TLSBaseDir()
	if tlsBase == "" {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", errors.New("gateway TLS secrets directory unavailable")
	}
	genDir := filepath.Join(tlsBase, cleanID)
	metaBytes, err := os.ReadFile(filepath.Join(genDir, "meta.json"))
	if err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", fmt.Errorf("committed cert generation %s not found: %w", cleanID, err)
	}
	var rec CertGenerationRecord
	if err := json.Unmarshal(metaBytes, &rec); err != nil || rec.Generation != cleanID {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("committed cert metadata corrupt for %s", cleanID)
	}
	chainPEM, err := os.ReadFile(filepath.Join(genDir, "chain.pem"))
	if err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", fmt.Errorf("read committed chain.pem: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(genDir, "key.pem"))
	if err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", fmt.Errorf("read committed key.pem: %w", err)
	}
	if err := verifyCertBytesPairAndOptionalLeaf(chainPEM, keyPEM, rec.LeafSHA256); err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_INVALID", err
	}
	return rec, chainPEM, keyPEM, "", nil
}

// installActiveCertPairAtomic installs both active/chain.pem and active/key.pem while keeping
// .install_intent.json open until the caller completes verification and pointer commit.
// If writing key.pem fails after chain.pem was swapped, it immediately restores the previous
// cert/key pair and verifies tls.X509KeyPair on disk.
func (m *CertManager) installActiveCertPairAtomic(chainPEM, keyPEM, prevChainPEM, prevKeyPEM []byte) (bool, error) {
	allowDelete := len(prevChainPEM) == 0 && len(prevKeyPEM) == 0 &&
		!fileExists(m.sup.cfg.TLSActiveChainPath()) && !fileExists(m.sup.cfg.TLSActiveKeyPath())
	return m.installActiveCertPairAtomicChecked(chainPEM, keyPEM, prevChainPEM, prevKeyPEM, allowDelete)
}

func (m *CertManager) installActiveCertPairAtomicChecked(chainPEM, keyPEM, prevChainPEM, prevKeyPEM []byte, allowDeleteIfNoPrev bool) (bool, error) {
	activeDir := m.sup.cfg.TLSActiveDir()
	if activeDir == "" {
		return false, errors.New("TLS active dir unavailable")
	}
	// Hard safety invariant: NEVER mutate active cert files without a verified rollback snapshot
	// unless this is a genuine first-time install where no prior active certificate existed.
	if !allowDeleteIfNoPrev && (len(prevChainPEM) == 0 || len(prevKeyPEM) == 0) {
		return false, errors.New("refusing to mutate active certificate without verified previous snapshot")
	}
	if err := os.MkdirAll(activeDir, 0o700); err != nil {
		return false, err
	}
	chainPath := m.sup.cfg.TLSActiveChainPath()
	keyPath := m.sup.cfg.TLSActiveKeyPath()

	if err := m.writePrivateFile(chainPath, chainPEM, 0o600); err != nil {
		return true, fmt.Errorf("install active chain.pem: %w", err)
	}
	if err := m.writePrivateFile(keyPath, keyPEM, 0o600); err != nil {
		// Half-write detected (chain.pem replaced while key.pem failed): immediately restore previous pair!
		restored := m.restoreActivePairAndVerifyChecked(prevChainPEM, prevKeyPEM, allowDeleteIfNoPrev)
		if !restored {
			return false, fmt.Errorf("install active key.pem failed (%w) and immediate restoration of previous pair failed", err)
		}
		return true, fmt.Errorf("install active key.pem failed (previous pair immediately restored & verified): %w", err)
	}
	if err := verifyDiskCertPairMatches(chainPath, keyPath, chainPEM, keyPEM); err != nil {
		restored := m.restoreActivePairAndVerifyChecked(prevChainPEM, prevKeyPEM, allowDeleteIfNoPrev)
		return restored, err
	}
	return false, nil
}

func (m *CertManager) restoreActivePairAndVerify(prevChainPEM, prevKeyPEM []byte) bool {
	return m.restoreActivePairAndVerifyChecked(prevChainPEM, prevKeyPEM, false)
}

func (m *CertManager) restoreActivePairAndVerifyChecked(prevChainPEM, prevKeyPEM []byte, allowDeleteIfNoPrev bool) bool {
	chainPath := m.sup.cfg.TLSActiveChainPath()
	keyPath := m.sup.cfg.TLSActiveKeyPath()
	if len(prevChainPEM) == 0 || len(prevKeyPEM) == 0 {
		if !allowDeleteIfNoPrev {
			// NEVER delete active dual files when an active certificate previously existed!
			return false
		}
		err1 := os.Remove(chainPath)
		if err1 != nil && !errors.Is(err1, os.ErrNotExist) {
			return false
		}
		err2 := os.Remove(keyPath)
		if err2 != nil && !errors.Is(err2, os.ErrNotExist) {
			return false
		}
		_ = fsyncDirPath(filepath.Dir(chainPath))
		return true
	}
	if err := m.writeRestorePrivateFile(chainPath, prevChainPEM, 0o600); err != nil {
		return false
	}
	if err := m.writeRestorePrivateFile(keyPath, prevKeyPEM, 0o600); err != nil {
		return false
	}
	return verifyDiskCertPairMatches(chainPath, keyPath, prevChainPEM, prevKeyPEM) == nil
}

func (m *CertManager) commitCurrentPointer(rec CertGenerationRecord) error {
	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := m.writePrivateFile(m.sup.cfg.TLSCurrentPointerPath(), append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	m.mu.Lock()
	cp := rec
	m.currentGen = &cp
	m.mu.Unlock()
	m.pruneOldCertGenerations(rec.Generation, "")
	return nil
}

func (m *CertManager) restoreCurrentPointer(prevGen *CertGenerationRecord) error {
	if prevGen == nil {
		if p := m.sup.cfg.TLSCurrentPointerPath(); p != "" {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			_ = fsyncDirPath(filepath.Dir(p))
		}
		m.mu.Lock()
		m.currentGen = nil
		m.mu.Unlock()
		return nil
	}
	encoded, err := json.MarshalIndent(*prevGen, "", "  ")
	if err != nil {
		return err
	}
	if err := m.writeRestorePrivateFile(m.sup.cfg.TLSCurrentPointerPath(), append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	m.mu.Lock()
	cp := *prevGen
	m.currentGen = &cp
	m.mu.Unlock()
	return nil
}

func (m *CertManager) lkgCertGenerationID() string {
	lkgPath := m.sup.cfg.LKGPath()
	if lkgPath == "" {
		return ""
	}
	meta, ok := readGenerationMetaFull(lkgPath+".generation.json", nil)
	if !ok {
		return ""
	}
	return meta.CertGeneration
}

func (m *CertManager) pruneCertGenerationsInDir(baseDir string, keepGens ...string) {
	if baseDir == "" {
		return
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	keep := make(map[string]struct{}, len(keepGens))
	for _, g := range keepGens {
		if g != "" {
			keep[g] = struct{}{}
		}
	}
	var gens []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "cert-") {
			gens = append(gens, e.Name())
		}
	}
	sort.Strings(gens)
	if len(gens) <= defaultCertMaxRetention {
		return
	}
	for _, old := range gens[:len(gens)-defaultCertMaxRetention] {
		if _, ok := keep[old]; ok {
			continue
		}
		_ = os.RemoveAll(filepath.Join(baseDir, old))
	}
}

func (m *CertManager) pruneOldCertGenerations(keepGen1, keepGen2 string) {
	m.pruneCertGenerationsInDir(m.sup.cfg.TLSBaseDir(), keepGen1, keepGen2, m.lkgCertGenerationID())
}

func (m *CertManager) pruneOldStagedCertGenerations(keepGen1, keepGen2 string) {
	m.pruneCertGenerationsInDir(m.sup.cfg.TLSStagedDir(), keepGen1, keepGen2)
}

func (m *CertManager) saveWatchConfig(wc CertWatchConfig) error {
	wc.SchemaVersion = 1
	wc.UpdatedAt = m.now().UTC().Format(time.RFC3339)
	encoded, err := json.MarshalIndent(wc, "", "  ")
	if err != nil {
		return err
	}
	if err := m.writePrivateFile(m.sup.cfg.TLSWatchConfigPath(), append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	m.mu.Lock()
	cp := wc
	m.watchCfg = &cp
	m.mu.Unlock()
	return nil
}

func (m *CertManager) restoreWatchConfig(prev *CertWatchConfig) error {
	if prev == nil {
		if p := m.sup.cfg.TLSWatchConfigPath(); p != "" {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			_ = fsyncDirPath(filepath.Dir(p))
		}
		m.mu.Lock()
		m.watchCfg = nil
		m.mu.Unlock()
		return nil
	}
	encoded, err := json.MarshalIndent(*prev, "", "  ")
	if err != nil {
		return err
	}
	if err := m.writeRestorePrivateFile(m.sup.cfg.TLSWatchConfigPath(), append(encoded, '\n'), 0o600); err != nil {
		return err
	}
	m.mu.Lock()
	cp := *prev
	m.watchCfg = &cp
	m.mu.Unlock()
	return nil
}

// loadStagedCertGeneration loads and strictly verifies a staged candidate cert generation bound to a draft/apply request.
func (m *CertManager) loadStagedCertGeneration(binding *RemoteAccessCertBinding) (CertGenerationRecord, []byte, []byte, string, error) {
	if binding == nil || strings.TrimSpace(binding.Generation) == "" {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", errors.New("missing cert_binding.generation")
	}
	genID := strings.TrimSpace(binding.Generation)
	if !validateCertGenID(genID) {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("invalid staged certificate generation id: %q", genID)
	}
	bindMode := strings.ToLower(strings.TrimSpace(binding.Mode))
	if bindMode != "" && bindMode != "external" && bindMode != "managed" {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("unsupported cert_binding.mode: %q", bindMode)
	}
	if bindMode == "managed" {
		if strings.TrimSpace(binding.ExternalChainRelpath) != "" || strings.TrimSpace(binding.ExternalKeyRelpath) != "" {
			return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", errors.New("managed cert_binding must not carry external certificate relative paths")
		}
		if isForbiddenStagingSourceGen(binding.SourceGeneration) {
			return CertGenerationRecord{}, nil, nil, "RA_ACME_STAGING_CERT_FORBIDDEN", errors.New("ACME staging certificates are strictly forbidden for production activation")
		}
	}
	tlsBase := m.sup.cfg.TLSBaseDir()
	if tlsBase == "" {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", errors.New("gateway TLS secrets directory unavailable")
	}
	genDir := m.resolveCertGenDir(genID, bindMode)
	metaBytes, err := os.ReadFile(filepath.Join(genDir, "meta.json"))
	if err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", fmt.Errorf("staged certificate generation %s not found: %w", genID, err)
	}
	var rec CertGenerationRecord
	if err := json.Unmarshal(metaBytes, &rec); err != nil || rec.Generation != genID {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("staged certificate metadata corrupt for %s", genID)
	}
	recMode := strings.ToLower(strings.TrimSpace(rec.Mode))
	if recMode == "" {
		recMode = "external"
	}
	if bindMode == "managed" {
		if recMode != "managed" {
			return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", errors.New("staged certificate generation is not a managed certificate")
		}
		if isForbiddenStagingSourceGen(rec.SourceGeneration) {
			return CertGenerationRecord{}, nil, nil, "RA_ACME_STAGING_CERT_FORBIDDEN", errors.New("ACME staging certificates are strictly forbidden for production activation")
		}
		if sg := strings.TrimSpace(binding.SourceGeneration); sg != "" && rec.SourceGeneration != "" && rec.SourceGeneration != sg {
			return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("staged certificate source_generation %q does not match %q", rec.SourceGeneration, sg)
		}
	} else if bindMode == "external" && recMode == "managed" {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", errors.New("managed staged certificate cannot be bound to external mode")
	}
	if fqdn := strings.ToLower(strings.TrimSpace(binding.FQDN)); fqdn != "" && !strings.EqualFold(rec.FQDN, fqdn) {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("staged certificate FQDN %q does not match draft FQDN %q", rec.FQDN, fqdn)
	}
	if bindMode != "managed" {
		if rel := strings.TrimSpace(binding.ExternalChainRelpath); rel != "" && rec.SourceChainRelpath != "" && rec.SourceChainRelpath != rel {
			return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("staged certificate chain path %q does not match draft path %q", rec.SourceChainRelpath, rel)
		}
		if rel := strings.TrimSpace(binding.ExternalKeyRelpath); rel != "" && rec.SourceKeyRelpath != "" && rec.SourceKeyRelpath != rel {
			return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", fmt.Errorf("staged certificate key path %q does not match draft path %q", rec.SourceKeyRelpath, rel)
		}
	}

	chainPEM, err := os.ReadFile(filepath.Join(genDir, "chain.pem"))
	if err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", fmt.Errorf("read staged chain.pem: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(genDir, "key.pem"))
	if err != nil {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_MISSING", fmt.Errorf("read staged key.pem: %w", err)
	}
	m.mu.Lock()
	roots := m.rootCAs
	m.mu.Unlock()
	checkFQDN := rec.FQDN
	if bFQDN := strings.ToLower(strings.TrimSpace(binding.FQDN)); bFQDN != "" {
		checkFQDN = bFQDN
	}
	val := validateCertKeyPair(chainPEM, keyPEM, checkFQDN, m.now(), roots)
	if !val.Valid {
		code := val.ErrorCode
		if code == "" {
			code = "RA_CERT_INVALID"
		}
		return CertGenerationRecord{}, nil, nil, code, errors.New(val.Error)
	}
	if rec.BundleSHA256 != "" && !strings.EqualFold(rec.BundleSHA256, val.BundleSHA256) {
		return CertGenerationRecord{}, nil, nil, "RA_CERT_STAGED_MISMATCH", errors.New("staged certificate bundle digest mismatch")
	}
	return rec, chainPEM, keyPEM, "", nil
}

func (m *CertManager) stagedCertPathsForValidation(binding *RemoteAccessCertBinding) (string, string, string, error) {
	rec, _, _, errCode, err := m.loadStagedCertGeneration(binding)
	if err != nil {
		return "", "", errCode, err
	}
	bindMode := strings.ToLower(strings.TrimSpace(binding.Mode))
	genDir := m.resolveCertGenDir(rec.Generation, bindMode)
	return filepath.Join(genDir, "chain.pem"), filepath.Join(genDir, "key.pem"), "", nil
}

// CertActivationSnapshot captures pre-apply active certificate state so Supervisor.ApplyConfigWithOptions
// can atomically commit or dual-rollback both certificate and config under applyMu.
type CertActivationSnapshot struct {
	CandidateRec   CertGenerationRecord
	CandidateWatch CertWatchConfig
	ClearWatch     bool
	PrevChainPEM   []byte
	PrevKeyPEM     []byte
	PrevGen        *CertGenerationRecord
	PrevWatch      *CertWatchConfig
	HadPrevActive  bool
	InstalledNew   bool
}

// PrepareApplyCertActivation must be called while holding Supervisor.applyMu.
// It verifies the bound staged candidate generation, snapshots the previous active cert & config state,
// writes a unified .install_intent.json anchored on current.json, and installs the candidate cert pair into active/.
func (m *CertManager) PrepareApplyCertActivation(
	binding *RemoteAccessCertBinding,
	prevCfgBackup *configSnapshot,
	prevCfgExisted bool,
) (*CertActivationSnapshot, string, error) {
	if m.hasPendingInstallIntent() {
		return nil, "RA_CERT_INTENT_PENDING", errors.New("pending certificate installation transaction (.install_intent.json) must converge before activating a new certificate")
	}
	rec, chainPEM, keyPEM, errCode, err := m.loadStagedCertGeneration(binding)
	if err != nil {
		return nil, errCode, err
	}

	prevGenCopy := m.readDiskCurrentGen()
	prevWatchCopy := m.readDiskWatchConfig()
	m.mu.Lock()
	if prevGenCopy == nil && m.currentGen != nil {
		cp := *m.currentGen
		prevGenCopy = &cp
	}
	if prevWatchCopy == nil && m.watchCfg != nil {
		cp := *m.watchCfg
		prevWatchCopy = &cp
	}
	m.mu.Unlock()

	prevChain, prevKey, hadPrevActive, snapErr := m.snapshotActiveCertPairForRollback(prevGenCopy, prevGenCopy != nil)
	if snapErr != nil {
		return nil, "RA_CERT_INSTALL_FAILED", snapErr
	}
	prevGenID := ""
	if prevGenCopy != nil {
		prevGenID = prevGenCopy.Generation
	}

	mode := strings.ToLower(strings.TrimSpace(binding.Mode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(rec.Mode))
	}
	if mode == "" {
		mode = "external"
	}
	chainRel := ""
	keyRel := ""
	if mode == "external" {
		chainRel = strings.TrimSpace(binding.ExternalChainRelpath)
		if chainRel == "" {
			chainRel = rec.SourceChainRelpath
		}
		keyRel = strings.TrimSpace(binding.ExternalKeyRelpath)
		if keyRel == "" {
			keyRel = rec.SourceKeyRelpath
		}
	}
	fqdn := strings.ToLower(strings.TrimSpace(binding.FQDN))
	if fqdn == "" {
		fqdn = rec.FQDN
	}
	if mode == "managed" {
		rec.Mode = "managed"
		if err := m.persistGenerationCopyToBase(rec, chainPEM, keyPEM); err != nil {
			return nil, "RA_CERT_INSTALL_FAILED", fmt.Errorf("persist committed managed cert generation: %w", err)
		}
	}
	candWatch := CertWatchConfig{
		SchemaVersion:        1,
		Mode:                 mode,
		FQDN:                 fqdn,
		ExternalChainRelpath: chainRel,
		ExternalKeyRelpath:   keyRel,
	}

	snap := &CertActivationSnapshot{
		CandidateRec:   rec,
		CandidateWatch: candWatch,
		PrevChainPEM:   prevChain,
		PrevKeyPEM:     prevKey,
		PrevGen:        prevGenCopy,
		PrevWatch:      prevWatchCopy,
		HadPrevActive:  hadPrevActive,
	}

	backupPath := ""
	prevCommit := ""
	prevRAGen := ""
	prevRAAppliedAt := ""
	if prevCfgBackup != nil && len(prevCfgBackup.raw) > 0 {
		backupPath = m.prevConfigBackupPath()
		if backupPath != "" {
			if err := atomicWritePrivateFile(backupPath, prevCfgBackup.raw, 0o600); err != nil {
				return nil, "RA_CERT_INSTALL_FAILED", fmt.Errorf("persist pre-apply config backup: %w", err)
			}
		}
		prevCommit = prevCfgBackup.commit
		prevRAGen = prevCfgBackup.generation
		prevRAAppliedAt = prevCfgBackup.appliedAt
	}

	candWatchCopy := candWatch
	intent := CertInstallIntent{
		Operation:            "apply",
		NewCertGen:           rec.Generation,
		NewWatchCfg:          &candWatchCopy,
		PrevCertGen:          prevGenID,
		PrevWatchCfg:         prevWatchCopy,
		PrevConfigBackupPath: backupPath,
		PrevConfigExisted:    prevCfgExisted,
		PrevCommitSHA:        prevCommit,
		PrevRAGeneration:     prevRAGen,
		PrevRAAppliedAt:      prevRAAppliedAt,
	}

	if err := m.beginActiveInstallIntent(intent); err != nil {
		return nil, "RA_CERT_INSTALL_FAILED", err
	}
	restoredOld, installErr := m.installActiveCertPairAtomicChecked(chainPEM, keyPEM, prevChain, prevKey, !hadPrevActive)
	if installErr != nil {
		if restoredOld {
			_ = m.clearActiveInstallIntent()
		}
		return nil, "RA_CERT_INSTALL_FAILED", installErr
	}
	snap.InstalledNew = true
	return snap, "", nil
}

func isValidWatchConfig(wc *CertWatchConfig) bool {
	if wc == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(wc.Mode))
	fqdn := strings.TrimSpace(wc.FQDN)
	if fqdn == "" {
		return false
	}
	if mode == "external" {
		return strings.TrimSpace(wc.ExternalChainRelpath) != "" && strings.TrimSpace(wc.ExternalKeyRelpath) != ""
	}
	return mode == "managed"
}

func (m *CertManager) SetLastError(errCode string) {
	m.mu.Lock()
	m.lastErrorCode = strings.TrimSpace(errCode)
	m.mu.Unlock()
}

// PrepareManualRollbackCert prepares atomic restoration of the LKG-bound certificate generation and watch_config
// during manual `POST /v1/rollback` (e.g., rolling back from Mode B back to Mode A external certificate + polling).
// Validates the target LKG certificate via full `validateCertKeyPair` against current time `m.now()` BEFORE
// mutating any active file, rejecting expired/corrupt/mismatched LKG certs without touching live service.
// Caller MUST hold Supervisor.applyMu.
func (m *CertManager) PrepareManualRollbackCert(
	targetCertGen string,
	targetWatch *CertWatchConfig,
	prevCfgBackup *configSnapshot,
	prevCfgExisted bool,
) (*CertActivationSnapshot, string, error) {
	if m.hasPendingInstallIntent() {
		return nil, "RA_CERT_INTENT_PENDING", errors.New("pending certificate installation transaction (.install_intent.json) must converge before manual rollback")
	}
	rec, chainPEM, keyPEM, errCode, err := m.loadCommittedGeneration(targetCertGen)
	if err != nil {
		return nil, errCode, err
	}

	// Strictly validate target LKG certificate against current time `m.now()` (reject expired,
	// not-yet-valid, SAN mismatch, missing ServerAuth EKU, or broken chain BEFORE any mutation!).
	targetFQDN := strings.ToLower(strings.TrimSpace(rec.FQDN))
	if targetWatch != nil && strings.TrimSpace(targetWatch.FQDN) != "" {
		targetFQDN = strings.ToLower(strings.TrimSpace(targetWatch.FQDN))
	}
	m.mu.Lock()
	roots := m.rootCAs
	m.mu.Unlock()
	val := validateCertKeyPair(chainPEM, keyPEM, targetFQDN, m.now(), roots)
	if !val.Valid {
		code := val.ErrorCode
		if code == "" {
			code = "RA_CERT_INVALID"
		}
		return nil, code, errors.New(val.Error)
	}
	if rec.LeafSHA256 != "" && !strings.EqualFold(rec.LeafSHA256, val.LeafSHA256) {
		return nil, "RA_CERT_STAGED_MISMATCH", errors.New("target LKG certificate leaf SHA-256 mismatch")
	}

	prevGenCopy := m.readDiskCurrentGen()
	prevWatchCopy := m.readDiskWatchConfig()
	m.mu.Lock()
	if prevGenCopy == nil && m.currentGen != nil {
		cp := *m.currentGen
		prevGenCopy = &cp
	}
	if prevWatchCopy == nil && m.watchCfg != nil {
		cp := *m.watchCfg
		prevWatchCopy = &cp
	}
	m.mu.Unlock()

	prevChain, prevKey, hadPrevActive, snapErr := m.snapshotActiveCertPairForRollback(prevGenCopy, prevGenCopy != nil)
	if snapErr != nil {
		return nil, "RA_CERT_INSTALL_FAILED", snapErr
	}
	prevGenID := ""
	if prevGenCopy != nil {
		prevGenID = prevGenCopy.Generation
	}

	var candWatch CertWatchConfig
	var newWatchPtr *CertWatchConfig
	clearWatch := targetWatch == nil
	if targetWatch != nil {
		candWatch = *targetWatch
		cp := *targetWatch
		newWatchPtr = &cp
	}

	snap := &CertActivationSnapshot{
		CandidateRec:   rec,
		CandidateWatch: candWatch,
		ClearWatch:     clearWatch,
		PrevChainPEM:   prevChain,
		PrevKeyPEM:     prevKey,
		PrevGen:        prevGenCopy,
		PrevWatch:      prevWatchCopy,
		HadPrevActive:  hadPrevActive,
	}

	backupPath := ""
	prevCommit := ""
	prevRAGen := ""
	prevRAAppliedAt := ""
	if prevCfgBackup != nil && len(prevCfgBackup.raw) > 0 {
		backupPath = m.prevConfigBackupPath()
		if backupPath != "" {
			if err := atomicWritePrivateFile(backupPath, prevCfgBackup.raw, 0o600); err != nil {
				return nil, "RA_CERT_INSTALL_FAILED", fmt.Errorf("persist pre-rollback config backup: %w", err)
			}
		}
		prevCommit = prevCfgBackup.commit
		prevRAGen = prevCfgBackup.generation
		prevRAAppliedAt = prevCfgBackup.appliedAt
	}

	intent := CertInstallIntent{
		Operation:            "apply",
		NewCertGen:           rec.Generation,
		NewWatchCfg:          newWatchPtr,
		PrevCertGen:          prevGenID,
		PrevWatchCfg:         prevWatchCopy,
		PrevConfigBackupPath: backupPath,
		PrevConfigExisted:    prevCfgExisted,
		PrevCommitSHA:        prevCommit,
		PrevRAGeneration:     prevRAGen,
		PrevRAAppliedAt:      prevRAAppliedAt,
	}
	if err := m.beginActiveInstallIntent(intent); err != nil {
		return nil, "RA_CERT_INSTALL_FAILED", err
	}
	restoredOld, installErr := m.installActiveCertPairAtomicChecked(chainPEM, keyPEM, prevChain, prevKey, !hadPrevActive)
	if installErr != nil {
		if restoredOld {
			_ = m.clearActiveInstallIntent()
		}
		return nil, "RA_CERT_INSTALL_FAILED", installErr
	}
	snap.InstalledNew = true
	return snap, "", nil
}

// CommitApplyCertActivation persists current.json and watch_config.json and ONLY THEN clears .install_intent.json.
func (m *CertManager) CommitApplyCertActivation(snap *CertActivationSnapshot) error {
	if snap == nil {
		return nil
	}
	if err := m.commitCurrentPointer(snap.CandidateRec); err != nil {
		return fmt.Errorf("commit current cert pointer: %w", err)
	}
	if snap.ClearWatch {
		if err := m.restoreWatchConfig(nil); err != nil {
			return fmt.Errorf("clear cert watch config: %w", err)
		}
	} else if (snap.CandidateWatch.Mode == "external" && snap.CandidateWatch.FQDN != "" &&
		snap.CandidateWatch.ExternalChainRelpath != "" && snap.CandidateWatch.ExternalKeyRelpath != "") ||
		(snap.CandidateWatch.Mode == "managed" && snap.CandidateWatch.FQDN != "") {
		if err := m.saveWatchConfig(snap.CandidateWatch); err != nil {
			return fmt.Errorf("save cert watch config: %w", err)
		}
	}
	if err := m.clearActiveInstallIntent(); err != nil {
		return fmt.Errorf("clear cert install intent: %w", err)
	}
	m.mu.Lock()
	m.lastReloadMode = "apply_activated"
	m.lastReloadAt = m.nowFunc().UTC().Format(time.RFC3339)
	m.lastErrorCode = ""
	m.consecutiveFails = 0
	m.backoffUntil = time.Time{}
	m.mu.Unlock()
	return nil
}

// RollbackApplyCertActivation restores previous active cert files, current.json, and watch_config.json.
// CRITICAL: It intentionally RETAINS .install_intent.json and .prev_config.backup.json on disk until
// the caller finishes restoreSnapshot and invokes FinalizeApplyCertRollback, so a crash between
// cert rollback and config rollback can still recover cleanly on next startup without RA_CERT_MISSING!
func (m *CertManager) RollbackApplyCertActivation(snap *CertActivationSnapshot) bool {
	if snap == nil || !snap.InstalledNew {
		return true
	}
	okPair := m.restoreActivePairAndVerifyChecked(snap.PrevChainPEM, snap.PrevKeyPEM, !snap.HadPrevActive)
	errPtr := m.restoreCurrentPointer(snap.PrevGen)
	errWatch := m.restoreWatchConfig(snap.PrevWatch)
	return okPair && errPtr == nil && errWatch == nil
}

// FinalizeApplyCertRollback verifies that config.json, generation metadata, current.json, active cert pair,
// and watch_config.json are ALL consistently restored on disk, and ONLY THEN deletes .install_intent.json
// and .prev_config.backup.json.
func (m *CertManager) FinalizeApplyCertRollback(snap *CertActivationSnapshot, expectedConfigRaw []byte, expectedRAGen string) bool {
	if snap == nil || !snap.InstalledNew {
		return true
	}
	// 1. Verify active config bytes & generation metadata on disk
	if len(expectedConfigRaw) > 0 {
		diskCfg, err := os.ReadFile(m.sup.cfg.ConfigPath)
		if err != nil || !bytes.Equal(diskCfg, expectedConfigRaw) || !json.Valid(diskCfg) {
			return false
		}
		gotGen, _ := readGenerationMeta(m.sup.cfg.GenerationMetaPath(), diskCfg)
		if gotGen != strings.TrimSpace(expectedRAGen) {
			return false
		}
	}
	// 2. Verify current.json matches snap.PrevGen
	diskCur := m.readDiskCurrentGen()
	if snap.PrevGen == nil {
		if diskCur != nil {
			return false
		}
	} else if diskCur == nil || diskCur.Generation != snap.PrevGen.Generation {
		return false
	}
	// 3. Verify active/{chain,key}.pem match snap.PrevChainPEM/PrevKeyPEM
	if len(snap.PrevChainPEM) == 0 || len(snap.PrevKeyPEM) == 0 {
		if fileExists(m.sup.cfg.TLSActiveChainPath()) || fileExists(m.sup.cfg.TLSActiveKeyPath()) {
			return false
		}
	} else {
		if err := verifyDiskCertPairMatches(m.sup.cfg.TLSActiveChainPath(), m.sup.cfg.TLSActiveKeyPath(), snap.PrevChainPEM, snap.PrevKeyPEM); err != nil {
			return false
		}
	}
	// 4. Verify watch_config.json matches snap.PrevWatch
	diskWatch := m.readDiskWatchConfig()
	if snap.PrevWatch == nil {
		if diskWatch != nil {
			return false
		}
	} else if !watchConfigIdentityMatches(diskWatch, snap.PrevWatch) {
		return false
	}
	// All artifacts verified consistent -> now safe to clear intent and pre-apply config backup!
	return m.clearActiveInstallIntent() == nil
}

func (m *CertManager) StatusSummary() CertStatusSummary {
	cs, _, _ := m.StatusSummaryWithVerification(false, false, nil)
	return cs
}

// StatusSummaryWithVerification reads and verifies REAL disk `active/{chain,key}.pem`, `current.json`,
// `watch_config.json`, `.install_intent.json`, and (when reachable) live local TCP TLS listeners.
// It NEVER masks disk/metadata/listener drift behind stale in-memory cache values.
func (m *CertManager) StatusSummaryWithVerification(
	running bool,
	applyInProgress bool,
	listeners []ManagedInboundSummary,
) (CertStatusSummary, bool, string) {
	m.mu.Lock()
	var memCurGen *CertGenerationRecord
	if m.currentGen != nil {
		cp := *m.currentGen
		memCurGen = &cp
	}
	var memWatchCfg *CertWatchConfig
	if m.watchCfg != nil {
		cp := *m.watchCfg
		memWatchCfg = &cp
	}
	lastReloadMode := m.lastReloadMode
	lastReloadAt := m.lastReloadAt
	verificationStatus := m.verificationStatus
	lastErrorCode := m.lastErrorCode
	consecutiveFails := m.consecutiveFails
	backoffUntil := m.backoffUntil
	m.mu.Unlock()

	diskCurGen := m.readDiskCurrentGen()
	diskWatchCfg := m.readDiskWatchConfig()
	pendingIntent := !applyInProgress && fileExists(m.activeInstallIntentPath())

	refGen := diskCurGen
	if refGen == nil {
		refGen = memCurGen
	}
	refWatch := diskWatchCfg
	if refWatch == nil {
		refWatch = memWatchCfg
	}
	configured := refGen != nil || refWatch != nil || pendingIntent

	summary := CertStatusSummary{
		Configured:         configured,
		Status:             "unconfigured",
		LastReloadMode:     lastReloadMode,
		LastReloadAt:       lastReloadAt,
		VerificationStatus: verificationStatus,
		LastErrorCode:      lastErrorCode,
		ConsecutiveFails:   consecutiveFails,
	}
	now := m.now()
	if !backoffUntil.IsZero() && backoffUntil.After(now) {
		summary.BackoffUntil = backoffUntil.UTC().Format(time.RFC3339)
	}
	if refWatch != nil && refWatch.Mode != "" {
		summary.Mode = refWatch.Mode
	}
	if refGen != nil {
		if summary.Mode == "" {
			summary.Mode = refGen.Mode
		}
		summary.Generation = refGen.Generation
		summary.SourceGeneration = refGen.SourceGeneration
		summary.FQDN = refGen.FQDN
		summary.InstalledChainPath = refGen.InstalledChainPath
		summary.InstalledKeyPath = refGen.InstalledKeyPath
	}
	if summary.FQDN == "" && refWatch != nil {
		summary.FQDN = refWatch.FQDN
	}
	if summary.InstalledChainPath == "" && configured {
		summary.InstalledChainPath = m.sup.cfg.TLSActiveChainPath()
	}
	if summary.InstalledKeyPath == "" && configured {
		summary.InstalledKeyPath = m.sup.cfg.TLSActiveKeyPath()
	}
	if !configured {
		return summary, false, ""
	}

	drift := false
	driftCode := ""
	setDrift := func(code, statusVal string) {
		drift = true
		if driftCode == "" {
			driftCode = code
		}
		summary.Status = statusVal
		summary.LastErrorCode = driftCode
	}

	// 1. Pending unfinished `.install_intent.json` while no apply is in progress -> NOT ready!
	if pendingIntent {
		setDrift("RA_CERT_INTENT_PENDING", "drift")
	}

	// 2. Real disk inspection of active/{chain,key}.pem (pair match + real leaf SHA-256 + real expiry!)
	chainPath := m.sup.cfg.TLSActiveChainPath()
	keyPath := m.sup.cfg.TLSActiveKeyPath()
	diskLeafSHA := ""
	chainBytes, cErr := os.ReadFile(chainPath)
	keyBytes, kErr := os.ReadFile(keyPath)
	if cErr != nil || kErr != nil {
		setDrift("RA_CERT_DISK_INVALID", "invalid")
	} else if pair, pairErr := tls.X509KeyPair(chainBytes, keyBytes); pairErr != nil || len(pair.Certificate) == 0 {
		setDrift("RA_CERT_DISK_INVALID", "invalid")
	} else if leaf, parseErr := x509.ParseCertificate(pair.Certificate[0]); parseErr != nil {
		setDrift("RA_CERT_DISK_INVALID", "invalid")
	} else {
		sum := sha256.Sum256(leaf.Raw)
		diskLeafSHA = hex.EncodeToString(sum[:])
		summary.LeafSHA256 = diskLeafSHA
		summary.DiskLeafSHA256 = diskLeafSHA
		summary.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
		summary.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		days, st, _ := classifyCertExpiry(leaf.NotBefore, leaf.NotAfter, now)
		summary.DaysRemaining = days
		if !drift {
			summary.Status = st
		}

		// Check disk leaf against both in-memory cache and disk current.json!
		if memCurGen != nil && memCurGen.LeafSHA256 != "" && !strings.EqualFold(diskLeafSHA, memCurGen.LeafSHA256) {
			setDrift("RA_CERT_DISK_DRIFT", "drift")
		}
		if diskCurGen != nil && diskCurGen.LeafSHA256 != "" && !strings.EqualFold(diskLeafSHA, diskCurGen.LeafSHA256) {
			setDrift("RA_CERT_DISK_DRIFT", "drift")
		}
	}

	// 3. Check metadata coherence between in-memory cache and disk `current.json` / `watch_config.json`!
	if !applyInProgress {
		if memCurGen != nil {
			if diskCurGen == nil || diskCurGen.Generation != memCurGen.Generation || !strings.EqualFold(diskCurGen.LeafSHA256, memCurGen.LeafSHA256) {
				setDrift("RA_CERT_METADATA_DRIFT", "drift")
			}
		}
		if memWatchCfg != nil {
			if !watchConfigIdentityMatches(diskWatchCfg, memWatchCfg) {
				setDrift("RA_CERT_METADATA_DRIFT", "drift")
			}
		}
	}

	// 4. When running with probeable TCP TLS listeners, verify live presented leaf matches real disk leaf!
	//    (Bounded 350ms probe per listener; ignores ECONNREFUSED when fake-sing-box has no socket open,
	//     but immediately flags drift if a reachable listener presents a mismatched cert or fails TLS handshake!)
	if !drift && running && !applyInProgress && diskLeafSHA != "" && len(listeners) > 0 && summary.FQDN != "" {
		for _, ln := range listeners {
			if !m.isLocallyProbeableListener(ln) {
				continue
			}
			pCtx, pCancel := context.WithTimeout(m.sup.lifecycle, 350*time.Millisecond)
			probe := m.probeListener(pCtx, ln, summary.FQDN)
			pCancel()
			if probe.QuicUnproven || probe.ErrorCode == "RA_PROBE_CONNECT_FAILED" {
				continue
			}
			if probe.LeafSHA256 != "" {
				summary.PresentedLeafSHA256 = probe.LeafSHA256
			}
			if !probe.HandshakeOK || !strings.EqualFold(probe.LeafSHA256, diskLeafSHA) {
				if probe.LeafSHA256 != "" {
					summary.LeafSHA256 = probe.LeafSHA256
				}
				summary.VerificationStatus = "listener_mismatch"
				setDrift("RA_CERT_LISTENER_DRIFT", "drift")
				break
			}
		}
	}

	return summary, drift, driftCode
}

func bindAddrMatchesListener(listenerAddr, endpointAddr string) bool {
	la := strings.TrimSpace(listenerAddr)
	ea := strings.TrimSpace(endpointAddr)
	if la == "" || ea == "" {
		return false
	}
	if strings.EqualFold(la, ea) {
		return true
	}
	// Wildcard listen on the running legacy inbound covers a specific LAN bind of the same IP family.
	if la == "::" {
		return true
	}
	if la == "0.0.0.0" && !strings.Contains(ea, ":") {
		return true
	}
	return false
}

func canonicalBindIP(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.String()
	}
	return strings.ToLower(trimmed)
}

func endpointBindKey(transport, bind string, port int) string {
	return fmt.Sprintf("%s|%s|%d", strings.ToLower(strings.TrimSpace(transport)), canonicalBindIP(bind), port)
}

func (m *CertManager) checkEndpointPortAvailability(
	ep RemoteAccessPreflightEndpoint,
	ownedListeners []ManagedInboundSummary,
	allActiveListeners []ManagedInboundSummary,
	candidateTagBindings map[string]string,
	candidateBindCount map[string]int,
	legacyTakeover *RemoteAccessPreflightLegacyTakeover,
) PreflightPortResult {
	tag := raInboundPrefix + strings.TrimSpace(ep.ID)
	proto := strings.ToLower(strings.TrimSpace(ep.Protocol))
	transport := "tcp"
	if proto == "hysteria2" {
		transport = "udp"
	}
	bind := strings.TrimSpace(ep.BindAddress)
	res := PreflightPortResult{
		EndpointID: ep.ID,
		Tag:        tag,
		Protocol:   proto,
		Transport:  transport,
		Bind:       bind,
		Port:       ep.ListenPort,
	}
	if ep.ListenPort < 1 || ep.ListenPort > 65535 || bind == "" {
		res.Available = false
		res.ErrorCode = "RA_PORT_INVALID"
		res.Detail = "invalid bind address or listen port"
		return res
	}

	myBindKey := endpointBindKey(transport, bind, ep.ListenPort)
	if candidateBindCount[myBindKey] > 1 {
		res.Available = false
		res.ErrorCode = "RA_PORT_UNAVAILABLE"
		res.Detail = "duplicate (protocol, bind_address, listen_port) within candidate endpoints"
		return res
	}

	for _, ln := range ownedListeners {
		lnTransport := "tcp"
		if strings.EqualFold(ln.Type, "hysteria2") {
			lnTransport = "udp"
		}
		if lnTransport != transport || ln.ListenPort != ep.ListenPort || canonicalBindIP(ln.Listen) != canonicalBindIP(bind) {
			continue
		}
		if strings.EqualFold(ln.Tag, tag) {
			res.Available = true
			res.OwnedByRA = true
			res.Detail = "currently bound by this active managed remote-access listener"
			return res
		}
		// Managed self-replacement / rename on the same (transport, bind_address, listen_port):
		// safe ONLY if the old active ra-* tag is removed or moved to a different binding in the complete candidate set!
		nextBind, stillPresent := candidateTagBindings[strings.ToLower(ln.Tag)]
		if !stillPresent || nextBind != myBindKey {
			res.Available = true
			res.OwnedByRA = true
			res.Detail = fmt.Sprintf("currently bound by active managed listener %s being replaced/renamed in candidate set", ln.Tag)
			return res
		}
	}

	// Verify whether this port is owned by a running legacy inbound explicitly targeted for smooth takeover.
	if legacyTakeover != nil && legacyTakeover.TakenOver && legacyTakeover.SuppressLegacyInbound {
		srcTag := strings.TrimSpace(legacyTakeover.SourceTag)
		srcProto := strings.ToLower(strings.TrimSpace(legacyTakeover.SourceProtocol))
		if srcProto == "" {
			srcProto = "vmess"
		}
		srcBind := strings.TrimSpace(legacyTakeover.SourceBindAddress)
		supportedProto := srcProto == "vmess" || srcProto == "trojan" || srcProto == "hysteria2" || srcProto == "anytls"
		if srcTag != "" && !isReservedRAInboundTag(srcTag) && supportedProto {
			for _, ln := range allActiveListeners {
				if ln.Tag != srcTag || isReservedRAInboundTag(ln.Tag) {
					continue
				}
				lnTransport := "tcp"
				if strings.EqualFold(ln.Type, "hysteria2") {
					lnTransport = "udp"
				}
				if lnTransport != transport {
					continue
				}
				if !strings.EqualFold(ln.Type, srcProto) {
					continue
				}
				if ln.ListenPort != ep.ListenPort {
					continue
				}
				if legacyTakeover.SourceListenPort > 0 && ln.ListenPort != legacyTakeover.SourceListenPort {
					continue
				}
				if srcBind != "" && !strings.EqualFold(ln.Listen, srcBind) {
					continue
				}
				if !bindAddrMatchesListener(ln.Listen, bind) {
					continue
				}
				res.Available = true
				res.OwnedByLegacyTakeover = true
				res.Detail = fmt.Sprintf("currently bound by active legacy inbound %s targeted for managed takeover", ln.Tag)
				return res
			}
		}
	}

	addr := net.JoinHostPort(bind, strconv.Itoa(ep.ListenPort))
	if transport == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			res.Available = false
			res.ErrorCode = "RA_PORT_UNAVAILABLE"
			res.Detail = fmt.Sprintf("UDP bind check failed: %v", err)
			return res
		}
		_ = pc.Close()
		res.Available = true
		return res
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		res.Available = false
		res.ErrorCode = "RA_PORT_UNAVAILABLE"
		res.Detail = fmt.Sprintf("TCP bind check failed: %v", err)
		return res
	}
	_ = ln.Close()
	res.Available = true
	return res
}

// Preflight validates Mode A external certs, SAN match, expiry, port availability, and with_quic build tag.
// CRITICAL: Preflight NEVER modifies active/, currentGen, or watchCfg; when staging is enabled it only
// creates an immutable candidate generation under SECRETS_DIR/tls/<gen>/ for bound activation during /v1/apply.
func (m *CertManager) Preflight(ctx context.Context, req RemoteAccessPreflightRequest) RemoteAccessPreflightResponse {
	m.sup.mu.Lock()
	verInfo := m.sup.versionInfo
	committed := append([]ManagedInboundSummary(nil), m.sup.committedListeners...)
	committedAll := append([]ManagedInboundSummary(nil), m.sup.committedAllListeners...)
	m.sup.mu.Unlock()

	tags := append([]string(nil), verInfo.Tags...)
	if tags == nil {
		tags = []string{}
	}
	quicSupported := hasBuildTagInList(tags, "with_quic")
	quicRequired := false
	anytlsRequired := false
	exitDomainRequired := false
	exitDomainScopeInvalid := false
	for _, ep := range req.Endpoints {
		switch strings.ToLower(strings.TrimSpace(ep.Protocol)) {
		case "hysteria2":
			quicRequired = true
		case "anytls":
			anytlsRequired = true
		}
		if ep.AllowDomainTargets {
			exitDomainRequired = true
			if scope := strings.TrimSpace(ep.Scope); scope != "" && scope != "lan_direct_exit" {
				exitDomainScopeInvalid = true
			}
		}
	}

	resp := RemoteAccessPreflightResponse{
		OK:             false,
		SingBoxVersion: verInfo.Version,
		SingBoxTags:    tags,
		QuicSupported:  quicSupported,
		QuicRequired:   quicRequired,
		CertSourceDir:  m.sup.cfg.EffectiveCertSourceDir(),
		Ports:          make([]PreflightPortResult, 0, len(req.Endpoints)),
	}

	// 1. Validate external certificate files via bounded openat2/O_NOFOLLOW double-read
	m.mu.Lock()
	settle := m.settleDelay
	roots := m.rootCAs
	m.mu.Unlock()

	chainPEM, _, chainErr := readStableBoundedRelFile(resp.CertSourceDir, req.ExternalChainRelpath, settle)
	if chainErr != nil {
		resp.ErrorCode = "RA_CERT_READ_FAILED"
		resp.Error = fmt.Sprintf("failed to safely read external certificate chain: %v", chainErr)
		resp.Cert = CertValidationResult{Valid: false, ErrorCode: resp.ErrorCode, Error: resp.Error, Status: "invalid"}
		return resp
	}
	keyPEM, _, keyErr := readStableBoundedRelFile(resp.CertSourceDir, req.ExternalKeyRelpath, settle)
	if keyErr != nil {
		resp.ErrorCode = "RA_CERT_READ_FAILED"
		resp.Error = fmt.Sprintf("failed to safely read external private key: %v", keyErr)
		resp.Cert = CertValidationResult{Valid: false, ErrorCode: resp.ErrorCode, Error: resp.Error, Status: "invalid"}
		return resp
	}

	certRes := validateCertKeyPair(chainPEM, keyPEM, req.FQDN, m.now(), roots)
	resp.Cert = certRes
	if !certRes.Valid {
		resp.ErrorCode = certRes.ErrorCode
		resp.Error = certRes.Error
		return resp
	}

	// 2. Check with_quic build tag gate for Hysteria2 and sing-box >= 1.12.0 gate for AnyTLS
	if quicRequired && !quicSupported {
		resp.ErrorCode = "RA_QUIC_TAG_MISSING"
		resp.Error = "gateway sing-box binary is missing required with_quic build tag for Hysteria2"
		return resp
	}
	if anytlsRequired {
		if known, supported := singBoxSupportsAnyTLS(verInfo); known && !supported {
			resp.ErrorCode = "RA_ANYTLS_VERSION_UNSUPPORTED"
			resp.Error = "gateway sing-box version is below 1.12.0, which is required for AnyTLS"
			return resp
		}
	}
	if exitDomainScopeInvalid {
		resp.ErrorCode = "RA_EXIT_DOMAIN_SCOPE_INVALID"
		resp.Error = "allow_domain_targets is only permitted for lan_direct_exit endpoints"
		return resp
	}
	if exitDomainRequired {
		if known, supported := singBoxSupportsExitDomain(verInfo); !known || !supported {
			resp.ErrorCode = "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED"
			resp.Error = "gateway sing-box version is unknown or below 1.12.0, which is required for allow_domain_targets"
			return resp
		}
	}

	// 3. Check port availability across the COMPLETE candidate endpoint set (detecting internal duplicates,
	// owned ra-* self-replacements/renames, and verified legacy takeover).
	candidateTagBindings := make(map[string]string, len(req.Endpoints))
	candidateBindCount := make(map[string]int, len(req.Endpoints))
	for _, ep := range req.Endpoints {
		epTag := strings.ToLower(raInboundPrefix + strings.TrimSpace(ep.ID))
		epTransport := "tcp"
		if strings.EqualFold(strings.TrimSpace(ep.Protocol), "hysteria2") {
			epTransport = "udp"
		}
		bk := endpointBindKey(epTransport, ep.BindAddress, ep.ListenPort)
		candidateTagBindings[epTag] = bk
		if ep.ListenPort >= 1 && ep.ListenPort <= 65535 && strings.TrimSpace(ep.BindAddress) != "" {
			candidateBindCount[bk]++
		}
	}

	portFailed := false
	for _, ep := range req.Endpoints {
		pr := m.checkEndpointPortAvailability(ep, committed, committedAll, candidateTagBindings, candidateBindCount, req.LegacyTakeover)
		resp.Ports = append(resp.Ports, pr)
		if !pr.Available {
			portFailed = true
		}
	}
	if portFailed {
		resp.ErrorCode = "RA_PORT_UNAVAILABLE"
		resp.Error = "one or more remote-access listen ports are unavailable"
		return resp
	}

	// 4. Stage candidate certificate ONLY into SECRETS_DIR/tls/<gen>/ (NEVER mutating active/, currentGen, or watchCfg!)
	shouldStage := true
	if req.InstallCert != nil {
		shouldStage = *req.InstallCert
	}
	resp.InstalledChainPath = m.sup.cfg.TLSActiveChainPath()
	resp.InstalledKeyPath = m.sup.cfg.TLSActiveKeyPath()
	if shouldStage {
		rec, stageErr := m.stageGenerationFiles(
			chainPEM,
			keyPEM,
			req.FQDN,
			req.ExternalChainRelpath,
			req.ExternalKeyRelpath,
			certRes,
		)
		if stageErr != nil {
			resp.ErrorCode = "RA_CERT_INSTALL_FAILED"
			resp.Error = fmt.Sprintf("failed to stage candidate certificate generation: %v", stageErr)
			return resp
		}
		genDir := filepath.Join(m.sup.cfg.TLSBaseDir(), rec.Generation)
		resp.Staged = true
		resp.CertGeneration = rec.Generation
		resp.StagedChainPath = filepath.Join(genDir, "chain.pem")
		resp.StagedKeyPath = filepath.Join(genDir, "key.pem")
	}

	resp.OK = true
	return resp
}

func (m *CertManager) probeListener(ctx context.Context, ln ManagedInboundSummary, fqdn string) LocalTLSProbeResult {
	m.mu.Lock()
	custom := m.probeFunc
	roots := m.rootCAs
	m.mu.Unlock()
	if custom != nil {
		return custom(ctx, ln, fqdn)
	}
	if strings.EqualFold(ln.Type, "hysteria2") {
		return LocalTLSProbeResult{
			HandshakeOK:  false,
			QuicUnproven: true,
			ErrorCode:    "RA_PROBE_QUIC_CLIENT_REQUIRED",
			Error:        "UDP/QUIC handshake requires QUIC-capable probe client",
		}
	}
	addr := net.JoinHostPort(ln.Listen, strconv.Itoa(ln.ListenPort))
	return probeLocalTLSHandshake(ctx, addr, fqdn, roots, m.now())
}

// ProbeEndpoint executes a real local TLS/SNI handshake against a committed active managed endpoint ONLY.
func (m *CertManager) ProbeEndpoint(ctx context.Context, endpointID string) (RemoteAccessProbeResponse, int) {
	cleanID := strings.TrimSpace(endpointID)
	if cleanID == "" || strings.ContainsAny(cleanID, " /\\:@?#\r\n") {
		return RemoteAccessProbeResponse{
			OK:         false,
			EndpointID: cleanID,
			ErrorCode:  "RA_ENDPOINT_INVALID",
			Error:      "invalid endpoint_id",
		}, 400
	}

	targetTag := raInboundPrefix + cleanID
	status := m.sup.RemoteAccessStatusSnapshot()
	var matched *ManagedInboundSummary
	for i := range status.Listeners {
		if strings.EqualFold(status.Listeners[i].Tag, targetTag) {
			ln := status.Listeners[i]
			matched = &ln
			break
		}
	}
	if matched == nil {
		return RemoteAccessProbeResponse{
			OK:         false,
			EndpointID: cleanID,
			Tag:        targetTag,
			ErrorCode:  "RA_ENDPOINT_NOT_PUBLISHED",
			Error:      "endpoint is not currently published on gateway",
		}, 404
	}

	m.mu.Lock()
	fqdn := ""
	diskLeafSHA := ""
	if m.watchCfg != nil && m.watchCfg.FQDN != "" {
		fqdn = m.watchCfg.FQDN
	}
	if m.currentGen != nil {
		if fqdn == "" {
			fqdn = m.currentGen.FQDN
		}
		diskLeafSHA = m.currentGen.LeafSHA256
	}
	m.mu.Unlock()

	if diskLeafSHA == "" && fileExists(m.sup.cfg.TLSActiveChainPath()) {
		if raw, err := os.ReadFile(m.sup.cfg.TLSActiveChainPath()); err == nil {
			if blk, _ := pem.Decode(raw); blk != nil {
				if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
					sum := sha256.Sum256(c.Raw)
					diskLeafSHA = hex.EncodeToString(sum[:])
					if fqdn == "" && len(c.DNSNames) > 0 {
						fqdn = c.DNSNames[0]
					}
				}
			}
		}
	}

	probe := m.probeListener(ctx, *matched, fqdn)
	matchesDisk := probe.HandshakeOK && diskLeafSHA != "" && strings.EqualFold(probe.LeafSHA256, diskLeafSHA)
	errCode := probe.ErrorCode
	errMsg := probe.Error
	if probe.HandshakeOK && diskLeafSHA != "" && !matchesDisk {
		errCode = "RA_CERT_LIVE_FINGERPRINT_MISMATCH"
		errMsg = "live TLS leaf certificate fingerprint does not match installed disk certificate"
	}

	return RemoteAccessProbeResponse{
		OK:             probe.HandshakeOK && (diskLeafSHA == "" || matchesDisk),
		EndpointID:     cleanID,
		Tag:            matched.Tag,
		Protocol:       matched.Type,
		Listen:         matched.Listen,
		ListenPort:     matched.ListenPort,
		FQDN:           fqdn,
		HandshakeOK:    probe.HandshakeOK,
		LeafSHA256:     probe.LeafSHA256,
		DiskLeafSHA256: diskLeafSHA,
		MatchesDisk:    matchesDisk,
		TLSVersion:     probe.TLSVersion,
		LatencyMS:      probe.LatencyMS,
		ErrorCode:      errCode,
		Error:          errMsg,
	}, 200
}

func (m *CertManager) recordFailureBackoff(errCode string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.consecutiveFails++
	m.lastErrorCode = errCode
	shift := m.consecutiveFails - 1
	if shift > 5 {
		shift = 5
	}
	delay := m.backoffBase << shift
	if delay > m.backoffCap {
		delay = m.backoffCap
	}
	until := m.nowFunc().Add(delay)
	m.backoffUntil = until
	return until
}

type listenerProbeSummary struct {
	TotalListeners    int
	TCPProbedCount    int
	TCPMatchedCount   int
	TCPFailedCount    int
	QUICUnprovenCount int
}

func (s listenerProbeSummary) AllTCPMatched() bool {
	return s.TCPProbedCount > 0 && s.TCPFailedCount == 0 && s.TCPMatchedCount == s.TCPProbedCount
}

func (s listenerProbeSummary) AllQUICOnly() bool {
	return s.TotalListeners > 0 && s.TCPProbedCount == 0 && s.QUICUnprovenCount == s.TotalListeners
}

func (m *CertManager) probeAllActiveListeners(ctx context.Context, listeners []ManagedInboundSummary, fqdn, expectedLeafSHA string) listenerProbeSummary {
	summary := listenerProbeSummary{TotalListeners: len(listeners)}
	for _, ln := range listeners {
		res := m.probeListener(ctx, ln, fqdn)
		if res.QuicUnproven {
			summary.QUICUnprovenCount++
			continue
		}
		summary.TCPProbedCount++
		if res.HandshakeOK && strings.EqualFold(res.LeafSHA256, expectedLeafSHA) {
			summary.TCPMatchedCount++
		} else {
			summary.TCPFailedCount++
		}
	}
	return summary
}

func watchConfigIdentityMatches(a, b *CertWatchConfig) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Mode == b.Mode &&
		strings.EqualFold(a.FQDN, b.FQDN) &&
		a.ExternalChainRelpath == b.ExternalChainRelpath &&
		a.ExternalKeyRelpath == b.ExternalKeyRelpath
}

// RefreshOnce checks the configured Mode A external certificate source for stable fingerprint changes
// and performs:
//  1. pre-commit cancellation check + generation-ID staleness guard (ZERO reliance on second-granularity UpdatedAt)
//  2. atomic install into gateway private runtime path under applyMu (keeping .install_intent.json open until full commit)
//  3. lifecycle-bounded critical section decoupled from client HTTP/UDS request cancellation
//  4. brief wait for sing-box STDServerConfig.startWatcher + fresh local TLS/SNI probe -> zero-downtime hot reload!
//  5. if still serving old cert (or pure QUIC): ONE controlled internal restart (within SAME applyMu) + re-probe
//  6. if still failed: dual auto-rollback of BOTH previous cert bytes AND previous active config + backoff
func (m *CertManager) RefreshOnce(ctx context.Context, manual bool) CertRefreshOutcome {
	if err := ctx.Err(); err != nil {
		return CertRefreshOutcome{OK: false, Mode: "canceled", ErrorCode: "RA_CONTEXT_CANCELED", Error: err.Error()}
	}
	now := m.now()
	m.mu.Lock()
	var wcSnapshot *CertWatchConfig
	if m.watchCfg != nil {
		cp := *m.watchCfg
		wcSnapshot = &cp
	}
	var curGenSnapshot *CertGenerationRecord
	if m.currentGen != nil {
		cp := *m.currentGen
		curGenSnapshot = &cp
	}
	settle := m.settleDelay
	roots := m.rootCAs
	hotWin := m.hotReloadWindow
	backoffUntil := m.backoffUntil
	m.mu.Unlock()

	if diskCur := m.readDiskCurrentGen(); diskCur != nil {
		curGenSnapshot = diskCur
	}
	preLockGenID := ""
	if curGenSnapshot != nil {
		preLockGenID = curGenSnapshot.Generation
	}

	if wcSnapshot == nil || wcSnapshot.Mode != "external" || wcSnapshot.FQDN == "" ||
		wcSnapshot.ExternalChainRelpath == "" || wcSnapshot.ExternalKeyRelpath == "" {
		return CertRefreshOutcome{OK: true, Mode: "noop"}
	}
	if !manual && !backoffUntil.IsZero() && now.Before(backoffUntil) {
		return CertRefreshOutcome{
			OK:           true,
			Mode:         "skipped_backoff",
			BackoffUntil: backoffUntil.UTC().Format(time.RFC3339),
		}
	}

	sourceDir := m.sup.cfg.EffectiveCertSourceDir()
	chainPEM, _, err := readStableBoundedRelFile(sourceDir, wcSnapshot.ExternalChainRelpath, settle)
	if err != nil {
		until := m.recordFailureBackoff("RA_CERT_READ_FAILED")
		m.sup.logs.Append("agent", "warn", fmt.Sprintf("RA_CERT_READ_FAILED: external certificate chain read failed: %v", err))
		return CertRefreshOutcome{
			OK:           false,
			Mode:         "failed",
			ErrorCode:    "RA_CERT_READ_FAILED",
			Error:        err.Error(),
			BackoffUntil: until.UTC().Format(time.RFC3339),
		}
	}
	keyPEM, _, err := readStableBoundedRelFile(sourceDir, wcSnapshot.ExternalKeyRelpath, settle)
	if err != nil {
		until := m.recordFailureBackoff("RA_CERT_READ_FAILED")
		m.sup.logs.Append("agent", "warn", fmt.Sprintf("RA_CERT_READ_FAILED: external private key read failed: %v", err))
		return CertRefreshOutcome{
			OK:           false,
			Mode:         "failed",
			ErrorCode:    "RA_CERT_READ_FAILED",
			Error:        err.Error(),
			BackoffUntil: until.UTC().Format(time.RFC3339),
		}
	}

	bundleHash := sha256.New()
	_, _ = bundleHash.Write(chainPEM)
	_, _ = bundleHash.Write([]byte{'\n'})
	_, _ = bundleHash.Write(keyPEM)
	newBundleSHA := hex.EncodeToString(bundleHash.Sum(nil))
	if curGenSnapshot != nil && curGenSnapshot.BundleSHA256 == newBundleSHA && !manual {
		return CertRefreshOutcome{
			OK:         true,
			Changed:    false,
			Mode:       "unchanged",
			Generation: curGenSnapshot.Generation,
			LeafSHA256: curGenSnapshot.LeafSHA256,
		}
	}

	// Strict X.509 validation BEFORE touching active disk cert or acquiring applyMu
	val := validateCertKeyPair(chainPEM, keyPEM, wcSnapshot.FQDN, now, roots)
	if !val.Valid {
		until := m.recordFailureBackoff(val.ErrorCode)
		m.sup.logs.Append("agent", "error", fmt.Sprintf("%s: rejected external certificate candidate: %s", val.ErrorCode, val.Error))
		return CertRefreshOutcome{
			OK:           false,
			Changed:      true,
			Mode:         "failed",
			ErrorCode:    val.ErrorCode,
			Error:        val.Error,
			BackoffUntil: until.UTC().Format(time.RFC3339),
		}
	}
	if !m.hasPendingInstallIntent() && curGenSnapshot != nil && curGenSnapshot.BundleSHA256 == val.BundleSHA256 &&
		fileExists(m.sup.cfg.TLSActiveChainPath()) && fileExists(m.sup.cfg.TLSActiveKeyPath()) {
		return CertRefreshOutcome{
			OK:         true,
			Changed:    false,
			Mode:       "unchanged",
			Generation: curGenSnapshot.Generation,
			LeafSHA256: curGenSnapshot.LeafSHA256,
		}
	}

	// Acquire supervisor.applyMu ONCE; never call public Reload() while holding it!
	m.sup.applyMu.Lock()
	defer m.sup.applyMu.Unlock()

	if m.sup.IsShuttingDown() {
		return CertRefreshOutcome{OK: false, Mode: "failed", ErrorCode: "GW_SHUTTING_DOWN", Error: ErrShuttingDown.Error()}
	}
	// Pre-mutation cancellation check: exit cleanly BEFORE writing any disk state or stopping sing-box!
	if err := ctx.Err(); err != nil {
		return CertRefreshOutcome{OK: false, Mode: "canceled", ErrorCode: "RA_CONTEXT_CANCELED", Error: err.Error()}
	}
	// Block new refresh writes while an unconverged .install_intent.json transaction exists!
	if m.hasPendingInstallIntent() {
		m.SetLastError("RA_CERT_INTENT_PENDING")
		m.sup.logs.Append("agent", "warn", "RA_CERT_INTENT_PENDING: skipped external certificate refresh while unconverged .install_intent.json exists")
		return CertRefreshOutcome{
			OK:        false,
			Changed:   false,
			Mode:      "blocked_pending_intent",
			ErrorCode: "RA_CERT_INTENT_PENDING",
			Error:     "pending certificate installation transaction (.install_intent.json) must converge before refreshing certificates",
		}
	}

	// Re-read LIVE watchCfg and authoritative on-disk currentGen under applyMu!
	// Compare Generation IDs directly (never relying on second-granularity UpdatedAt).
	m.mu.Lock()
	var liveWC *CertWatchConfig
	if m.watchCfg != nil {
		cp := *m.watchCfg
		liveWC = &cp
	}
	var memCurGen *CertGenerationRecord
	if m.currentGen != nil {
		cp := *m.currentGen
		memCurGen = &cp
	}
	m.mu.Unlock()

	prevGenCopy := m.readDiskCurrentGen()
	if prevGenCopy == nil {
		prevGenCopy = memCurGen
	}
	liveGenID := ""
	if prevGenCopy != nil {
		liveGenID = prevGenCopy.Generation
	}

	if !watchConfigIdentityMatches(liveWC, wcSnapshot) {
		m.sup.logs.Append("agent", "info", "discarded stale external certificate refresh candidate after concurrent watch target change")
		return CertRefreshOutcome{OK: true, Changed: false, Mode: "stale_discarded"}
	}

	// If generation ID changed while waiting for applyMu (even within the same second on the same source!),
	// immediately discard the pre-lock candidate (e.g. A2) and re-read the latest external source!
	if liveGenID != preLockGenID {
		m.sup.logs.Append("agent", "info", fmt.Sprintf("discarded stale pre-lock certificate candidate (pre_gen=%s, live_gen=%s); re-reading latest external source", preLockGenID, liveGenID))
		freshChain, _, err1 := readStableBoundedRelFile(sourceDir, liveWC.ExternalChainRelpath, settle)
		if err1 != nil {
			until := m.recordFailureBackoff("RA_CERT_READ_FAILED")
			return CertRefreshOutcome{
				OK: false, Changed: false, Mode: "failed", ErrorCode: "RA_CERT_READ_FAILED",
				Error: err1.Error(), BackoffUntil: until.UTC().Format(time.RFC3339),
			}
		}
		freshKey, _, err2 := readStableBoundedRelFile(sourceDir, liveWC.ExternalKeyRelpath, settle)
		if err2 != nil {
			until := m.recordFailureBackoff("RA_CERT_READ_FAILED")
			return CertRefreshOutcome{
				OK: false, Changed: false, Mode: "failed", ErrorCode: "RA_CERT_READ_FAILED",
				Error: err2.Error(), BackoffUntil: until.UTC().Format(time.RFC3339),
			}
		}
		freshVal := validateCertKeyPair(freshChain, freshKey, liveWC.FQDN, m.now(), roots)
		if !freshVal.Valid {
			until := m.recordFailureBackoff(freshVal.ErrorCode)
			return CertRefreshOutcome{
				OK: false, Changed: false, Mode: "failed", ErrorCode: freshVal.ErrorCode,
				Error: freshVal.Error, BackoffUntil: until.UTC().Format(time.RFC3339),
			}
		}
		if prevGenCopy != nil && prevGenCopy.BundleSHA256 == freshVal.BundleSHA256 &&
			fileExists(m.sup.cfg.TLSActiveChainPath()) && fileExists(m.sup.cfg.TLSActiveKeyPath()) {
			return CertRefreshOutcome{
				OK:         true,
				Changed:    false,
				Mode:       "stale_discarded",
				Generation: prevGenCopy.Generation,
				LeafSHA256: prevGenCopy.LeafSHA256,
			}
		}
		chainPEM = freshChain
		keyPEM = freshKey
		val = freshVal
	}

	if prevGenCopy != nil && prevGenCopy.BundleSHA256 == val.BundleSHA256 &&
		fileExists(m.sup.cfg.TLSActiveChainPath()) && fileExists(m.sup.cfg.TLSActiveKeyPath()) {
		return CertRefreshOutcome{
			OK:         true,
			Changed:    false,
			Mode:       "unchanged",
			Generation: prevGenCopy.Generation,
			LeafSHA256: prevGenCopy.LeafSHA256,
		}
	}

	// Snapshot & verify previous cert bytes BEFORE mutating active/ (abort if active cert exists but snapshot fails!)
	prevChainBytes, prevKeyBytes, hadPrevActive, snapErr := m.snapshotActiveCertPairForRollback(prevGenCopy, prevGenCopy != nil)
	if snapErr != nil {
		until := m.recordFailureBackoff("RA_CERT_INSTALL_FAILED")
		return CertRefreshOutcome{
			OK: false, Changed: false, Mode: "failed", ErrorCode: "RA_CERT_INSTALL_FAILED",
			Error: snapErr.Error(), BackoffUntil: until.UTC().Format(time.RFC3339),
		}
	}

	activeCfgPath := m.sup.currentActivePath()
	if activeCfgPath == "" {
		activeCfgPath = m.sup.cfg.ConfigPath
	}
	prevCfgBytes, _ := os.ReadFile(activeCfgPath)
	m.sup.mu.Lock()
	prevCommit := m.sup.commitSHA
	prevRAGen := m.sup.committedGeneration
	prevRAAppliedAt := m.sup.committedAppliedAt
	listeners := append([]ManagedInboundSummary(nil), m.sup.committedListeners...)
	running := m.sup.running
	m.sup.mu.Unlock()

	newRec, err := m.stageGenerationFiles(
		chainPEM,
		keyPEM,
		liveWC.FQDN,
		liveWC.ExternalChainRelpath,
		liveWC.ExternalKeyRelpath,
		val,
	)
	if err != nil {
		until := m.recordFailureBackoff("RA_CERT_INSTALL_FAILED")
		return CertRefreshOutcome{
			OK: false, Changed: true, Mode: "failed", ErrorCode: "RA_CERT_INSTALL_FAILED",
			Error: err.Error(), BackoffUntil: until.UTC().Format(time.RFC3339),
		}
	}

	return m.activateRenewedCertLocked(
		newRec,
		chainPEM,
		keyPEM,
		prevChainBytes,
		prevKeyBytes,
		hadPrevActive,
		prevGenCopy,
		liveWC,
		prevCfgBytes,
		activeCfgPath,
		prevCommit,
		prevRAGen,
		prevRAAppliedAt,
		listeners,
		running,
		hotWin,
		true,
	)
}

// activateRenewedCertLocked executes the lifecycle-bounded atomic install, zero-downtime hot-reload probe,
// single controlled internal restart (compatible with TCP & 1..N pure QUIC listeners), and dual auto-rollback.
// Caller MUST hold Supervisor.applyMu.
func (m *CertManager) activateRenewedCertLocked(
	newRec CertGenerationRecord,
	chainPEM, keyPEM []byte,
	prevChainBytes, prevKeyBytes []byte,
	hadPrevActive bool,
	prevGenCopy *CertGenerationRecord,
	liveWC *CertWatchConfig,
	prevCfgBytes []byte,
	activeCfgPath string,
	prevCommit, prevRAGen, prevRAAppliedAt string,
	listeners []ManagedInboundSummary,
	running bool,
	hotWin time.Duration,
	recordBackoff bool,
) CertRefreshOutcome {
	prevGenID := ""
	if prevGenCopy != nil {
		prevGenID = prevGenCopy.Generation
	}

	recordFail := func(errCode string) string {
		if recordBackoff {
			return m.recordFailureBackoff(errCode).UTC().Format(time.RFC3339)
		}
		m.mu.Lock()
		m.consecutiveFails++
		m.lastErrorCode = errCode
		m.mu.Unlock()
		return ""
	}

	// CRITICAL SECTION: From here on, decouple from client HTTP/UDS request ctx using a bounded
	// context rooted in Supervisor.lifecycle so a client disconnect NEVER leaves sing-box stopped
	// at PID 0 or aborts dual rollback!
	verifyTimeout := m.sup.cfg.VerifyTimeout
	if verifyTimeout <= 0 {
		verifyTimeout = defaultVerifyTimeout
	}
	opBudget := hotWin + 2*verifyTimeout + 2*defaultCertProbeTimeout + 15*time.Second
	opCtx, opCancel := context.WithTimeout(m.sup.lifecycle, opBudget)
	defer opCancel()

	liveWCCopy := *liveWC
	if err := m.beginActiveInstallIntent(CertInstallIntent{
		Operation:    "refresh",
		NewCertGen:   newRec.Generation,
		NewWatchCfg:  &liveWCCopy,
		PrevCertGen:  prevGenID,
		PrevWatchCfg: &liveWCCopy,
	}); err != nil {
		untilStr := recordFail("RA_CERT_INSTALL_FAILED")
		return CertRefreshOutcome{
			OK: false, Changed: true, Mode: "failed", ErrorCode: "RA_CERT_INSTALL_FAILED",
			SourceGeneration: newRec.SourceGeneration,
			Error:            err.Error(), BackoffUntil: untilStr,
		}
	}
	restoredOld, installErr := m.installActiveCertPairAtomicChecked(chainPEM, keyPEM, prevChainBytes, prevKeyBytes, !hadPrevActive)
	if installErr != nil {
		if restoredOld {
			_ = m.clearActiveInstallIntent()
		}
		untilStr := recordFail("RA_CERT_INSTALL_FAILED")
		return CertRefreshOutcome{
			OK: false, Changed: true, Mode: "failed", ErrorCode: "RA_CERT_INSTALL_FAILED",
			SourceGeneration: newRec.SourceGeneration,
			Error:            installErr.Error(), BackoffUntil: untilStr,
		}
	}

	// If sing-box has no active managed listeners yet, commit pointer directly and clear intent ONLY after commit succeeds.
	if !running || len(listeners) == 0 {
		if err := m.commitCurrentPointer(newRec); err != nil {
			// Restore previous pair on commit failure; retain intent if restore fails!
			if m.restoreActivePairAndVerifyChecked(prevChainBytes, prevKeyBytes, !hadPrevActive) {
				_ = m.clearActiveInstallIntent()
			}
			untilStr := recordFail("RA_CERT_COMMIT_FAILED")
			return CertRefreshOutcome{
				OK: false, Changed: true, Mode: "failed", ErrorCode: "RA_CERT_COMMIT_FAILED",
				SourceGeneration: newRec.SourceGeneration,
				Error:            err.Error(), BackoffUntil: untilStr,
			}
		}
		_ = m.clearActiveInstallIntent()
		m.mu.Lock()
		m.lastReloadMode = "hot_reload"
		m.lastReloadAt = m.nowFunc().UTC().Format(time.RFC3339)
		m.verificationStatus = ""
		m.lastErrorCode = ""
		m.consecutiveFails = 0
		m.backoffUntil = time.Time{}
		m.mu.Unlock()
		return CertRefreshOutcome{
			OK: true, Changed: true, Mode: "hot_reload", Restarted: false,
			Generation: newRec.Generation, SourceGeneration: newRec.SourceGeneration, LeafSHA256: newRec.LeafSHA256,
		}
	}

	// Wait brief window for sing-box STDServerConfig.startWatcher to hot-reload certificate in memory
	if hotWin > 0 {
		select {
		case <-opCtx.Done():
		case <-time.After(hotWin):
		}
	}

	// Phase 1: Fresh local TLS/SNI probe -> if all TCP listeners serve newLeafSHA, zero-downtime success!
	// (If listeners are pure QUIC only, TCPProbedCount==0 so AllTCPMatched() is false and Phase 2 executes a controlled restart.)
	var restartFailReason string
	var commitErrAfterVerify error
	hotSummary := m.probeAllActiveListeners(opCtx, listeners, liveWC.FQDN, newRec.LeafSHA256)
	if hotSummary.AllTCPMatched() {
		if err := m.commitCurrentPointer(newRec); err != nil {
			commitErrAfterVerify = err
			restartFailReason = fmt.Sprintf("commit current cert pointer failed after hot-reload probe: %v", err)
		} else {
			_ = m.clearActiveInstallIntent()
			verStatus := ""
			if hotSummary.QUICUnprovenCount > 0 {
				verStatus = "quic_unverified"
			}
			m.mu.Lock()
			m.lastReloadMode = "hot_reload"
			m.lastReloadAt = m.nowFunc().UTC().Format(time.RFC3339)
			m.verificationStatus = verStatus
			m.lastErrorCode = ""
			m.consecutiveFails = 0
			m.backoffUntil = time.Time{}
			m.mu.Unlock()
			m.sup.logs.Append("agent", "info", fmt.Sprintf("remote-access certificate zero-downtime hot-reload verified (mode=%s, gen=%s, leaf=%s)", liveWC.Mode, newRec.Generation, newRec.LeafSHA256[:12]))
			return CertRefreshOutcome{
				OK: true, Changed: true, Mode: "hot_reload", Restarted: false,
				Generation: newRec.Generation, SourceGeneration: newRec.SourceGeneration, LeafSHA256: newRec.LeafSHA256, VerificationStatus: verStatus,
			}
		}
	}

	// Phase 2: Hot reload did not pick up the new cert (or pure QUIC listeners) -> execute ONE controlled
	// internal restart strictly inside the same applyMu lock (never calling Reload which would deadlock!).
	defer m.sup.plannedReload(verifyTimeout)()
	restartSucceeded := false
	restartVerStatus := ""
	if commitErrAfterVerify == nil {
		m.sup.logs.Append("agent", "warn", fmt.Sprintf("certificate watcher did not reflect new leaf %s; performing single controlled restart", newRec.LeafSHA256[:12]))
		if len(prevCfgBytes) > 0 {
			valCfg := m.sup.ValidateConfigWithBinding(opCtx, string(prevCfgBytes), false, true, nil, &RemoteAccessCertBinding{
				Mode:                 liveWC.Mode,
				Generation:           newRec.Generation,
				SourceGeneration:     newRec.SourceGeneration,
				FQDN:                 liveWC.FQDN,
				ExternalChainRelpath: liveWC.ExternalChainRelpath,
				ExternalKeyRelpath:   liveWC.ExternalKeyRelpath,
			})
			if !valCfg.OK {
				restartFailReason = "active config failed validation with new certificate"
				if valCfg.Error != nil && *valCfg.Error != "" {
					restartFailReason = *valCfg.Error
				}
			} else {
				prevPause := m.sup.swapManagedPause(true)
				probeErr := m.sup.restartAndProbe(opCtx, activeCfgPath, verifyTimeout)
				m.sup.setManagedPause(prevPause)
				if probeErr != nil {
					restartFailReason = probeErr.Error()
				} else {
					ps := m.probeAllActiveListeners(opCtx, listeners, liveWC.FQDN, newRec.LeafSHA256)
					if ps.TCPProbedCount > 0 {
						if ps.AllTCPMatched() {
							restartSucceeded = true
							if ps.QUICUnprovenCount > 0 {
								restartVerStatus = "quic_unverified"
							}
						} else {
							restartFailReason = "presented leaf certificate still does not match new certificate after controlled restart"
						}
					} else if ps.AllQUICOnly() {
						// Any number (1..N) of pure Hysteria2/QUIC listeners: process is healthy after restart
						// and active disk cert/key pair matches newRec.LeafSHA256 -> success with quic_unverified annotation!
						if m.verifyActiveDiskCertLeaf(newRec.LeafSHA256) {
							restartSucceeded = true
							restartVerStatus = "quic_unverified"
						} else {
							restartFailReason = "active disk certificate fingerprint mismatch after controlled restart"
						}
					} else {
						restartSucceeded = true
					}
				}
			}
		} else {
			restartFailReason = "active configuration file unavailable for controlled restart"
		}
	}

	if restartSucceeded {
		if err := m.commitCurrentPointer(newRec); err != nil {
			restartFailReason = fmt.Sprintf("commit current cert pointer failed after controlled restart: %v", err)
		} else {
			m.sup.commitLoadedMetadata(true)
			_ = m.clearActiveInstallIntent()
			m.mu.Lock()
			m.lastReloadMode = "controlled_restart"
			m.lastReloadAt = m.nowFunc().UTC().Format(time.RFC3339)
			m.verificationStatus = restartVerStatus
			m.lastErrorCode = ""
			m.consecutiveFails = 0
			m.backoffUntil = time.Time{}
			m.mu.Unlock()
			m.sup.logs.Append("agent", "info", fmt.Sprintf("remote-access certificate updated via single controlled restart (mode=%s, gen=%s, leaf=%s, verification=%s)", liveWC.Mode, newRec.Generation, newRec.LeafSHA256[:12], restartVerStatus))
			return CertRefreshOutcome{
				OK: true, Changed: true, Mode: "controlled_restart", Restarted: true,
				Generation: newRec.Generation, SourceGeneration: newRec.SourceGeneration, LeafSHA256: newRec.LeafSHA256, VerificationStatus: restartVerStatus,
			}
		}
	}

	// Phase 3: Dual auto-rollback -> restore BOTH old certificate bytes AND old config snapshot, restart & verify!
	// Use a dedicated fresh lifecycle-bounded context so rollback is never starved by a Phase 2 timeout or client cancel.
	m.sup.logs.Append("agent", "error", fmt.Sprintf("RA_CERT_RELOAD_ROLLBACK: certificate reload failed (%s); rolling back both certificate and configuration", restartFailReason))
	rbCtx, rbCancel := context.WithTimeout(m.sup.lifecycle, verifyTimeout+defaultCertProbeTimeout+15*time.Second)
	defer rbCancel()

	rolledBack := false
	rollbackVerStatus := ""
	rollbackErrCode := "RA_CERT_RELOAD_ROLLBACK"
	ptrRestored := false
	if len(prevChainBytes) > 0 && len(prevKeyBytes) > 0 {
		if m.restoreActivePairAndVerify(prevChainBytes, prevKeyBytes) {
			if err := m.restoreCurrentPointer(prevGenCopy); err == nil {
				ptrRestored = true
			}
			if len(prevCfgBytes) > 0 {
				snapErr := writeSnapshot(m.sup.cfg.ConfigPath, m.sup.cfg.CommitMetaPath(), configSnapshot{
					raw:        prevCfgBytes,
					commit:     prevCommit,
					generation: prevRAGen,
					appliedAt:  prevRAAppliedAt,
				})
				genErr := writeGenerationMeta(m.sup.cfg.GenerationMetaPath(), prevCfgBytes, prevRAGen, prevRAAppliedAt)
				if snapErr == nil && genErr == nil {
					prevPause := m.sup.swapManagedPause(true)
					rbErr := m.sup.restartAndProbe(rbCtx, m.sup.cfg.ConfigPath, verifyTimeout)
					m.sup.setManagedPause(prevPause)
					if rbErr == nil {
						m.sup.commitAppliedMetadata(prevRAGen, prevRAAppliedAt, false)
						if prevGenCopy == nil || prevGenCopy.LeafSHA256 == "" {
							rolledBack = true
						} else {
							ps := m.probeAllActiveListeners(rbCtx, listeners, liveWC.FQDN, prevGenCopy.LeafSHA256)
							if ps.TCPProbedCount > 0 {
								rolledBack = ps.AllTCPMatched()
								if rolledBack && ps.QUICUnprovenCount > 0 {
									rollbackVerStatus = "quic_unverified"
								}
							} else if ps.AllQUICOnly() {
								if m.verifyActiveDiskCertLeaf(prevGenCopy.LeafSHA256) {
									rolledBack = true
									rollbackVerStatus = "quic_unverified"
								}
							} else {
								rolledBack = true
							}
						}
					}
				}
			}
		}
	}
	if rolledBack && ptrRestored {
		_ = m.clearActiveInstallIntent()
	} else {
		rolledBack = false
		rollbackErrCode = "RA_CERT_ROLLBACK_FAILED"
		// Intentionally KEEP .install_intent.json on disk for retry/recovery!
	}

	untilStr := recordFail(rollbackErrCode)
	m.mu.Lock()
	m.lastReloadMode = "rolled_back"
	m.lastReloadAt = m.nowFunc().UTC().Format(time.RFC3339)
	m.verificationStatus = rollbackVerStatus
	m.mu.Unlock()
	return CertRefreshOutcome{
		OK:                 false,
		Changed:            true,
		Mode:               "rolled_back",
		Restarted:          true,
		RolledBack:         rolledBack,
		SourceGeneration:   newRec.SourceGeneration,
		VerificationStatus: rollbackVerStatus,
		ErrorCode:          rollbackErrCode,
		Error:              restartFailReason,
		BackoffUntil:       untilStr,
	}
}

// StageManagedCert strictly validates a panel-pushed Mode B managed X.509 certificate chain + private key
// (identical X.509 checks to Mode A) and atomically stages it under SECRETS_DIR/tls/staged/<gen>/.
// CRITICAL: NEVER modifies active/, current.json, watch_config.json, or running sing-box!
func (m *CertManager) StageManagedCert(ctx context.Context, req StageManagedCertRequest) (StageManagedCertResponse, int) {
	m.sup.mu.Lock()
	verInfo := m.sup.versionInfo
	committed := append([]ManagedInboundSummary(nil), m.sup.committedListeners...)
	committedAll := append([]ManagedInboundSummary(nil), m.sup.committedAllListeners...)
	m.sup.mu.Unlock()

	tags := append([]string(nil), verInfo.Tags...)
	if tags == nil {
		tags = []string{}
	}
	quicSupported := hasBuildTagInList(tags, "with_quic")
	quicRequired := false
	anytlsRequired := false
	exitDomainRequired := false
	exitDomainScopeInvalid := false
	for _, ep := range req.Endpoints {
		switch strings.ToLower(strings.TrimSpace(ep.Protocol)) {
		case "hysteria2":
			quicRequired = true
		case "anytls":
			anytlsRequired = true
		}
		if ep.AllowDomainTargets {
			exitDomainRequired = true
			if scope := strings.TrimSpace(ep.Scope); scope != "" && scope != "lan_direct_exit" {
				exitDomainScopeInvalid = true
			}
		}
	}

	resp := StageManagedCertResponse{
		OK:                 false,
		Status:             "invalid",
		SingBoxVersion:     verInfo.Version,
		SingBoxTags:        tags,
		QuicSupported:      quicSupported,
		QuicRequired:       quicRequired,
		InstalledChainPath: m.sup.cfg.TLSActiveChainPath(),
		InstalledKeyPath:   m.sup.cfg.TLSActiveKeyPath(),
		Ports:              make([]PreflightPortResult, 0, len(req.Endpoints)),
	}

	cleanSourceGen, sgErr := validateManagedSourceGeneration(req.SourceGeneration)
	if sgErr != nil {
		resp.ErrorCode = "RA_CERT_STAGED_MISMATCH"
		resp.Error = sgErr.Error()
		resp.Cert = CertValidationResult{Valid: false, ErrorCode: resp.ErrorCode, Error: resp.Error, Status: "invalid"}
		return resp, 422
	}
	if isForbiddenStagingSourceGen(cleanSourceGen) {
		resp.ErrorCode = "RA_ACME_STAGING_CERT_FORBIDDEN"
		resp.Error = "ACME staging certificates are strictly forbidden from gateway staging or production delivery"
		resp.Cert = CertValidationResult{Valid: false, ErrorCode: resp.ErrorCode, Error: resp.Error, Status: "invalid"}
		return resp, 422
	}
	resp.SourceGeneration = cleanSourceGen

	chainPEM := []byte(req.ChainPEM)
	keyPEM := []byte(req.KeyPEM)
	if len(chainPEM) == 0 || len(keyPEM) == 0 {
		resp.ErrorCode = "RA_CERT_MISSING"
		resp.Error = "chain_pem and key_pem must both be non-empty"
		resp.Cert = CertValidationResult{Valid: false, ErrorCode: resp.ErrorCode, Error: resp.Error, Status: "invalid"}
		return resp, 422
	}
	if len(chainPEM) > maxCertFileBytes || len(keyPEM) > maxCertFileBytes {
		resp.ErrorCode = "RA_CERT_PAYLOAD_TOO_LARGE"
		resp.Error = fmt.Sprintf("certificate or private key exceeds %d byte limit", maxCertFileBytes)
		resp.Cert = CertValidationResult{Valid: false, ErrorCode: resp.ErrorCode, Error: resp.Error, Status: "invalid"}
		return resp, 413
	}

	m.mu.Lock()
	roots := m.rootCAs
	m.mu.Unlock()

	certRes := validateCertKeyPair(chainPEM, keyPEM, req.FQDN, m.now(), roots)
	resp.Cert = certRes
	resp.LeafSHA256 = certRes.LeafSHA256
	resp.BundleSHA256 = certRes.BundleSHA256
	resp.NotBefore = certRes.NotBefore
	resp.NotAfter = certRes.NotAfter
	resp.DaysRemaining = certRes.DaysRemaining
	resp.Status = certRes.Status
	if !certRes.Valid {
		resp.ErrorCode = certRes.ErrorCode
		if resp.ErrorCode == "" {
			resp.ErrorCode = "RA_CERT_INVALID"
		}
		resp.Error = certRes.Error
		return resp, 422
	}

	if quicRequired && !quicSupported {
		resp.ErrorCode = "RA_QUIC_TAG_MISSING"
		resp.Error = "gateway sing-box binary is missing required with_quic build tag for Hysteria2"
		return resp, 200
	}
	if anytlsRequired {
		if known, supported := singBoxSupportsAnyTLS(verInfo); known && !supported {
			resp.ErrorCode = "RA_ANYTLS_VERSION_UNSUPPORTED"
			resp.Error = "gateway sing-box version is below 1.12.0, which is required for AnyTLS"
			return resp, 200
		}
	}
	if exitDomainScopeInvalid {
		resp.ErrorCode = "RA_EXIT_DOMAIN_SCOPE_INVALID"
		resp.Error = "allow_domain_targets is only permitted for lan_direct_exit endpoints"
		return resp, 200
	}
	if exitDomainRequired {
		if known, supported := singBoxSupportsExitDomain(verInfo); !known || !supported {
			resp.ErrorCode = "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED"
			resp.Error = "gateway sing-box version is unknown or below 1.12.0, which is required for allow_domain_targets"
			return resp, 200
		}
	}

	if len(req.Endpoints) > 0 {
		candidateTagBindings := make(map[string]string, len(req.Endpoints))
		candidateBindCount := make(map[string]int, len(req.Endpoints))
		for _, ep := range req.Endpoints {
			epTag := strings.ToLower(raInboundPrefix + strings.TrimSpace(ep.ID))
			epTransport := "tcp"
			if strings.EqualFold(strings.TrimSpace(ep.Protocol), "hysteria2") {
				epTransport = "udp"
			}
			bk := endpointBindKey(epTransport, ep.BindAddress, ep.ListenPort)
			candidateTagBindings[epTag] = bk
			if ep.ListenPort >= 1 && ep.ListenPort <= 65535 && strings.TrimSpace(ep.BindAddress) != "" {
				candidateBindCount[bk]++
			}
		}

		portFailed := false
		for _, ep := range req.Endpoints {
			pr := m.checkEndpointPortAvailability(ep, committed, committedAll, candidateTagBindings, candidateBindCount, req.LegacyTakeover)
			resp.Ports = append(resp.Ports, pr)
			if !pr.Available {
				portFailed = true
			}
		}
		if portFailed {
			resp.ErrorCode = "RA_PORT_UNAVAILABLE"
			resp.Error = "one or more remote-access listen ports are unavailable"
			return resp, 200
		}
	}

	rec, stageErr := m.stageManagedGenerationFiles(chainPEM, keyPEM, req.FQDN, cleanSourceGen, certRes)
	if stageErr != nil {
		resp.ErrorCode = "RA_CERT_INSTALL_FAILED"
		resp.Error = fmt.Sprintf("failed to stage managed certificate generation: %v", stageErr)
		return resp, 500
	}
	genDir := filepath.Join(m.sup.cfg.TLSStagedDir(), rec.Generation)
	resp.OK = true
	resp.Staged = true
	resp.CandidateGeneration = rec.Generation
	resp.CertGeneration = rec.Generation
	resp.StagedChainPath = filepath.Join(genDir, "chain.pem")
	resp.StagedKeyPath = filepath.Join(genDir, "key.pem")
	return resp, 200
}

// InstallManagedCert delivers a renewed Mode B production certificate to an already active managed gateway:
//   - Strictly validates X.509 BEFORE acquiring applyMu
//   - Verifies active mode == "managed" and FQDN matches current active managed FQDN inside applyMu
//   - Idempotent "unchanged" (no restart) when new leaf SHA-256 matches currently active disk leaf
//   - Decoupled lifecycle-bounded critical section for atomic install + fresh local TLS/SNI hot-reload probe
//   - single controlled restart (compatible with TCP & 1..N pure QUIC listeners) + dual auto-rollback!
func (m *CertManager) InstallManagedCert(ctx context.Context, req InstallManagedCertRequest) (CertRefreshOutcome, int) {
	if err := ctx.Err(); err != nil {
		return CertRefreshOutcome{OK: false, Mode: "canceled", ErrorCode: "RA_CONTEXT_CANCELED", Error: err.Error()}, 408
	}

	cleanSourceGen, sgErr := validateManagedSourceGeneration(req.SourceGeneration)
	if sgErr != nil {
		return CertRefreshOutcome{OK: false, Mode: "failed", ErrorCode: "RA_CERT_STAGED_MISMATCH", Error: sgErr.Error()}, 422
	}
	if isForbiddenStagingSourceGen(cleanSourceGen) {
		return CertRefreshOutcome{
			OK:               false,
			Mode:             "failed",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        "RA_ACME_STAGING_CERT_FORBIDDEN",
			Error:            "ACME staging certificates are strictly forbidden from production installation",
		}, 422
	}

	normFQDN := strings.ToLower(strings.TrimSpace(req.FQDN))
	chainPEM := []byte(req.ChainPEM)
	keyPEM := []byte(req.KeyPEM)
	if len(chainPEM) == 0 || len(keyPEM) == 0 {
		return CertRefreshOutcome{OK: false, Mode: "failed", ErrorCode: "RA_CERT_MISSING", Error: "chain_pem and key_pem must both be non-empty"}, 422
	}
	if len(chainPEM) > maxCertFileBytes || len(keyPEM) > maxCertFileBytes {
		return CertRefreshOutcome{OK: false, Mode: "failed", ErrorCode: "RA_CERT_PAYLOAD_TOO_LARGE", Error: fmt.Sprintf("certificate or private key exceeds %d byte limit", maxCertFileBytes)}, 413
	}

	now := m.now()
	m.mu.Lock()
	roots := m.rootCAs
	hotWin := m.hotReloadWindow
	m.mu.Unlock()

	// Strict X.509 validation BEFORE acquiring applyMu or disturbing running gateway!
	val := validateCertKeyPair(chainPEM, keyPEM, normFQDN, now, roots)
	if !val.Valid {
		code := val.ErrorCode
		if code == "" {
			code = "RA_CERT_INVALID"
		}
		m.sup.logs.Append("agent", "error", fmt.Sprintf("%s: rejected managed certificate install candidate: %s", code, val.Error))
		return CertRefreshOutcome{
			OK:               false,
			Changed:          false,
			Mode:             "failed",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        code,
			Error:            val.Error,
		}, 422
	}

	// Acquire supervisor.applyMu ONCE; serialize with /v1/apply, /v1/reload, /v1/rollback, RefreshOnce!
	m.sup.applyMu.Lock()
	defer m.sup.applyMu.Unlock()

	if m.sup.IsShuttingDown() {
		return CertRefreshOutcome{OK: false, Mode: "failed", ErrorCode: "GW_SHUTTING_DOWN", Error: ErrShuttingDown.Error()}, 503
	}
	if err := ctx.Err(); err != nil {
		return CertRefreshOutcome{OK: false, Mode: "canceled", ErrorCode: "RA_CONTEXT_CANCELED", Error: err.Error()}, 408
	}
	// Block new managed certificate installation while an unconverged .install_intent.json transaction exists!
	if m.hasPendingInstallIntent() {
		m.SetLastError("RA_CERT_INTENT_PENDING")
		m.sup.logs.Append("agent", "warn", "RA_CERT_INTENT_PENDING: rejected install-managed while unconverged .install_intent.json exists")
		return CertRefreshOutcome{
			OK:               false,
			Changed:          false,
			Mode:             "blocked_pending_intent",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        "RA_CERT_INTENT_PENDING",
			Error:            "pending certificate installation transaction (.install_intent.json) must converge before installing managed certificates",
		}, 409
	}

	m.mu.Lock()
	var liveWC *CertWatchConfig
	if m.watchCfg != nil {
		cp := *m.watchCfg
		liveWC = &cp
	}
	var memCurGen *CertGenerationRecord
	if m.currentGen != nil {
		cp := *m.currentGen
		memCurGen = &cp
	}
	m.mu.Unlock()

	if liveWC == nil {
		liveWC = m.readDiskWatchConfig()
	}
	if liveWC == nil || strings.ToLower(strings.TrimSpace(liveWC.Mode)) != "managed" {
		return CertRefreshOutcome{
			OK:               false,
			Changed:          false,
			Mode:             "failed",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        "RA_CERT_MODE_MISMATCH",
			Error:            "gateway is not currently active in managed certificate mode",
		}, 409
	}
	if !strings.EqualFold(strings.TrimSpace(liveWC.FQDN), normFQDN) {
		return CertRefreshOutcome{
			OK:               false,
			Changed:          false,
			Mode:             "failed",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        "RA_CERT_FQDN_MISMATCH",
			Error:            fmt.Sprintf("target FQDN %q does not match active managed FQDN %q", normFQDN, liveWC.FQDN),
		}, 409
	}

	prevGenCopy := m.readDiskCurrentGen()
	if prevGenCopy == nil {
		prevGenCopy = memCurGen
	}

	activeCfgPath := m.sup.currentActivePath()
	if activeCfgPath == "" {
		activeCfgPath = m.sup.cfg.ConfigPath
	}
	prevCfgBytes, _ := os.ReadFile(activeCfgPath)
	m.sup.mu.Lock()
	prevCommit := m.sup.commitSHA
	prevRAGen := m.sup.committedGeneration
	prevRAAppliedAt := m.sup.committedAppliedAt
	listeners := append([]ManagedInboundSummary(nil), m.sup.committedListeners...)
	running := m.sup.running
	m.sup.mu.Unlock()

	// Idempotent no-op ONLY when no pending intent exists, disk active pair matches new leaf SHA-256,
	// AND every reachable local TCP TLS listener ACTUALLY presents the same leaf SHA-256!
	// If any live listener still presents a stale certificate, NEVER shortcut `unchanged` — fall through
	// to `activateRenewedCertLocked` to heal via hot-reload or single controlled restart!
	if prevGenCopy != nil && strings.EqualFold(prevGenCopy.LeafSHA256, val.LeafSHA256) &&
		m.verifyActiveDiskCertLeaf(val.LeafSHA256) &&
		m.liveListenersMatchLeaf(running, listeners, normFQDN, val.LeafSHA256) {
		return CertRefreshOutcome{
			OK:               true,
			Changed:          false,
			Mode:             "unchanged",
			Restarted:        false,
			Generation:       prevGenCopy.Generation,
			SourceGeneration: prevGenCopy.SourceGeneration,
			LeafSHA256:       prevGenCopy.LeafSHA256,
		}, 200
	}

	// Read and cryptographically verify rollback snapshot of active certificate BEFORE touching active/!
	// If neither active/{chain,key}.pem nor prevGen backup yields an intact pair, ABORT immediately!
	prevChainBytes, prevKeyBytes, hadPrevActive, snapErr := m.snapshotActiveCertPairForRollback(prevGenCopy, true)
	if snapErr != nil {
		m.mu.Lock()
		m.consecutiveFails++
		m.lastErrorCode = "RA_CERT_INSTALL_FAILED"
		m.mu.Unlock()
		return CertRefreshOutcome{
			OK:               false,
			Changed:          false,
			Mode:             "failed",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        "RA_CERT_INSTALL_FAILED",
			Error:            snapErr.Error(),
		}, 500
	}

	newRec, err := m.stageCommittedManagedGenerationFiles(chainPEM, keyPEM, normFQDN, cleanSourceGen, val)
	if err != nil {
		return CertRefreshOutcome{
			OK:               false,
			Changed:          true,
			Mode:             "failed",
			SourceGeneration: cleanSourceGen,
			ErrorCode:        "RA_CERT_INSTALL_FAILED",
			Error:            err.Error(),
		}, 500
	}

	outcome := m.activateRenewedCertLocked(
		newRec,
		chainPEM,
		keyPEM,
		prevChainBytes,
		prevKeyBytes,
		hadPrevActive,
		prevGenCopy,
		liveWC,
		prevCfgBytes,
		activeCfgPath,
		prevCommit,
		prevRAGen,
		prevRAAppliedAt,
		listeners,
		running,
		hotWin,
		false,
	)
	if outcome.OK {
		return outcome, 200
	}
	return outcome, 500
}

func (m *CertManager) isLocallyProbeableListener(ln ManagedInboundSummary) bool {
	if strings.EqualFold(ln.Type, "hysteria2") || ln.Listen == "" || ln.ListenPort <= 0 {
		return false
	}
	m.mu.Lock()
	hasCustomProbe := m.probeFunc != nil
	m.mu.Unlock()
	if hasCustomProbe {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(ln.Listen))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.Equal(ip) {
			return true
		}
	}
	return false
}

func (m *CertManager) liveListenersMatchLeaf(
	running bool,
	listeners []ManagedInboundSummary,
	fqdn string,
	expectedLeafSHA string,
) bool {
	if !running || len(listeners) == 0 || fqdn == "" || expectedLeafSHA == "" {
		return true
	}
	for _, ln := range listeners {
		if !m.isLocallyProbeableListener(ln) {
			continue
		}
		pCtx, pCancel := context.WithTimeout(m.sup.lifecycle, 350*time.Millisecond)
		probe := m.probeListener(pCtx, ln, fqdn)
		pCancel()
		if probe.QuicUnproven || probe.ErrorCode == "RA_PROBE_CONNECT_FAILED" {
			continue
		}
		if !probe.HandshakeOK || !strings.EqualFold(probe.LeafSHA256, expectedLeafSHA) {
			return false
		}
	}
	return true
}

func (m *CertManager) nextPollDuration() time.Duration {
	m.mu.Lock()
	base := m.pollInterval
	maxJ := m.pollJitterMax
	m.mu.Unlock()
	if base <= 0 {
		base = 60 * time.Second
	}
	if maxJ <= 0 {
		return base
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxJ)))
	if err != nil {
		return base
	}
	return base + time.Duration(n.Int64())
}

// StartWatcher starts the 60s+jitter background polling loop (no-op unless watch_config.json is present on tick).
func (m *CertManager) StartWatcher() {
	m.mu.Lock()
	if m.watcherStarted {
		m.mu.Unlock()
		return
	}
	m.watcherStarted = true
	done := make(chan struct{})
	m.watcherDone = done
	m.mu.Unlock()

	go func() {
		defer close(done)
		for {
			wait := m.nextPollDuration()
			timer := time.NewTimer(wait)
			select {
			case <-m.sup.lifecycle.Done():
				timer.Stop()
				return
			case <-timer.C:
				m.RefreshOnce(m.sup.lifecycle, false)
			}
		}
	}()
}

// WaitWatcherStopped blocks until the background watcher goroutine exits after BeginShutdown.
func (m *CertManager) WaitWatcherStopped() {
	m.mu.Lock()
	done := m.watcherDone
	m.mu.Unlock()
	if done != nil {
		<-done
	}
}

func hasBuildTagInList(tags []string, want string) bool {
	wantLow := strings.ToLower(strings.TrimSpace(want))
	for _, t := range tags {
		if strings.ToLower(strings.TrimSpace(t)) == wantLow {
			return true
		}
	}
	return false
}

func hasManagedHysteria2Inbound(doc map[string]any) bool {
	return hasManagedInboundType(doc, "hysteria2")
}

func hasManagedAnyTLSInbound(doc map[string]any) bool {
	return hasManagedInboundType(doc, "anytls")
}

func hasManagedInboundType(doc map[string]any, proto string) bool {
	inbounds, ok := doc["inbounds"].([]any)
	if !ok {
		return false
	}
	for _, item := range inbounds {
		ib, ok := item.(map[string]any)
		if !ok || !isReservedRAInboundTag(asString(ib["tag"])) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(asString(ib["type"])), proto) {
			return true
		}
	}
	return false
}

var anytlsSemverRe = regexp.MustCompile(`^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$`)

func semverSupportsAnyTLS(raw string) (known bool, supported bool) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "unknown") {
		return false, true
	}
	m := anytlsSemverRe.FindStringSubmatch(v)
	if len(m) < 5 {
		return false, true
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	patch := 0
	if m[3] != "" {
		patch, _ = strconv.Atoi(m[3])
	}
	if major != 1 {
		return true, major > 1
	}
	if minor != 12 {
		return true, minor > 12
	}
	if patch > 0 || m[4] == "" {
		return true, true
	}
	return true, anytlsPrereleaseSupported(m[4])
}

// anytlsPrereleaseSupported reports whether a 1.12.0-<pre> prerelease is >= 1.12.0-alpha.10
// (the sing-box release that introduced AnyTLS).
func anytlsPrereleaseSupported(pre string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(pre)), ".")
	if len(parts) == 0 || parts[0] == "" {
		return false
	}
	id0 := parts[0]
	if _, err := strconv.Atoi(id0); err == nil {
		return false
	}
	if id0 != "alpha" {
		return id0 > "alpha"
	}
	if len(parts) < 2 {
		return false
	}
	n, err := strconv.Atoi(parts[1])
	return err == nil && n >= 10
}

func singBoxSupportsAnyTLS(verInfo SingBoxVersionInfo) (known bool, supported bool) {
	if known, supported := semverSupportsAnyTLS(verInfo.Capabilities.Semver); known {
		return true, supported
	}
	if known, supported := semverSupportsAnyTLS(verInfo.Version); known {
		return true, supported
	}
	return false, true
}

func semverSupportsExitDomain(raw string) (known bool, supported bool) {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "unknown") {
		return false, false
	}
	m := anytlsSemverRe.FindStringSubmatch(v)
	if len(m) < 5 {
		return false, false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return true, major > 1 || (major == 1 && minor >= 12)
}

func singBoxSupportsExitDomain(verInfo SingBoxVersionInfo) (known bool, supported bool) {
	if known, supported := semverSupportsExitDomain(verInfo.Capabilities.Semver); known {
		return true, supported
	}
	if known, supported := semverSupportsExitDomain(verInfo.Version); known {
		return true, supported
	}
	return false, false
}

func hasManagedExitDomainResolveRule(doc map[string]any) bool {
	route, ok := doc["route"].(map[string]any)
	if !ok {
		return false
	}
	rules, ok := route["rules"].([]any)
	if !ok {
		return false
	}
	for _, item := range rules {
		r, ok := item.(map[string]any)
		if !ok || !strings.EqualFold(strings.TrimSpace(asString(r["action"])), "resolve") {
			continue
		}
		if ib := strings.TrimSpace(asString(r["inbound"])); isReservedRAInboundTag(ib) {
			return true
		}
		if ibs, ok := r["inbound"].([]any); ok {
			for _, raw := range ibs {
				if isReservedRAInboundTag(asString(raw)) {
					return true
				}
			}
		}
	}
	return false
}
