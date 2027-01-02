package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	pool    *x509.CertPool
}

type testCertBundle struct {
	chainPEM   []byte
	keyPEM     []byte
	tlsCert    tls.Certificate
	leafSHA256 string
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "PolicyGate Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, certPEM: certPEM, pool: pool}
}

func (ca *testCA) issueLeaf(
	t *testing.T,
	serial int64,
	cn string,
	dnsNames []string,
	eku []x509.ExtKeyUsage,
	notBefore, notAfter time.Time,
) testCertBundle {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chainPEM := append(append([]byte(nil), leafPEM...), ca.certPEM...)

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		t.Fatalf("load test X509KeyPair: %v", err)
	}
	sum := sha256.Sum256(der)
	return testCertBundle{
		chainPEM:   chainPEM,
		keyPEM:     keyPEM,
		tlsCert:    pair,
		leafSHA256: hex.EncodeToString(sum[:]),
	}
}

type dynamicTLSServer struct {
	ln   net.Listener
	addr string
	port int

	mu       sync.RWMutex
	cert     tls.Certificate
	conns    int64
	stopOnce sync.Once
}

func startDynamicTLSServer(t *testing.T, initial tls.Certificate) *dynamicTLSServer {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	srv := &dynamicTLSServer{
		ln:   rawLn,
		addr: rawLn.Addr().String(),
		port: rawLn.Addr().(*net.TCPAddr).Port,
		cert: initial,
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			srv.mu.RLock()
			c := srv.cert
			srv.mu.RUnlock()
			return &c, nil
		},
	}
	go func() {
		for {
			conn, err := rawLn.Accept()
			if err != nil {
				return
			}
			atomic.AddInt64(&srv.conns, 1)
			go func(c net.Conn) {
				defer c.Close()
				tc := tls.Server(c, tlsCfg)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				_ = tc.Handshake()
			}(conn)
		}
	}()
	t.Cleanup(func() { srv.Close() })
	return srv
}

func (s *dynamicTLSServer) SwapCert(next tls.Certificate) {
	s.mu.Lock()
	s.cert = next
	s.mu.Unlock()
}

func (s *dynamicTLSServer) Close() {
	s.stopOnce.Do(func() {
		_ = s.ln.Close()
	})
}

func TestSafeOpenRelFileRejectsSymlinksAndTraversal(t *testing.T) {
	tmp := t.TempDir()
	rootDir := filepath.Join(tmp, "cert-source")
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(filepath.Join(rootDir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}

	goodFile := filepath.Join(rootDir, "home", "fullchain.pem")
	outsideFile := filepath.Join(outsideDir, "secret.pem")
	if err := os.WriteFile(goodFile, []byte("VALID-DATA"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Direct file symlink escaping root -> MUST REJECT
	leafLink := filepath.Join(rootDir, "home", "escape.pem")
	if err := os.Symlink(outsideFile, leafLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readStableBoundedRelFile(rootDir, "home/escape.pem", 0); err == nil {
		t.Fatal("expected leaf symlink to be rejected by openat2/O_NOFOLLOW")
	}

	// 2. Intermediate directory symlink escaping root -> MUST REJECT
	dirLink := filepath.Join(rootDir, "linked-dir")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readStableBoundedRelFile(rootDir, "linked-dir/secret.pem", 0); err == nil {
		t.Fatal("expected intermediate directory symlink to be rejected")
	}

	// 3. Traversal, absolute path, empty segments, NUL, backslash -> MUST REJECT
	badPaths := []string{
		"",
		"/etc/passwd",
		"../outside/secret.pem",
		"home/../home/fullchain.pem",
		"home//fullchain.pem",
		"home/./fullchain.pem",
		"home\\fullchain.pem",
		"home/fullchain.pem\x00",
		"home", // directory, not regular file
	}
	for _, bp := range badPaths {
		if _, _, err := readStableBoundedRelFile(rootDir, bp, 0); err == nil {
			t.Fatalf("expected invalid path %q to be rejected", bp)
		}
	}

	// 4. Legitimate regular relative file -> MUST SUCCEED
	data, digest, err := readStableBoundedRelFile(rootDir, "home/fullchain.pem", 5*time.Millisecond)
	if err != nil {
		t.Fatalf("expected valid relative regular file to succeed, got error: %v", err)
	}
	if string(data) != "VALID-DATA" || len(digest) != 64 {
		t.Fatalf("unexpected read result: data=%q digest=%q", string(data), digest)
	}
}

func TestX509ValidationRejectsCNOnlyAndEnforcesSANAndExpiry(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "home.example.test"

	// 1. CN-only certificate (no DNS SAN) -> MUST REJECT
	cnOnly := ca.issueLeaf(t, 10, fqdn, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	resCN := validateCertKeyPair(cnOnly.chainPEM, cnOnly.keyPEM, fqdn, now, ca.pool)
	if resCN.Valid || resCN.ErrorCode != "RA_CERT_SAN_MISSING" {
		t.Fatalf("expected CN-only cert to fail with RA_CERT_SAN_MISSING, got: %+v", resCN)
	}

	// 2. Wrong SAN -> MUST REJECT
	wrongSAN := ca.issueLeaf(t, 11, fqdn, []string{"other.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	resWrong := validateCertKeyPair(wrongSAN.chainPEM, wrongSAN.keyPEM, fqdn, now, ca.pool)
	if resWrong.Valid || resWrong.ErrorCode != "RA_CERT_HOSTNAME_MISMATCH" {
		t.Fatalf("expected wrong SAN to fail with RA_CERT_HOSTNAME_MISMATCH, got: %+v", resWrong)
	}

	// 3. Missing ServerAuth EKU -> MUST REJECT
	noEKU := ca.issueLeaf(t, 12, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	resEKU := validateCertKeyPair(noEKU.chainPEM, noEKU.keyPEM, fqdn, now, ca.pool)
	if resEKU.Valid || resEKU.ErrorCode != "RA_CERT_EKU_INVALID" {
		t.Fatalf("expected missing ServerAuth EKU to fail with RA_CERT_EKU_INVALID, got: %+v", resEKU)
	}

	// 4. Key mismatch -> MUST REJECT
	good60 := ca.issueLeaf(t, 13, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	resMismatch := validateCertKeyPair(good60.chainPEM, wrongSAN.keyPEM, fqdn, now, ca.pool)
	if resMismatch.Valid || resMismatch.ErrorCode != "RA_CERT_KEY_MISMATCH" {
		t.Fatalf("expected mismatched key to fail with RA_CERT_KEY_MISMATCH, got: %+v", resMismatch)
	}

	// 5. Expired cert -> MUST REJECT with status=expired
	expired := ca.issueLeaf(t, 14, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-10*24*time.Hour), now.Add(-1*time.Hour))
	resExp := validateCertKeyPair(expired.chainPEM, expired.keyPEM, fqdn, now, ca.pool)
	if resExp.Valid || resExp.Status != "expired" || resExp.ErrorCode != "RA_CERT_EXPIRED" {
		t.Fatalf("expected expired cert to fail with status=expired, got: %+v", resExp)
	}

	// 6. Valid certs across expiry buckets (>30d ok, <=30d renew_soon, <=7d expiring)
	resOK := validateCertKeyPair(good60.chainPEM, good60.keyPEM, fqdn, now, ca.pool)
	if !resOK.Valid || resOK.Status != "ok" || resOK.LeafSHA256 != good60.leafSHA256 {
		t.Fatalf("expected valid 60d cert ok, got: %+v", resOK)
	}

	soon20 := ca.issueLeaf(t, 15, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(20*24*time.Hour))
	resSoon := validateCertKeyPair(soon20.chainPEM, soon20.keyPEM, fqdn, now, ca.pool)
	if !resSoon.Valid || resSoon.Status != "renew_soon" {
		t.Fatalf("expected valid 20d cert renew_soon, got: %+v", resSoon)
	}

	exp5 := ca.issueLeaf(t, 16, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(5*24*time.Hour))
	resExpiring := validateCertKeyPair(exp5.chainPEM, exp5.keyPEM, fqdn, now, ca.pool)
	if !resExpiring.Valid || resExpiring.Status != "expiring" {
		t.Fatalf("expected valid 5d cert expiring, got: %+v", resExpiring)
	}
}

func TestPreflightAndProbeUDSContractsAndRealTLSHandshake(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "home.example.test"

	certSource := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSource, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0

	gen1 := ca.issueLeaf(t, 101, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	if err := os.WriteFile(filepath.Join(certSource, "home", "fullchain.pem"), gen1.chainPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certSource, "home", "privkey.pem"), gen1.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. HTTP TCP transport MUST be rejected with 403 RA_UDS_ONLY for both preflight & probe
	tcpSrv := httptest.NewServer(srv.Handler(transportHTTP))
	t.Cleanup(tcpSrv.Close)
	for _, epPath := range []string{"/v1/remote-access/preflight", "/v1/remote-access/probe"} {
		req, _ := http.NewRequest(http.MethodPost, tcpSrv.URL+epPath, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("http %s failed: %v", epPath, err)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden || body["error_code"] != "RA_UDS_ONLY" {
			t.Fatalf("expected 403 RA_UDS_ONLY over HTTP for %s, got (%d): %v", epPath, r.StatusCode, body)
		}
	}

	// 2. with_quic gate: without with_quic tag, hysteria2 preflight MUST FAIL with RA_QUIC_TAG_MISSING
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_utls", "with_clash_api"}
	sup.mu.Unlock()

	resp, pfNoQuic := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdn,
		"external_chain_relpath": "home/fullchain.pem",
		"external_key_relpath":   "home/privkey.pem",
		"endpoints": []map[string]any{
			{"id": "hy", "protocol": "hysteria2", "bind_address": "127.0.0.1", "listen_port": 0, "family": "ipv4"},
		},
	})
	if resp.StatusCode != http.StatusOK || pfNoQuic["ok"] != false || pfNoQuic["error_code"] != "RA_QUIC_TAG_MISSING" {
		t.Fatalf("expected RA_QUIC_TAG_MISSING without with_quic, got (%d): %v", resp.StatusCode, pfNoQuic)
	}

	// 3. Start a real local TLS listener on 127.0.0.1:<port> and verify preflight installs private 0600 cert copies
	tlsSrv := startDynamicTLSServer(t, gen1.tlsCert)
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls", "with_clash_api"}
	sup.mu.Unlock()

	// Pick an unused free port for preflight bind check
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	resp, pfOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdn,
		"external_chain_relpath": "home/fullchain.pem",
		"external_key_relpath":   "home/privkey.pem",
		"endpoints": []map[string]any{
			{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": freePort, "family": "ipv4"},
		},
	})
	if resp.StatusCode != http.StatusOK || pfOK["ok"] != true {
		t.Fatalf("expected preflight ok, got (%d): %v", resp.StatusCode, pfOK)
	}
	if pfOK["staged"] != true {
		t.Fatalf("expected preflight to stage candidate generation, got: %v", pfOK)
	}
	stagedChain, _ := pfOK["staged_chain_path"].(string)
	stagedKey, _ := pfOK["staged_key_path"].(string)
	installedChain, _ := pfOK["installed_chain_path"].(string)
	installedKey, _ := pfOK["installed_key_path"].(string)
	certGen, _ := pfOK["cert_generation"].(string)
	if !fileExists(stagedChain) || !fileExists(stagedKey) || certGen == "" {
		t.Fatalf("expected staged private cert paths to exist: %q %q gen=%q", stagedChain, stagedKey, certGen)
	}
	// P1 #1: Preflight MUST NOT touch active/ runtime paths!
	if fileExists(installedChain) || fileExists(installedKey) {
		t.Fatalf("preflight must NOT mutate active/ cert paths before apply: %q %q", installedChain, installedKey)
	}
	if st, err := os.Stat(stagedKey); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected staged private key mode 0600, got err=%v mode=%v", err, st.Mode().Perm())
	}

	// 4. SSRF guard on /v1/remote-access/probe: reject arbitrary host/url fields (400) & unpublished endpoint (404)
	resp, _ = doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/probe", token, map[string]any{
		"endpoint_id": "main",
		"host":        "169.254.169.254",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unknown host field on /v1/remote-access/probe, got %d", resp.StatusCode)
	}
	resp, unpub := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/probe", token, map[string]any{
		"endpoint_id": "nonexistent",
	})
	if resp.StatusCode != http.StatusNotFound || unpub["error_code"] != "RA_ENDPOINT_NOT_PUBLISHED" {
		t.Fatalf("expected 404 RA_ENDPOINT_NOT_PUBLISHED, got (%d): %v", resp.StatusCode, unpub)
	}

	// 5. Publish active config with bound staged cert_binding and execute real TLS/SNI probe!
	managedCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"users": [{"name": "ra-u-mbp", "password": "SYNTH_PROBE_PASS_1234567890"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, installedChain, installedKey)
	resp, applyRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           managedCfg,
		"commit_sha":            "ra:gen-probe-1",
		"generation":            "gen-20261214010101-11223344",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             certGen,
			"fqdn":                   fqdn,
			"external_chain_relpath": "home/fullchain.pem",
			"external_key_relpath":   "home/privkey.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || applyRes["ok"] != true {
		t.Fatalf("managed apply failed (%d): %v", resp.StatusCode, applyRes)
	}
	if !fileExists(installedChain) || !fileExists(installedKey) {
		t.Fatalf("expected active private cert paths to exist after apply: %q %q", installedChain, installedKey)
	}
	if st, err := os.Stat(installedKey); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected active private key mode 0600, got err=%v mode=%v", err, st.Mode().Perm())
	}

	resp, probeOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/probe", token, map[string]any{
		"endpoint_id": "main",
	})
	if resp.StatusCode != http.StatusOK || probeOK["ok"] != true || probeOK["handshake_ok"] != true || probeOK["matches_disk"] != true {
		t.Fatalf("expected real local TLS/SNI probe success, got (%d): %v", resp.StatusCode, probeOK)
	}
	if probeOK["leaf_sha256"] != gen1.leafSHA256 || probeOK["disk_leaf_sha256"] != gen1.leafSHA256 {
		t.Fatalf("expected presented leaf SHA %s, got %v", gen1.leafSHA256, probeOK)
	}
}

func TestCertHotReloadHitControlledRestartAndDualRollback(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "home.example.test"

	certSource := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSource, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 20 * time.Millisecond
	sup.certManager.backoffBase = 2 * time.Minute
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	gen1 := ca.issueLeaf(t, 201, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen2 := ca.issueLeaf(t, 202, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(75*24*time.Hour))
	gen3 := ca.issueLeaf(t, 203, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(85*24*time.Hour))
	gen4 := ca.issueLeaf(t, 204, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	writeExternal := func(b testCertBundle) {
		if err := os.WriteFile(filepath.Join(certSource, "home", "fullchain.pem"), b.chainPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(certSource, "home", "privkey.pem"), b.keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Start with gen1 installed & real TLS listener serving gen1
	writeExternal(gen1)
	tlsSrv := startDynamicTLSServer(t, gen1.tlsCert)

	resp, pf := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdn,
		"external_chain_relpath": "home/fullchain.pem",
		"external_key_relpath":   "home/privkey.pem",
		"endpoints":              []map[string]any{},
	})
	if resp.StatusCode != http.StatusOK || pf["ok"] != true {
		t.Fatalf("initial preflight failed: %v", pf)
	}
	chainPath := pf["installed_chain_path"].(string)
	keyPath := pf["installed_key_path"].(string)
	certGen := pf["cert_generation"].(string)

	managedCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"users": [{"name": "ra-u-mbp", "password": "SYNTH_RELOAD_PASS_123456"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)

	resp, applyRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           managedCfg,
		"commit_sha":            "ra:gen-reload-1",
		"generation":            "gen-20261214020202-aabbccdd",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             certGen,
			"fqdn":                   fqdn,
			"external_chain_relpath": "home/fullchain.pem",
			"external_key_relpath":   "home/privkey.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || applyRes["ok"] != true {
		t.Fatalf("apply failed: %v", applyRes)
	}
	pidBeforeHotReload := sup.CurrentPID()

	// === Scenario 1: Zero-downtime hot reload hit (NO sing-box restart!) ===
	// Simulate sing-box STDServerConfig.startWatcher updating the live TLS cert when active/chain.pem updates.
	writeExternal(gen2)
	stopWatcherSim := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatcherSim:
				return
			case <-ticker.C:
				cBytes, err1 := os.ReadFile(chainPath)
				kBytes, err2 := os.ReadFile(keyPath)
				if err1 == nil && err2 == nil {
					if pair, err := tls.X509KeyPair(cBytes, kBytes); err == nil {
						tlsSrv.SwapCert(pair)
					}
				}
			}
		}
	}()

	outcomeHot := sup.certManager.RefreshOnce(context.Background(), false)
	close(stopWatcherSim)
	if !outcomeHot.OK || outcomeHot.Mode != "hot_reload" || outcomeHot.Restarted {
		t.Fatalf("expected zero-downtime hot_reload without restart, got: %+v", outcomeHot)
	}
	if outcomeHot.LeafSHA256 != gen2.leafSHA256 {
		t.Fatalf("expected hot_reload leaf %s, got %s", gen2.leafSHA256, outcomeHot.LeafSHA256)
	}
	if sup.CurrentPID() != pidBeforeHotReload {
		t.Fatalf("expected sing-box PID to stay %d on hot reload hit, got %d", pidBeforeHotReload, sup.CurrentPID())
	}

	// === Scenario 2: Watcher misses -> ONE controlled internal restart (no applyMu deadlock!) ===
	// Watch for sing-box PID change; when PID changes (restart occurred), swap live TLS server to disk cert.
	pidBeforeRestart := sup.CurrentPID()
	writeExternal(gen3)
	stopRestartSim := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopRestartSim:
				return
			case <-ticker.C:
				if p := sup.CurrentPID(); p != 0 && p != pidBeforeRestart {
					cBytes, err1 := os.ReadFile(chainPath)
					kBytes, err2 := os.ReadFile(keyPath)
					if err1 == nil && err2 == nil {
						if pair, err := tls.X509KeyPair(cBytes, kBytes); err == nil {
							tlsSrv.SwapCert(pair)
						}
					}
				}
			}
		}
	}()

	outcomeRestart := sup.certManager.RefreshOnce(context.Background(), false)
	close(stopRestartSim)
	if !outcomeRestart.OK || outcomeRestart.Mode != "controlled_restart" || !outcomeRestart.Restarted {
		t.Fatalf("expected single controlled_restart, got: %+v", outcomeRestart)
	}
	if outcomeRestart.LeafSHA256 != gen3.leafSHA256 {
		t.Fatalf("expected controlled_restart leaf %s, got %s", gen3.leafSHA256, outcomeRestart.LeafSHA256)
	}
	if sup.CurrentPID() == pidBeforeRestart {
		t.Fatalf("expected sing-box PID to change after controlled restart (remained %d)", pidBeforeRestart)
	}

	// === Scenario 3: Reload & controlled restart fail -> Dual auto-rollback (old cert bytes + old config) + backoff ===
	// Keep TLS server pinned to gen3 so gen4 never matches even after controlled restart!
	activeCfgBeforeFail, err := os.ReadFile(sup.cfg.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	writeExternal(gen4)
	outcomeRB := sup.certManager.RefreshOnce(context.Background(), false)
	if outcomeRB.OK || outcomeRB.Mode != "rolled_back" || !outcomeRB.RolledBack || outcomeRB.ErrorCode != "RA_CERT_RELOAD_ROLLBACK" {
		t.Fatalf("expected dual rollback with RA_CERT_RELOAD_ROLLBACK, got: %+v", outcomeRB)
	}
	if outcomeRB.BackoffUntil == "" {
		t.Fatalf("expected exponential backoff to be set after rollback, got: %+v", outcomeRB)
	}

	// Verify BOTH disk certificate bytes AND config bytes were rolled back cleanly to gen3!
	restoredChain, err := os.ReadFile(chainPath)
	if err != nil || !bytes.Equal(restoredChain, gen3.chainPEM) {
		t.Fatalf("expected active chain.pem to be rolled back to gen3 bytes")
	}
	restoredKey, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(restoredKey, gen3.keyPEM) {
		t.Fatalf("expected active key.pem to be rolled back to gen3 bytes")
	}
	restoredCfg, err := os.ReadFile(sup.cfg.ConfigPath)
	if err != nil || !bytes.Equal(restoredCfg, activeCfgBeforeFail) {
		t.Fatalf("expected active config.json to remain intact after dual rollback")
	}

	// Verify live status reports rolled_back & gen3 leaf SHA
	st := sup.RemoteAccessStatusSnapshot()
	if st.CertStatus == nil || st.CertStatus.LeafSHA256 != gen3.leafSHA256 || st.CertStatus.LastReloadMode != "rolled_back" {
		t.Fatalf("unexpected cert status after rollback: %+v", st.CertStatus)
	}

	// Verify subsequent automatic poll respects exponential backoff (prevents restart storm!)
	outcomeBackoff := sup.certManager.RefreshOnce(context.Background(), false)
	if outcomeBackoff.Mode != "skipped_backoff" {
		t.Fatalf("expected skipped_backoff on immediate follow-up poll, got: %+v", outcomeBackoff)
	}

	// Verify invalid/expired external cert candidate is rejected BEFORE mutating active disk files
	expired := ca.issueLeaf(t, 205, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-48*time.Hour), now.Add(-1*time.Hour))
	writeExternal(expired)
	outcomeBad := sup.certManager.RefreshOnce(context.Background(), true)
	if outcomeBad.OK || outcomeBad.ErrorCode != "RA_CERT_EXPIRED" {
		t.Fatalf("expected bad external cert to be rejected with RA_CERT_EXPIRED, got: %+v", outcomeBad)
	}
	stillGen3, _ := os.ReadFile(chainPath)
	if !bytes.Equal(stillGen3, gen3.chainPEM) {
		t.Fatalf("bad external cert candidate must NEVER overwrite active chain.pem")
	}
	// Check logs never contain private key PEM header
	for _, entry := range sup.logs.Query("all", "", 200) {
		if strings.Contains(entry.Message, "PRIVATE KEY") {
			t.Fatalf("private key leaked into log ring: %s", entry.Message)
		}
	}
}

// ---------------- P1 #1–#5 Targeted Regression Tests ----------------

func TestP1_1_DraftPreflightDoesNotMutateActiveCertAndApplyBindsStagedGen(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdnA := "domain-a.example.test"
	fqdnB := "domain-b.example.test"

	certSource := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSource, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(certSource, "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 10 * time.Millisecond
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 301, fqdnA, []string{fqdnA}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	certA2 := ca.issueLeaf(t, 302, fqdnA, []string{fqdnA}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(75*24*time.Hour))
	certB := ca.issueLeaf(t, 303, fqdnB, []string{fqdnB}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	_ = os.WriteFile(filepath.Join(certSource, "a", "chain.pem"), certA.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "a", "key.pem"), certA.keyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "b", "chain.pem"), certB.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "b", "key.pem"), certB.keyPEM, 0o600)

	// 1. Activate Domain A cleanly via preflight (stage) + apply (bind & activate)
	tlsSrv := startDynamicTLSServer(t, certA.tlsCert)
	resp, pfA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdnA,
		"external_chain_relpath": "a/chain.pem",
		"external_key_relpath":   "a/key.pem",
		"endpoints":              []map[string]any{},
	})
	if resp.StatusCode != 200 || pfA["ok"] != true {
		t.Fatalf("preflight A failed: %v", pfA)
	}
	chainPath := pfA["installed_chain_path"].(string)
	keyPath := pfA["installed_key_path"].(string)
	genA := pfA["cert_generation"].(string)

	cfgA := fmt.Sprintf(`{
		"inbounds": [{
			"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-a", "password": "SYNTH_A_PASS_12345678"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
		}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgA,
		"commit_sha":            "ra:gen-a",
		"generation":            "gen-20261214030101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             genA,
			"fqdn":                   fqdnA,
			"external_chain_relpath": "a/chain.pem",
			"external_key_relpath":   "a/key.pem",
		},
	})
	if resp.StatusCode != 200 || appA["ok"] != true {
		t.Fatalf("apply A failed: %v", appA)
	}

	// 2. Run draft preflight AND /v1/validate for Domain B, then CANCEL (never apply) -> Domain A MUST remain 100% intact!
	resp, pfB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdnB,
		"external_chain_relpath": "b/chain.pem",
		"external_key_relpath":   "b/key.pem",
		"endpoints":              []map[string]any{},
		"install_cert":           true,
	})
	if resp.StatusCode != 200 || pfB["ok"] != true || pfB["staged"] != true {
		t.Fatalf("preflight B failed: %v", pfB)
	}
	genB := pfB["cert_generation"].(string)

	// Validate candidate B with cert_binding without touching active/
	resp, valB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
		"config_json":           cfgA,
		"managed_remote_access": true,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             genB,
			"fqdn":                   fqdnB,
			"external_chain_relpath": "b/chain.pem",
			"external_key_relpath":   "b/key.pem",
		},
	})
	if resp.StatusCode != 200 || valB["ok"] != true {
		t.Fatalf("validate B with staged cert_binding failed: %v", valB)
	}

	// Verify active cert bytes, currentGen, and watchCfg STILL belong strictly to Domain A!
	activeChainNow, _ := os.ReadFile(chainPath)
	activeKeyNow, _ := os.ReadFile(keyPath)
	if !bytes.Equal(activeChainNow, certA.chainPEM) || !bytes.Equal(activeKeyNow, certA.keyPEM) {
		t.Fatal("draft preflight/validate for Domain B overwrote live Domain A active certificate files!")
	}
	stA := sup.certManager.StatusSummary()
	if stA.FQDN != fqdnA || stA.LeafSHA256 != certA.leafSHA256 || stA.Generation != genA {
		t.Fatalf("draft preflight mutated active currentGen: %+v", stA)
	}
	sup.certManager.mu.Lock()
	wcNow := sup.certManager.watchCfg
	sup.certManager.mu.Unlock()
	if wcNow == nil || wcNow.FQDN != fqdnA || wcNow.ExternalChainRelpath != "a/chain.pem" {
		t.Fatalf("draft preflight mutated online watchCfg: %+v", wcNow)
	}

	// 3. Apply with mismatched cert_binding (genB bound to wrong FQDN) -> MUST fail 422 RA_CERT_STAGED_MISMATCH
	resp, badBind := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgA,
		"commit_sha":            "ra:gen-bad-bind",
		"generation":            "gen-20261214030202-22222222",
		"managed_remote_access": true,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             genB,
			"fqdn":                   fqdnA, // MISMATCH!
			"external_chain_relpath": "b/chain.pem",
			"external_key_relpath":   "b/key.pem",
		},
	})
	if resp.StatusCode != 422 || badBind["error_code"] != "RA_CERT_STAGED_MISMATCH" {
		t.Fatalf("expected 422 RA_CERT_STAGED_MISMATCH, got (%d): %v", resp.StatusCode, badBind)
	}

	// 4. RefreshOnce stale candidate discard: hold applyMu while RefreshOnce reads certA2, concurrently
	// switch live watchCfg/currentGen to Domain B, then release applyMu -> RefreshOnce MUST discard stale candidate!
	_ = os.WriteFile(filepath.Join(certSource, "a", "chain.pem"), certA2.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "a", "key.pem"), certA2.keyPEM, 0o600)

	sup.applyMu.Lock()
	outcomeCh := make(chan CertRefreshOutcome, 1)
	go func() {
		outcomeCh <- sup.certManager.RefreshOnce(context.Background(), false)
	}()
	// Wait briefly so RefreshOnce snapshots watchCfg=Domain A, reads certA2, validates it, and blocks on applyMu
	time.Sleep(40 * time.Millisecond)

	// Simulate concurrent publish activating Domain B under applyMu
	snapB, _, prepErr := sup.certManager.PrepareApplyCertActivation(&RemoteAccessCertBinding{
		Mode: "external", Generation: genB, FQDN: fqdnB, ExternalChainRelpath: "b/chain.pem", ExternalKeyRelpath: "b/key.pem",
	}, nil, false)
	if prepErr != nil {
		sup.applyMu.Unlock()
		t.Fatalf("PrepareApplyCertActivation B failed: %v", prepErr)
	}
	if err := sup.certManager.CommitApplyCertActivation(snapB); err != nil {
		sup.applyMu.Unlock()
		t.Fatalf("CommitApplyCertActivation B failed: %v", err)
	}
	sup.applyMu.Unlock()

	staleOut := <-outcomeCh
	if !staleOut.OK || staleOut.Changed || staleOut.Mode != "stale_discarded" {
		t.Fatalf("expected stale_discarded after concurrent watchCfg update, got: %+v", staleOut)
	}
	activeAfterStale, _ := os.ReadFile(chainPath)
	if !bytes.Equal(activeAfterStale, certB.chainPEM) {
		t.Fatal("stale RefreshOnce overwrote concurrently activated Domain B certificate!")
	}
}

func TestP1_2_HalfWriteKeyFailureRestoresOldPairAndIntentRetainedUntilFullCommit(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "halfwrite.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 10 * time.Millisecond

	gen1 := ca.issueLeaf(t, 401, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen2 := ca.issueLeaf(t, 402, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen1.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen1.keyPEM, 0o600)

	tlsSrv := startDynamicTLSServer(t, gen1.tlsCert)
	resp, pf := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pf["ok"] != true {
		t.Fatalf("preflight failed: %v", pf)
	}
	chainPath := pf["installed_chain_path"].(string)
	keyPath := pf["installed_key_path"].(string)
	cfg := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-hw", "password": "SYNTH_HW_PASS_12345678"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)
	resp, app := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg, "commit_sha": "ra:hw-1", "generation": "gen-20261214040101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": pf["cert_generation"], "fqdn": fqdn,
			"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		},
	})
	if resp.StatusCode != 200 || app["ok"] != true {
		t.Fatalf("apply failed: %v", app)
	}
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatal("install intent should be cleared after successful apply commit")
	}

	// Case A: Inject failure specifically on active/key.pem AFTER active/chain.pem has already been replaced!
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen2.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen2.keyPEM, 0o600)
	chainWritten := false
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == chainPath {
			chainWritten = true
			return atomicWritePrivateFile(path, data, perm)
		}
		if path == keyPath {
			return fmt.Errorf("injected rename failure on active/key.pem")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	sup.certManager.mu.Unlock()

	outHalf := sup.certManager.RefreshOnce(context.Background(), true)
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = nil
	sup.certManager.mu.Unlock()

	if outHalf.OK || outHalf.ErrorCode != "RA_CERT_INSTALL_FAILED" || !chainWritten {
		t.Fatalf("expected RA_CERT_INSTALL_FAILED after key.pem half-write, got chainWritten=%v out=%+v", chainWritten, outHalf)
	}
	// Disk MUST be immediately restored to intact gen1 pair (passing tls.X509KeyPair)!
	diskC, _ := os.ReadFile(chainPath)
	diskK, _ := os.ReadFile(keyPath)
	if !bytes.Equal(diskC, gen1.chainPEM) || !bytes.Equal(diskK, gen1.keyPEM) {
		t.Fatal("half-write failure did NOT immediately restore previous active chain.pem + key.pem pair!")
	}
	if _, err := tls.X509KeyPair(diskC, diskK); err != nil {
		t.Fatalf("restored disk pair failed X509KeyPair: %v", err)
	}

	// Case B: Pointer commit (current.json) fails after hot-reload probe AND rollback restore also fails ->
	// MUST NOT silently succeed AND MUST retain .install_intent.json on disk for startup repair!
	tlsSrv.SwapCert(gen2.tlsCert)
	ptrPath := sup.cfg.TLSCurrentPointerPath()
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == ptrPath {
			return fmt.Errorf("injected disk full on current.json")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	sup.certManager.restoreWriteFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == ptrPath {
			return fmt.Errorf("injected disk full during rollback pointer restore")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	sup.certManager.mu.Unlock()

	outCommitFail := sup.certManager.RefreshOnce(context.Background(), true)
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = nil
	sup.certManager.restoreWriteFileFn = nil
	sup.certManager.mu.Unlock()

	if outCommitFail.OK || outCommitFail.ErrorCode != "RA_CERT_ROLLBACK_FAILED" {
		t.Fatalf("expected commit failure with failed rollback to report RA_CERT_ROLLBACK_FAILED, got: %+v", outCommitFail)
	}
	if !fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatal(".install_intent.json MUST remain on disk when commit/recovery fails!")
	}
	// Once fault clears, startup repairIncompleteInstallIntent() restores gen1 cleanly and clears intent.
	sup.certManager.repairIncompleteInstallIntent()
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatal("expected repairIncompleteInstallIntent to clear intent after clean recovery")
	}
	repairedC, _ := os.ReadFile(chainPath)
	if !bytes.Equal(repairedC, gen1.chainPEM) {
		t.Fatal("expected repairIncompleteInstallIntent to restore active chain.pem to committed gen1")
	}
}

func TestP1_3_ManualRefreshCanceledContextKeepsGatewayRunningAndCompletesRollback(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "cancel.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 25 * time.Millisecond

	gen1 := ca.issueLeaf(t, 501, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen2 := ca.issueLeaf(t, 502, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen1.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen1.keyPEM, 0o600)

	// Keep live TLS server pinned to gen1 so Phase 2 controlled restart MUST fail and trigger Phase 3 rollback!
	tlsSrv := startDynamicTLSServer(t, gen1.tlsCert)
	resp, pf := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pf["ok"] != true {
		t.Fatalf("preflight failed: %v", pf)
	}
	chainPath := pf["installed_chain_path"].(string)
	keyPath := pf["installed_key_path"].(string)
	cfg := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-c", "password": "SYNTH_CANCEL_PASS_123456"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)
	resp, app := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg, "commit_sha": "ra:cancel-1", "generation": "gen-20261214050101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": pf["cert_generation"], "fqdn": fqdn,
			"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		},
	})
	if resp.StatusCode != 200 || app["ok"] != true {
		t.Fatalf("apply failed: %v", app)
	}
	initialPID := sup.CurrentPID()

	// 1. Pre-mutation cancelled ctx exits early with ZERO side effects
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen2.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen2.keyPEM, 0o600)
	outPre := sup.certManager.RefreshOnce(preCtx, true)
	if outPre.OK || outPre.Mode != "canceled" || sup.CurrentPID() != initialPID {
		t.Fatalf("expected early cancel with untouched PID %d, got pid=%d out=%+v", initialPID, sup.CurrentPID(), outPre)
	}

	// 2. Mid-critical-section client disconnect (cancel reqCtx right as active/chain.pem is written!):
	// Gateway MUST NOT stop to PID 0 and MUST complete dual rollback cleanly using lifecycle-bounded ctx!
	reqCtx, reqCancel := context.WithCancel(context.Background())
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		err := atomicWritePrivateFile(path, data, perm)
		if path == chainPath {
			reqCancel() // Simulate HTTP/UDS client disconnecting mid-refresh!
		}
		return err
	}
	sup.certManager.mu.Unlock()

	outMid := sup.certManager.RefreshOnce(reqCtx, true)
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = nil
	sup.certManager.mu.Unlock()

	if outMid.OK || outMid.Mode != "rolled_back" || !outMid.RolledBack || outMid.ErrorCode != "RA_CERT_RELOAD_ROLLBACK" {
		t.Fatalf("mid-refresh client cancel broke dual rollback: %+v", outMid)
	}
	if pid := sup.CurrentPID(); pid <= 0 {
		t.Fatalf("mid-refresh client cancel left sing-box stopped (PID=%d)!", pid)
	}
	restoredChain, _ := os.ReadFile(chainPath)
	if !bytes.Equal(restoredChain, gen1.chainPEM) {
		t.Fatal("active chain.pem was not restored to gen1 after mid-refresh cancel rollback")
	}
}

func TestP1_4_MultiPortPureHysteria2CertRenewalAndRollback(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "hy2-multi.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 10 * time.Millisecond
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	gen1 := ca.issueLeaf(t, 601, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen2 := ca.issueLeaf(t, 602, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(75*24*time.Hour))
	gen3 := ca.issueLeaf(t, 603, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen1.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen1.keyPEM, 0o600)

	resp, pf := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pf["ok"] != true {
		t.Fatalf("preflight failed: %v", pf)
	}
	chainPath := pf["installed_chain_path"].(string)
	keyPath := pf["installed_key_path"].(string)

	// Two pure Hysteria2/QUIC listeners (NO TCP listeners at all!)
	cfgHy2 := fmt.Sprintf(`{
		"inbounds": [
			{"type": "hysteria2", "tag": "ra-hy1", "listen": "127.0.0.1", "listen_port": 34445,
			 "users": [{"name": "ra-u-h1", "password": "SYNTH_HY1_PASS_12345678"}],
			 "tls": {"enabled": true, "certificate_path": %q, "key_path": %q}},
			{"type": "hysteria2", "tag": "ra-hy2", "listen": "127.0.0.1", "listen_port": 34446,
			 "users": [{"name": "ra-u-h2", "password": "SYNTH_HY2_PASS_12345678"}],
			 "tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath, chainPath, keyPath)
	resp, app := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfgHy2, "commit_sha": "ra:hy2-multi", "generation": "gen-20261214060101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": pf["cert_generation"], "fqdn": fqdn,
			"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		},
	})
	if resp.StatusCode != 200 || app["ok"] != true {
		t.Fatalf("apply multi-hy2 failed: %v", app)
	}

	// 1. Renew cert to gen2 -> MUST succeed via controlled_restart with quic_unverified (NOT fail due to 2 listeners!)
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen2.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen2.keyPEM, 0o600)
	outRenew := sup.certManager.RefreshOnce(context.Background(), true)
	if !outRenew.OK || outRenew.Mode != "controlled_restart" || !outRenew.Restarted ||
		outRenew.VerificationStatus != "quic_unverified" || outRenew.LeafSHA256 != gen2.leafSHA256 {
		t.Fatalf("expected 2-port pure Hysteria2 renewal success with quic_unverified, got: %+v", outRenew)
	}

	// 2. Force Phase 2 commit failure on gen3 -> Phase 3 rollback MUST succeed using the same pure-QUIC criterion
	// (RolledBack=true, RA_CERT_RELOAD_ROLLBACK, NOT RA_CERT_ROLLBACK_FAILED!)
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen3.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen3.keyPEM, 0o600)
	ptrPath := sup.cfg.TLSCurrentPointerPath()
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == ptrPath {
			return fmt.Errorf("injected pointer commit error on gen3")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	sup.certManager.mu.Unlock()

	outRB := sup.certManager.RefreshOnce(context.Background(), true)
	sup.certManager.mu.Lock()
	sup.certManager.writeFileFn = nil
	sup.certManager.mu.Unlock()

	if outRB.OK || outRB.Mode != "rolled_back" || !outRB.RolledBack ||
		outRB.ErrorCode != "RA_CERT_RELOAD_ROLLBACK" || outRB.VerificationStatus != "quic_unverified" {
		t.Fatalf("expected 2-port pure Hysteria2 rollback success (not RA_CERT_ROLLBACK_FAILED), got: %+v", outRB)
	}
	restoredC, _ := os.ReadFile(chainPath)
	if !bytes.Equal(restoredC, gen2.chainPEM) {
		t.Fatal("expected multi-hy2 rollback to restore active chain.pem to gen2")
	}
}

func TestP1_5_RunningLegacyVmessSamePortTakeoverPreflight(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "takeover.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	gen1 := ca.issueLeaf(t, 701, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen1.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen1.keyPEM, 0o600)

	// Occupy a real TCP port on 127.0.0.1 to simulate the running legacy vmess-in listener
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busyLn.Close() })
	busyPort := busyLn.Addr().(*net.TCPAddr).Port

	// Apply an active config with unmanaged legacy vmess-in bound to busyPort
	legacyCfg := fmt.Sprintf(`{
		"inbounds": [
			{"type": "vmess", "tag": "vmess-in", "listen": "127.0.0.1", "listen_port": %d,
			 "users": [{"name": "legacy-u", "uuid": "11112222-3333-4444-8555-666677778888", "alterId": 0}]}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, busyPort)
	resp, app := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": legacyCfg, "commit_sha": "legacy-base", "verify_timeout_sec": 3,
	})
	if resp.StatusCode != 200 || app["ok"] != true {
		t.Fatalf("apply legacy config failed: %v", app)
	}

	// 1. Preflight WITHOUT legacy_takeover MUST fail RA_PORT_UNAVAILABLE
	resp, pfNoTO := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "vmess", "protocol": "vmess", "bind_address": "127.0.0.1", "listen_port": busyPort, "family": "ipv4"},
		},
	})
	if resp.StatusCode != 200 || pfNoTO["ok"] != false || pfNoTO["error_code"] != "RA_PORT_UNAVAILABLE" {
		t.Fatalf("expected RA_PORT_UNAVAILABLE without legacy_takeover, got: %v", pfNoTO)
	}

	// 2. Preflight WITH spoofed/wrong legacy_takeover tag MUST STILL fail RA_PORT_UNAVAILABLE
	resp, pfWrongTO := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "vmess", "protocol": "vmess", "bind_address": "127.0.0.1", "listen_port": busyPort, "family": "ipv4"},
		},
		"legacy_takeover": map[string]any{
			"taken_over": true, "source_tag": "other-in", "source_protocol": "vmess",
			"source_bind_address": "127.0.0.1", "source_listen_port": busyPort, "suppress_legacy_inbound": true,
		},
	})
	if resp.StatusCode != 200 || pfWrongTO["ok"] != false || pfWrongTO["error_code"] != "RA_PORT_UNAVAILABLE" {
		t.Fatalf("expected RA_PORT_UNAVAILABLE for mismatched takeover tag, got: %v", pfWrongTO)
	}

	// 3. Preflight WITH verified legacy_takeover matching active vmess-in MUST PASS with owned_by_legacy_takeover=true!
	resp, pfOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "vmess", "protocol": "vmess", "bind_address": "127.0.0.1", "listen_port": busyPort, "family": "ipv4"},
		},
		"legacy_takeover": map[string]any{
			"taken_over": true, "source_tag": "vmess-in", "source_protocol": "vmess",
			"source_bind_address": "127.0.0.1", "source_listen_port": busyPort, "suppress_legacy_inbound": true,
		},
	})
	if resp.StatusCode != 200 || pfOK["ok"] != true {
		t.Fatalf("expected preflight to succeed for verified same-port legacy takeover, got: %v", pfOK)
	}
	ports := pfOK["ports"].([]any)
	p0 := ports[0].(map[string]any)
	if p0["available"] != true || p0["owned_by_legacy_takeover"] != true {
		t.Fatalf("expected available=true and owned_by_legacy_takeover=true, got: %v", p0)
	}
}

// ---------------- R2-Review Final 4 P1 Exact Reproduction Regression Tests ----------------

func TestR2_P1_1_CrashRecoveryUnifiedCommitPointBeforeAndAfterCurrentJson(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdnA := "crash-a.example.test"
	fqdnB := "crash-b.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "a"), 0o700)
	_ = os.MkdirAll(filepath.Join(certSource, "b"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 801, fqdnA, []string{fqdnA}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	certB := ca.issueLeaf(t, 802, fqdnB, []string{fqdnB}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "a", "chain.pem"), certA.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "a", "key.pem"), certA.keyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "b", "chain.pem"), certB.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "b", "key.pem"), certB.keyPEM, 0o600)

	// === Crash Point 1: First enable crashes AFTER writing active/ + new config.json, BEFORE current.json commit ===
	baseCfg := `{"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":17890}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	if err := os.WriteFile(sup.cfg.ConfigPath, []byte(baseCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sup.loadConfigMetadata(sup.cfg.ConfigPath); err != nil {
		t.Fatal(err)
	}
	sup.commitLoadedMetadata(false)

	resp, pfA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdnA, "external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pfA["ok"] != true {
		t.Fatalf("preflight A failed: %v", pfA)
	}
	genA := pfA["cert_generation"].(string)
	chainPath := pfA["installed_chain_path"].(string)
	keyPath := pfA["installed_key_path"].(string)

	cfgA := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": 34443,
			"users": [{"name": "ra-u-a", "password": "SYNTH_CRASH_A_PASS_1234"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	// Simulate partial apply crashing BEFORE current.json commit:
	// PrepareApplyCertActivation writes intent + prev_config_backup + active/ files, then new ConfigPath is written, then CRASH!
	prevSnap := &configSnapshot{raw: []byte(baseCfg), commit: "base-0"}
	if _, _, err := sup.certManager.PrepareApplyCertActivation(&RemoteAccessCertBinding{
		Mode: "external", Generation: genA, FQDN: fqdnA, ExternalChainRelpath: "a/chain.pem", ExternalKeyRelpath: "a/key.pem",
	}, prevSnap, true); err != nil {
		t.Fatalf("PrepareApplyCertActivation failed: %v", err)
	}
	if err := writeSnapshot(sup.cfg.ConfigPath, sup.cfg.CommitMetaPath(), configSnapshot{raw: []byte(cfgA), commit: "ra:uncommitted-a"}); err != nil {
		t.Fatal(err)
	}

	// Simulate restart with a fresh Supervisor + Initialize(ctx):
	// MUST synchronously roll back BOTH ConfigPath (to baseCfg) AND active/ certs (deleted) with ZERO RA_CERT_MISSING!
	supRestart1 := NewSupervisor(sup.cfg, NewLogBuffer(64), nil)
	if err := supRestart1.Initialize(context.Background()); err != nil {
		t.Fatalf("restart after pre-commit crash failed Initialize: %v", err)
	}
	recoveredCfg1, err := os.ReadFile(sup.cfg.ConfigPath)
	if err != nil || !bytes.Equal(recoveredCfg1, []byte(baseCfg)) {
		t.Fatalf("expected ConfigPath rolled back to baseCfg on pre-commit crash, got: %q (err=%v)", string(recoveredCfg1), err)
	}
	if fileExists(chainPath) || fileExists(keyPath) {
		t.Fatal("expected uncommitted active cert files to be removed on first-enable pre-commit crash")
	}
	if fileExists(supRestart1.certManager.activeInstallIntentPath()) {
		t.Fatal("expected .install_intent.json to be cleared after clean pre-commit rollback recovery")
	}
	// Verify recovered config validates cleanly (no RA_CERT_MISSING!)
	valRecovered1 := supRestart1.ValidateConfigWithOptions(context.Background(), string(recoveredCfg1), false, false, nil)
	if !valRecovered1.OK {
		t.Fatalf("expected recovered base config to validate cleanly, got: %+v", valRecovered1)
	}

	// === Crash Point 2: A -> B switch crashes AFTER current.json commits genB, BEFORE watch_config.json updates ===
	// First commit Domain A cleanly
	tlsSrv := startDynamicTLSServer(t, certA.tlsCert)
	cfgALive := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-a", "password": "SYNTH_CRASH_A_PASS_1234"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)
	sup.certManager.ReloadPersistedState()
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfgALive, "commit_sha": "ra:a-live", "generation": "gen-20261214080101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": genA, "fqdn": fqdnA,
			"external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem",
		},
	})
	if resp.StatusCode != 200 || appA["ok"] != true {
		t.Fatalf("apply A failed: %v", appA)
	}

	// Stage Domain B
	resp, pfB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdnB, "external_chain_relpath": "b/chain.pem", "external_key_relpath": "b/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pfB["ok"] != true {
		t.Fatalf("preflight B failed: %v", pfB)
	}
	genB := pfB["cert_generation"].(string)
	cfgBLive := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-b", "password": "SYNTH_CRASH_B_PASS_5678"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)

	// Simulate A -> B crashing right AFTER current.json commits genB and BEFORE watch_config.json is written!
	snapB, _, err := sup.certManager.PrepareApplyCertActivation(&RemoteAccessCertBinding{
		Mode: "external", Generation: genB, FQDN: fqdnB, ExternalChainRelpath: "b/chain.pem", ExternalKeyRelpath: "b/key.pem",
	}, &configSnapshot{raw: []byte(cfgALive), commit: "ra:a-live"}, true)
	if err != nil {
		t.Fatalf("PrepareApplyCertActivation B failed: %v", err)
	}
	if err := writeSnapshot(sup.cfg.ConfigPath, sup.cfg.CommitMetaPath(), configSnapshot{raw: []byte(cfgBLive), commit: "ra:b-committed"}); err != nil {
		t.Fatal(err)
	}
	// Commit current.json = genB (SINGLE COMMIT POINT!), leaving watch_config.json STILL pointing to Domain A + intent open!
	if err := sup.certManager.commitCurrentPointer(snapB.CandidateRec); err != nil {
		t.Fatal(err)
	}
	if wcPre := sup.certManager.readDiskWatchConfig(); wcPre == nil || wcPre.FQDN != fqdnA {
		t.Fatalf("expected watch_config.json to still be Domain A before simulated restart, got: %+v", wcPre)
	}

	// Simulate restart with fresh Supervisor + Initialize(ctx):
	// MUST roll forward watch_config.json to Domain B and align all 4 artifacts (config, active cert, current.json, watch_config.json)!
	supRestart2 := NewSupervisor(sup.cfg, NewLogBuffer(64), nil)
	if err := supRestart2.Initialize(context.Background()); err != nil {
		t.Fatalf("restart after post-commit crash failed Initialize: %v", err)
	}
	if fileExists(supRestart2.certManager.activeInstallIntentPath()) {
		t.Fatal("expected .install_intent.json cleared after clean post-commit roll-forward")
	}
	wcAfter := supRestart2.certManager.readDiskWatchConfig()
	if wcAfter == nil || wcAfter.FQDN != fqdnB || wcAfter.ExternalChainRelpath != "b/chain.pem" {
		t.Fatalf("expected watch_config.json rolled forward to Domain B, got: %+v", wcAfter)
	}
	curAfter := supRestart2.certManager.readDiskCurrentGen()
	if curAfter == nil || curAfter.Generation != genB {
		t.Fatalf("expected current.json == genB, got: %+v", curAfter)
	}
	activeCAfter, _ := os.ReadFile(chainPath)
	if !bytes.Equal(activeCAfter, certB.chainPEM) {
		t.Fatal("expected active/chain.pem aligned with genB after post-commit roll-forward")
	}
	cfgAfter, _ := os.ReadFile(sup.cfg.ConfigPath)
	if !bytes.Equal(cfgAfter, []byte(cfgBLive)) {
		t.Fatal("expected config.json aligned with Domain B after post-commit roll-forward")
	}
}

func TestR2_P1_2_ApplyRejectsActiveModeATLSWithoutCertBinding(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdnA := "active-a.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "a"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 811, fqdnA, []string{fqdnA}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "a", "chain.pem"), certA.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "a", "key.pem"), certA.keyPEM, 0o600)

	tlsSrv := startDynamicTLSServer(t, certA.tlsCert)
	resp, pfA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdnA, "external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pfA["ok"] != true {
		t.Fatalf("preflight A failed: %v", pfA)
	}
	chainPath := pfA["installed_chain_path"].(string)
	keyPath := pfA["installed_key_path"].(string)
	cfg := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-a", "password": "SYNTH_BIND_PASS_123456"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)

	// Activate Domain A cleanly first so active/chain.pem & active/key.pem exist on disk!
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg, "commit_sha": "ra:bind-a", "generation": "gen-20261214081101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": pfA["cert_generation"], "fqdn": fqdnA,
			"external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem",
		},
	})
	if resp.StatusCode != 200 || appA["ok"] != true {
		t.Fatalf("apply A failed: %v", appA)
	}

	// Attempt /v1/apply referencing active Mode A TLS paths WITHOUT cert_binding -> MUST reject 422 RA_CERT_BINDING_REQUIRED!
	resp, noBind := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg, "commit_sha": "ra:bypass-no-binding", "generation": "gen-20261214081102-22222222",
		"managed_remote_access": true, "verify_timeout_sec": 3,
	})
	if resp.StatusCode != 422 || noBind["error_code"] != "RA_CERT_BINDING_REQUIRED" {
		t.Fatalf("expected 422 RA_CERT_BINDING_REQUIRED when omitting cert_binding on active Mode A paths, got (%d): %v", resp.StatusCode, noBind)
	}

	// Attempt /v1/validate with empty cert_binding.generation -> MUST also fail RA_CERT_BINDING_REQUIRED!
	resp, emptyBind := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
		"config_json": cfg, "managed_remote_access": true,
		"cert_binding": map[string]any{"mode": "external", "fqdn": "domain-b.example.test", "generation": ""},
	})
	if resp.StatusCode != 200 || emptyBind["ok"] != false || emptyBind["error_code"] != "RA_CERT_BINDING_REQUIRED" {
		t.Fatalf("expected RA_CERT_BINDING_REQUIRED for empty cert_binding.generation, got (%d): %v", resp.StatusCode, emptyBind)
	}
}

func TestR2_P1_3_SameSecondSameSourceConcurrentRefreshDiscardsStaleA2AfterA3Commit(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	// Freeze A1 through A3 in one second within the freshly issued test CA's validity.
	fixedNow := time.Now().UTC().Truncate(time.Second)
	fqdn := "same-sec.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 10 * time.Millisecond
	sup.certManager.nowFunc = func() time.Time { return fixedNow }
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA1 := ca.issueLeaf(t, 821, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, fixedNow.Add(-time.Hour), fixedNow.Add(60*24*time.Hour))
	certA2 := ca.issueLeaf(t, 822, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, fixedNow.Add(-time.Hour), fixedNow.Add(70*24*time.Hour))
	certA3 := ca.issueLeaf(t, 823, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, fixedNow.Add(-time.Hour), fixedNow.Add(90*24*time.Hour))

	writeExt := func(b testCertBundle) {
		_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), b.chainPEM, 0o600)
		_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), b.keyPEM, 0o600)
	}
	writeExt(certA1)

	tlsSrv := startDynamicTLSServer(t, certA1.tlsCert)
	resp, pf1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pf1["ok"] != true {
		t.Fatalf("preflight A1 failed: %v", pf1)
	}
	chainPath := pf1["installed_chain_path"].(string)
	keyPath := pf1["installed_key_path"].(string)
	cfg := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-s", "password": "SYNTH_SEC_PASS_1234567"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)
	resp, app1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfg, "commit_sha": "ra:sec-1", "generation": "gen-20261214082101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": pf1["cert_generation"], "fqdn": fqdn,
			"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		},
	})
	if resp.StatusCode != 200 || app1["ok"] != true {
		t.Fatalf("apply A1 failed: %v", app1)
	}

	// External source moves to A2; hold applyMu so RefreshOnce #1 reads A2 (with preLockGenID=A1) and blocks on applyMu!
	writeExt(certA2)
	sup.applyMu.Lock()
	staleResCh := make(chan CertRefreshOutcome, 1)
	go func() {
		staleResCh <- sup.certManager.RefreshOnce(context.Background(), false)
	}()
	time.Sleep(40 * time.Millisecond)

	// Within the EXACT SAME SECOND and on the EXACT SAME SOURCE, external source updates to A3 and A3 is committed!
	writeExt(certA3)
	valA3 := validateCertKeyPair(certA3.chainPEM, certA3.keyPEM, fqdn, fixedNow, ca.pool)
	recA3, err := sup.certManager.stageGenerationFiles(certA3.chainPEM, certA3.keyPEM, fqdn, "home/chain.pem", "home/key.pem", valA3)
	if err != nil {
		sup.applyMu.Unlock()
		t.Fatalf("stage A3 failed: %v", err)
	}
	if _, err := sup.certManager.installActiveCertPairAtomic(certA3.chainPEM, certA3.keyPEM, certA1.chainPEM, certA1.keyPEM); err != nil {
		sup.applyMu.Unlock()
		t.Fatalf("install A3 failed: %v", err)
	}
	if err := sup.certManager.commitCurrentPointer(recA3); err != nil {
		sup.applyMu.Unlock()
		t.Fatalf("commit A3 failed: %v", err)
	}
	tlsSrv.SwapCert(certA3.tlsCert)
	// Same watchCfg UpdatedAt (same fixedNow second!), SAME source path!
	_ = sup.certManager.saveWatchConfig(CertWatchConfig{
		Mode: "external", FQDN: fqdn, ExternalChainRelpath: "home/chain.pem", ExternalKeyRelpath: "home/key.pem",
	})
	sup.applyMu.Unlock()

	staleOut := <-staleResCh
	if !staleOut.OK || staleOut.Changed || staleOut.Mode != "stale_discarded" || staleOut.LeafSHA256 != certA3.leafSHA256 {
		t.Fatalf("expected stale A2 refresh to detect genID change and discard without downgrading A3, got: %+v", staleOut)
	}
	activeChainNow, _ := os.ReadFile(chainPath)
	if !bytes.Equal(activeChainNow, certA3.chainPEM) {
		t.Fatal("stale concurrent RefreshOnce regressed active certificate from A3 back to A2!")
	}
}

func TestR2_P1_4_PreflightAllowsSamePortManagedRenameAndRejectsConflicts(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "rename-port.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	gen1 := ca.issueLeaf(t, 831, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen1.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen1.keyPEM, 0o600)

	// Occupy a real TCP port on 127.0.0.1 representing active managed ra-main
	raBusyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raBusyLn.Close() })
	raPort := raBusyLn.Addr().(*net.TCPAddr).Port

	// Occupy a second TCP port representing an UNRELATED external process
	extBusyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = extBusyLn.Close() })
	extPort := extBusyLn.Addr().(*net.TCPAddr).Port

	// Pick a third genuinely free port
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	// Stage cert and activate ra-main on raPort
	resp, pf0 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pf0["ok"] != true {
		t.Fatalf("preflight 0 failed: %v", pf0)
	}
	cfgMain := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d,
			"users": [{"name": "ra-u-m", "password": "SYNTH_REN_PASS_1234567"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, raPort, pf0["installed_chain_path"], pf0["installed_key_path"])
	resp, app0 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfgMain, "commit_sha": "ra:main-1", "generation": "gen-20261214083101-11111111",
		"managed_remote_access": true, "verify_timeout_sec": 3,
		"cert_binding": map[string]any{
			"mode": "external", "generation": pf0["cert_generation"], "fqdn": fqdn,
			"external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		},
	})
	if resp.StatusCode != 200 || app0["ok"] != true {
		t.Fatalf("apply ra-main failed: %v", app0)
	}

	// 1. Rename ra-main -> ra-renamed on the EXACT same busy port raPort -> MUST PASS (owned_by_ra=true)!
	resp, pfRename := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "renamed", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": raPort, "family": "ipv4"},
		},
	})
	if resp.StatusCode != 200 || pfRename["ok"] != true {
		t.Fatalf("expected same-port managed rename ra-main -> ra-renamed to pass preflight, got: %v", pfRename)
	}
	rp0 := pfRename["ports"].([]any)[0].(map[string]any)
	if rp0["available"] != true || rp0["owned_by_ra"] != true {
		t.Fatalf("expected available=true & owned_by_ra=true on managed rename, got: %v", rp0)
	}

	// 2. Move ra-main to freePort while ra-renamed takes raPort -> MUST ALSO PASS!
	resp, pfSwap := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": freePort, "family": "ipv4"},
			{"id": "renamed", "protocol": "vmess", "bind_address": "127.0.0.1", "listen_port": raPort, "family": "ipv4"},
		},
	})
	if resp.StatusCode != 200 || pfSwap["ok"] != true {
		t.Fatalf("expected moving ra-main + placing ra-renamed on raPort to pass, got: %v", pfSwap)
	}

	// 3. Internal duplicate collision: BOTH ra-main AND ra-renamed claim raPort -> MUST FAIL RA_PORT_UNAVAILABLE!
	resp, pfDup := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": raPort, "family": "ipv4"},
			{"id": "renamed", "protocol": "vmess", "bind_address": "127.0.0.1", "listen_port": raPort, "family": "ipv4"},
		},
	})
	if resp.StatusCode != 200 || pfDup["ok"] != false || pfDup["error_code"] != "RA_PORT_UNAVAILABLE" {
		t.Fatalf("expected RA_PORT_UNAVAILABLE for duplicate candidate port binding, got: %v", pfDup)
	}

	// 4. External unrelated busy port (extPort) -> MUST FAIL RA_PORT_UNAVAILABLE!
	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "renamed", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": extPort, "family": "ipv4"},
		},
	})
	if resp.StatusCode != 200 || pfExt["ok"] != false || pfExt["error_code"] != "RA_PORT_UNAVAILABLE" {
		t.Fatalf("expected RA_PORT_UNAVAILABLE for external busy port, got: %v", pfExt)
	}
}

func TestR3_P1_2_CrashBetweenCertRollbackAndConfigRestoreRecoversCleanly(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdnA := "rollback-crash.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "a"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 901, fqdnA, []string{fqdnA}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "a", "chain.pem"), certA.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "a", "key.pem"), certA.keyPEM, 0o600)

	// First-enable fixture: clean base config.json with NO prior ra-* inbounds and NO prior active certs
	baseCfg := `{"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":17890}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	if err := os.WriteFile(sup.cfg.ConfigPath, []byte(baseCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sup.loadConfigMetadata(sup.cfg.ConfigPath); err != nil {
		t.Fatal(err)
	}
	sup.commitLoadedMetadata(false)

	resp, pfA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdnA, "external_chain_relpath": "a/chain.pem", "external_key_relpath": "a/key.pem",
		"endpoints": []map[string]any{},
	})
	if resp.StatusCode != 200 || pfA["ok"] != true {
		t.Fatalf("preflight A failed: %v", pfA)
	}
	genA := pfA["cert_generation"].(string)
	chainPath := pfA["installed_chain_path"].(string)
	keyPath := pfA["installed_key_path"].(string)

	candCfg := fmt.Sprintf(`{
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": 34445,
			"users": [{"name": "ra-u-rb", "password": "SYNTH_RB_CRASH_PASS_999"}],
			"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	// Step A: PrepareApplyCertActivation writes .install_intent.json, .prev_config.backup.json, active/{chain,key}.pem,
	// then candidate config.json is written.
	prevSnap := &configSnapshot{raw: []byte(baseCfg), commit: "base-clean-0"}
	certSnap, errCode, err := sup.certManager.PrepareApplyCertActivation(&RemoteAccessCertBinding{
		Mode: "external", Generation: genA, FQDN: fqdnA, ExternalChainRelpath: "a/chain.pem", ExternalKeyRelpath: "a/key.pem",
	}, prevSnap, true)
	if err != nil {
		t.Fatalf("PrepareApplyCertActivation failed (%s): %v", errCode, err)
	}
	if err := writeSnapshot(sup.cfg.ConfigPath, sup.cfg.CommitMetaPath(), configSnapshot{raw: []byte(candCfg), commit: "ra:cand-fail"}); err != nil {
		t.Fatal(err)
	}

	// Step B: Auto-rollback calls RollbackApplyCertActivation FIRST, removing uncommitted active/{chain,key}.pem.
	// CRITICAL INVARIANT: .install_intent.json AND .prev_config.backup.json MUST STILL REMAIN ON DISK!
	if !sup.certManager.RollbackApplyCertActivation(certSnap) {
		t.Fatal("expected RollbackApplyCertActivation to succeed")
	}
	if fileExists(chainPath) || fileExists(keyPath) {
		t.Fatal("expected uncommitted active cert files removed during RollbackApplyCertActivation")
	}
	intentPath := sup.certManager.activeInstallIntentPath()
	backupPath := sup.certManager.prevConfigBackupPath()
	if !fileExists(intentPath) {
		t.Fatal("CRITICAL REGRESSION: RollbackApplyCertActivation prematurely cleared .install_intent.json before restoreSnapshot!")
	}
	if !fileExists(backupPath) {
		t.Fatal("CRITICAL REGRESSION: RollbackApplyCertActivation prematurely cleared .prev_config.backup.json before restoreSnapshot!")
	}

	// Step C: Simulate abrupt process crash RIGHT HERE (after RollbackApplyCertActivation, BEFORE restoreSnapshot)!
	// ConfigPath on disk STILL contains candCfg referencing missing active/chain.pem!
	// Restarting a fresh Supervisor + Initialize(ctx) MUST recover back to baseCfg with ZERO RA_CERT_MISSING!
	supRestart := NewSupervisor(sup.cfg, NewLogBuffer(64), nil)
	if err := supRestart.Initialize(context.Background()); err != nil {
		t.Fatalf("Supervisor.Initialize after crash between cert rollback and config restore failed: %v", err)
	}
	recoveredCfg, err := os.ReadFile(sup.cfg.ConfigPath)
	if err != nil || !bytes.Equal(recoveredCfg, []byte(baseCfg)) {
		t.Fatalf("expected ConfigPath restored to baseCfg after crash recovery, got: %q (err=%v)", string(recoveredCfg), err)
	}
	if fileExists(chainPath) || fileExists(keyPath) {
		t.Fatal("expected active cert files absent after clean first-enable crash recovery")
	}
	if fileExists(intentPath) || fileExists(backupPath) {
		t.Fatal("expected .install_intent.json and .prev_config.backup.json cleared ONLY after full recovery completed")
	}
	valRecovered := supRestart.ValidateConfigWithOptions(context.Background(), string(recoveredCfg), false, false, nil)
	if !valRecovered.OK || valRecovered.ErrorCode == "RA_CERT_MISSING" {
		t.Fatalf("expected recovered base config to validate cleanly with zero RA_CERT_MISSING, got: %+v", valRecovered)
	}

	// Step D: Also verify normal full rollback path (FinalizeApplyCertRollback rejects incomplete config restore,
	// then succeeds and clears intent/backup ONLY after config.json matches prevSnap).
	supRestart.certManager.rootCAs = ca.pool
	certSnap2, _, err := supRestart.certManager.PrepareApplyCertActivation(&RemoteAccessCertBinding{
		Mode: "external", Generation: genA, FQDN: fqdnA, ExternalChainRelpath: "a/chain.pem", ExternalKeyRelpath: "a/key.pem",
	}, prevSnap, true)
	if err != nil {
		t.Fatalf("second PrepareApplyCertActivation failed: %v", err)
	}
	if err := writeSnapshot(sup.cfg.ConfigPath, sup.cfg.CommitMetaPath(), configSnapshot{raw: []byte(candCfg), commit: "ra:cand-fail-2"}); err != nil {
		t.Fatal(err)
	}
	if !supRestart.certManager.RollbackApplyCertActivation(certSnap2) {
		t.Fatal("second RollbackApplyCertActivation failed")
	}
	// Before config.json is restored, FinalizeApplyCertRollback MUST return false and preserve intent/backup!
	if supRestart.certManager.FinalizeApplyCertRollback(certSnap2, prevSnap.raw, "") {
		t.Fatal("expected FinalizeApplyCertRollback to refuse cleanup while config.json still holds failed candidate")
	}
	if !fileExists(intentPath) || !fileExists(backupPath) {
		t.Fatal("expected intent & backup preserved when FinalizeApplyCertRollback detects unrestored config.json")
	}
	// Once config.json is restored, FinalizeApplyCertRollback MUST return true and clear intent & backup!
	if err := writeSnapshot(sup.cfg.ConfigPath, sup.cfg.CommitMetaPath(), *prevSnap); err != nil {
		t.Fatal(err)
	}
	if !supRestart.certManager.FinalizeApplyCertRollback(certSnap2, prevSnap.raw, "") {
		t.Fatal("expected FinalizeApplyCertRollback to succeed once config + certs + pointers match")
	}
	if fileExists(intentPath) || fileExists(backupPath) {
		t.Fatal("expected intent & backup removed once FinalizeApplyCertRollback succeeds")
	}
}

// ---------------- Phase 2B-Core Managed Certificate UDS Tests ----------------

func TestManagedCertStageAndInstallUDSOnlyBoundsAndValidation(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	otherCA := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "managed.example.test"

	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	validCert := ca.issueLeaf(t, 501, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	// 1. HTTP transport MUST be rejected with 403 RA_UDS_ONLY for BOTH stage-managed and install-managed
	tcpSrv := httptest.NewServer(srv.Handler(transportHTTP))
	t.Cleanup(tcpSrv.Close)
	for _, epPath := range []string{"/v1/remote-access/certs/stage-managed", "/v1/remote-access/certs/install-managed"} {
		req, _ := http.NewRequest(http.MethodPost, tcpSrv.URL+epPath, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("http %s failed: %v", epPath, err)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden || body["error_code"] != "RA_UDS_ONLY" {
			t.Fatalf("expected HTTP 403 RA_UDS_ONLY on %s, got (%d): %v", epPath, r.StatusCode, body)
		}
	}

	// 2. Oversized payload (> 256 KiB) MUST be rejected with 413 RA_CERT_PAYLOAD_TOO_LARGE
	oversized := strings.Repeat("A", maxManagedCertRequestBytes+1024)
	for _, epPath := range []string{"/v1/remote-access/certs/stage-managed", "/v1/remote-access/certs/install-managed"} {
		resp, body := doAuthedJSON(t, udsClient, http.MethodPost, epPath, token, map[string]any{
			"fqdn":      fqdn,
			"chain_pem": oversized,
			"key_pem":   string(validCert.keyPEM),
		})
		if resp.StatusCode != http.StatusRequestEntityTooLarge || body["error_code"] != "RA_CERT_PAYLOAD_TOO_LARGE" {
			t.Fatalf("expected 413 RA_CERT_PAYLOAD_TOO_LARGE on %s, got (%d): %v", epPath, resp.StatusCode, body)
		}
	}

	// 3. Unknown / traversal fields (e.g. external_chain_relpath) MUST be rejected with 400
	resp, badField := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":                   fqdn,
		"chain_pem":              string(validCert.chainPEM),
		"key_pem":                string(validCert.keyPEM),
		"external_chain_relpath": "../etc/passwd",
	})
	if resp.StatusCode != http.StatusBadRequest || badField["ok"] != false {
		t.Fatalf("expected unknown field external_chain_relpath to fail 400, got (%d): %v", resp.StatusCode, badField)
	}

	// 4. Staging source_generation MUST be rejected with 422 RA_ACME_STAGING_CERT_FORBIDDEN
	for _, epPath := range []string{"/v1/remote-access/certs/stage-managed", "/v1/remote-access/certs/install-managed"} {
		resp, stgRes := doAuthedJSON(t, udsClient, http.MethodPost, epPath, token, map[string]any{
			"fqdn":              fqdn,
			"chain_pem":         string(validCert.chainPEM),
			"key_pem":           string(validCert.keyPEM),
			"source_generation": "acme-stg-20261214010101-deadbeef",
		})
		if resp.StatusCode != http.StatusUnprocessableEntity || stgRes["error_code"] != "RA_ACME_STAGING_CERT_FORBIDDEN" {
			t.Fatalf("expected staging source_generation rejected 422 RA_ACME_STAGING_CERT_FORBIDDEN on %s, got (%d): %v", epPath, resp.StatusCode, stgRes)
		}
	}

	// 5. Strict X.509 rejections: CN-only, expired, untrusted chain, key mismatch
	cnOnly := ca.issueLeaf(t, 502, fqdn, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	expired := ca.issueLeaf(t, 503, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-10*24*time.Hour), now.Add(-time.Hour))
	wrongChain := otherCA.issueLeaf(t, 504, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	otherLeaf := ca.issueLeaf(t, 505, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	badCases := []struct {
		name     string
		chainPEM []byte
		keyPEM   []byte
		wantCode string
	}{
		{"cn_only", cnOnly.chainPEM, cnOnly.keyPEM, "RA_CERT_SAN_MISSING"},
		{"expired", expired.chainPEM, expired.keyPEM, "RA_CERT_EXPIRED"},
		{"wrong_chain", wrongChain.chainPEM, wrongChain.keyPEM, "RA_CERT_CHAIN_INVALID"},
		{"key_mismatch", validCert.chainPEM, otherLeaf.keyPEM, "RA_CERT_KEY_MISMATCH"},
	}
	for _, tc := range badCases {
		resp, body := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
			"fqdn":              fqdn,
			"chain_pem":         string(tc.chainPEM),
			"key_pem":           string(tc.keyPEM),
			"source_generation": "acme-prod-20261214010101-11223344",
		})
		if resp.StatusCode != http.StatusUnprocessableEntity || body["ok"] != false || body["error_code"] != tc.wantCode {
			t.Fatalf("case %s: expected 422 %s, got (%d): %v", tc.name, tc.wantCode, resp.StatusCode, body)
		}
	}

	// 6. Valid stage-managed writes ONLY into SECRETS_DIR/tls/staged/<gen>/{chain,key,meta} (0600)
	//    and NEVER creates or disturbs active/ or current.json or watch_config.json!
	resp, okStage := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(validCert.chainPEM),
		"key_pem":           string(validCert.keyPEM),
		"source_generation": "acme-prod-20261214010101-aabbccdd",
		"endpoints":         []map[string]any{},
	})
	if resp.StatusCode != http.StatusOK || okStage["ok"] != true {
		t.Fatalf("expected valid stage-managed 200 ok, got (%d): %v", resp.StatusCode, okStage)
	}
	candGen := okStage["candidate_generation"].(string)
	if candGen == "" || okStage["leaf_sha256"] != validCert.leafSHA256 {
		t.Fatalf("unexpected stage-managed metadata: %v", okStage)
	}
	stagedDir := filepath.Join(sup.cfg.TLSStagedDir(), candGen)
	for _, fn := range []string{"chain.pem", "key.pem", "meta.json"} {
		st, err := os.Stat(filepath.Join(stagedDir, fn))
		if err != nil {
			t.Fatalf("expected staged file %s to exist: %v", fn, err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected staged file %s perm 0600, got %o", fn, st.Mode().Perm())
		}
	}
	if fileExists(sup.cfg.TLSActiveChainPath()) || fileExists(sup.cfg.TLSCurrentPointerPath()) || fileExists(sup.cfg.TLSWatchConfigPath()) {
		t.Fatalf("stage-managed MUST NOT mutate active/, current.json, or watch_config.json")
	}

	// 7. GET /v1/remote-access/status advertises managed_certs_supported=true
	resp, statusDoc := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || statusDoc["managed_certs_supported"] != true {
		t.Fatalf("expected managed_certs_supported=true, got (%d): %v", resp.StatusCode, statusDoc)
	}
}

func TestManagedCertHotReloadControlledRestartRollbackIdempotentAndModeSwitch(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "managed.example.test"

	certSource := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSource, "ext"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 25 * time.Millisecond
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	extCert := ca.issueLeaf(t, 600, "ext.example.test", []string{"ext.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen1 := ca.issueLeaf(t, 601, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen2 := ca.issueLeaf(t, 602, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(75*24*time.Hour))
	gen3 := ca.issueLeaf(t, 603, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(85*24*time.Hour))
	gen4 := ca.issueLeaf(t, 604, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	// First activate Mode A external cert to prove Mode A -> Mode B switch cleanly disables Mode A external polling!
	if err := os.WriteFile(filepath.Join(certSource, "ext", "chain.pem"), extCert.chainPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certSource, "ext", "key.pem"), extCert.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tlsSrv := startDynamicTLSServer(t, extCert.tlsCert)

	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   "ext.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"endpoints":              []map[string]any{},
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	chainPath := pfExt["installed_chain_path"].(string)
	keyPath := pfExt["installed_key_path"].(string)

	managedCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"users": [{"name": "ra-u-mbp", "password": "SYNTH_MANAGED_PASS_123456"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)

	resp, applyExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           managedCfg,
		"commit_sha":            "ra:mode-a-1",
		"generation":            "gen-20261214030101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             pfExt["cert_generation"].(string),
			"fqdn":                   "ext.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || applyExt["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", applyExt)
	}

	// While still in Mode A: install-managed MUST reject with 409 RA_CERT_MODE_MISMATCH!
	resp, modeMismatch := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen1.chainPEM),
		"key_pem":           string(gen1.keyPEM),
		"source_generation": "acme-prod-20261214030102-11111111",
	})
	if resp.StatusCode != http.StatusConflict || modeMismatch["error_code"] != "RA_CERT_MODE_MISMATCH" {
		t.Fatalf("expected 409 RA_CERT_MODE_MISMATCH while in Mode A, got (%d): %v", resp.StatusCode, modeMismatch)
	}

	// Stage Mode B gen1 via stage-managed -> confirm Mode A active cert is STILL untouched!
	resp, stage1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen1.chainPEM),
		"key_pem":           string(gen1.keyPEM),
		"source_generation": "acme-prod-20261214030103-11111111",
	})
	if resp.StatusCode != http.StatusOK || stage1["ok"] != true {
		t.Fatalf("stage-managed gen1 failed: %v", stage1)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert.leafSHA256) {
		t.Fatalf("stage-managed MUST NOT overwrite active Mode A cert before /v1/apply")
	}

	// Switch Mode A -> Mode B via /v1/validate + /v1/apply carrying managed cert_binding!
	binding1 := map[string]any{
		"mode":              "managed",
		"generation":        stage1["candidate_generation"].(string),
		"source_generation": "acme-prod-20261214030103-11111111",
		"fqdn":              fqdn,
	}
	resp, valRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
		"config_json":           managedCfg,
		"managed_remote_access": true,
		"cert_binding":          binding1,
	})
	if resp.StatusCode != http.StatusOK || valRes["ok"] != true {
		t.Fatalf("Mode B /v1/validate failed: %v", valRes)
	}

	tlsSrv.SwapCert(gen1.tlsCert)
	resp, applyB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           managedCfg,
		"commit_sha":            "ra:mode-b-1",
		"generation":            "gen-20261214030202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding":          binding1,
	})
	if resp.StatusCode != http.StatusOK || applyB["ok"] != true {
		t.Fatalf("Mode B apply failed: %v", applyB)
	}

	// Confirm Mode A external polling is now DISABLED (RefreshOnce returns noop even if external files change!)
	refreshNoop := sup.certManager.RefreshOnce(context.Background(), true)
	if !refreshNoop.OK || refreshNoop.Mode != "noop" {
		t.Fatalf("expected Mode A RefreshOnce to return noop in managed mode, got: %+v", refreshNoop)
	}

	// Wrong FQDN on install-managed -> 409 RA_CERT_FQDN_MISMATCH
	otherDomainCert := ca.issueLeaf(t, 605, "other.example.test", []string{"other.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	resp, fqdnMismatch := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              "other.example.test",
		"chain_pem":         string(otherDomainCert.chainPEM),
		"key_pem":           string(otherDomainCert.keyPEM),
		"source_generation": "acme-prod-20261214030203-22222222",
	})
	if resp.StatusCode != http.StatusConflict || fqdnMismatch["error_code"] != "RA_CERT_FQDN_MISMATCH" {
		t.Fatalf("expected 409 RA_CERT_FQDN_MISMATCH, got (%d): %v", resp.StatusCode, fqdnMismatch)
	}

	// Idempotent install-managed with same leaf SHA-256 -> 200 unchanged, ZERO restarts!
	pidBeforeUnchanged := sup.CurrentPID()
	resp, unchangedRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen1.chainPEM),
		"key_pem":           string(gen1.keyPEM),
		"source_generation": "acme-prod-20261214030103-11111111",
	})
	if resp.StatusCode != http.StatusOK || unchangedRes["ok"] != true || unchangedRes["mode"] != "unchanged" || unchangedRes["restarted"] != false {
		t.Fatalf("expected idempotent unchanged without restart, got (%d): %v", resp.StatusCode, unchangedRes)
	}
	if sup.CurrentPID() != pidBeforeUnchanged {
		t.Fatalf("expected PID unchanged on idempotent install-managed")
	}

	// === Scenario 1: Zero-downtime hot reload hit (real local TLS listener swaps cert, PID unchanged!) ===
	pidBeforeHot := sup.CurrentPID()
	stopWatcher := make(chan struct{})
	go func() {
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopWatcher:
				return
			case <-tk.C:
				cB, e1 := os.ReadFile(chainPath)
				kB, e2 := os.ReadFile(keyPath)
				if e1 == nil && e2 == nil {
					if pair, err := tls.X509KeyPair(cB, kB); err == nil {
						tlsSrv.SwapCert(pair)
					}
				}
			}
		}
	}()
	resp, hotRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen2.chainPEM),
		"key_pem":           string(gen2.keyPEM),
		"source_generation": "acme-prod-20261214030303-33333333",
	})
	close(stopWatcher)
	if resp.StatusCode != http.StatusOK || hotRes["ok"] != true || hotRes["mode"] != "hot_reload" || hotRes["restarted"] != false {
		t.Fatalf("expected zero-downtime hot_reload, got (%d): %v", resp.StatusCode, hotRes)
	}
	if hotRes["leaf_sha256"] != gen2.leafSHA256 || sup.CurrentPID() != pidBeforeHot {
		t.Fatalf("expected leaf=%s and same PID=%d, got res=%v pid=%d", gen2.leafSHA256, pidBeforeHot, hotRes, sup.CurrentPID())
	}

	// === Scenario 2: Watcher misses -> ONE controlled internal restart ===
	pidBeforeRestart := sup.CurrentPID()
	stopRestartSim := make(chan struct{})
	go func() {
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopRestartSim:
				return
			case <-tk.C:
				if p := sup.CurrentPID(); p != 0 && p != pidBeforeRestart {
					cB, e1 := os.ReadFile(chainPath)
					kB, e2 := os.ReadFile(keyPath)
					if e1 == nil && e2 == nil {
						if pair, err := tls.X509KeyPair(cB, kB); err == nil {
							tlsSrv.SwapCert(pair)
						}
					}
				}
			}
		}
	}()
	resp, restartRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen3.chainPEM),
		"key_pem":           string(gen3.keyPEM),
		"source_generation": "acme-prod-20261214030404-44444444",
	})
	close(stopRestartSim)
	if resp.StatusCode != http.StatusOK || restartRes["ok"] != true || restartRes["mode"] != "controlled_restart" || restartRes["restarted"] != true {
		t.Fatalf("expected single controlled_restart, got (%d): %v", resp.StatusCode, restartRes)
	}
	if restartRes["leaf_sha256"] != gen3.leafSHA256 || sup.CurrentPID() == pidBeforeRestart {
		t.Fatalf("expected leaf=%s and new PID, got res=%v pid=%d", gen3.leafSHA256, restartRes, sup.CurrentPID())
	}

	// === Scenario 3: Listener fails to present gen4 even after restart -> Dual auto-rollback to gen3 + old config! ===
	cfgBeforeFail, err := os.ReadFile(sup.cfg.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	resp, rbRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen4.chainPEM),
		"key_pem":           string(gen4.keyPEM),
		"source_generation": "acme-prod-20261214030505-55555555",
	})
	if resp.StatusCode != http.StatusInternalServerError || rbRes["ok"] != false || rbRes["mode"] != "rolled_back" || rbRes["rolled_back"] != true {
		t.Fatalf("expected dual rollback on failed install-managed, got (%d): %v", resp.StatusCode, rbRes)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(gen3.leafSHA256) {
		t.Fatalf("expected active disk cert rolled back to gen3 (%s)", gen3.leafSHA256)
	}
	cfgAfterRb, _ := os.ReadFile(sup.cfg.ConfigPath)
	if !bytes.Equal(cfgBeforeFail, cfgAfterRb) {
		t.Fatalf("expected config.json restored identically on dual rollback")
	}
}

func TestInstallManagedCertMultiPureQUICListenersAndConcurrency(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "quic.example.test"

	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.hotReloadWindow = 10 * time.Millisecond
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic"}
	sup.mu.Unlock()

	gen1 := ca.issueLeaf(t, 701, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	gen2 := ca.issueLeaf(t, 702, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(80*24*time.Hour))
	gen3 := ca.issueLeaf(t, 703, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	resp, stage1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen1.chainPEM),
		"key_pem":           string(gen1.keyPEM),
		"source_generation": "acme-prod-20261214040101-11111111",
	})
	if resp.StatusCode != http.StatusOK || stage1["ok"] != true {
		t.Fatalf("stage-managed gen1 failed: %v", stage1)
	}
	chainPath := stage1["installed_chain_path"].(string)
	keyPath := stage1["installed_key_path"].(string)

	// Two pure Hysteria2/QUIC listeners (zero TCP listeners!)
	quicCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "hysteria2",
				"tag": "ra-hy2-v4",
				"listen": "127.0.0.1",
				"listen_port": 24443,
				"users": [{"name": "ra-u-a", "password": "SYNTH_QUIC_PASS_1"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			},
			{
				"type": "hysteria2",
				"tag": "ra-hy2-v6",
				"listen": "127.0.0.1",
				"listen_port": 24444,
				"users": [{"name": "ra-u-b", "password": "SYNTH_QUIC_PASS_2"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath, chainPath, keyPath)

	resp, applyRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           quicCfg,
		"commit_sha":            "ra:quic-1",
		"generation":            "gen-20261214040101-aaaaaaaa",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stage1["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214040101-11111111",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || applyRes["ok"] != true {
		t.Fatalf("multi pure QUIC apply failed: %v", applyRes)
	}

	// install-managed on 2 pure QUIC listeners -> single controlled_restart + quic_unverified + active disk leaf verified!
	resp, quicInst := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(gen2.chainPEM),
		"key_pem":           string(gen2.keyPEM),
		"source_generation": "acme-prod-20261214040202-22222222",
	})
	if resp.StatusCode != http.StatusOK || quicInst["ok"] != true || quicInst["mode"] != "controlled_restart" ||
		quicInst["restarted"] != true || quicInst["verification_status"] != "quic_unverified" {
		t.Fatalf("expected multi pure QUIC controlled_restart + quic_unverified, got (%d): %v", resp.StatusCode, quicInst)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(gen2.leafSHA256) {
		t.Fatalf("expected active disk leaf to match gen2 (%s)", gen2.leafSHA256)
	}

	// Concurrent stage-managed + install-managed + StatusSummary + RefreshOnce under -race!
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		_, _ = sup.certManager.StageManagedCert(context.Background(), StageManagedCertRequest{
			FQDN:             fqdn,
			ChainPEM:         string(gen3.chainPEM),
			KeyPEM:           string(gen3.keyPEM),
			SourceGeneration: "acme-prod-20261214040303-33333333",
		})
	}()
	go func() {
		defer wg.Done()
		_, _ = sup.certManager.InstallManagedCert(context.Background(), InstallManagedCertRequest{
			FQDN:             fqdn,
			ChainPEM:         string(gen3.chainPEM),
			KeyPEM:           string(gen3.keyPEM),
			SourceGeneration: "acme-prod-20261214040303-33333333",
		})
	}()
	go func() {
		defer wg.Done()
		_ = sup.certManager.RefreshOnce(context.Background(), true)
	}()
	go func() {
		defer wg.Done()
		_ = sup.certManager.StatusSummary()
	}()
	wg.Wait()

	if !sup.certManager.verifyActiveDiskCertLeaf(gen3.leafSHA256) {
		t.Fatalf("expected concurrent install-managed to converge cleanly on gen3 (%s)", gen3.leafSHA256)
	}
}

func TestModeSwitchFailureRollsBackWatchConfigAndCrashRecoveryRestoresManagedWatch(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()

	certSource := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSource, "ext"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	extCert := ca.issueLeaf(t, 801, "ext.example.test", []string{"ext.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	managedCert := ca.issueLeaf(t, 802, "managed.example.test", []string{"managed.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	if err := os.WriteFile(filepath.Join(certSource, "ext", "chain.pem"), extCert.chainPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certSource, "ext", "key.pem"), extCert.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   "ext.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"endpoints":              []map[string]any{},
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	chainPath := pfExt["installed_chain_path"].(string)
	keyPath := pfExt["installed_key_path"].(string)

	goodCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24455,
				"users": [{"name": "ra-u-a", "password": "SYNTH_SWITCH_PASS_1"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	resp, applyA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           goodCfg,
		"commit_sha":            "ra:switch-a",
		"generation":            "gen-20261214050101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             pfExt["cert_generation"].(string),
			"fqdn":                   "ext.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || applyA["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", applyA)
	}

	// Stage Mode B cert, then attempt /v1/apply with a config that crashes sing-box at startup (via fake binary trigger)
	// -> verify automatic dual rollback restores Mode A active cert AND watch_config.json (mode=external)!
	resp, stageB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed.example.test",
		"chain_pem":         string(managedCert.chainPEM),
		"key_pem":           string(managedCert.keyPEM),
		"source_generation": "acme-prod-20261214050102-22222222",
	})
	if resp.StatusCode != http.StatusOK || stageB["ok"] != true {
		t.Fatalf("Mode B stage-managed failed: %v", stageB)
	}
	managedStageGen := stageB["candidate_generation"].(string)

	// Trigger runtime crash on apply by including "__crash_on_run__" marker supported by test fake sing-box
	crashCfg := fmt.Sprintf(`{
		"__crash_on_run__": true,
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24455,
				"users": [{"name": "ra-u-a", "password": "SYNTH_SWITCH_PASS_1"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	resp, applyFail := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           crashCfg,
		"commit_sha":            "ra:switch-b-fail",
		"generation":            "gen-20261214050202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    2,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        managedStageGen,
			"source_generation": "acme-prod-20261214050102-22222222",
			"fqdn":              "managed.example.test",
		},
	})
	if resp.StatusCode != http.StatusInternalServerError || applyFail["ok"] != false || applyFail["rolled_back"] != true {
		t.Fatalf("expected failed Mode A->B apply to auto-rollback, got (%d): %v", resp.StatusCode, applyFail)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert.leafSHA256) {
		t.Fatalf("expected Mode A cert restored after failed Mode A->B apply")
	}
	diskWC := sup.certManager.readDiskWatchConfig()
	if diskWC == nil || diskWC.Mode != "external" || diskWC.FQDN != "ext.example.test" {
		t.Fatalf("expected Mode A watch_config restored after failed Mode A->B apply, got: %+v", diskWC)
	}

	// Simulate crash AFTER committing current.json for Mode B but BEFORE updating watch_config.json ->
	// ReloadPersistedState MUST roll forward watch_config.json to mode="managed" (disabling Mode A polling)!
	rec, cPEM, kPEM, _, loadErr := sup.certManager.loadStagedCertGeneration(&RemoteAccessCertBinding{
		Mode:       "managed",
		Generation: managedStageGen,
		FQDN:       "managed.example.test",
	})
	if loadErr != nil {
		t.Fatalf("load staged managed cert: %v", loadErr)
	}
	if err := sup.certManager.persistGenerationCopyToBase(rec, cPEM, kPEM); err != nil {
		t.Fatalf("persist managed gen to base: %v", err)
	}
	if err := sup.certManager.beginActiveInstallIntent(CertInstallIntent{
		Operation:  "apply",
		NewCertGen: rec.Generation,
		NewWatchCfg: &CertWatchConfig{
			SchemaVersion: 1,
			Mode:          "managed",
			FQDN:          "managed.example.test",
		},
		PrevCertGen:  sup.certManager.readDiskCurrentGen().Generation,
		PrevWatchCfg: diskWC,
	}); err != nil {
		t.Fatalf("begin intent: %v", err)
	}
	if err := sup.certManager.commitCurrentPointer(rec); err != nil {
		t.Fatalf("commit current pointer: %v", err)
	}
	// ReloadPersistedState simulates process restart right before watch_config.json was written!
	sup.certManager.ReloadPersistedState()
	recoveredWC := sup.certManager.readDiskWatchConfig()
	if recoveredWC == nil || recoveredWC.Mode != "managed" || recoveredWC.FQDN != "managed.example.test" {
		t.Fatalf("expected crash recovery to roll forward watch_config to managed mode, got: %+v", recoveredWC)
	}
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json cleared after successful managed roll-forward")
	}
}

func TestR1_P1_10_ManualRollbackRestoresModeACertAndWatchConfigAfterModeBSwitch(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	certSourceDir := filepath.Join(dir, "certs")
	sup.cfg.CertSourceDir = certSourceDir
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 15 * time.Millisecond

	now := time.Now().UTC()
	extCert := ca.issueLeaf(t, 1001, "ext-rb.example.test", []string{"ext-rb.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	extCert2 := ca.issueLeaf(t, 1002, "ext-rb.example.test", []string{"ext-rb.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	managedCert := ca.issueLeaf(t, 1003, "managed-rb.example.test", []string{"managed-rb.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	if err := os.MkdirAll(filepath.Join(certSourceDir, "ext"), 0o755); err != nil {
		t.Fatalf("mkdir ext cert dir: %v", err)
	}
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert.keyPEM), 0o600)

	// 1. Activate Mode A (external cert + external watch_config)
	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"fqdn":                   "ext-rb.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"install_cert":           true,
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	modeACertGen := pfExt["cert_generation"].(string)

	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	modeACfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24461,
				"users": [{"name": "ra-u-rb-a", "password": "SYNTH_RB_MODEA_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	resp, applyA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeACfg,
		"commit_sha":            "ra:mode-a-lkg",
		"generation":            "gen-20261214060101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             modeACertGen,
			"fqdn":                   "ext-rb.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || applyA["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", applyA)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert.leafSHA256) {
		t.Fatalf("expected Mode A active cert installed")
	}

	// 2. Switch cleanly to Mode B (managed cert + managed watch_config) -> succeeds (Mode A becomes LKG!)
	resp, stageB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed-rb.example.test",
		"chain_pem":         string(managedCert.chainPEM),
		"key_pem":           string(managedCert.keyPEM),
		"source_generation": "acme-prod-20261214060202-22222222",
	})
	if resp.StatusCode != http.StatusOK || stageB["ok"] != true {
		t.Fatalf("Mode B stage-managed failed: %v", stageB)
	}
	modeBCertGen := stageB["candidate_generation"].(string)

	modeBCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24462,
				"users": [{"name": "ra-u-rb-b", "password": "SYNTH_RB_MODEB_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	resp, applyB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:mode-b-live",
		"generation":            "gen-20261214060202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        modeBCertGen,
			"source_generation": "acme-prod-20261214060202-22222222",
			"fqdn":              "managed-rb.example.test",
		},
	})
	if resp.StatusCode != http.StatusOK || applyB["ok"] != true {
		t.Fatalf("Mode B apply failed: %v", applyB)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(managedCert.leafSHA256) {
		t.Fatalf("expected Mode B active cert installed after Mode A->B switch")
	}
	wcB := sup.certManager.readDiskWatchConfig()
	if wcB == nil || wcB.Mode != "managed" || wcB.FQDN != "managed-rb.example.test" {
		t.Fatalf("expected managed watch_config after Mode A->B switch, got: %+v", wcB)
	}

	// Verify LKG generation metadata captured Mode A's cert_generation & watch_config
	lkgRaw, err := os.ReadFile(sup.cfg.LKGPath())
	if err != nil {
		t.Fatalf("read LKG: %v", err)
	}
	lkgMeta, okMeta := readGenerationMetaFull(sup.cfg.LKGPath()+".generation.json", lkgRaw)
	if !okMeta || lkgMeta.CertGeneration != modeACertGen || lkgMeta.WatchConfig == nil || lkgMeta.WatchConfig.Mode != "external" {
		t.Fatalf("expected LKG metadata to bind Mode A cert_generation & external watch_config, got: ok=%v meta=%+v", okMeta, lkgMeta)
	}

	// 3. Execute MANUAL `POST /v1/rollback` -> MUST restore Mode A config, Mode A cert pair, current.json, AND watch_config.json!
	resp, manRB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	if resp.StatusCode != http.StatusOK || manRB["ok"] != true || manRB["rolled_back"] != true {
		t.Fatalf("manual /v1/rollback failed (%d): %v", resp.StatusCode, manRB)
	}
	if manRB["generation"] != "gen-20261214060101-11111111" {
		t.Fatalf("expected rolled back RA generation to match Mode A, got: %v", manRB["generation"])
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert.leafSHA256) {
		t.Fatalf("expected manual /v1/rollback to restore Mode A active cert pair (not leave Mode B cert!)")
	}
	curAfter := sup.certManager.readDiskCurrentGen()
	if curAfter == nil || curAfter.Generation != modeACertGen || curAfter.LeafSHA256 != extCert.leafSHA256 {
		t.Fatalf("expected current.json restored to Mode A gen=%s, got: %+v", modeACertGen, curAfter)
	}
	wcAfter := sup.certManager.readDiskWatchConfig()
	if wcAfter == nil || wcAfter.Mode != "external" || wcAfter.FQDN != "ext-rb.example.test" ||
		wcAfter.ExternalChainRelpath != "ext/chain.pem" || wcAfter.ExternalKeyRelpath != "ext/key.pem" {
		t.Fatalf("expected watch_config.json restored to Mode A external polling, got: %+v", wcAfter)
	}
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json cleared after successful manual rollback")
	}

	// Verify /v1/remote-access/status reports Mode A external mode & extCert leaf, and external polling works again!
	resp, stBody := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status failed: %v", stBody)
	}
	certSt := stBody["cert_status"].(map[string]any)
	if certSt["mode"] != "external" || certSt["leaf_sha256"] != extCert.leafSHA256 {
		t.Fatalf("expected /v1/remote-access/status cert_status mode=external & Mode A leaf, got: %v", certSt)
	}

	// Update Mode A external files on disk and confirm Mode A watcher is active again (NOT stuck in managed mode!)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert2.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert2.keyPEM), 0o600)
	sup.mu.Lock()
	sup.committedListeners = nil // exercise disk-only commit path after external poll wakes up
	sup.mu.Unlock()
	refOut := sup.certManager.RefreshOnce(context.Background(), true)
	if !refOut.OK || !refOut.Changed || refOut.LeafSHA256 != extCert2.leafSHA256 {
		t.Fatalf("expected Mode A external RefreshOnce to work after manual rollback, got: %+v", refOut)
	}
}

func TestR1_P1_11_SnapshotIntegrityCheckAbortsBeforeMutationAndNeverDeletesActiveFiles(t *testing.T) {
	_, sup, udsClient, token, _ := startTestEnv(t, true)
	ca := newTestCA(t)
	sup.certManager.rootCAs = ca.pool
	sup.certManager.hotReloadWindow = 15 * time.Millisecond

	now := time.Now().UTC()
	cert1 := ca.issueLeaf(t, 1101, "snap.example.test", []string{"snap.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	cert2 := ca.issueLeaf(t, 1102, "snap.example.test", []string{"snap.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	// 1. Activate Mode B with cert1
	resp, st1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "snap.example.test",
		"chain_pem":         string(cert1.chainPEM),
		"key_pem":           string(cert1.keyPEM),
		"source_generation": "acme-prod-20261214070101-11111111",
	})
	if resp.StatusCode != http.StatusOK || st1["ok"] != true {
		t.Fatalf("stage cert1 failed: %v", st1)
	}
	candGen1 := st1["candidate_generation"].(string)

	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	cfgJSON := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24465,
				"users": [{"name": "ra-u-snap", "password": "SYNTH_SNAP_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	resp, apply1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgJSON,
		"commit_sha":            "ra:snap-1",
		"generation":            "gen-20261214070101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        candGen1,
			"source_generation": "acme-prod-20261214070101-11111111",
			"fqdn":              "snap.example.test",
		},
	})
	if resp.StatusCode != http.StatusOK || apply1["ok"] != true {
		t.Fatalf("apply cert1 failed: %v", apply1)
	}

	// Subtest A: Direct defense-in-depth check on `installActiveCertPairAtomicChecked` & `restoreActivePairAndVerifyChecked`:
	// When `allowDeleteIfNoPrev=false` and prev snapshot bytes are empty, MUST refuse to mutate AND MUST NEVER delete active files!
	if _, err := sup.certManager.installActiveCertPairAtomicChecked(cert2.chainPEM, cert2.keyPEM, nil, nil, false); err == nil {
		t.Fatalf("expected installActiveCertPairAtomicChecked to reject empty rollback snapshot when allowDeleteIfNoPrev=false")
	}
	if okRest := sup.certManager.restoreActivePairAndVerifyChecked(nil, nil, false); okRest {
		t.Fatalf("expected restoreActivePairAndVerifyChecked(nil, nil, false) to return false instead of deleting active files")
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(cert1.leafSHA256) {
		t.Fatalf("active cert1 files MUST remain intact on disk")
	}

	// Subtest B: Corrupt ONLY active/chain.pem while keeping SECRETS_DIR/tls/<candGen1>/ archive intact,
	// AND inject key.pem write failure during install-managed -> snapshot falls back to generation archive
	// and restores verified cert1 into active/{chain,key}.pem (NEVER deleting active files)!
	if err := os.WriteFile(chainPath, []byte("corrupted-active-chain"), 0o600); err != nil {
		t.Fatalf("corrupt active chain: %v", err)
	}
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == keyPath {
			return fmt.Errorf("injected disk full on active/key.pem")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	resp, failHalf := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              "snap.example.test",
		"chain_pem":         string(cert2.chainPEM),
		"key_pem":           string(cert2.keyPEM),
		"source_generation": "acme-prod-20261214070202-22222222",
	})
	sup.certManager.writeFileFn = nil
	if resp.StatusCode != http.StatusInternalServerError || failHalf["ok"] != false || failHalf["error_code"] != "RA_CERT_INSTALL_FAILED" {
		t.Fatalf("expected 500 RA_CERT_INSTALL_FAILED on key.pem write failure, got (%d): %v", resp.StatusCode, failHalf)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(cert1.leafSHA256) {
		t.Fatalf("expected fallback generation snapshot to restore intact cert1 into active/ on half-write failure")
	}

	// Subtest C: Corrupt BOTH active/chain.pem AND generation archive chain.pem ->
	// install-managed MUST abort BEFORE touching active/ (leaving active files untouched, NOT deleted!)
	sentinelBytes := []byte("corrupted-sentinel-do-not-delete")
	if err := os.WriteFile(chainPath, sentinelBytes, 0o600); err != nil {
		t.Fatalf("write sentinel active chain: %v", err)
	}
	archiveChain := filepath.Join(sup.cfg.TLSBaseDir(), candGen1, "chain.pem")
	if err := os.WriteFile(archiveChain, []byte("corrupted-archive-chain"), 0o600); err != nil {
		t.Fatalf("corrupt archive chain: %v", err)
	}
	writeAttempted := false
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		writeAttempted = true
		return atomicWritePrivateFile(path, data, perm)
	}
	resp, snapFail := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              "snap.example.test",
		"chain_pem":         string(cert2.chainPEM),
		"key_pem":           string(cert2.keyPEM),
		"source_generation": "acme-prod-20261214070303-33333333",
	})
	sup.certManager.writeFileFn = nil
	if resp.StatusCode != http.StatusInternalServerError || snapFail["ok"] != false || snapFail["changed"] != false || snapFail["error_code"] != "RA_CERT_INSTALL_FAILED" {
		t.Fatalf("expected pre-mutation abort (500, changed=false, RA_CERT_INSTALL_FAILED) when rollback snapshot is unreadable, got (%d): %v", resp.StatusCode, snapFail)
	}
	if writeAttempted {
		t.Fatalf("expected ZERO writes to active/ when rollback snapshot verification failed")
	}
	gotChain, err := os.ReadFile(chainPath)
	if err != nil || !bytes.Equal(gotChain, sentinelBytes) {
		t.Fatalf("expected active/chain.pem untouched and NOT deleted, got err=%v bytes=%q", err, string(gotChain))
	}
	if !fileExists(keyPath) {
		t.Fatalf("expected active/key.pem untouched and NOT deleted")
	}
}

// ---------------- Round 2 Review (R2-Review) Go Side P1 Regression Tests (P1-04, P1-06, P1-07, P1-08) ----------------

func TestR2_P1_04_StatusVerifiesRealDiskCertAndReachableListenerNoStaleCacheReadyTrue(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "status-drift.example.test"

	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.hotReloadWindow = 20 * time.Millisecond
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 2001, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	certB := ca.issueLeaf(t, 2002, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	tlsSrv := startDynamicTLSServer(t, certB.tlsCert)
	defer tlsSrv.Close()

	resp, stB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(certB.chainPEM),
		"key_pem":           string(certB.keyPEM),
		"source_generation": "acme-prod-20261214100101-11111111",
	})
	if resp.StatusCode != http.StatusOK || stB["ok"] != true {
		t.Fatalf("stage certB failed: %v", stB)
	}
	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	cfgJSON := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"users": [{"name": "ra-u-drift", "password": "SYNTH_DRIFT_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)

	resp, appRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgJSON,
		"commit_sha":            "ra:p104-1",
		"generation":            "gen-20261214100101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214100101-11111111",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || appRes["ok"] != true {
		t.Fatalf("apply certB failed: %v", appRes)
	}

	// Baseline: disk == cache == live listener == certB -> ready=true!
	resp, st0 := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || st0["ready"] != true {
		t.Fatalf("expected baseline ready=true, got (%d): %v", resp.StatusCode, st0)
	}
	cs0 := st0["cert_status"].(map[string]any)
	if cs0["leaf_sha256"] != certB.leafSHA256 || cs0["status"] != "ok" {
		t.Fatalf("expected baseline certB ok, got: %v", cs0)
	}

	// Subtest A: Swap active/{chain,key}.pem on disk to certA while in-memory cache still says certB ->
	// MUST report REAL disk leaf (certA), status="drift", ready=false (NEVER fake cached certB + ready=true)!
	writeTestFile(t, chainPath, string(certA.chainPEM), 0o600)
	writeTestFile(t, keyPath, string(certA.keyPEM), 0o600)
	resp, stDiskDrift := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status request failed: %v", stDiskDrift)
	}
	csDisk := stDiskDrift["cert_status"].(map[string]any)
	if stDiskDrift["ready"] != false || stDiskDrift["error_code"] != "RA_CERT_DISK_DRIFT" ||
		csDisk["status"] != "drift" || csDisk["leaf_sha256"] != certA.leafSHA256 || csDisk["disk_leaf_sha256"] != certA.leafSHA256 {
		t.Fatalf("expected disk drift (ready=false, RA_CERT_DISK_DRIFT, real disk leaf=%s), got: %v", certA.leafSHA256, stDiskDrift)
	}

	// Subtest B: Corrupt active/key.pem on disk -> ready=false, status="invalid", RA_CERT_DISK_INVALID!
	writeTestFile(t, keyPath, "not-a-valid-private-key", 0o600)
	resp, stCorrupt := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	csCorrupt := stCorrupt["cert_status"].(map[string]any)
	if stCorrupt["ready"] != false || stCorrupt["error_code"] != "RA_CERT_DISK_INVALID" || csCorrupt["status"] != "invalid" {
		t.Fatalf("expected disk invalid (ready=false, RA_CERT_DISK_INVALID), got: %v", stCorrupt)
	}

	// Subtest C: Restore disk to certB, BUT reachable live local TLS listener still presents stale certA ->
	// MUST detect listener mismatch -> ready=false, RA_CERT_LISTENER_DRIFT, presented_leaf_sha256=certA!
	writeTestFile(t, chainPath, string(certB.chainPEM), 0o600)
	writeTestFile(t, keyPath, string(certB.keyPEM), 0o600)
	tlsSrv.SwapCert(certA.tlsCert)
	resp, stListenDrift := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	csListen := stListenDrift["cert_status"].(map[string]any)
	if stListenDrift["ready"] != false || stListenDrift["error_code"] != "RA_CERT_LISTENER_DRIFT" ||
		csListen["status"] != "drift" || csListen["disk_leaf_sha256"] != certB.leafSHA256 || csListen["presented_leaf_sha256"] != certA.leafSHA256 {
		t.Fatalf("expected listener drift (ready=false, RA_CERT_LISTENER_DRIFT, presented=%s disk=%s), got: %v", certA.leafSHA256, certB.leafSHA256, stListenDrift)
	}

	// Subtest D: Listener converges to certB -> ready=true restored!
	tlsSrv.SwapCert(certB.tlsCert)
	resp, stHealed := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	csHealed := stHealed["cert_status"].(map[string]any)
	if stHealed["ready"] != true || csHealed["status"] != "ok" || csHealed["leaf_sha256"] != certB.leafSHA256 {
		t.Fatalf("expected healed status ready=true with certB, got: %v", stHealed)
	}
}

func TestR2_P1_06_LKGMetadataWriteFailureAndMissingRollbackMetadataRejected(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	certSourceDir := filepath.Join(dir, "certs")
	sup.cfg.CertSourceDir = certSourceDir
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 15 * time.Millisecond

	now := time.Now().UTC()
	extCert := ca.issueLeaf(t, 2101, "ext-p106.example.test", []string{"ext-p106.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	managedCert := ca.issueLeaf(t, 2102, "managed-p106.example.test", []string{"managed-p106.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	if err := os.MkdirAll(filepath.Join(certSourceDir, "ext"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert.keyPEM), 0o600)

	// 1. Activate Mode A
	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"fqdn":                   "ext-p106.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"install_cert":           true,
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	modeACfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24501,
				"users": [{"name": "ra-u-106a", "password": "SYNTH_106_A"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeACfg,
		"commit_sha":            "ra:p106-a",
		"generation":            "gen-20261214110101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             pfExt["cert_generation"].(string),
			"fqdn":                   "ext-p106.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || appA["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", appA)
	}

	// Stage Mode B cert
	resp, stB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed-p106.example.test",
		"chain_pem":         string(managedCert.chainPEM),
		"key_pem":           string(managedCert.keyPEM),
		"source_generation": "acme-prod-20261214110202-22222222",
	})
	if resp.StatusCode != http.StatusOK || stB["ok"] != true {
		t.Fatalf("Mode B stage failed: %v", stB)
	}
	modeBCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24502,
				"users": [{"name": "ra-u-106b", "password": "SYNTH_106_B"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)

	// Subtest A: Inject LKG metadata write failure during Mode A -> Mode B /v1/apply ->
	// MUST return 500 error (NEVER silently ignore LKG metadata write failure!) and keep Mode A intact!
	sup.mu.Lock()
	sup.lkgMetaWriteFn = func(metaPath string, raw []byte, gen, appliedAt, certGen string, wc *CertWatchConfig) error {
		return errors.New("injected LKG generation metadata write failure")
	}
	sup.mu.Unlock()
	resp, appFail := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:p106-b-fail",
		"generation":            "gen-20261214110202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214110202-22222222",
			"fqdn":              "managed-p106.example.test",
		},
	})
	sup.mu.Lock()
	sup.lkgMetaWriteFn = nil
	sup.mu.Unlock()
	if resp.StatusCode != http.StatusInternalServerError || appFail["ok"] != false {
		t.Fatalf("expected 500 failure when LKG metadata write fails, got (%d): %v", resp.StatusCode, appFail)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert.leafSHA256) {
		t.Fatalf("expected Mode A active cert untouched after LKG metadata backup failure")
	}

	// Now succeed Mode A -> Mode B switch cleanly
	resp, appB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:p106-b",
		"generation":            "gen-20261214110202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214110202-22222222",
			"fqdn":              "managed-p106.example.test",
		},
	})
	if resp.StatusCode != http.StatusOK || appB["ok"] != true {
		t.Fatalf("Mode B apply failed: %v", appB)
	}
	lkgMetaPath := sup.cfg.LKGPath() + ".generation.json"
	lkgRaw, err := os.ReadFile(sup.cfg.LKGPath())
	if err != nil {
		t.Fatal(err)
	}

	// Subtest B: Delete LKG metadata -> manual /v1/rollback MUST reject with 422 RA_LKG_CERT_META_MISSING!
	if err := os.Remove(lkgMetaPath); err != nil {
		t.Fatal(err)
	}
	resp, rbMissing := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	if resp.StatusCode != http.StatusUnprocessableEntity || rbMissing["ok"] != false || rbMissing["error_code"] != "RA_LKG_CERT_META_MISSING" {
		t.Fatalf("expected 422 RA_LKG_CERT_META_MISSING when LKG meta missing, got (%d): %v", resp.StatusCode, rbMissing)
	}

	// Subtest C: Corrupt LKG metadata JSON -> MUST also reject with 422 RA_LKG_CERT_META_MISSING!
	writeTestFile(t, lkgMetaPath, "{corrupt-lkg-meta", 0o600)
	resp, rbCorrupt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	if resp.StatusCode != http.StatusUnprocessableEntity || rbCorrupt["ok"] != false || rbCorrupt["error_code"] != "RA_LKG_CERT_META_MISSING" {
		t.Fatalf("expected 422 RA_LKG_CERT_META_MISSING when LKG meta corrupt, got (%d): %v", resp.StatusCode, rbCorrupt)
	}

	// Subtest D: Valid JSON digest but missing cert_generation/watch_config -> MUST reject 422 RA_LKG_CERT_META_MISSING!
	if err := writeGenerationMeta(lkgMetaPath, lkgRaw, "gen-20261214110101-11111111", now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	resp, rbNoCert := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	if resp.StatusCode != http.StatusUnprocessableEntity || rbNoCert["ok"] != false || rbNoCert["error_code"] != "RA_LKG_CERT_META_MISSING" {
		t.Fatalf("expected 422 RA_LKG_CERT_META_MISSING when cert_generation/watch_config omitted, got (%d): %v", resp.StatusCode, rbNoCert)
	}

	// Verify live Mode B cert + watch_config + ready=true remain completely untouched!
	if !sup.certManager.verifyActiveDiskCertLeaf(managedCert.leafSHA256) {
		t.Fatalf("expected Mode B cert untouched after rejected rollbacks")
	}
	if wc := sup.certManager.readDiskWatchConfig(); wc == nil || wc.Mode != "managed" {
		t.Fatalf("expected Mode B watch_config untouched, got: %+v", wc)
	}
	resp, stFinal := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || stFinal["ready"] != true {
		t.Fatalf("expected Mode B status still ready=true, got: %v", stFinal)
	}
}

func TestR2_P1_07_ManualRollbackTimeoutRestoresOriginalStateAndCommitFailureMarksUnready(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	certSourceDir := filepath.Join(dir, "certs")
	sup.cfg.CertSourceDir = certSourceDir
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 15 * time.Millisecond

	now := time.Now().UTC()
	extCert := ca.issueLeaf(t, 2201, "ext-p107.example.test", []string{"ext-p107.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	managedCert := ca.issueLeaf(t, 2202, "managed-p107.example.test", []string{"managed-p107.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	if err := os.MkdirAll(filepath.Join(certSourceDir, "ext"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert.keyPEM), 0o600)

	// 1. Activate Mode A
	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"fqdn":                   "ext-p107.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"install_cert":           true,
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	modeACertGen := pfExt["cert_generation"].(string)
	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	modeACfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24511,
				"users": [{"name": "ra-u-107a", "password": "SYNTH_107_A"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeACfg,
		"commit_sha":            "ra:p107-a",
		"generation":            "gen-20261214120101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             modeACertGen,
			"fqdn":                   "ext-p107.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || appA["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", appA)
	}

	// 2. Switch cleanly to Mode B (Mode A becomes LKG)
	resp, stB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed-p107.example.test",
		"chain_pem":         string(managedCert.chainPEM),
		"key_pem":           string(managedCert.keyPEM),
		"source_generation": "acme-prod-20261214120202-22222222",
	})
	if resp.StatusCode != http.StatusOK || stB["ok"] != true {
		t.Fatalf("Mode B stage failed: %v", stB)
	}
	modeBCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24512,
				"users": [{"name": "ra-u-107b", "password": "SYNTH_107_B"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:p107-b",
		"generation":            "gen-20261214120202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214120202-22222222",
			"fqdn":              "managed-p107.example.test",
		},
	})
	if resp.StatusCode != http.StatusOK || appB["ok"] != true {
		t.Fatalf("Mode B apply failed: %v", appB)
	}

	// Save original clean LKG artifacts & live Mode B config bytes
	origLKGRaw, err := os.ReadFile(sup.cfg.LKGPath())
	if err != nil {
		t.Fatal(err)
	}
	origLKGCommit, err := os.ReadFile(sup.cfg.LKGPath() + ".commit")
	if err != nil {
		t.Fatal(err)
	}
	origLKGMeta, err := os.ReadFile(sup.cfg.LKGPath() + ".generation.json")
	if err != nil {
		t.Fatal(err)
	}
	modeBLiveCfg, err := os.ReadFile(sup.cfg.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}

	// Subtest A: Inject LKG process startup crash ("__crash_on_run__": true) so manual /v1/rollback fails during restart ->
	// MUST atomically restore ORIGINAL Mode B config, Mode B cert, Mode B watch_config, AND live running PID > 0!
	crashLKG := fmt.Sprintf(`{
		"__crash_on_run__": true,
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24511,
				"users": [{"name": "ra-u-107a", "password": "SYNTH_107_A"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	lkgMetaParsed, okMeta := readGenerationMetaFull(sup.cfg.LKGPath()+".generation.json", origLKGRaw)
	if !okMeta {
		t.Fatalf("failed reading original LKG metadata")
	}
	if err := writeSnapshot(sup.cfg.LKGPath(), sup.cfg.LKGPath()+".commit", configSnapshot{raw: []byte(crashLKG), commit: "ra:p107-a"}); err != nil {
		t.Fatal(err)
	}
	if err := writeGenerationMetaWithCert(sup.cfg.LKGPath()+".generation.json", []byte(crashLKG), lkgMetaParsed.Generation, lkgMetaParsed.AppliedAt, lkgMetaParsed.CertGeneration, lkgMetaParsed.WatchConfig); err != nil {
		t.Fatal(err)
	}

	resp, rbCrash := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 2})
	if resp.StatusCode != http.StatusInternalServerError || rbCrash["ok"] != false || rbCrash["rolled_back"] != false {
		t.Fatalf("expected 500 failure on crashed LKG manual rollback, got (%d): %v", resp.StatusCode, rbCrash)
	}
	if sup.CurrentPID() <= 0 {
		t.Fatalf("expected original Mode B sing-box restarted with PID > 0 (NEVER PID 0!), got pid=%d", sup.CurrentPID())
	}
	gotCfgAfterCrash, _ := os.ReadFile(sup.cfg.ConfigPath)
	if !bytes.Equal(gotCfgAfterCrash, modeBLiveCfg) {
		t.Fatalf("expected config.json restored to original Mode B config (NOT left on crashed Config A!)")
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(managedCert.leafSHA256) {
		t.Fatalf("expected active cert restored to Mode B managedCert after manual rollback failure")
	}
	if wc := sup.certManager.readDiskWatchConfig(); wc == nil || wc.Mode != "managed" || wc.FQDN != "managed-p107.example.test" {
		t.Fatalf("expected watch_config restored to Mode B after manual rollback failure, got: %+v", wc)
	}
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json cleaned after full atomic recovery to Mode B")
	}
	resp, stAfterCrash := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || stAfterCrash["ready"] != true {
		t.Fatalf("expected recovered Mode B gateway to report ready=true, got: %v", stAfterCrash)
	}

	// Subtest B: Restore valid Mode A LKG, then inject watch_config.json write failure during CommitApplyCertActivation ->
	// MUST return 500 RA_CERT_COMMIT_FAILED, retain .install_intent.json, AND report ready=false (NEVER ready=true!),
	// then converge cleanly to Mode A + ready=true once fault clears and ReloadPersistedState() runs!
	writeTestFile(t, sup.cfg.LKGPath(), string(origLKGRaw), 0o600)
	writeTestFile(t, sup.cfg.LKGPath()+".commit", string(origLKGCommit), 0o600)
	writeTestFile(t, sup.cfg.LKGPath()+".generation.json", string(origLKGMeta), 0o600)

	watchPath := sup.cfg.TLSWatchConfigPath()
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == watchPath {
			return errors.New("injected disk error writing watch_config.json during rollback commit")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	resp, rbCommitFail := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	sup.certManager.writeFileFn = nil
	if resp.StatusCode != http.StatusInternalServerError || rbCommitFail["ok"] != false || rbCommitFail["error_code"] != "RA_CERT_COMMIT_FAILED" {
		t.Fatalf("expected 500 RA_CERT_COMMIT_FAILED on post-commit metadata write failure, got (%d): %v", resp.StatusCode, rbCommitFail)
	}
	if !fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json RETAINED on disk after CommitApplyCertActivation failure")
	}
	resp, stUnready := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || stUnready["ready"] != false {
		t.Fatalf("expected ready=false when post-commit watch_config write failed and intent pending, got: %v", stUnready)
	}

	// Fault clears & startup recovery converges transaction cleanly to Mode A + ready=true!
	sup.certManager.ReloadPersistedState()
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json cleared after ReloadPersistedState roll-forward")
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert.leafSHA256) {
		t.Fatalf("expected active cert converged to Mode A extCert")
	}
	if wc := sup.certManager.readDiskWatchConfig(); wc == nil || wc.Mode != "external" || wc.FQDN != "ext-p107.example.test" {
		t.Fatalf("expected watch_config converged to Mode A external, got: %+v", wc)
	}
	resp, stConverged := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	csConv := stConverged["cert_status"].(map[string]any)
	if resp.StatusCode != http.StatusOK || stConverged["ready"] != true || csConv["mode"] != "external" || csConv["leaf_sha256"] != extCert.leafSHA256 {
		t.Fatalf("expected converged Mode A status ready=true, got: %v", stConverged)
	}
}

func TestR2_P1_08_ManualRollbackRejectsExpiredLKGCertWithoutMutatingLiveState(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	certSourceDir := filepath.Join(dir, "certs")
	sup.cfg.CertSourceDir = certSourceDir
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 15 * time.Millisecond

	var clockMu sync.Mutex
	curClock := time.Now().UTC()
	sup.certManager.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curClock
	}

	// Mode A cert expires at Day 60; Mode B cert expires at Day 90!
	extCert := ca.issueLeaf(t, 2301, "ext-p108.example.test", []string{"ext-p108.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, curClock.Add(-time.Hour), curClock.Add(60*24*time.Hour))
	managedCert := ca.issueLeaf(t, 2302, "managed-p108.example.test", []string{"managed-p108.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, curClock.Add(-time.Hour), curClock.Add(90*24*time.Hour))

	if err := os.MkdirAll(filepath.Join(certSourceDir, "ext"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert.keyPEM), 0o600)

	// 1. Activate Mode A at Day 0
	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"fqdn":                   "ext-p108.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"install_cert":           true,
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	modeACfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24521,
				"users": [{"name": "ra-u-108a", "password": "SYNTH_108_A"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeACfg,
		"commit_sha":            "ra:p108-a",
		"generation":            "gen-20261214130101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             pfExt["cert_generation"].(string),
			"fqdn":                   "ext-p108.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || appA["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", appA)
	}

	// 2. Switch cleanly to Mode B at Day 1 (Mode A becomes LKG)
	clockMu.Lock()
	curClock = curClock.Add(24 * time.Hour)
	clockMu.Unlock()

	resp, stB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed-p108.example.test",
		"chain_pem":         string(managedCert.chainPEM),
		"key_pem":           string(managedCert.keyPEM),
		"source_generation": "acme-prod-20261214130202-22222222",
	})
	if resp.StatusCode != http.StatusOK || stB["ok"] != true {
		t.Fatalf("Mode B stage failed: %v", stB)
	}
	modeBCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24522,
				"users": [{"name": "ra-u-108b", "password": "SYNTH_108_B"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:p108-b",
		"generation":            "gen-20261214130202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214130202-22222222",
			"fqdn":              "managed-p108.example.test",
		},
	})
	if resp.StatusCode != http.StatusOK || appB["ok"] != true {
		t.Fatalf("Mode B apply failed: %v", appB)
	}
	pidBefore := sup.CurrentPID()
	cfgBefore, _ := os.ReadFile(sup.cfg.ConfigPath)

	// 3. Advance simulated clock to Day 65 (Mode A LKG cert expired 5 days ago; Mode B still valid for 25 days!)
	clockMu.Lock()
	curClock = curClock.Add(64 * 24 * time.Hour)
	clockMu.Unlock()

	resp, rbExp := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	if resp.StatusCode != http.StatusUnprocessableEntity || rbExp["ok"] != false || rbExp["error_code"] != "RA_CERT_EXPIRED" {
		t.Fatalf("expected 422 RA_CERT_EXPIRED when rolling back to expired Day-60 LKG cert at Day 65, got (%d): %v", resp.StatusCode, rbExp)
	}

	// Verify live Mode B config, cert, watch_config, PID, and ready=true were NEVER mutated!
	if sup.CurrentPID() != pidBefore {
		t.Fatalf("expected PID unchanged (%d), got %d", pidBefore, sup.CurrentPID())
	}
	cfgAfter, _ := os.ReadFile(sup.cfg.ConfigPath)
	if !bytes.Equal(cfgBefore, cfgAfter) {
		t.Fatalf("expected live Mode B config.json untouched after rejected expired-cert rollback")
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(managedCert.leafSHA256) {
		t.Fatalf("expected live Mode B cert untouched after rejected expired-cert rollback")
	}
	if wc := sup.certManager.readDiskWatchConfig(); wc == nil || wc.Mode != "managed" || wc.FQDN != "managed-p108.example.test" {
		t.Fatalf("expected live Mode B watch_config untouched, got: %+v", wc)
	}
	resp, stLive := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || stLive["ready"] != true {
		t.Fatalf("expected live Mode B status still ready=true, got: %v", stLive)
	}
}

// ---------------- Practical Core Edge-Case Fixes (Round 3 Closeout: Go Fixes 3 & 5) ----------------

func TestR3_Fix3_InstallManagedDoesNotShortcutUnchangedWhenListenerServesStaleCert(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "listener-heal.example.test"

	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.hotReloadWindow = 25 * time.Millisecond
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_quic", "with_utls"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 3001, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	certB := ca.issueLeaf(t, 3002, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	tlsSrv := startDynamicTLSServer(t, certB.tlsCert)
	defer tlsSrv.Close()

	resp, stB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(certB.chainPEM),
		"key_pem":           string(certB.keyPEM),
		"source_generation": "acme-prod-20261214140101-11111111",
	})
	if resp.StatusCode != http.StatusOK || stB["ok"] != true {
		t.Fatalf("stage certB failed: %v", stB)
	}
	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	cfgJSON := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"users": [{"name": "ra-u-heal", "password": "SYNTH_HEAL_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, tlsSrv.port, chainPath, keyPath)

	resp, appB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgJSON,
		"commit_sha":            "ra:r3-fix3",
		"generation":            "gen-20261214140101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214140101-11111111",
			"fqdn":              fqdn,
		},
	})
	if resp.StatusCode != http.StatusOK || appB["ok"] != true {
		t.Fatalf("apply certB failed: %v", appB)
	}

	// Healthy baseline: install-managed(certB) when disk AND live listener both match certB -> 200 unchanged!
	pidBaseline := sup.CurrentPID()
	resp, unchangedOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(certB.chainPEM),
		"key_pem":           string(certB.keyPEM),
		"source_generation": "acme-prod-20261214140101-11111111",
	})
	if resp.StatusCode != http.StatusOK || unchangedOK["mode"] != "unchanged" || sup.CurrentPID() != pidBaseline {
		t.Fatalf("expected healthy baseline unchanged without restart, got (%d): %v", resp.StatusCode, unchangedOK)
	}

	// Simulate listener drift: disk active/{chain,key}.pem & current.json STILL have certB,
	// BUT the running TLS listener still serves stale certA!
	tlsSrv.SwapCert(certA.tlsCert)
	resp, stDrifted := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if stDrifted["ready"] != false || stDrifted["error_code"] != "RA_CERT_LISTENER_DRIFT" {
		t.Fatalf("expected RA_CERT_LISTENER_DRIFT before healing install-managed, got: %v", stDrifted)
	}

	// Simulate controlled restart reloading disk certB onto TLS listener ONLY when PID changes!
	pidBeforeHeal := sup.CurrentPID()
	stopRestartWatcher := make(chan struct{})
	go func() {
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopRestartWatcher:
				return
			case <-tk.C:
				if p := sup.CurrentPID(); p != 0 && p != pidBeforeHeal {
					cB, e1 := os.ReadFile(chainPath)
					kB, e2 := os.ReadFile(keyPath)
					if e1 == nil && e2 == nil {
						if pair, err := tls.X509KeyPair(cB, kB); err == nil {
							tlsSrv.SwapCert(pair)
						}
					}
				}
			}
		}
	}()

	// Re-deliver certB via install-managed -> MUST NOT shortcut `unchanged`; MUST trigger controlled_restart & heal listener!
	resp, healRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              fqdn,
		"chain_pem":         string(certB.chainPEM),
		"key_pem":           string(certB.keyPEM),
		"source_generation": "acme-prod-20261214140101-11111111",
	})
	close(stopRestartWatcher)
	if resp.StatusCode != http.StatusOK || healRes["ok"] != true || healRes["mode"] != "controlled_restart" || healRes["restarted"] != true {
		t.Fatalf("expected install-managed to reject unchanged shortcut and heal via controlled_restart, got (%d): %v", resp.StatusCode, healRes)
	}
	if sup.CurrentPID() == pidBeforeHeal {
		t.Fatalf("expected controlled restart to spawn new PID")
	}

	resp, stHealed := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	csHealed := stHealed["cert_status"].(map[string]any)
	if resp.StatusCode != http.StatusOK || stHealed["ready"] != true || csHealed["leaf_sha256"] != certB.leafSHA256 {
		t.Fatalf("expected healed gateway status ready=true with certB, got: %v", stHealed)
	}
}

func TestR3_Fix5_PendingInstallIntentBlocksInstallManagedRefreshOnceAndApplyUnderApplyMu(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	certSourceDir := filepath.Join(dir, "certs")
	sup.cfg.CertSourceDir = certSourceDir
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.certManager.hotReloadWindow = 15 * time.Millisecond

	now := time.Now().UTC()
	extCert1 := ca.issueLeaf(t, 3101, "ext-r3f5.example.test", []string{"ext-r3f5.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	extCert2 := ca.issueLeaf(t, 3102, "ext-r3f5.example.test", []string{"ext-r3f5.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(80*24*time.Hour))
	managedCert := ca.issueLeaf(t, 3103, "managed-r3f5.example.test", []string{"managed-r3f5.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	managedCertNew := ca.issueLeaf(t, 3104, "managed-r3f5.example.test", []string{"managed-r3f5.example.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	if err := os.MkdirAll(filepath.Join(certSourceDir, "ext"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert1.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert1.keyPEM), 0o600)

	// 1. Activate Mode A, then switch to Mode B (Mode A becomes LKG)
	resp, pfExt := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"fqdn":                   "ext-r3f5.example.test",
		"external_chain_relpath": "ext/chain.pem",
		"external_key_relpath":   "ext/key.pem",
		"install_cert":           true,
	})
	if resp.StatusCode != http.StatusOK || pfExt["ok"] != true {
		t.Fatalf("Mode A preflight failed: %v", pfExt)
	}
	chainPath := sup.cfg.TLSActiveChainPath()
	keyPath := sup.cfg.TLSActiveKeyPath()
	modeACfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24531,
				"users": [{"name": "ra-u-3101", "password": "SYNTH_3101_A"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appA := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeACfg,
		"commit_sha":            "ra:r3f5-a",
		"generation":            "gen-20261214150101-11111111",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":                   "external",
			"generation":             pfExt["cert_generation"].(string),
			"fqdn":                   "ext-r3f5.example.test",
			"external_chain_relpath": "ext/chain.pem",
			"external_key_relpath":   "ext/key.pem",
		},
	})
	if resp.StatusCode != http.StatusOK || appA["ok"] != true {
		t.Fatalf("Mode A apply failed: %v", appA)
	}

	resp, stB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed-r3f5.example.test",
		"chain_pem":         string(managedCert.chainPEM),
		"key_pem":           string(managedCert.keyPEM),
		"source_generation": "acme-prod-20261214150202-22222222",
	})
	if resp.StatusCode != http.StatusOK || stB["ok"] != true {
		t.Fatalf("Mode B stage failed: %v", stB)
	}
	modeBCfg := fmt.Sprintf(`{
		"inbounds": [
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "127.0.0.1",
				"listen_port": 24532,
				"users": [{"name": "ra-u-3102", "password": "SYNTH_3102_B"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}],
		"route": {"final": "ra-lan"}
	}`, chainPath, keyPath)
	resp, appB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:r3f5-b",
		"generation":            "gen-20261214150202-22222222",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stB["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214150202-22222222",
			"fqdn":              "managed-r3f5.example.test",
		},
	})
	if resp.StatusCode != http.StatusOK || appB["ok"] != true {
		t.Fatalf("Mode B apply failed: %v", appB)
	}

	// 2. Trigger manual rollback with `watch_config.json` write failure -> leaves unconverged `.install_intent.json`!
	watchPath := sup.cfg.TLSWatchConfigPath()
	sup.certManager.writeFileFn = func(path string, data []byte, perm os.FileMode) error {
		if path == watchPath {
			return errors.New("injected watch_config write failure")
		}
		return atomicWritePrivateFile(path, data, perm)
	}
	resp, rbFail := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, map[string]any{"verify_timeout_sec": 3})
	sup.certManager.writeFileFn = nil
	if resp.StatusCode != http.StatusInternalServerError || rbFail["error_code"] != "RA_CERT_COMMIT_FAILED" {
		t.Fatalf("expected 500 RA_CERT_COMMIT_FAILED leaving pending intent, got (%d): %v", resp.StatusCode, rbFail)
	}
	if !fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json present on disk")
	}
	intentBefore, err := os.ReadFile(sup.certManager.activeInstallIntentPath())
	if err != nil {
		t.Fatal(err)
	}

	// 3. While `.install_intent.json` is pending: `install-managed` MUST return 409 RA_CERT_INTENT_PENDING
	//    without overwriting active cert or clearing/modifying `.install_intent.json`!
	resp, instBlocked := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/install-managed", token, map[string]any{
		"fqdn":              "managed-r3f5.example.test",
		"chain_pem":         string(managedCertNew.chainPEM),
		"key_pem":           string(managedCertNew.keyPEM),
		"source_generation": "acme-prod-20261214150303-33333333",
	})
	if resp.StatusCode != http.StatusConflict || instBlocked["ok"] != false || instBlocked["error_code"] != "RA_CERT_INTENT_PENDING" {
		t.Fatalf("expected 409 RA_CERT_INTENT_PENDING on install-managed while intent pending, got (%d): %v", resp.StatusCode, instBlocked)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert1.leafSHA256) {
		t.Fatalf("expected active cert NOT overwritten by blocked install-managed")
	}

	// 4. While `.install_intent.json` is pending: `/v1/apply` with staged cert binding MUST ALSO return 409 RA_CERT_INTENT_PENDING!
	resp, stNew := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
		"fqdn":              "managed-r3f5.example.test",
		"chain_pem":         string(managedCertNew.chainPEM),
		"key_pem":           string(managedCertNew.keyPEM),
		"source_generation": "acme-prod-20261214150304-44444444",
	})
	if resp.StatusCode != http.StatusOK || stNew["ok"] != true {
		t.Fatalf("stage managedCertNew failed: %v", stNew)
	}
	resp, applyBlocked := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           modeBCfg,
		"commit_sha":            "ra:r3f5-b2",
		"generation":            "gen-20261214150304-44444444",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
		"cert_binding": map[string]any{
			"mode":              "managed",
			"generation":        stNew["candidate_generation"].(string),
			"source_generation": "acme-prod-20261214150304-44444444",
			"fqdn":              "managed-r3f5.example.test",
		},
	})
	if resp.StatusCode != http.StatusConflict || applyBlocked["ok"] != false || applyBlocked["error_code"] != "RA_CERT_INTENT_PENDING" {
		t.Fatalf("expected 409 RA_CERT_INTENT_PENDING on /v1/apply while intent pending, got (%d): %v", resp.StatusCode, applyBlocked)
	}

	// 5. Simulate external watcher running `RefreshOnce` while intent is still pending -> MUST return RA_CERT_INTENT_PENDING
	//    and MUST NOT overwrite active cert or clear `.install_intent.json`!
	writeTestFile(t, filepath.Join(certSourceDir, "ext/chain.pem"), string(extCert2.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "ext/key.pem"), string(extCert2.keyPEM), 0o600)
	sup.certManager.mu.Lock()
	sup.certManager.watchCfg = &CertWatchConfig{
		SchemaVersion:        1,
		Mode:                 "external",
		FQDN:                 "ext-r3f5.example.test",
		ExternalChainRelpath: "ext/chain.pem",
		ExternalKeyRelpath:   "ext/key.pem",
	}
	sup.certManager.mu.Unlock()

	resp, refHTTP := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/cert-refresh", token, nil)
	if resp.StatusCode != http.StatusConflict || refHTTP["ok"] != false || refHTTP["error_code"] != "RA_CERT_INTENT_PENDING" {
		t.Fatalf("expected 409 RA_CERT_INTENT_PENDING on cert-refresh while intent pending, got (%d): %v", resp.StatusCode, refHTTP)
	}
	if !sup.certManager.verifyActiveDiskCertLeaf(extCert1.leafSHA256) {
		t.Fatalf("expected active cert NOT overwritten by blocked RefreshOnce")
	}
	intentAfter, err := os.ReadFile(sup.certManager.activeInstallIntentPath())
	if err != nil || !bytes.Equal(intentBefore, intentAfter) {
		t.Fatalf("expected .install_intent.json completely preserved until recovery converges")
	}

	// 6. Once startup/reload intent recovery runs, transaction converges cleanly to Mode A + ready=true!
	sup.certManager.ReloadPersistedState()
	if fileExists(sup.certManager.activeInstallIntentPath()) {
		t.Fatalf("expected .install_intent.json cleared after ReloadPersistedState")
	}
	resp, stFinal := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || stFinal["ready"] != true {
		t.Fatalf("expected converged status ready=true, got: %v", stFinal)
	}
}

func TestAnyTLSVersionGate(t *testing.T) {
	cases := []struct {
		name          string
		info          SingBoxVersionInfo
		wantKnown     bool
		wantSupported bool
	}{
		{
			name:          "below 1.12 via parsed capabilities",
			info:          ParseSingBoxVersionOutput("sing-box version 1.11.15\nTags: with_utls"),
			wantKnown:     true,
			wantSupported: false,
		},
		{
			name:          "below 1.12 via raw version string",
			info:          SingBoxVersionInfo{Version: "1.11.0"},
			wantKnown:     true,
			wantSupported: false,
		},
		{
			name:          "1.12.0-alpha.1 rejected (before alpha.10)",
			info:          ParseSingBoxVersionOutput("sing-box version 1.12.0-alpha.1\nTags: with_utls"),
			wantKnown:     true,
			wantSupported: false,
		},
		{
			name:          "1.12.0-alpha.9 rejected via raw version",
			info:          SingBoxVersionInfo{Version: "1.12.0-alpha.9"},
			wantKnown:     true,
			wantSupported: false,
		},
		{
			name:          "1.12.0-alpha.10 supported",
			info:          ParseSingBoxVersionOutput("sing-box version 1.12.0-alpha.10\nTags: with_utls"),
			wantKnown:     true,
			wantSupported: true,
		},
		{
			name:          "1.12.0-beta.1 supported",
			info:          ParseSingBoxVersionOutput("sing-box version 1.12.0-beta.1\nTags: with_utls"),
			wantKnown:     true,
			wantSupported: true,
		},
		{
			name:          "1.12.1-alpha.1 supported",
			info:          ParseSingBoxVersionOutput("sing-box version 1.12.1-alpha.1\nTags: with_utls"),
			wantKnown:     true,
			wantSupported: true,
		},
		{
			name:          "1.12.25 supported",
			info:          ParseSingBoxVersionOutput("sing-box version 1.12.25\nTags: with_utls"),
			wantKnown:     true,
			wantSupported: true,
		},
		{
			name:          "unknown version defers to check",
			info:          SingBoxVersionInfo{Version: "unknown"},
			wantKnown:     false,
			wantSupported: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			known, supported := singBoxSupportsAnyTLS(tc.info)
			if known != tc.wantKnown || supported != tc.wantSupported {
				t.Fatalf("singBoxSupportsAnyTLS(%+v) = (%v, %v), want (%v, %v)", tc.info, known, supported, tc.wantKnown, tc.wantSupported)
			}
		})
	}

	docManaged := map[string]any{
		"inbounds": []any{
			map[string]any{"type": "anytls", "tag": "ra-anytls"},
		},
	}
	if !hasManagedAnyTLSInbound(docManaged) {
		t.Fatal("expected hasManagedAnyTLSInbound=true for ra-anytls")
	}
	docNonManaged := map[string]any{
		"inbounds": []any{
			map[string]any{"type": "anytls", "tag": "custom-anytls"},
			map[string]any{"type": "trojan", "tag": "ra-trojan"},
		},
	}
	if hasManagedAnyTLSInbound(docNonManaged) {
		t.Fatal("expected hasManagedAnyTLSInbound=false when no ra-* anytls inbound exists")
	}

	// End-to-end Preflight check on 1.11.15 vs 1.12.25
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "anytls-gate.example.test"
	certSourceDir := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSourceDir, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSourceDir
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0

	cert := ca.issueLeaf(t, 201, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	writeTestFile(t, filepath.Join(certSourceDir, "home/fullchain.pem"), string(cert.chainPEM), 0o644)
	writeTestFile(t, filepath.Join(certSourceDir, "home/privkey.pem"), string(cert.keyPEM), 0o600)

	allocFreePort := func() int {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}

	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.11.15\nTags: with_utls")
	sup.mu.Unlock()

	resp, pfOld := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdn,
		"external_chain_relpath": "home/fullchain.pem",
		"external_key_relpath":   "home/privkey.pem",
		"endpoints": []map[string]any{
			{"id": "anytls", "protocol": "anytls", "bind_address": "127.0.0.1", "listen_port": allocFreePort(), "family": "ipv4"},
		},
	})
	if resp.StatusCode != http.StatusOK || pfOld["ok"] != false || pfOld["error_code"] != "RA_ANYTLS_VERSION_UNSUPPORTED" {
		t.Fatalf("expected RA_ANYTLS_VERSION_UNSUPPORTED on 1.11.15, got (%d): %v", resp.StatusCode, pfOld)
	}

	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.12.0-alpha.9\nTags: with_utls")
	sup.mu.Unlock()

	resp, pfAlpha9 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode":                   "external",
		"fqdn":                   fqdn,
		"external_chain_relpath": "home/fullchain.pem",
		"external_key_relpath":   "home/privkey.pem",
		"endpoints": []map[string]any{
			{"id": "anytls", "protocol": "anytls", "bind_address": "127.0.0.1", "listen_port": allocFreePort(), "family": "ipv4"},
		},
	})
	if resp.StatusCode != http.StatusOK || pfAlpha9["ok"] != false || pfAlpha9["error_code"] != "RA_ANYTLS_VERSION_UNSUPPORTED" {
		t.Fatalf("expected RA_ANYTLS_VERSION_UNSUPPORTED on 1.12.0-alpha.9, got (%d): %v", resp.StatusCode, pfAlpha9)
	}

	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.12.25\nTags: with_utls")
	sup.mu.Unlock()

	var pfNew map[string]any
	for attempt := 0; attempt < 5; attempt++ {
		resp, pfNew = doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
			"mode":                   "external",
			"fqdn":                   fqdn,
			"external_chain_relpath": "home/fullchain.pem",
			"external_key_relpath":   "home/privkey.pem",
			"endpoints": []map[string]any{
				{"id": "anytls", "protocol": "anytls", "bind_address": "127.0.0.1", "listen_port": allocFreePort(), "family": "ipv4"},
			},
		})
		if resp.StatusCode == http.StatusOK && pfNew["ok"] == true {
			break
		}
		if pfNew["error_code"] != "RA_PORT_UNAVAILABLE" {
			break
		}
	}
	if resp.StatusCode != http.StatusOK || pfNew["ok"] != true {
		t.Fatalf("expected preflight ok on 1.12.25, got (%d): %v", resp.StatusCode, pfNew)
	}
}

func TestLegacyMultiProtocolSamePortTakeoverPreflight(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "takeover-multi.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "home"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.12.25\nTags: with_quic, with_utls")
	sup.mu.Unlock()

	gen1 := ca.issueLeaf(t, 711, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen1.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen1.keyPEM, 0o600)

	// Occupy real TCP and UDP ports on 127.0.0.1 to simulate running legacy listeners.
	busyTCP1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busyTCP1.Close() })
	anytlsPort := busyTCP1.Addr().(*net.TCPAddr).Port

	busyTCP2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busyTCP2.Close() })
	trojanPort := busyTCP2.Addr().(*net.TCPAddr).Port

	busyUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busyUDP.Close() })
	hy2Port := busyUDP.LocalAddr().(*net.UDPAddr).Port

	legacyCfg := fmt.Sprintf(`{
		"inbounds": [
			{"type": "anytls", "tag": "anytls-in", "listen": "127.0.0.1", "listen_port": %d,
			 "users": [{"name": "u1", "password": "legacy-anytls-secret-123456"}]},
			{"type": "trojan", "tag": "trojan-in", "listen": "127.0.0.1", "listen_port": %d,
			 "users": [{"name": "u2", "password": "legacy-trojan-secret-123456"}]},
			{"type": "hysteria2", "tag": "hy2-in", "listen": "127.0.0.1", "listen_port": %d,
			 "users": [{"name": "u3", "password": "legacy-hy2-secret-123456"}]}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, anytlsPort, trojanPort, hy2Port)
	resp, app := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": legacyCfg, "commit_sha": "legacy-multi", "verify_timeout_sec": 3,
	})
	if resp.StatusCode != 200 || app["ok"] != true {
		t.Fatalf("apply legacy config failed: %v", app)
	}

	// 1. Omitted source_protocol defaults to vmess and MUST fail RA_PORT_UNAVAILABLE against anytls-in.
	resp, pfDefaultVmess := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "anytls", "protocol": "anytls", "bind_address": "127.0.0.1", "listen_port": anytlsPort, "family": "ipv4"},
		},
		"legacy_takeover": map[string]any{
			"taken_over": true, "source_tag": "anytls-in",
			"source_bind_address": "127.0.0.1", "source_listen_port": anytlsPort, "suppress_legacy_inbound": true,
		},
	})
	if resp.StatusCode != 200 || pfDefaultVmess["ok"] != false || pfDefaultVmess["error_code"] != "RA_PORT_UNAVAILABLE" {
		t.Fatalf("expected RA_PORT_UNAVAILABLE when source_protocol omitted against anytls-in, got: %v", pfDefaultVmess)
	}

	// 2. Mismatched source_protocol (trojan vs anytls-in) MUST fail RA_PORT_UNAVAILABLE.
	resp, pfWrongProto := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "anytls", "protocol": "anytls", "bind_address": "127.0.0.1", "listen_port": anytlsPort, "family": "ipv4"},
		},
		"legacy_takeover": map[string]any{
			"taken_over": true, "source_tag": "anytls-in", "source_protocol": "trojan",
			"source_bind_address": "127.0.0.1", "source_listen_port": anytlsPort, "suppress_legacy_inbound": true,
		},
	})
	if resp.StatusCode != 200 || pfWrongProto["ok"] != false || pfWrongProto["error_code"] != "RA_PORT_UNAVAILABLE" {
		t.Fatalf("expected RA_PORT_UNAVAILABLE for mismatched source_protocol, got: %v", pfWrongProto)
	}

	// 3. AnyTLS version gate (< 1.12.0) MUST still block even with valid same-port anytls takeover.
	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.11.15\nTags: with_quic, with_utls")
	sup.mu.Unlock()
	resp, pfOldSB := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "anytls", "protocol": "anytls", "bind_address": "127.0.0.1", "listen_port": anytlsPort, "family": "ipv4"},
		},
		"legacy_takeover": map[string]any{
			"taken_over": true, "source_tag": "anytls-in", "source_protocol": "anytls",
			"source_bind_address": "127.0.0.1", "source_listen_port": anytlsPort, "suppress_legacy_inbound": true,
		},
	})
	if resp.StatusCode != 200 || pfOldSB["ok"] != false || pfOldSB["error_code"] != "RA_ANYTLS_VERSION_UNSUPPORTED" {
		t.Fatalf("expected RA_ANYTLS_VERSION_UNSUPPORTED on 1.11.15, got: %v", pfOldSB)
	}

	// 4. Hysteria2 with_quic gate MUST still block even with valid same-port hysteria2 takeover.
	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.12.25\nTags: with_utls")
	sup.mu.Unlock()
	resp, pfNoQuic := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "hy2", "protocol": "hysteria2", "bind_address": "127.0.0.1", "listen_port": hy2Port, "family": "ipv4"},
		},
		"legacy_takeover": map[string]any{
			"taken_over": true, "source_tag": "hy2-in", "source_protocol": "hysteria2",
			"source_bind_address": "127.0.0.1", "source_listen_port": hy2Port, "suppress_legacy_inbound": true,
		},
	})
	if resp.StatusCode != 200 || pfNoQuic["ok"] != false || pfNoQuic["error_code"] != "RA_QUIC_TAG_MISSING" {
		t.Fatalf("expected RA_QUIC_TAG_MISSING without with_quic, got: %v", pfNoQuic)
	}

	// 5. With 1.12.25 + with_quic, verified anytls / trojan / hysteria2 same-port takeovers ALL pass!
	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.12.25\nTags: with_quic, with_utls")
	sup.mu.Unlock()
	for _, tc := range []struct {
		proto string
		tag   string
		port  int
	}{
		{"anytls", "anytls-in", anytlsPort},
		{"trojan", "trojan-in", trojanPort},
		{"hysteria2", "hy2-in", hy2Port},
	} {
		resp, pfOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
			"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
			"endpoints": []map[string]any{
				{"id": tc.proto, "protocol": tc.proto, "bind_address": "127.0.0.1", "listen_port": tc.port, "family": "ipv4"},
			},
			"legacy_takeover": map[string]any{
				"taken_over": true, "source_tag": tc.tag, "source_protocol": tc.proto,
				"source_bind_address": "127.0.0.1", "source_listen_port": tc.port, "suppress_legacy_inbound": true,
			},
		})
		if resp.StatusCode != 200 || pfOK["ok"] != true {
			t.Fatalf("expected %s takeover preflight ok, got: %v", tc.proto, pfOK)
		}
		ports := pfOK["ports"].([]any)
		p0 := ports[0].(map[string]any)
		if p0["available"] != true || p0["owned_by_legacy_takeover"] != true {
			t.Fatalf("%s: expected available=true & owned_by_legacy_takeover=true, got: %v", tc.proto, p0)
		}
	}
}

func TestExitDomainVersionAndScopeGates(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdn := "exit-domain.example.test"
	gen := ca.issueLeaf(t, 720, fqdn, []string{fqdn}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	certSource := filepath.Join(dir, "cert-source")
	if err := os.MkdirAll(filepath.Join(certSource, "home"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certSource, "home", "chain.pem"), gen.chainPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certSource, "home", "key.pem"), gen.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool

	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	// 1. Scope != lan_direct_exit MUST fail RA_EXIT_DOMAIN_SCOPE_INVALID in Preflight even on 1.14.9.
	sup.mu.Lock()
	sup.versionInfo = ParseSingBoxVersionOutput("sing-box version 1.14.9\nTags: with_quic, with_utls")
	sup.mu.Unlock()
	resp, pfBadScope := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
		"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
		"endpoints": []map[string]any{
			{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": freePort, "family": "ipv4", "scope": "lan_only", "allow_domain_targets": true},
		},
	})
	if resp.StatusCode != 200 || pfBadScope["ok"] != false || pfBadScope["error_code"] != "RA_EXIT_DOMAIN_SCOPE_INVALID" {
		t.Fatalf("expected RA_EXIT_DOMAIN_SCOPE_INVALID, got (%d): %v", resp.StatusCode, pfBadScope)
	}

	// 2. Unknown / empty / 1.11.15 sing-box version MUST fail-closed in Preflight, StageManagedCert, /v1/validate, and /v1/apply.
	chainPath := filepath.Join(certSource, "home", "chain.pem")
	keyPath := filepath.Join(certSource, "home", "key.pem")
	cfgWithResolve := fmt.Sprintf(`{
		"dns": {"servers": [{"type": "udp", "tag": "public", "server": "1.1.1.1"}]},
		"inbounds": [{"type": "trojan", "tag": "ra-main", "listen": "127.0.0.1", "listen_port": %d, "users": [{"name": "ra-u-a", "password": "secret-0123456789"}], "tls": {"enabled": true, "certificate_path": %q, "key_path": %q}}],
		"outbounds": [{"type": "direct", "tag": "ra-lan", "routing_mark": 16896}, {"type": "direct", "tag": "ra-exit", "routing_mark": 33280}],
		"route": {
			"rules": [
				{"inbound": ["ra-main"], "network": "udp", "domain_regex": [".+"], "action": "reject"},
				{"inbound": ["ra-main"], "network": "tcp", "domain_regex": [".+"], "action": "resolve", "server": "public", "strategy": "ipv4_only", "disable_cache": true},
				{"inbound": ["ra-main"], "action": "reject"}
			],
			"final": "ra-lan"
		}
	}`, freePort, chainPath, keyPath)

	for _, ver := range []SingBoxVersionInfo{
		{Version: "", Tags: []string{"with_quic"}},
		{Version: "unknown", Tags: []string{"with_quic"}},
		ParseSingBoxVersionOutput("sing-box version 1.11.15\nTags: with_quic, with_utls"),
	} {
		sup.mu.Lock()
		sup.versionInfo = ver
		sup.mu.Unlock()

		resp, pfOld := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
			"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
			"endpoints": []map[string]any{
				{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": freePort, "family": "ipv4", "scope": "lan_direct_exit", "allow_domain_targets": true},
			},
		})
		if resp.StatusCode != 200 || pfOld["ok"] != false || pfOld["error_code"] != "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED" {
			t.Fatalf("version %q preflight: expected RA_EXIT_DOMAIN_VERSION_UNSUPPORTED, got (%d): %v", ver.Version, resp.StatusCode, pfOld)
		}

		resp, stOld := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/certs/stage-managed", token, map[string]any{
			"fqdn": fqdn, "source_generation": "acme-prod-1", "chain_pem": string(gen.chainPEM), "key_pem": string(gen.keyPEM),
			"endpoints": []map[string]any{
				{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": freePort, "family": "ipv4", "scope": "lan_direct_exit", "allow_domain_targets": true},
			},
		})
		if resp.StatusCode != 200 || stOld["ok"] != false || stOld["error_code"] != "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED" {
			t.Fatalf("version %q stage-managed: expected 200 ok=false RA_EXIT_DOMAIN_VERSION_UNSUPPORTED, got (%d): %v", ver.Version, resp.StatusCode, stOld)
		}

		resp, valOld := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
			"config_json": cfgWithResolve,
		})
		if resp.StatusCode != 200 || valOld["ok"] != false || (valOld["error_code"] != "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED" && !strings.Contains(fmt.Sprint(valOld["error"]), "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED")) {
			t.Fatalf("version %q /v1/validate: expected RA_EXIT_DOMAIN_VERSION_UNSUPPORTED, got (%d): %v", ver.Version, resp.StatusCode, valOld)
		}

		resp, appOld := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
			"config_json": cfgWithResolve, "commit_sha": "ra:exit-dom-old", "verify_timeout_sec": 3,
		})
		if resp.StatusCode != 422 || appOld["ok"] != false || (appOld["error_code"] != "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED" && !strings.Contains(fmt.Sprint(appOld["error"]), "RA_EXIT_DOMAIN_VERSION_UNSUPPORTED")) {
			t.Fatalf("version %q /v1/apply: expected 422 RA_EXIT_DOMAIN_VERSION_UNSUPPORTED, got (%d): %v", ver.Version, resp.StatusCode, appOld)
		}
	}

	// 3. Probed 1.12.25 and 1.14.9 pass Preflight and /v1/validate.
	for _, rawVer := range []string{"sing-box version 1.12.25\nTags: with_quic", "sing-box version 1.14.9\nTags: with_quic"} {
		sup.mu.Lock()
		sup.versionInfo = ParseSingBoxVersionOutput(rawVer)
		sup.mu.Unlock()

		resp, pfOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/preflight", token, map[string]any{
			"mode": "external", "fqdn": fqdn, "external_chain_relpath": "home/chain.pem", "external_key_relpath": "home/key.pem",
			"endpoints": []map[string]any{
				{"id": "main", "protocol": "trojan", "bind_address": "127.0.0.1", "listen_port": freePort, "family": "ipv4", "scope": "lan_direct_exit", "allow_domain_targets": true},
			},
		})
		if resp.StatusCode != 200 || pfOK["ok"] != true {
			t.Fatalf("%q preflight expected ok, got (%d): %v", rawVer, resp.StatusCode, pfOK)
		}

		resp, valOK := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
			"config_json": cfgWithResolve,
		})
		if resp.StatusCode != 200 || valOK["ok"] != true {
			t.Fatalf("%q /v1/validate expected ok, got (%d): %v", rawVer, resp.StatusCode, valOK)
		}
	}
}
