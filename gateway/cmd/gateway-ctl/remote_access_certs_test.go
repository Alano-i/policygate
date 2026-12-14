package main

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	// Pin clock to a SINGLE FIXED SECOND so watch_config.UpdatedAt is identical across A1 -> A3!
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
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

// TestHelperRunRealUDSGatewayForPython is an opt-in test fixture invoked by Python Phase 1B integration tests
// to exercise the REAL Go gateway-ctl UDS server, CertManager, ValidateConfigWithBinding, and ApplyConfigWithOptions.
func TestHelperRunRealUDSGatewayForPython(t *testing.T) {
	harnessDir := strings.TrimSpace(os.Getenv("PG_TEST_UDS_HARNESS_DIR"))
	if harnessDir == "" {
		t.Skip("opt-in helper for Python integration test (set PG_TEST_UDS_HARNESS_DIR to run)")
	}

	srv, sup, _, token, dir := startTestEnv(t, true)
	ca := newTestCA(t)
	now := time.Now().UTC()
	fqdnA := "domain-a.example.test"
	fqdnB := "domain-b.example.test"

	certSource := filepath.Join(dir, "cert-source")
	_ = os.MkdirAll(filepath.Join(certSource, "a"), 0o700)
	_ = os.MkdirAll(filepath.Join(certSource, "b"), 0o700)
	sup.cfg.CertSourceDir = certSource
	sup.cfg.SecretsDir = filepath.Join(dir, "gw-secrets")
	sup.certManager.rootCAs = ca.pool
	sup.certManager.settleDelay = 0
	sup.mu.Lock()
	sup.versionInfo.Tags = []string{"with_gvisor", "with_quic", "with_utls", "with_clash_api"}
	sup.mu.Unlock()

	certA := ca.issueLeaf(t, 951, fqdnA, []string{fqdnA}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	certB := ca.issueLeaf(t, 952, fqdnB, []string{fqdnB}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(certSource, "a", "chain.pem"), certA.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "a", "key.pem"), certA.keyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "b", "chain.pem"), certB.chainPEM, 0o600)
	_ = os.WriteFile(filepath.Join(certSource, "b", "key.pem"), certB.keyPEM, 0o600)

	// Discover a real non-loopback local IPv4 address + free ephemeral TCP port for realistic bind checks
	bindIP := ""
	listenPort := 0
	if addrs, err := net.InterfaceAddrs(); err == nil {
		_, testNet2, _ := net.ParseCIDR("198.51.100.0/25")
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsMulticast() || v4.IsUnspecified() {
				continue
			}
			if testNet2 != nil && testNet2.Contains(v4) {
				continue
			}
			lnProbe, err := net.Listen("tcp", net.JoinHostPort(v4.String(), "0"))
			if err != nil {
				continue
			}
			port := lnProbe.Addr().(*net.TCPAddr).Port
			_ = lnProbe.Close()
			if port >= 10000 && port <= 60000 {
				bindIP = v4.String()
				listenPort = port
				break
			}
		}
	}
	if bindIP == "" || listenPort == 0 {
		// Minimal container fallback without non-loopback NICs
		bindIP = "192.0.2.10"
		listenPort = 24443
		sup.mu.Lock()
		sup.committedListeners = []ManagedInboundSummary{
			{Tag: "ra-main", Type: "trojan", Listen: bindIP, ListenPort: listenPort, UserCount: 1},
		}
		sup.mu.Unlock()
	}

	// Start recording UDS server on a short /tmp socket path (avoids macOS 104-byte sun_path limit)
	sockDir, err := os.MkdirTemp("/tmp", "pg-pyuds-")
	if err != nil {
		t.Fatalf("mkdirtemp pyuds: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	pySock := filepath.Join(sockDir, "ctl.sock")
	reqLogPath := filepath.Join(harnessDir, "requests.ndjson")
	var reqLogMu sync.Mutex

	baseHandler := srv.Handler(transportUDS)
	recHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyBytes []byte
		if r.Body != nil {
			bodyBytes, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}
		if r.Method == http.MethodPost && (r.URL.Path == "/v1/remote-access/preflight" || r.URL.Path == "/v1/validate" || r.URL.Path == "/v1/apply") {
			var parsedBody any
			_ = json.Unmarshal(bodyBytes, &parsedBody)
			entry := map[string]any{
				"method": r.Method,
				"path":   r.URL.Path,
				"body":   parsedBody,
			}
			if enc, err := json.Marshal(entry); err == nil {
				reqLogMu.Lock()
				if f, err := os.OpenFile(reqLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
					_, _ = f.Write(append(enc, '\n'))
					_ = f.Sync()
					_ = f.Close()
				}
				reqLogMu.Unlock()
			}
		}
		baseHandler.ServeHTTP(w, r)
	})

	ln, err := listenUnixSocket(pySock)
	if err != nil {
		t.Fatalf("listen pyuds: %v", err)
	}
	httpSrv := &http.Server{Handler: recHandler}
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = httpSrv.Close()
		_ = os.Remove(pySock)
	})

	readyPayload := map[string]any{
		"socket_path":          pySock,
		"token":                token,
		"bind_ip":              bindIP,
		"listen_port":          listenPort,
		"domain_a_leaf_sha256": certA.leafSHA256,
		"domain_b_leaf_sha256": certB.leafSHA256,
		"installed_chain_path": sup.cfg.TLSActiveChainPath(),
		"installed_key_path":   sup.cfg.TLSActiveKeyPath(),
		"requests_log_path":    reqLogPath,
	}
	readyBytes, err := json.MarshalIndent(readyPayload, "", "  ")
	if err != nil {
		t.Fatalf("marshal ready payload: %v", err)
	}
	tmpReady := filepath.Join(harnessDir, "ready.json.tmp")
	finalReady := filepath.Join(harnessDir, "ready.json")
	if err := os.WriteFile(tmpReady, readyBytes, 0o600); err != nil {
		t.Fatalf("write ready tmp: %v", err)
	}
	if err := os.Rename(tmpReady, finalReady); err != nil {
		t.Fatalf("rename ready: %v", err)
	}

	stopCh := make(chan os.Signal, 2)
	signal.Notify(stopCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stopCh)

	stopFile := filepath.Join(harnessDir, "stop")
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case <-deadline.C:
			return
		case <-ticker.C:
			if fileExists(stopFile) {
				return
			}
		}
	}
}
