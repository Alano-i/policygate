package contract

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const fq = "access.fixture.example"
const dnsSecret = "synthetic-dns-fixture-key"
const raPath = "/api/remote-access"

type fixture struct {
	checkLocalLocks                                func(string)
	mode, stageLeaf, stageSource                   string
	rejectInstall, rejectEvict                     bool
	duringApply                                    func()
	wanProbes, applies                             atomic.Int32
	mu                                             sync.Mutex
	endpoint, socket, gen, hash, txt, leaf, source string
	lastPreflight                                  object
	lastConfig                                     string
	keys                                           map[string]*ecdsa.PublicKey
	challenge, publicWAN                           bool
	address                                        string
	chain                                          []byte
	count, deliveries, limit                       atomic.Int32
}

func mockRemote(t *testing.T) *fixture {
	f := &fixture{keys: map[string]*ecdsa.PublicKey{}}
	dir, e := os.MkdirTemp("", "ra-")
	must(t, e)
	t.Cleanup(func() { os.RemoveAll(dir) })
	f.socket = filepath.Join(dir, "ctl")
	ln, e := net.Listen("unix", f.socket)
	must(t, e)
	srv := &http.Server{Handler: http.HandlerFunc(f.control)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	httpSrv := httptest.NewServer(http.HandlerFunc(f.external))
	t.Cleanup(httpSrv.Close)
	f.endpoint = httpSrv.URL
	return f
}

// Try the same advisory locks from a separate process while the panel is
// waiting for its RPC. The per-name order guard may be held during issuance.
func (f *fixture) checkPanelLocks(t *testing.T, v volume) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkLocalLocks = func(path string) {
		for _, name := range []string{"staging/.env.lock", "production/.env.lock", ".pending_txt_cleanups.lock"} {
			lock, err := os.OpenFile(filepath.Join(v.secrets, "remote-access/acme", name), os.O_RDWR, 0)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				t.Error(err)
				continue
			}
			if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Errorf("ACME lock %s held during %s: %v", name, path, err)
			}
			lock.Close()
		}
	}
	t.Cleanup(func() { f.mu.Lock(); f.checkLocalLocks = nil; f.mu.Unlock() })
}

func (f *fixture) control(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+password {
		w.WriteHeader(403)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.checkLocalLocks != nil {
		f.checkLocalLocks(r.URL.Path)
	}
	var b object
	json.NewDecoder(r.Body).Decode(&b)
	out := object{"ok": true}
	switch r.URL.Path {
	case "/v1/info":
		out["singbox"] = object{"version": "1.12.25", "tags": []string{"with_quic"}}
	case "/v1/remote-access/status":
		out = object{
			"ok":                              true,
			"contract_version":                "phase1b",
			"ready":                           true,
			"managed_remote_access_supported": true,
			"managed_certs_supported":         true,
			"apply_in_progress":               false,
			"singbox_running":                 true,
			"generation":                      f.gen,
			"active_sha256":                   f.hash,
			"cert_status":                     object{"mode": f.mode, "fqdn": fq, "leaf_sha256": f.leaf, "source_generation": f.source, "status": "valid"},
		}
	case "/v1/remote-access/preflight":
		f.lastPreflight = b
		out["staged"] = true
		out["cert_generation"] = "external-fixture"
		out["ports"] = []any{}
		out["cert"] = object{"valid": true, "status": "valid", "days_remaining": 55}
		out["quic_supported"] = true
	case "/v1/remote-access/certs/stage-managed", "/v1/remote-access/certs/install-managed":
		if !strings.HasPrefix(fmt.Sprint(b["source_generation"]), "acme-prod-") {
			w.WriteHeader(422)
			return
		}
		block, _ := pem.Decode([]byte(fmt.Sprint(b["chain_pem"])))
		if block == nil {
			w.WriteHeader(422)
			return
		}
		leaf := fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
		src := fmt.Sprint(b["source_generation"])
		out["cert_generation"] = "fixture-production"
		out["source_generation"] = src
		out["leaf_sha256"] = leaf
		out["status"] = "valid"
		if strings.HasSuffix(r.URL.Path, "stage-managed") {
			f.stageLeaf, f.stageSource = leaf, src
			out["candidate_generation"] = "fixture-production"
			out["staged"] = true
		} else {
			if f.rejectInstall || f.mode != "managed" {
				w.WriteHeader(422)
				json.NewEncoder(w).Encode(object{"ok": false, "error_code": "RA_CERT_INSTALL_FAILED"})
				return
			}
			f.leaf, f.source = leaf, src
			out["installed"] = true
			out["reload_mode"] = "hot_reload"
			f.deliveries.Add(1)
		}
	case "/v1/remote-access/wan-probe":
		f.wanProbes.Add(1)
		out["ipv4"] = object{"family": "ipv4", "candidate_ip": "100.64.1.2", "evidence_level": "cgnat_or_private", "sources_succeeded": 3, "sources_agreed": 3}
		if f.publicWAN {
			out["ipv4"] = object{
				"family":                 "ipv4",
				"candidate_ip":           "1.1.1.1",
				"evidence_level":         "verified_direct",
				"sources_succeeded":      3,
				"sources_agreed":         3,
				"direct_interface_match": true,
			}
		}
	case "/v1/remote-access/probe":
		out["handshake_ok"] = true
		out["matches_disk"] = true
	case "/v1/validate":
		out["warnings"] = []any{}
	case "/v1/apply":
		f.applies.Add(1)
		f.lastConfig, _ = b["config_json"].(string)
		if f.rejectEvict && b["commit_sha"] == "ra:eviction" {
			w.WriteHeader(409)
			return
		}
		if f.duringApply != nil {
			f.duringApply()
			f.duringApply = nil
		}
		if b["managed_remote_access"] == true && b["expected_active_sha256"] != nil && b["expected_active_sha256"] != f.hash {
			w.WriteHeader(409)
			return
		}
		if binding, ok := b["cert_binding"].(object); ok {
			if binding["mode"] == "managed" {
				if binding["source_generation"] != f.stageSource || f.stageLeaf == "" {
					w.WriteHeader(422)
					return
				}
				f.leaf, f.source = f.stageLeaf, f.stageSource
				f.deliveries.Add(1)
			}
			f.mode = fmt.Sprint(binding["mode"])
		}
		f.gen, _ = b["generation"].(string)
		f.lastConfig = fmt.Sprint(b["config_json"])
		f.hash = fmt.Sprintf("%x", sha256.Sum256([]byte(f.lastConfig)))
		out["generation"] = f.gen
		out["active_sha256"] = f.hash
		out["applied"] = true
	default:
		w.WriteHeader(404)
		return
	}
	json.NewEncoder(w).Encode(out)
}

func decode(s any) []byte { data, _ := base64.RawURLEncoding.DecodeString(fmt.Sprint(s)); return data }
func (f *fixture) external(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.checkLocalLocks != nil {
		f.checkLocalLocks(r.URL.Path)
	}
	w.Header().Set("Content-Type", "application/json")
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	path := r.URL.Path
	var b object
	json.NewDecoder(r.Body).Decode(&b)
	if strings.HasPrefix(path, "/client/v4/") {
		if r.Header.Get("Authorization") != "Bearer "+dnsSecret {
			w.WriteHeader(403)
			return
		}
		var result any = []object{}
		rec := func() object {
			return object{"id": "fixture-id", "name": "_acme-challenge." + fq, "type": "TXT", "content": f.txt, "ttl": 600, "proxied": false}
		}
		switch {
		case path == "/client/v4/zones":
			result = []object{{"name": "fixture.example", "id": "zone", "status": "active"}}
		case r.Method == "POST" && b["type"] == "A" && b["name"] == fq:
			f.address = fmt.Sprint(b["content"])
			result = object{"id": "addr", "type": "A", "name": fq, "ttl": 600, "content": f.address, "proxied": false}
		case r.Method == "GET" && f.address != "" && (r.URL.Query().Get("name") == fq || strings.HasSuffix(path, "/addr")):
			row := object{"id": "addr", "type": "A", "name": fq, "ttl": 600, "content": f.address, "proxied": false}
			if strings.HasSuffix(path, "/addr") {
				result = row
			} else {
				result = []object{row}
			}
		case r.Method == "POST" && b["type"] == "TXT":
			f.txt = fmt.Sprint(b["content"])
			result = rec()
		case r.Method == "DELETE" && strings.HasSuffix(path, "/fixture-id"):
			result = rec()
			f.txt = ""
		case strings.HasSuffix(path, "/fixture-id"):
			result = rec()
		case r.Method != "GET":
			w.WriteHeader(400)
			return
		case f.txt != "" && r.URL.Query().Get("name") == "_acme-challenge."+fq:
			result = []object{rec()}
		}
		send(object{"success": true, "result": result})
		return
	}
	if path == "/dns-query" || path == "/resolve" {
		send(object{"Status": 0, "Answer": []object{{"type": 16, "name": "_acme-challenge." + fq, "data": f.txt}}})
		return
	}
	origin := "https://" + r.Host
	w.Header().Set("Replay-Nonce", fmt.Sprintf("fixture-%d", time.Now().UnixNano()))
	if r.Method == "POST" {
		var head object
		json.Unmarshal(decode(b["protected"]), &head)
		if jwk, ok := head["jwk"].(object); ok {
			f.keys[origin] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(decode(jwk["x"])), Y: new(big.Int).SetBytes(decode(jwk["y"]))}
		}
		sig := decode(b["signature"])
		hash := sha256.Sum256([]byte(fmt.Sprint(b["protected"], ".", b["payload"])))
		if head["url"] != origin+path || head["nonce"] == "" || len(sig) != 64 || f.keys[origin] == nil ||
			!ecdsa.Verify(f.keys[origin], hash[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			w.WriteHeader(400)
			return
		}
		json.Unmarshal(decode(b["payload"]), &b)
	}
	switch path {
	case "/directory":
		send(object{"newNonce": origin + "/nonce", "newAccount": origin + "/account", "newOrder": origin + "/new"})
	case "/nonce":
		w.WriteHeader(200)
	case "/account":
		w.Header().Set("Location", origin+"/acct")
		w.WriteHeader(201)
		send(object{"status": "valid"})
	case "/new":
		if code := f.limit.Load(); code != 0 {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(int(code))
			send(object{"type": "urn:ietf:params:acme:error:rateLimited"})
			return
		}
		f.challenge = false
		f.count.Add(1)
		f.chain = nil
		w.Header().Set("Location", origin+"/order")
		w.WriteHeader(201)
		send(object{"status": "pending", "authorizations": []string{origin + "/authz"}, "finalize": origin + "/finalize"})
	case "/authz":
		status := "pending"
		if f.challenge {
			status = "valid"
		}
		send(object{
			"identifier": object{"type": "dns", "value": fq},
			"status":     status,
			"challenges": []object{{"type": "dns-01", "token": "synthetic-challenge-value", "url": origin + "/challenge", "status": status}},
		})
	case "/challenge":
		if f.txt == "" {
			w.WriteHeader(400)
			return
		}
		f.challenge = true
		send(object{"status": "valid"})
	case "/order":
		if f.chain == nil {
			send(object{"status": "ready", "finalize": origin + "/finalize"})
		} else {
			send(object{"status": "valid", "certificate": origin + "/cert"})
		}
	case "/finalize":
		csr, e := x509.ParseCertificateRequest(decode(b["csr"]))
		if e != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != fq {
			w.WriteHeader(400)
			return
		}
		f.chain, e = issueChain(csr.PublicKey)
		if e != nil {
			w.WriteHeader(500)
			return
		}
		send(object{"status": "valid", "certificate": origin + "/cert"})
	case "/cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		w.Write(f.chain)
	default:
		w.WriteHeader(404)
	}
}

func issueChain(pub any) ([]byte, error) {
	var chain []byte
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Local test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: fq}, DNSNames: []string{fq}, NotBefore: root.NotBefore, NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	for _, c := range []*x509.Certificate{cert, root} {
		key := pub
		if c == root {
			key = &ca.PublicKey
		}
		raw, err := x509.CreateCertificate(rand.Reader, c, root, key, ca)
		if err != nil {
			return nil, err
		}
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	return chain, nil
}

// Compile an offline-only RoundTripper into a disposable test executable.
// Production has no environment or CLI override for CA or DNS origins.
func offlineBinary(t *testing.T) string {
	dir := t.TempDir()
	local := filepath.Join(dir, "transport.go")
	src, _ := filepath.Abs("../../internal/panel/remoteaccess/store.go")
	raw, e := os.ReadFile(src)
	must(t, e)
	patch := strings.Replace(string(raw), "return a, a.init()", "a.client.Transport = offline{}; return a, a.init()", 1)
	if patch == string(raw) {
		t.Fatal("missing fixture seam")
	}
	write(t, local, patch+`
type offline struct{}
func(offline)RoundTrip(r *http.Request)(*http.Response,error){
 address:=os.Getenv("CT_RA_ENDPOINT")
 if !strings.HasPrefix(address,"http://127.0.0.1:"){return nil,os.ErrInvalid}
 req:=r.Clone(r.Context());req.Host=req.URL.Host;req.URL.Scheme="http";req.URL.Host=strings.TrimPrefix(address,"http://")
 return (&http.Transport{DisableKeepAlives:true}).RoundTrip(req)
}
`)
	overlay := filepath.Join(dir, "overlay.json")
	probeSrc := filepath.Join(filepath.Dir(src), "check.go")
	probe, err := os.ReadFile(probeSrc)
	must(t, err)
	fake := strings.Replace(string(probe), `LookupNetIP(sub, "ip", fq)`, `LookupNetIP(sub, "ip", "1.1.1.1")`, 1)
	if fake == string(probe) {
		t.Fatal("missing offline probe seam")
	}
	fakePath := filepath.Join(dir, "probe.go")
	write(t, fakePath, fake)
	write(t, overlay, body(object{"Replace": object{src: local, probeSrc: fakePath}}))
	bin := filepath.Join(dir, "policygate")
	cmd := exec.Command("go", "build", "-overlay", overlay, "-o", bin, "../../cmd/policygate")
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(string(b))
	}
	return bin
}
