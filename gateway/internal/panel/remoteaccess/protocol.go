package remoteaccess

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func directoryURL(env string) string {
	if env == "production" {
		return "https://acme-v02.api.letsencrypt.org/directory"
	}
	return "https://acme-staging-v02.api.letsencrypt.org/directory"
}

type order struct {
	*provider
	targetSnapshot                                string
	dir, env, fq, root, kid, nonce, thumb, folder string
	acct                                          *ecdsa.PrivateKey
	jwk, links, journal                           M
	retryAfter, status                            int
}

var protocolErr = errors.New("RA_ACME_ORDER_FAILED")
var networkErr = errors.New("RA_ACME_NETWORK_ERROR")
var certErr = errors.New("RA_ACME_CERT_INVALID")
var b64 = base64.RawURLEncoding.EncodeToString

func sha64(s string) string { sum := sha256.Sum256([]byte(s)); return b64(sum[:]) }
func keyPEM(key *ecdsa.PrivateKey) []byte {
	raw, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

func decodeKey(b []byte) *ecdsa.PrivateKey {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil
	}
	x, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, _ := x.(*ecdsa.PrivateKey)
	if key == nil {
		key, _ = x509.ParseECPrivateKey(block.Bytes)
	}
	if key == nil || key.Curve != elliptic.P256() {
		return nil
	}
	return key
}

func (o *order) allowed(raw string) bool {
	base, e := url.Parse(o.dir)
	if e != nil {
		return false
	}
	u, e := url.Parse(raw)
	return e == nil && u.Scheme == "https" && u.Scheme == base.Scheme && u.Host == base.Host && u.User == nil && u.Fragment == "" && u.Opaque == "" && u.Host != ""
}

func (o *order) guard() error {
	if o.ctx.Err() != nil {
		return errors.New("RA_ACME_ABORTED_SHUTDOWN")
	}
	if o.a.load("active")["emergency_disabled"] != false {
		return errors.New("RA_EMERGENCY_DISABLED_LOCKED")
	}
	if !o.fresh() {
		return errors.New("RA_ACME_CREDENTIALS_CHANGED")
	}
	if o.env != "" {
		s := o.a.envState(o.env)
		if date(s["next_allowed_at"]).After(time.Now()) {
			return errors.New("RA_ACME_BACKOFF_ACTIVE")
		}
		if s["circuit_open"] == true {
			return errors.New("RA_ACME_CIRCUIT_OPEN")
		}
	}
	if o.targetSnapshot != "" {
		c, src := o.a.target()
		if src+canonical(c) != o.targetSnapshot {
			return errors.New("RA_ACME_CONFIG_CHANGED")
		}
	}
	return nil
}

func (o *order) fetch(method, uri, payload string) ([]byte, http.Header, error) {
	if !o.allowed(uri) {
		return nil, nil, protocolErr
	}
	if e := o.guard(); e != nil {
		return nil, nil, e
	}
	req, e := http.NewRequestWithContext(o.ctx, method, uri, strings.NewReader(payload))
	if e != nil {
		return nil, nil, protocolErr
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/jose+json")
	}
	resp, e := o.a.client.Do(req)
	if e != nil {
		return nil, nil, networkErr
	}
	defer resp.Body.Close()
	o.nonce = resp.Header.Get("Replay-Nonce")
	data, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	if e != nil || len(data) > 2<<20 {
		return nil, nil, networkErr
	}
	o.status = resp.StatusCode
	if resp.StatusCode/100 != 2 {
		var problem M
		json.Unmarshal(data, &problem)
		o.retryAfter = retrySeconds(resp.Header.Get("Retry-After"))
		if resp.StatusCode == 429 {
			return nil, nil, errors.New("RA_ACME_RATE_LIMITED")
		}
		if resp.StatusCode >= 500 {
			return nil, nil, networkErr
		}
		if uri == o.links["newAccount"] && (o.status == 401 || o.status == 403) {
			return nil, nil, errors.New("RA_ACME_ACCOUNT_REJECTED")
		}
		return nil, nil, problemError(problem)
	}
	return data, resp.Header, nil
}

func problemError(problem M) error {
	parts := strings.Split(strings.ToLower(str(problem, "type")), ":")
	switch parts[len(parts)-1] {
	case "badnonce":
		return errors.New("badNonce")
	case "ratelimited":
		return errors.New("RA_ACME_RATE_LIMITED")
	case "caa":
		return errors.New("RA_ACME_CAA_REJECTED")
	case "accountdoesnotexist", "useractionrequired", "agreementrequired":
		return errors.New("RA_ACME_ACCOUNT_REJECTED")
	case "rejectedidentifier", "unsupportedidentifier", "badpublickey", "unsupportedcontact", "invalidcontact":
		return errors.New("RA_ACME_POLICY_REJECTED")
	case "dns", "unauthorized":
		return errors.New("RA_ACME_CHALLENGE_FAILED")
	}
	return protocolErr
}

func (o *order) signed(uri string, payload M) ([]byte, http.Header, error) {
	if !o.allowed(uri) {
		return nil, nil, protocolErr
	}
	for attempt := 0; attempt < 3; attempt++ {
		if o.nonce == "" {
			if _, _, e := o.fetch("HEAD", str(o.links, "newNonce"), ""); e != nil {
				return nil, nil, e
			}
			if o.nonce == "" {
				return nil, nil, protocolErr
			}
		}
		protected := M{"alg": "ES256", "url": uri, "nonce": o.nonce}
		if o.kid == "" {
			protected["jwk"] = o.jwk
		} else {
			protected["kid"] = o.kid
		}
		head := b64([]byte(canonical(protected)))
		encoded := ""
		if payload != nil {
			encoded = b64([]byte(canonical(payload)))
		}
		hash := sha256.Sum256([]byte(head + "." + encoded))
		r, s, e := ecdsa.Sign(rand.Reader, o.acct, hash[:])
		if e != nil {
			return nil, nil, protocolErr
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		data, h, e := o.fetch("POST", uri, canonical(M{"protected": head, "payload": encoded, "signature": b64(sig)}))
		if e == nil || e.Error() != "badNonce" {
			return data, h, e
		}
		o.retryAfter = 0
	}
	return nil, nil, protocolErr
}

func (o *order) post(uri string, b M) (M, http.Header, error) {
	out, h, e := o.postRaw(uri, b)
	if e != nil {
		return nil, h, e
	}
	if out["status"] == "invalid" {
		for _, x := range arr(out["challenges"]) {
			if obj(x)["error"] != nil {
				return nil, h, problemError(obj(obj(x)["error"]))
			}
		}
		return nil, h, problemError(obj(out["error"]))
	}
	return out, h, nil
}

// Recovery must distinguish a terminal order state from a failed request.
func (o *order) postRaw(uri string, b M) (M, http.Header, error) {
	raw, h, e := o.signed(uri, b)
	if e != nil {
		return nil, h, e
	}
	var out M
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return nil, h, protocolErr
	}
	return out, h, nil
}

func (o *order) account(email string) error {
	b, _, e := o.fetch("GET", o.dir, "")
	if e != nil {
		return e
	}
	if json.Unmarshal(b, &o.links) != nil {
		return protocolErr
	}
	for _, k := range []string{"newNonce", "newAccount", "newOrder"} {
		if !o.allowed(str(o.links, k)) {
			return protocolErr
		}
	}
	doc, e := o.accountKey()
	if e != nil {
		return e
	}
	o.jwk = M{"kty": "EC", "crv": "P-256", "x": b64(o.acct.X.FillBytes(make([]byte, 32))), "y": b64(o.acct.Y.FillBytes(make([]byte, 32)))}
	o.thumb = sha64(canonical(o.jwk))
	if doc != nil {
		o.kid = str(doc, "account_url")
		if !o.allowed(o.kid) || doc["jwk_thumbprint"] != o.thumb || doc["environment"] != o.env {
			return errors.New("RA_ACME_ACCOUNT_REJECTED")
		}
		return nil
	}
	payload := M{"termsOfServiceAgreed": true}
	if email != "" {
		payload["contact"] = []string{"mailto:" + email}
	}
	_, h, e := o.post(str(o.links, "newAccount"), payload)
	if e != nil {
		return e
	}
	o.kid = h.Get("Location")
	if !o.allowed(o.kid) {
		return protocolErr
	}
	l, e := o.a.localLock(o.root + "/.env.lock")
	if e != nil {
		return protocolErr
	}
	defer l.Close()
	if existing := o.a.load(o.root + "/account"); existing != nil {
		if existing["account_url"] != o.kid || existing["jwk_thumbprint"] != o.thumb {
			return protocolErr
		}
		return nil
	}
	if o.a.save(o.root+"/account", M{
		"schema_version": 1,
		"environment":    o.env,
		"account_url":    o.kid,
		"jwk_thumbprint": o.thumb,
		"contact_email":  email,
		"tos_accepted":   true,
		"created_at":     now(),
		"updated_at":     now(),
	}) != nil {
		return protocolErr
	}
	return nil
}

func (o *order) accountKey() (M, error) {
	l, e := o.a.localLock(o.root + "/.env.lock")
	if e != nil {
		return nil, protocolErr
	}
	defer l.Close()
	name := o.root + "/account_key.pem"
	doc := o.a.load(o.root + "/account")
	raw := o.a.read(name)
	if raw == nil && doc == nil {
		o.acct, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil || store.AtomicWrite(o.a.path(name), keyPEM(o.acct)) != nil {
			return nil, protocolErr
		}
	} else {
		o.acct = decodeKey(raw)
		if o.acct == nil {
			return nil, errors.New("RA_ACME_ACCOUNT_REJECTED")
		}
	}
	return doc, nil
}

func (o *order) wait(sec int) error {
	select {
	case <-o.ctx.Done():
		return errors.New("RA_ACME_ABORTED_SHUTDOWN")
	case <-time.After(time.Duration(sec) * time.Second):
		return nil
	}
}

func (o *order) poll(uri string, states ...string) (M, error) {
	deadline := time.Now().Add(120 * time.Second)
	for n := 0; n < 30; n++ {
		doc, h, e := o.post(uri, nil)
		if e != nil {
			return nil, e
		}
		if slices.Contains(states, str(doc, "status")) {
			return doc, nil
		}
		delay := max(2, retrySeconds(h.Get("Retry-After")))
		if time.Now().Add(time.Duration(delay) * time.Second).After(deadline) {
			o.retryAfter = delay
			return nil, networkErr
		}
		if e = o.wait(delay); e != nil {
			return nil, e
		}
	}
	return nil, protocolErr
}

func (o *order) challenge(uri string) error {
	auth, _, e := o.post(uri, nil)
	if e != nil {
		return e
	}
	id := obj(auth["identifier"])
	if id["type"] != "dns" || id["value"] != o.fq || auth["wildcard"] == true {
		return protocolErr
	}
	if auth["status"] == "valid" {
		return nil
	}
	for _, item := range arr(auth["challenges"]) {
		ch := obj(item)
		if ch["type"] != "dns-01" {
			continue
		}
		url := str(ch, "url")
		if !o.allowed(url) || str(ch, "token") == "" {
			return protocolErr
		}
		value := sha64(str(ch, "token") + "." + o.thumb)
		if e = o.provisionTXT(value); e != nil {
			return e
		}
		if _, _, e = o.post(url, M{}); e != nil {
			return e
		}
		_, e = o.poll(uri, "valid")
		return e
	}
	return errors.New("RA_ACME_CHALLENGE_FAILED")
}

func (o *order) recover() (*ecdsa.PrivateKey, M, error) {
	list, _ := store.ReadDir(o.a.SecretsDir, "remote-access/"+o.root+"/orders")
	slices.SortFunc(list, func(a, b os.DirEntry) int { return strings.Compare(b.Name(), a.Name()) })
	for _, entry := range list {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "order-") {
			continue
		}
		path := o.root + "/orders/" + entry.Name()
		j := o.a.load(path + "/order")
		if j["environment"] != o.env || j["fqdn"] != o.fq || !one(j["status"], "processing", "valid", "finalizing") ||
			str(j, "account_thumbprint") != "" && j["account_thumbprint"] != o.thumb ||
			j["expires"] != nil && !date(j["expires"]).After(time.Now()) {
			continue
		}
		key := decodeKey(o.a.read(path + "/pending_key.pem"))
		if key == nil {
			continue
		}
		o.status = 0
		doc, _, e := o.postRaw(str(j, "order_url"), nil)
		if o.status == 404 || o.status == 410 || e == nil && doc["status"] == "invalid" {
			j["status"] = "expired"
			if doc["status"] == "invalid" {
				j["status"] = "invalid"
			}
			j["updated_at"] = now()
			if o.a.save(path+"/order", j) != nil {
				return nil, nil, protocolErr
			}
			if err := os.Remove(o.a.path(path + "/pending_key.pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, nil, protocolErr
			}
			continue
		}
		if e != nil {
			return nil, nil, e
		}
		o.folder = path
		o.journal = j
		return key, doc, nil
	}
	return nil, nil, nil
}

func (o *order) issue(email string) (M, error) {
	if e := o.account(email); e != nil {
		return nil, e
	}
	key, doc, e := o.recover()
	if e != nil {
		return nil, e
	}
	recovered := key != nil
	if !recovered {
		var h http.Header
		doc, h, e = o.post(str(o.links, "newOrder"), M{"identifiers": []M{{"type": "dns", "value": o.fq}}})
		if e != nil {
			return nil, e
		}
		uri := h.Get("Location")
		if !o.allowed(uri) || !o.allowed(str(doc, "finalize")) || len(arr(doc["authorizations"])) == 0 {
			return nil, protocolErr
		}
		id := "order-" + generation()[4:]
		o.folder = o.root + "/orders/" + id
		o.journal = M{
			"schema_version":     2,
			"order_id":           id,
			"environment":        o.env,
			"fqdn":               o.fq,
			"order_url":          uri,
			"finalize_url":       doc["finalize"],
			"account_thumbprint": o.thumb,
			"status":             doc["status"],
			"expires":            doc["expires"],
			"created_at":         now(),
			"updated_at":         now(),
		}
		if o.a.mkdir(o.folder) != nil || o.a.save(o.folder+"/order", o.journal) != nil {
			return nil, protocolErr
		}
		for _, v := range arr(doc["authorizations"]) {
			if e = o.challenge(api.Str(v)); e != nil {
				return nil, e
			}
		}
		doc, e = o.poll(uri, "ready", "valid")
		if e != nil {
			return nil, e
		}
		key, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, protocolErr
		}
		// Journal the precise site key before finalize so retries never consume a second order.
		o.journal["status"] = "finalizing"
		o.journal["updated_at"] = now()
		if store.AtomicWrite(o.a.path(o.folder+"/pending_key.pem"), keyPEM(key)) != nil ||
			o.a.save(o.folder+"/order", o.journal) != nil || syncDir(o.a.path(o.root+"/orders")) != nil {
			return nil, protocolErr
		}
	}
	if doc["status"] == "ready" {
		csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{o.fq}}, key)
		if e != nil {
			return nil, protocolErr
		}
		doc, _, e = o.post(str(o.journal, "finalize_url"), M{"csr": b64(csr)})
		if e != nil {
			return nil, e
		}
	}
	if doc["status"] != "valid" {
		doc, e = o.poll(str(o.journal, "order_url"), "valid")
		if e != nil {
			return nil, e
		}
	}
	chain, _, e := o.signed(str(doc, "certificate"), nil)
	if e != nil {
		return nil, e
	}
	raw := keyPEM(key)
	meta := validateChain(chain, raw, o.fq)
	if e := o.guard(); e != nil {
		return nil, e
	}
	if meta == nil {
		return nil, certErr
	}
	meta["order_url"] = o.journal["order_url"]
	meta["environment"] = o.env
	if o.a.persistCert(o.root, meta, chain, raw) != nil {
		return nil, protocolErr
	}
	o.journal["status"] = "completed"
	o.journal["updated_at"] = now()
	o.journal["generation"] = meta["generation"]
	o.a.save(o.folder+"/order", o.journal)
	os.Remove(o.a.path(o.folder + "/pending_key.pem"))
	o.a.pruneOrders(o.root)
	meta["recovered_order"] = recovered
	return meta, nil
}

func validateChain(chain, key []byte, fq string) M {
	var certs []*x509.Certificate
	for rest := bytes.TrimSpace(chain); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil
		}
		b, next := pem.Decode(rest)
		if b == nil || b.Type != "CERTIFICATE" {
			return nil
		}
		cert, e := x509.ParseCertificate(b.Bytes)
		if e != nil {
			return nil
		}
		if len(certs) > 0 {
			child := certs[len(certs)-1]
			if !bytes.Equal(child.RawIssuer, cert.RawSubject) || child.CheckSignatureFrom(cert) != nil {
				return nil
			}
		}
		certs = append(certs, cert)
		rest = bytes.TrimSpace(next)
	}
	k := decodeKey(key)
	if len(certs) == 0 || k == nil {
		return nil
	}
	leaf := certs[0]
	if leaf.IsCA || !k.PublicKey.Equal(leaf.PublicKey) || !slices.ContainsFunc(leaf.DNSNames, func(name string) bool { return strings.EqualFold(name, fq) }) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || time.Now().Before(leaf.NotBefore) ||
		!time.Now().Before(leaf.NotAfter) {
		return nil
	}
	return M{
		"schema_version":      1,
		"fqdn":                fq,
		"leaf_sha256":         digest(leaf.Raw),
		"bundle_sha256":       digest([]byte(string(chain) + "\n" + string(key))),
		"subject_cn":          leaf.Subject.CommonName,
		"issuer_cn":           leaf.Issuer.CommonName,
		"san_dns":             leaf.DNSNames,
		"chain_length":        len(certs),
		"not_before":          leaf.NotBefore.UTC().Format(time.RFC3339),
		"not_after":           leaf.NotAfter.UTC().Format(time.RFC3339),
		"total_lifetime_days": leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24,
		"days_remaining":      int(time.Until(leaf.NotAfter).Hours() / 24),
		"issued_at":           now(),
	}
}
