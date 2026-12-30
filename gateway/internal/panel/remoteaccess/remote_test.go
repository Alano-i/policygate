package remoteaccess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func service(t *testing.T) *Service {
	t.Helper()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "fixture-admin", Runtime: config.Runtime{GatewayDriver: "native_agent", GatewayCtlSocket: "/unavailable"}}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	a, e := New(s, &gwdriver.Manager{State: s})
	if e != nil {
		t.Fatal(e)
	}
	a.Nodes = func(*api.State) ([]M, error) { return []M{{"server": "8.8.4.4"}}, nil }
	return a
}

type localTransport struct{ target *url.URL }

func (l localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := r.Clone(r.Context())
	n.Host = n.URL.Host
	n.URL.Scheme = l.target.Scheme
	n.URL.Host = l.target.Host
	return (&http.Transport{DisableKeepAlives: true}).RoundTrip(n)
}

func offline(t *testing.T, a *Service, h http.HandlerFunc) {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	a.client.Transport = localTransport{target}
}

func TestProviders(t *testing.T) {
	for _, name := range []string{"cloudflare", "alidns", "tencentcloud"} {
		t.Run(name, func(t *testing.T) {
			a := service(t)
			creds := M{"provider": name}
			for _, k := range fields[name] {
				creds[k] = "fixture-key-" + k
			}
			if _, f := a.credentials("PUT", creds); f != nil {
				t.Fatal(f)
			}
			offline(t, a, func(w http.ResponseWriter, r *http.Request) {
				var out M
				switch name {
				case "cloudflare":
					if r.Header.Get("Authorization") != "Bearer fixture-key-api_token" {
						t.Error("bearer missing")
					}
					result := any([]M{})
					if strings.HasSuffix(r.URL.Path, "/zones") {
						result = []M{{"id": "zone", "name": "example.org"}, {"id": "deep", "name": "sub.example.org"}}
					} else if r.Method != "GET" {
						result = M{"id": "123"}
					}
					out = M{"success": true, "result": result}
				case "alidns":
					r.ParseForm()
					q := r.PostForm
					sig := q.Get("Signature")
					q.Del("Signature")
					sign := hmac.New(sha1.New, []byte("fixture-key-access_key_secret&"))
					io.WriteString(sign, "POST&%2F&"+url.QueryEscape(q.Encode()))
					if sig != base64.StdEncoding.EncodeToString(sign.Sum(nil)) || q.Get("SignatureMethod") != "HMAC-SHA1" {
						t.Error("signature mismatch")
					}
					switch q.Get("Action") {
					case "DescribeDomains":
						out = M{"Domains": M{"Domain": []M{{"DomainName": "sub.example.org", "DomainId": "deep"}}}}
					case "DescribeDomainRecords":
						out = M{"DomainRecords": M{"Record": []M{}}}
					default:
						out = M{"RecordId": "123"}
					}
				case "tencentcloud":
					if !strings.HasPrefix(r.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential=fixture-key-secret_id/") || r.Header.Get("X-TC-Version") != "2021-03-23" {
						t.Error("invalid TC3 header")
					}
					var data M
					switch r.Header.Get("X-TC-Action") {
					case "DescribeDomainList":
						data = M{"DomainList": []M{{"Name": "sub.example.org", "DomainId": "deep"}}}
					case "DescribeRecordList":
						data = M{"RecordList": []M{}}
					default:
						data = M{"RecordId": 123}
					}
					out = M{"Response": data}
				}
				json.NewEncoder(w).Encode(out)
			})
			p := a.provider(context.Background())
			const fq = "app.sub.example.org"
			z, e := p.zone(fq)
			if e != nil || z["zone_id"] != "deep" || z["rr_name"] != "app" {
				t.Fatal(z, e)
			}
			if _, e = p.records(z, fq); e != nil {
				t.Fatal(e)
			}
			for _, v := range []struct{ id, value string }{{"", "one"}, {"123", "two"}, {"123", ""}} {
				if id, e := p.write(z, fq, "TXT", v.value, v.id, 600); e != nil || id != "123" {
					t.Fatal(id, e)
				}
			}
			if _, f := a.credentials("DELETE", M{}); f != nil || p.fresh() {
				t.Fatal("stale credentials accepted")
			}
		})
	}
}

func TestEvidence(t *testing.T) {
	a := service(t)
	for _, tc := range []struct {
		ip   string
		n    int
		code string
	}{{"100.64.0.1", 3, "DDNS_NON_PUBLIC_IP_REJECTED"}, {"8.8.4.4", 3, "DDNS_PROXY_IP_DETECTED"}, {"1.1.1.1", 1, "DDNS_WAN_INCONSISTENT"}, {"1.1.1.1", 3, ""}} {
		w := M{"ok": true, "ipv4": M{"candidate_ip": tc.ip, "sources_succeeded": 3, "sources_agreed": tc.n, "evidence_level": "consensus_public"}}
		if _, code := a.evidence(w, M{}, "ipv4"); code != tc.code {
			t.Error(code, tc.code)
		}
	}
	for _, s := range []string{"::1", "::ffff:127.0.0.1", "2001:db8::1", "198.18.1.1", "169.254.169.254"} {
		if public(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
	for _, f := range families {
		if preview(M{}, []M{{"type": "AAAA", "proxied": true}}, f, M{})["conflict_code"] != "DNS_RECORD_CONFLICT_PROXIED" {
			t.Error("proxy conflict")
		}
	}
}

func TestOrderRecoveryAndOrigin(t *testing.T) {
	a := service(t)
	a.credentials("PUT", M{"provider": "cloudflare", "api_token": "fixture"})
	const root = "acme/production"
	const fq = "access.example.org"
	const path = root + "/orders/order-1"
	if e := a.mkdir(path); e != nil {
		t.Fatal(e)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	uri := "https://acme-v02.api.letsencrypt.org/order/1"
	if e := a.save(path+"/order", M{
		"environment":        "production",
		"fqdn":               fq,
		"order_url":          uri,
		"status":             "finalizing",
		"account_thumbprint": "acct",
		"expires":            later(600),
	}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicWrite(a.path(path+"/pending_key.pem"), keyPEM(key)); e != nil {
		t.Fatal(e)
	}
	o := order{provider: a.provider(context.Background()), env: "production", root: root, fq: fq, dir: directoryURL("production"), kid: uri, nonce: "first", thumb: "acct", acct: key}
	for _, bad := range []string{
		directoryURL("staging"),
		"https://user@acme-v02.api.letsencrypt.org/test",
		"http://acme-v02.api.letsencrypt.org/test",
		"https://acme-v02.api.letsencrypt.org.evil.example/new",
		"/order",
	} {
		if o.allowed(bad) {
			t.Error("unexpected origin")
		}
	}
	offline(t, a, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/order/1" {
			t.Error("order recreated")
		}
		io.WriteString(w, `{"status":"processing"}`)
	})
	recovered, doc, e := o.recover()
	if e != nil || recovered == nil || !key.Equal(recovered) || doc["status"] != "processing" {
		t.Fatal("key recovery failed", e)
	}
	t.Run("invalid order is retired", func(t *testing.T) {
		o.nonce = "next"
		offline(t, a, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/order/1" {
				t.Error("unexpected CA path")
			}
			io.WriteString(w, `{"status":"invalid","error":{"type":"urn:ietf:params:acme:error:caa"}}`)
		})
		if k, doc, err := o.recover(); k != nil || doc != nil || err != nil {
			t.Fatal("fresh order blocked", err)
		}
		if a.load(path + "/order")["status"] != "invalid" || a.read(path+"/pending_key.pem") != nil {
			t.Fatal("invalid order retained")
		}
		if k, _, err := o.recover(); k != nil || err != nil {
			t.Fatal("invalid order replayed")
		}
	})
	if e := a.save(root+"/state", M{"next_allowed_at": later(60), "circuit_open": true}); e != nil {
		t.Fatal(e)
	}
	b := M{"fqdn": fq, "environment": "production", "force_renew": true, "reset_circuit": true, "tos_accepted": true}
	if _, f := a.acme(context.Background(), b, false, false); f == nil || f.Status != 429 || num(obj(f.Detail)["retry_after"]) < 1 {
		t.Fatal("backoff bypassed")
	}
	a.save(root+"/state", M{"circuit_open": true, "circuit_reason": "RA_ACME_POLICY_REJECTED"})
	delete(b, "reset_circuit")
	if _, f := a.acme(context.Background(), b, false, false); f == nil || f.Status != 409 {
		t.Fatal("circuit bypassed")
	}
}

func TestPrivateIntegrityAndEmergency(t *testing.T) {
	a := service(t)
	c := defaults()
	c["enabled"] = true
	c["grants"] = []any{M{"id": "phone", "enabled": true, "device_id": "phone", "opaque_user_id": "u1", "credential_ref": "ref", "targets": []string{"clash"}}}
	plan := &Plan{Config: c, scope: map[string][]M{"phone:clash": {{"grant_id": "phone", "opaque_user_id": "u1", "credential_ref": "ref"}}}}
	gen := generation()
	if e := a.stage(gen, plan, map[string]string{"singbox": "gateway", "clash": "base", "device:phone:clash": "device"}); e != nil {
		t.Fatal(e)
	}
	if e := a.save("active", M{"config": c, "active_generation": gen, "active_sha256": digest([]byte("gateway"))}); e != nil {
		t.Fatal(e)
	}
	token, f := a.issue("phone", M{"target": "clash"})
	if f != nil {
		t.Fatal(f)
	}
	m := M{"artifact_storage": "private", "private_generation": gen, "device_sizes": M{"phone:clash": 6}}
	fetch := func(want int) {
		t.Helper()
		_, _, code, msg := Deliver(a.State, m, "clash", "phone", str(token, "token"), false, false)
		if code != want {
			t.Fatalf("%d %s", code, msg)
		}
	}
	fetch(200)
	a.save("intent", M{"status": "pending"})
	fetch(503)
	a.save("intent", M{"status": "clean"})
	path := a.path("generations/" + gen + "/devices/phone.yaml")
	if e := os.WriteFile(path, []byte("modified"), 0600); e != nil {
		t.Fatal(e)
	}
	fetch(503)
	if _, e := Emergency(a.SecretsDir); e != nil {
		t.Fatal(e)
	}
	fetch(403)
	if err := filepath.Walk(a.path(""), func(path string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if info.Mode().Perm() != want {
			return fmt.Errorf("bad mode %s", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewalWindow(t *testing.T) {
	if !due(M{"not_before": later(-5 * 86400), "not_after": later(86400)}) || due(M{"not_before": later(-86400), "not_after": later(5 * 86400)}) {
		t.Fatal("short-lived certificate window")
	}
	if retrySeconds(time.Now().UTC().Add(time.Hour).Format(http.TimeFormat)) < 3599 {
		t.Fatal("Retry-After date")
	}
}

func TestIssuanceBackoffAndGuards(t *testing.T) {
	a := service(t)
	a.credentials("PUT", M{"provider": "cloudflare", "api_token": "fixture-token"})
	ctx := context.Background()
	const fq = "service.example.org"
	calls := make(chan struct{}, 2)
	offline(t, a, func(w http.ResponseWriter, r *http.Request) {
		if a.Live.TryLock() {
			if a.Remote.TryLock() {
				a.Remote.Unlock()
			} else {
				t.Error("remote state locked across HTTP")
			}
			a.Live.Unlock()
		} else {
			t.Error("live state locked across HTTP")
		}
		if l, err := a.flock("acme/staging/.env.lock"); err != nil {
			t.Error("environment locked during CA I/O")
		} else {
			l.Close()
		}
		calls <- struct{}{}
		w.Header().Set("Retry-After", "7200")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	b := M{"environment": "staging", "fqdn": fq, "tos_accepted": true, "force_renew": true, "reset_circuit": true}
	for _, status := range []int{503, 429} {
		_, fail := a.acme(ctx, b, false, false)
		if fail == nil || fail.Status != status || num(obj(fail.Detail)["retry_after"]) < 7190 || time.Until(date(obj(fail.Detail)["next_allowed_at"])) < 119*time.Minute {
			t.Fatalf("missing backoff on %d", status)
		}
	}
	if len(calls) != 1 {
		t.Fatal("second request reached CA")
	}
	if err := a.save("acme/staging/state", M{"next_allowed_at": "malformed"}); err != nil {
		t.Fatal(err)
	}
	if _, f := a.acme(ctx, b, false, false); f == nil || f.Status != 503 || len(calls) != 1 {
		t.Fatal("corrupt backoff bypass")
	}
	cfg, src := a.target()
	o := order{provider: a.provider(ctx), targetSnapshot: src + canonical(cfg)}
	if err := o.guard(); err != nil {
		t.Fatal(err)
	}
	cfg["fqdn"] = fq
	if err := a.save("draft", cfg); err != nil {
		t.Fatal(err)
	}
	if err := o.guard(); err == nil || err.Error() != "RA_ACME_CONFIG_CHANGED" {
		t.Fatal("changed target accepted")
	}
	a.credentials("DELETE", nil)
	if err := o.guard(); err == nil || err.Error() != "RA_ACME_CREDENTIALS_CHANGED" {
		t.Fatal("changed credentials accepted")
	}
}

func TestCredentialCompatibility(t *testing.T) {
	for _, raw := range []string{"short", "malformed,secret", "malformed=secret", "invalid\ncredential"} {
		if compatible(M{"secret": raw}, "trojan") || compatible(M{"secret": raw}, "anytls") {
			t.Fatal("unsafe credential accepted")
		}
	}
	good := M{"secret": uuid(), "protocol": "vmess"}
	if !compatible(good, "vmess") || compatible(good, "trojan") || compatible(good, "anytls") || compatible(M{"secret": strings.Repeat("0", 36)}, "vmess") {
		t.Fatal("protocol mismatch")
	}
	anytlsDoc := M{"secret": secret(), "protocol": "anytls"}
	if !compatible(anytlsDoc, "anytls") || compatible(anytlsDoc, "vmess") {
		t.Fatal("anytls credential compatibility failed")
	}
}

func TestAnyTLSEndpointNormalizationAndGuide(t *testing.T) {
	base := func(eps []any) M {
		return M{
			"schema_version": float64(1),
			"enabled":        true,
			"mode":           "external",
			"fqdn":           "home.example.test",
			"families":       []any{"ipv4"},
			"cert_source":    M{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"},
			"endpoints":      eps,
			"grants":         []any{},
		}
	}
	epAnyTLS := M{
		"id":           "home-anytls",
		"protocol":     "anytls",
		"bind_address": "192.0.2.10",
		"listen_port":  float64(8443),
		"public_port":  float64(9443),
		"family":       "ipv4",
		"scope":        "lan_only",
		"lan_cidrs":    []any{"192.0.2.0/24"},
	}

	// Single AnyTLS endpoint normalizes cleanly and reports TCP port forwarding.
	c := defaults()
	if !normalize(c, base([]any{epAnyTLS}), defaults()) {
		t.Fatal("expected anytls endpoint to normalize cleanly")
	}
	g := guide(c)
	rules, _ := g["rules"].([]M)
	if len(rules) != 1 || rules[0]["transport"] != "TCP" || rules[0]["protocol"] != "anytls" {
		t.Fatalf("unexpected guide for anytls: %+v", g)
	}

	// AnyTLS (TCP) and Hysteria2 (UDP) may share the same listen_port on the same family.
	epHy2 := M{
		"id":           "home-hy2",
		"protocol":     "hysteria2",
		"bind_address": "192.0.2.10",
		"listen_port":  float64(8443),
		"family":       "ipv4",
		"scope":        "lan_only",
		"lan_cidrs":    []any{"192.0.2.0/24"},
	}
	if !normalize(defaults(), base([]any{epAnyTLS, epHy2}), defaults()) {
		t.Fatal("expected anytls TCP and hysteria2 UDP to coexist on the same port")
	}

	// AnyTLS (TCP) and Trojan (TCP) MUST collide on the same family + listen_port.
	epTrojan := M{
		"id":           "home-trojan",
		"protocol":     "trojan",
		"bind_address": "192.0.2.10",
		"listen_port":  float64(8443),
		"family":       "ipv4",
		"scope":        "lan_only",
		"lan_cidrs":    []any{"192.0.2.0/24"},
	}
	if normalize(defaults(), base([]any{epAnyTLS, epTrojan}), defaults()) {
		t.Fatal("expected anytls TCP and trojan TCP on same family+port to be rejected")
	}
}
