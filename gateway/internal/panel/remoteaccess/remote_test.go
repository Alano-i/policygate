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
	"net"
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

func TestLegacyTakeoverMultiProtocol(t *testing.T) {
	a := service(t)
	mkInbound := func(tag, typ string, port int, extra M) M {
		ib := M{
			"tag":         tag,
			"type":        typ,
			"listen":      "192.0.2.10",
			"listen_port": float64(port),
			"users":       []any{M{"name": "u1", "password": "legacy-secret-0123456789"}},
			"tls":         M{"enabled": true, "certificate_path": "/etc/cert.pem", "key_path": "/etc/key.pem"},
		}
		if typ == "vmess" {
			ib["users"] = []any{M{"name": "u1", "uuid": "11112222-3333-4444-8555-666677778888", "alterId": float64(0)}}
		}
		for k, v := range extra {
			ib[k] = v
		}
		return ib
	}

	vmessIn := mkInbound("vmess-in", "vmess", 10443, nil)
	anytlsIn := mkInbound("anytls-in", "anytls", 10444, nil)
	trojanIn := mkInbound("trojan-in", "trojan", 10445, nil)
	hy2In := mkInbound("hy2-in", "hysteria2", 10446, nil)
	hy2Obfs := mkInbound("hy2-obfs", "hysteria2", 10447, M{"obfs": M{"type": "salamander"}})
	trojanFallback := mkInbound("trojan-fb", "trojan", 10448, M{"fallback": M{"server": "127.0.0.1", "server_port": 80}})
	untaggedAnytls := mkInbound("", "anytls", 10449, nil)
	managedSkip := mkInbound("RA-managed", "anytls", 10450, nil)
	tproxySkip := M{"tag": "tproxy-in", "type": "tproxy", "listen": "::", "listen_port": float64(7893)}

	overlay := M{"inbounds": []any{vmessIn, anytlsIn, trojanIn, hy2In, hy2Obfs, trojanFallback, untaggedAnytls, managedSkip, tproxySkip}}
	inv := a.inventory(overlay, defaults())
	if inv["found"] != true {
		t.Fatal("expected legacy inventory to find unmanaged inbounds")
	}
	items, _ := inv["inbounds"].([]M)
	if len(items) != 7 {
		t.Fatalf("expected 7 discoverable legacy inbounds, got %d: %+v", len(items), items)
	}
	byPort := map[int]M{}
	for _, item := range items {
		byPort[num(item["listen_port"])] = item
		if strings.Contains(canonical(item), "legacy-secret-0123456789") {
			t.Fatal("inventory leaked legacy user secret")
		}
	}
	if str(items[0], "tag") != "vmess-in" {
		t.Fatalf("expected vmess-in sorted first for compatibility, got %q", str(items[0], "tag"))
	}
	for _, tc := range []struct {
		port               int
		tag, typ, strategy string
	}{
		{10443, "vmess-in", "vmess", "isomorphic_takeover"},
		{10444, "anytls-in", "anytls", "isomorphic_takeover"},
		{10445, "trojan-in", "trojan", "isomorphic_takeover"},
		{10446, "hy2-in", "hysteria2", "isomorphic_takeover"},
		{10447, "hy2-obfs", "hysteria2", "parallel_migration"},
		{10448, "trojan-fb", "trojan", "parallel_migration"},
		{10449, "anytls-in", "anytls", "parallel_migration"},
	} {
		got := byPort[tc.port]
		if got == nil || got["tag"] != tc.tag || got["type"] != tc.typ || got["strategy"] != tc.strategy {
			t.Fatalf("unexpected inventory item for port %d (%s): %+v", tc.port, tc.tag, got)
		}
	}

	// normalize accepts case-insensitive source_protocol and rejects unsupported protocols.
	fpAnyTLS := digest([]byte(canonical(anytlsIn)))
	fpVmess := digest([]byte(canonical(vmessIn)))
	baseBody := func(proto string) M {
		return M{
			"legacy_takeover": M{
				"taken_over":              true,
				"source_tag":              "anytls-in",
				"source_protocol":         proto,
				"source_fingerprint":      fpAnyTLS,
				"strategy":                "isomorphic_takeover",
				"suppress_legacy_inbound": true,
			},
		}
	}
	c := defaults()
	if !normalize(c, baseBody("AnyTLS"), defaults()) {
		t.Fatal("expected AnyTLS source_protocol to normalize")
	}
	if obj(c["legacy_takeover"])["source_protocol"] != "anytls" {
		t.Fatalf("expected lowercased source_protocol, got %v", obj(c["legacy_takeover"])["source_protocol"])
	}
	if normalize(defaults(), baseBody("socks"), defaults()) {
		t.Fatal("expected unsupported source_protocol socks to be rejected")
	}

	// Backward compatibility: empty source_protocol defaults to vmess and must NOT suppress anytls.
	ltV1Vmess := M{"taken_over": true, "source_tag": "vmess-in", "source_fingerprint": fpVmess, "suppress_legacy_inbound": true}
	if !SuppressesLegacy(ltV1Vmess, vmessIn) {
		t.Fatal("expected v1 legacy_takeover without source_protocol to suppress vmess-in")
	}
	ltV1AnyTLS := M{"taken_over": true, "source_tag": "anytls-in", "source_fingerprint": fpAnyTLS, "suppress_legacy_inbound": true}
	if SuppressesLegacy(ltV1AnyTLS, anytlsIn) {
		t.Fatal("legacy_takeover without source_protocol must default to vmess and refuse anytls")
	}

	// Explicit protocol matching in SuppressesLegacy & validate().
	for _, tc := range []struct {
		proto string
		in    M
	}{
		{"anytls", anytlsIn},
		{"trojan", trojanIn},
		{"hysteria2", hy2In},
	} {
		fp := digest([]byte(canonical(tc.in)))
		lt := M{
			"taken_over":              true,
			"source_tag":              tc.in["tag"],
			"source_protocol":         tc.proto,
			"source_fingerprint":      fp,
			"strategy":                "isomorphic_takeover",
			"suppress_legacy_inbound": true,
		}
		if !SuppressesLegacy(lt, tc.in) {
			t.Fatalf("expected SuppressesLegacy to match %s", tc.proto)
		}
		wrongProto := M{
			"taken_over":              true,
			"source_tag":              tc.in["tag"],
			"source_protocol":         "vmess",
			"source_fingerprint":      fp,
			"strategy":                "isomorphic_takeover",
			"suppress_legacy_inbound": true,
		}
		if SuppressesLegacy(wrongProto, tc.in) {
			t.Fatalf("mismatched source_protocol must not suppress %s", tc.proto)
		}

		cfg := defaults()
		cfg["enabled"] = true
		cfg["fqdn"] = "home.example.test"
		cfg["cert_source"] = M{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"}
		cfg["endpoints"] = []any{M{
			"id":           "home-" + tc.proto,
			"protocol":     tc.proto,
			"bind_address": "192.0.2.10",
			"listen_port":  tc.in["listen_port"],
			"public_port":  tc.in["listen_port"],
			"family":       "ipv4",
			"scope":        "lan_only",
			"lan_cidrs":    []any{"192.0.2.0/24"},
		}}
		cfg["legacy_takeover"] = lt
		if code := a.validate(cfg, M{}, M{"inbounds": []any{tc.in}}); code != "" {
			t.Fatalf("validate(%s) unexpected error %s", tc.proto, code)
		}
		cfg["legacy_takeover"] = wrongProto
		if code := a.validate(cfg, M{}, M{"inbounds": []any{tc.in}}); code != "RA_LEGACY_TAKEOVER_MISMATCH" {
			t.Fatalf("validate(%s wrong proto) = %q, want RA_LEGACY_TAKEOVER_MISMATCH", tc.proto, code)
		}
	}

	// Prepare forwards source_protocol to preflight and emits legacy_strip_targets with effective protocol.
	sockDir, err := os.MkdirTemp("", "ra-unit-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ctl.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	var gotPreflightProto string
	gwSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body M
		json.NewDecoder(r.Body).Decode(&body)
		gotPreflightProto = str(obj(body["legacy_takeover"]), "source_protocol")
		json.NewEncoder(w).Encode(M{
			"ok":                   true,
			"staged":               true,
			"cert_generation":      "gen-test",
			"installed_chain_path": "/certs/chain.pem",
			"installed_key_path":   "/certs/key.pem",
			"cert":                 M{"valid": true},
		})
	})}
	go gwSrv.Serve(ln)
	t.Cleanup(func() { gwSrv.Close() })

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rtCfg := config.Settings{
		DataDir: st.DataDir, SecretsDir: st.SecretsDir, AdminToken: "fixture-admin",
		Runtime: config.Runtime{GatewayDriver: "native_agent", GatewayCtlSocket: sockPath, GatewayCtlToken: "fixture-ctl"},
	}
	rtState := &api.State{PolicyStore: st, Config: rtCfg, Settings: config.NewRuntimeSettingsStore(rtCfg, st)}
	svc, err := New(rtState, &gwdriver.Manager{State: rtState})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(st.SecretsDir, "singbox-overlay.json"), M{"inbounds": []any{vmessIn, anytlsIn}}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		srcProto  string
		wantProto string
		tag       string
		fp        string
		port      float64
	}{
		{"anytls", "anytls", "anytls-in", fpAnyTLS, 10444},
		{"", "vmess", "vmess-in", fpVmess, 10443},
	} {
		gotPreflightProto = ""
		cfg := defaults()
		cfg["enabled"] = true
		cfg["fqdn"] = "home.example.test"
		cfg["cert_source"] = M{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"}
		cfg["endpoints"] = []any{M{
			"id":           "home-ep",
			"protocol":     tc.wantProto,
			"bind_address": "192.0.2.10",
			"listen_port":  tc.port,
			"public_port":  tc.port,
			"family":       "ipv4",
			"scope":        "lan_only",
			"lan_cidrs":    []any{"192.0.2.0/24"},
		}}
		cfg["legacy_takeover"] = M{
			"taken_over":              true,
			"source_tag":              tc.tag,
			"source_protocol":         tc.srcProto,
			"source_fingerprint":      tc.fp,
			"strategy":                "isomorphic_takeover",
			"suppress_legacy_inbound": true,
		}
		if err := svc.save("draft", cfg); err != nil {
			t.Fatal(err)
		}
		plan, err := svc.Prepare(context.Background(), false, M{})
		if err != nil {
			t.Fatalf("Prepare(%s) failed: %v", tc.wantProto, err)
		}
		if gotPreflightProto != tc.wantProto {
			t.Fatalf("preflight source_protocol = %q, want %q", gotPreflightProto, tc.wantProto)
		}
		targets, _ := plan.Server["legacy_strip_targets"].([]M)
		if len(targets) != 1 || targets[0]["tag"] != tc.tag || targets[0]["type"] != tc.wantProto || targets[0]["source_fingerprint"] != tc.fp {
			t.Fatalf("unexpected legacy_strip_targets for %s: %+v", tc.wantProto, targets)
		}
	}
}

func TestAllowedGatewayPortsValidationAndView(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		AdminToken: "fixture-admin",
		Runtime: config.Runtime{
			GatewayDriver:    "native_agent",
			GatewayCtlSocket: "/unavailable",
			GatewayCtlURL:    "http://127.0.0.1:9099",
			GatewayAPIURL:    "http://127.0.0.1:9096",
		},
	}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	a, err := New(s, &gwdriver.Manager{State: s})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_DNS_PORT", "1054")
	t.Setenv("GATEWAY_TPROXY_PORT", "7896")
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "1")
	t.Setenv("GATEWAY_BUILTIN_DNS_LISTEN", ":5353")

	makeDoc := func(gwPorts []any) M {
		return M{
			"schema_version": float64(1),
			"enabled":        true,
			"mode":           "external",
			"fqdn":           "home.example.test",
			"families":       []any{"ipv4"},
			"cert_source":    M{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"},
			"endpoints": []any{
				M{
					"id":                    "home-anytls",
					"protocol":              "anytls",
					"bind_address":          "192.0.2.10",
					"listen_port":           float64(8443),
					"public_port":           float64(8443),
					"family":                "ipv4",
					"scope":                 "lan_only",
					"lan_cidrs":             []any{"192.0.2.0/24"},
					"allowed_gateway_ports": gwPorts,
				},
				M{
					"id":           "home-hy2",
					"protocol":     "hysteria2",
					"bind_address": "192.0.2.10",
					"listen_port":  float64(8444),
					"family":       "ipv4",
					"scope":        "lan_only",
					"lan_cidrs":    []any{"192.0.2.0/24"},
				},
			},
			"grants": []any{},
		}
	}
	overlay := M{
		"inbounds": []any{
			M{"tag": "custom-in", "type": "mixed", "listen_port": float64(7891)},
		},
		"experimental": M{
			"clash_api": M{"external_controller": "127.0.0.1:9097"},
		},
	}

	// Valid opt-in management ports (panel 8080 + SSH 22) normalize cleanly and pass validation.
	c := defaults()
	if !normalize(c, makeDoc([]any{float64(8080), float64(22), float64(8080)}), defaults()) {
		t.Fatal("expected valid allowed_gateway_ports to normalize")
	}
	if code := a.validate(c, M{}, overlay); code != "" {
		t.Fatalf("expected [22, 8080] to pass validation, got %s", code)
	}
	view := viewConfig(c)
	ep0 := obj(arr(view["endpoints"])[0])
	if got := portInts(ep0["allowed_gateway_ports"]); len(got) != 2 || got[0] != 22 || got[1] != 8080 {
		t.Fatalf("viewConfig dropped or mangled allowed_gateway_ports: %+v", ep0["allowed_gateway_ports"])
	}

	// Malformed port values rejected by normalize.
	for _, bad := range [][]any{{float64(0)}, {float64(65536)}, {"8080"}, {float64(8080.5)}} {
		if normalize(defaults(), makeDoc(bad), defaults()) {
			t.Fatalf("expected malformed allowed_gateway_ports %+v to fail normalize", bad)
		}
	}

	// Every hard-blacklisted, control, DNS/TProxy, clash_api, overlay, or managed listen port rejected with RA_GATEWAY_PORT_FORBIDDEN.
	for _, p := range []int{53, 1053, 7890, 7895, 9095, 9099, 9096, 9097, 7891, 1054, 7896, 5353, 8443, 8444} {
		doc := defaults()
		if !normalize(doc, makeDoc([]any{float64(p)}), defaults()) {
			t.Fatalf("normalize failed unexpectedly for port %d", p)
		}
		if code := a.validate(doc, M{}, overlay); code != "RA_GATEWAY_PORT_FORBIDDEN" {
			t.Fatalf("port %d: expected RA_GATEWAY_PORT_FORBIDDEN, got %q", p, code)
		}
	}

	// Scheme-default HTTP/HTTPS ports on GatewayCtlURL / GatewayAPIURL without explicit :port are also blacklisted.
	for _, tc := range []struct {
		url  string
		port int
	}{
		{"http://gw-ctl.internal", 80},
		{"https://gw-api.internal", 443},
	} {
		cfg2 := cfg
		cfg2.Runtime.GatewayCtlURL = tc.url
		cfg2.Runtime.GatewayAPIURL = ""
		s2 := &api.State{PolicyStore: st, Config: cfg2, Settings: config.NewRuntimeSettingsStore(cfg2, st)}
		a2, err := New(s2, &gwdriver.Manager{State: s2})
		if err != nil {
			t.Fatal(err)
		}
		doc := defaults()
		if !normalize(doc, makeDoc([]any{float64(tc.port)}), defaults()) {
			t.Fatalf("normalize failed for port %d", tc.port)
		}
		if code := a2.validate(doc, M{}, M{}); code != "RA_GATEWAY_PORT_FORBIDDEN" {
			t.Fatalf("url %q port %d: expected RA_GATEWAY_PORT_FORBIDDEN, got %q", tc.url, tc.port, code)
		}
	}

	// gatewayHostCIDRs enforces unicast and rejects forbidden addresses.
	t.Setenv("GATEWAY_LAN_IP", "192.0.2.10")
	if got := a.gatewayHostCIDRs(); len(got) != 1 || got[0] != "192.0.2.10/32" {
		t.Fatalf("expected [192.0.2.10/32], got %+v", got)
	}
	for _, badIP := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "::ffff:192.0.2.10", "0.0.0.0"} {
		t.Setenv("GATEWAY_LAN_IP", badIP)
		if got := a.gatewayHostCIDRs(); len(got) != 0 {
			t.Fatalf("forbidden GATEWAY_LAN_IP %q should return empty host CIDRs, got %+v", badIP, got)
		}
	}
}

func TestAllowDomainTargetsNormalizationValidationAndGuide(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		AdminToken: "fixture-admin",
		Runtime: config.Runtime{
			GatewayDriver:    "native_agent",
			GatewayCtlSocket: "/unavailable",
		},
	}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	a, err := New(s, &gwdriver.Manager{State: s})
	if err != nil {
		t.Fatal(err)
	}

	makeDoc := func(scope string, allowDomain any) M {
		ep := M{
			"id":           "home-anytls",
			"protocol":     "anytls",
			"bind_address": "192.0.2.10",
			"listen_port":  float64(8443),
			"public_port":  float64(8443),
			"family":       "ipv4",
			"scope":        scope,
			"lan_cidrs":    []any{"192.0.2.0/24"},
		}
		if allowDomain != nil {
			ep["allow_domain_targets"] = allowDomain
		}
		return M{
			"schema_version": float64(1),
			"enabled":        true,
			"mode":           "external",
			"fqdn":           "home.example.test",
			"families":       []any{"ipv4"},
			"cert_source":    M{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"},
			"endpoints":      []any{ep},
			"grants":         []any{},
		}
	}

	// Default omitted normalizes to false.
	def := defaults()
	if !normalize(def, makeDoc("lan_direct_exit", nil), defaults()) {
		t.Fatal("expected omitted allow_domain_targets to normalize")
	}
	if obj(arr(def["endpoints"])[0])["allow_domain_targets"] != false {
		t.Fatalf("expected default allow_domain_targets=false, got %+v", def["endpoints"])
	}

	// Non-bool rejected by normalize.
	if normalize(defaults(), makeDoc("lan_direct_exit", "true"), defaults()) {
		t.Fatal("expected string allow_domain_targets to fail normalize")
	}

	// lan_only + allow_domain_targets=true rejected with RA_EXIT_DOMAIN_SCOPE_INVALID.
	lanOnly := defaults()
	if !normalize(lanOnly, makeDoc("lan_only", true), defaults()) {
		t.Fatal("normalize should accept bool before scope validation")
	}
	if code := a.validate(lanOnly, M{}, M{}); code != "RA_EXIT_DOMAIN_SCOPE_INVALID" {
		t.Fatalf("expected RA_EXIT_DOMAIN_SCOPE_INVALID, got %q", code)
	}

	// lan_direct_exit + allow_domain_targets=true passes validation, preserves flag in viewConfig, and adds advisory warning in guide.
	exitDoc := defaults()
	if !normalize(exitDoc, makeDoc("lan_direct_exit", true), defaults()) {
		t.Fatal("expected lan_direct_exit allow_domain_targets=true to normalize")
	}
	if code := a.validate(exitDoc, M{}, M{}); code != "" {
		t.Fatalf("expected valid lan_direct_exit allow_domain_targets, got %q", code)
	}
	view := viewConfig(exitDoc)
	if obj(arr(view["endpoints"])[0])["allow_domain_targets"] != true {
		t.Fatalf("viewConfig dropped allow_domain_targets=true: %+v", view["endpoints"])
	}
	g := guide(exitDoc)
	warns, _ := g["security_warnings"].([]string)
	foundWarn := false
	for _, w := range warns {
		if strings.Contains(w, "UDP 域名仍拒绝") && strings.Contains(w, "policygate_ra_acl") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected advisory warning in guide security_warnings, got %+v", warns)
	}

	// Default off guide should NOT emit the exit-domain warning.
	gOff := guide(def)
	for _, w := range gOff["security_warnings"].([]string) {
		if strings.Contains(w, "公网出口域名目标解析") {
			t.Fatalf("unexpected exit-domain warning when default off: %q", w)
		}
	}
}
