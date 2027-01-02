package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type remote struct {
	*instance
	t                                              *testing.T
	f                                              *fixture
	token, credential, grant, sha, cookie, variant string
}

func (r *remote) api(method, path string, v any) object {
	r.t.Helper()
	data := ""
	if v != nil {
		data = body(v)
	}
	resp := r.request(r.t, method, "/api/"+path, data, "X-Admin-Token", admin)
	if resp.status != 200 {
		r.t.Fatalf("%s %s %d %s", method, path, resp.status, resp.body)
	}
	if strings.Contains(resp.body, dnsSecret) {
		r.t.Fatal("credential echoed")
	}
	return resp.json(r.t)
}

func (r *remote) publish() string {
	r.t.Helper()
	resp := r.expect(r.t, 200, "POST", "/api/publish/apply", `{"check_remote":false,"check_router":true,"reload_gateway":true,"message":"managed fixture"}`, "X-Admin-Token", admin)
	_, raw, ok := strings.Cut(resp.body, "event: result\ndata: ")
	if !ok {
		r.t.Fatal("missing SSE result")
	}
	var m object
	must(r.t, json.Unmarshal([]byte(raw), &m))
	if m["applied"] != true {
		r.t.Fatalf("publish errors %v", m["errors"])
	}
	return m["commit_sha"].(string)
}

func (r *remote) read(path string) object {
	r.t.Helper()
	b, e := os.ReadFile(filepath.Join(r.secrets, "remote-access", path+".json"))
	must(r.t, e)
	var m object
	must(r.t, json.Unmarshal(b, &m))
	return m
}

func (r *remote) scan(extra ...string) {
	values := append([]string{r.token, r.credential, dnsSecret, r.variant, "-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----"}, extra...)
	r.t.Helper()
	must(r.t, filepath.Walk(r.data, func(path string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		for _, value := range values {
			if value != "" && bytes.Contains(b, []byte(value)) {
				r.t.Errorf("private content in %s", filepath.Base(path))
			}
		}
		if strings.Contains(path, "/rendered/") || strings.Contains(path, "/artifacts/") {
			r.t.Error("private generation in public volume")
		}
		return nil
	}))
}

func (r *remote) delivery() string {
	r.t.Helper()
	res := r.expect(r.t, 200, "GET", "/sub?device=phone&target=clash&token="+r.token, "")
	if !strings.Contains(res.body, r.credential) || res.header.Get("Cache-Control") != "no-store, private" ||
		res.header.Get("X-Remote-Access-Generation") != r.read("active")["active_generation"] {
		r.t.Fatal("private delivery")
	}
	return res.body
}

func raEnv(f *fixture) []string {
	return []string{
		"GATEWAY_API_URL=" + f.endpoint, "GATEWAY_CTL_SOCKET=" + f.socket,
		"GATEWAY_CTL_TOKEN=" + password,
		"ADMIN_TOKEN=" + admin,
		"GATEWAY_DRIVER=native_agent",
		"MIHOMO_BIN=missing-mihomo",
		"SINGBOX_BIN=missing-singbox",
		"LEGACY_SUB_PREFIX=old/path",
		"DIAG_DOMESTIC_DOMAIN=localhost", "DIAG_OVERSEAS_DOMAIN=localhost", "DIAG_DNS_SERVER=127.0.0.1", "CT_RA_ENDPOINT=" + f.endpoint,
	}
}

func launchRemote(t *testing.T, v volume, f *fixture, extra ...string) *remote {
	t.Helper()
	env := append(raEnv(f), extra...)
	bin := offlineBinary(t)
	f.checkPanelLocks(t, v)
	write(t, filepath.Join(v.secrets, "tokens.json"), `{"tokens":[{"id":"fixture","token":"contract-sub","enabled":true}]}`)
	return &remote{instance: startBinary(t, bin, v, env...), t: t, f: f}
}

func (r *remote) activate() {
	t := r.t
	t.Helper()
	logged := r.expect(t, 200, "POST", "/api/auth/login", body(object{"token": admin}), "Origin", r.url)
	r.cookie = "pg_session=" + logged.cookies[0].Value
	p := r.api("GET", "policy", nil)["policy"].(object)
	p["devices"] = object{"phone": object{"clients": []string{"clash", "surge"}}}
	r.api("PUT", "policy", object{"policy": p})
	get := r.expect(t, 200, "GET", raPath, "", "X-Admin-Token", admin)
	if get.header.Get("ETag") != `"0"` || get.header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing ETag")
	}
	r.expect(t, 428, "PUT", raPath, "{}", "X-Admin-Token", admin)
	r.expect(t, 412, "PUT", raPath, "{}", "X-Admin-Token", admin, "If-Match", `"9"`)
	r.expect(t, 403, "PUT", raPath, "{}", "Cookie", r.cookie)
	draft := object{
		"enabled":     true,
		"fqdn":        fq,
		"cert_source": object{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"},
		"endpoints":   []object{{"id": "main", "bind_address": "192.0.2.19", "listen_port": 4443, "lan_cidrs": []string{"192.0.2.0/24"}}},
		"grants":      []object{{"device_id": "phone", "endpoint_id": "main", "targets": []string{"clash", "surge"}}},
	}
	saved := r.expect(t, 200, "PUT", raPath, body(draft), "X-Admin-Token", admin, "If-Match", get.header.Get("ETag"))
	if saved.header.Get("ETag") != `"1"` {
		t.Fatal("revision")
	}
	g := firstRow(t, r.read("draft"), "grants")
	r.grant = g["id"].(string)
	r.credential = r.read("credentials/" + g["credential_ref"].(string))["secret"].(string)
	if strings.Contains(saved.body, r.credential) {
		t.Fatal("secret exposed")
	}
	r.expect(t, 404, "POST", raPath+"/probe", `{"endpoint_id":"main"}`, "X-Admin-Token", admin)
	r.sha = r.publish()
	issue := r.expect(t, 200, "POST", raPath+"/grants/"+r.grant+"/tokens", `{"target":"clash"}`, "X-Admin-Token", admin)
	if issue.header.Get("Cache-Control") != "no-store, private" || issue.header.Get("Pragma") != "no-cache" {
		t.Fatal("token cache")
	}
	r.token = issue.json(t)["token"].(string)
	if strings.Contains(body(r.read("tokens")), r.token) {
		t.Fatal("raw token on disk")
	}
	r.variant = r.delivery()
	probe := r.api("POST", "remote-access/probe", object{"endpoint_id": "main"})["tiers"].(object)
	check(t, probe["public_transport"].(object), "status", "unverified_externally")
	check(t, probe["local_config"].(object), "handshake_ok", true)
	check(t, r.api("GET", "remote-access/legacy-import", nil), "found", false)
	for _, path := range []string{"/sub?token=contract-sub&target=clash", "/old/path/share/file/proxy-config?target=surge"} {
		if strings.Contains(r.expect(t, 200, "GET", path, "").body, r.credential) {
			t.Fatal("base includes device secret")
		}
	}
	r.expect(t, 403, "GET", "/sub?token=contract-sub&target=singbox", "")
	r.expect(t, 400, "GET", "/sub?token=contract-sub", "")
	r.expect(t, 403, "GET", "/sub?token=contract-sub&target=clash&device=phone", "")
	r.expect(t, 403, "GET", "/old/path/api/file/proxy-config?device=phone&target=clash", "")
	r.expect(t, 409, "PUT", "/api/settings/runtime", `{"gateway_driver":"legacy_ssh"}`, "X-Admin-Token", admin)
	check(t, r.api("GET", "nodes/subscription-links", nil), "remote_access_enabled", true)
	r.scan()
}

func (r *remote) managed() {
	t := r.t
	t.Helper()
	const base = "remote-access/managed/"
	r.api("PUT", base+"credentials", object{"provider": "cloudflare", "api_token": dnsSecret})
	d := r.read("draft")
	delete(d, "revision")
	d["enabled"] = false
	d["expected_revision"] = 1
	r.api("PUT", "remote-access", d)
	disabled := r.api("POST", "remote-access/check", object{})
	check(t, disabled["gateway_preflight"].(object), "ok", true)
	diag := r.api("POST", "diagnostics/run", object{})["remote_access"].(object)
	check(t, diag, "enabled", true)
	check(t, diag, "public_network_triggered", false)
	cached := diag["cached_probe"].(object)
	check(t, cached, "source", "check")
	check(t, cached, "cert_valid", true)
	check(t, cached, "quic_supported", true)
	check(t, cached, "cert_days_remaining", float64(55))
	for _, path := range []string{"policy", "status", "publish/diff"} {
		check(t, r.api("GET", path, nil), "dirty", true)
	}
	d["mode"] = "managed"
	d["ddns_ip_source"] = "unifi_wan"
	d["ddns_unifi_wan"] = "wan1"
	d["expected_revision"] = 2
	d["cert_source"] = object{"provider": "cloudflare", "environment": "production"}
	r.api("PUT", "remote-access", d)
	test := r.api("POST", "remote-access/check", object{})
	check(t, test["dns_zone"].(object), "zone_name", "fixture.example")
	check(t, test["unifi_wan_check"].(object), "wan_key", "wan1")
	check(t, test["unifi_wan_check"].(object), "ok", false)
	check(t, test, "ok", false)
	r.api("GET", base+"unifi-wans", nil)
	d["ddns_ip_source"] = "public_probe"
	d["ddns_unifi_wan"] = ""
	d["ddns_enabled"] = false
	d["expected_revision"] = 3
	d["enabled"] = true
	r.api("PUT", "remote-access", d)
	before := r.f.wanProbes.Load()
	disabledDNS := r.api("POST", base+"ddns/sync", object{})
	check(t, disabledDNS, "wrote_any", false)
	check(t, disabledDNS["ddns_status"].(object)["families"].(object)["ipv4"].(object), "status", "disabled")
	if r.f.wanProbes.Load() != before {
		t.Fatal("disabled WAN probe")
	}
	d["ddns_enabled"] = true
	d["expected_revision"] = 4
	r.api("PUT", "remote-access", d)
	verify := r.api("POST", base+"verify-provider", object{})
	check(t, verify, "ok", true)
	check(t, verify["zone"].(object), "zone_name", "fixture.example")
	sync := r.api("POST", base+"ddns/sync", object{})
	check(t, sync, "wrote_any", false)
	check(t, sync["ddns_status"].(object)["families"].(object)["ipv4"].(object), "status", "paused_unverified_wan")
	// Advance the persisted first observation instead of sleeping for a WAN debounce interval.
	r.f.mu.Lock()
	r.f.publicWAN = true
	r.f.mu.Unlock()
	check(t, r.api("POST", base+"ddns/sync", object{}), "wrote_any", false)
	dns := r.read("ddns_state")
	observation := dns["families"].(object)["ipv4"].(object)
	check(t, observation, "pending_candidate_ip", "1.1.1.1")
	observation["first_seen_at"] = time.Now().UTC().Add(-2 * time.Minute)
	write(t, filepath.Join(r.secrets, "remote-access/ddns_state.json"), body(dns))
	check(t, r.api("POST", base+"ddns/sync", object{}), "wrote_any", true)
	r.f.mu.Lock()
	r.f.address = "8.8.8.8"
	r.f.mu.Unlock()
	drift := r.api("POST", base+"ddns/sync", object{})
	check(t, drift, "wrote_any", false)
	check(t, drift["ddns_status"].(object)["families"].(object)["ipv4"].(object), "last_error_code", "DNS_RECORD_MODIFIED_EXTERNALLY")
	r.f.mu.Lock()
	r.f.address = "1.1.1.1"
	r.f.mu.Unlock()
	stable := r.api("POST", base+"ddns/sync", object{})["ddns_status"].(object)["families"].(object)["ipv4"].(object)
	check(t, stable, "status", "synced")
	check(t, stable, "pending_candidate_ip", "")
	r.expect(t, 400, "POST", "/api/"+base+"acme/issue", "{}", "X-Admin-Token", admin)
	for _, env := range []string{"staging", "production"} {
		out := r.api("POST", base+"acme/issue", object{"environment": env, "tos_accepted": true})
		check(t, out, "action", "issued")
		if r.f.deliveries.Load() != 0 {
			t.Fatal("unpublished certificate installed")
		}
	}
	p := r.api("GET", "policy", nil)["policy"].(object)
	p["devices"].(object)["tablet"] = object{"clients": []string{"surge"}}
	r.api("PUT", "policy", object{"policy": p})
	r.publish()
	r.variant = r.delivery()
	prod := r.read("acme/production/state")
	current := r.read("acme/production/current")
	check(t, prod, "gateway_installed_sha256", current["leaf_sha256"])
	check(t, prod, "pending_delivery_generation", "")
	n := r.f.count.Load()
	installs := r.f.deliveries.Load()
	r.f.mu.Lock()
	r.f.leaf = "drift"
	r.f.rejectInstall = true
	r.f.mu.Unlock()
	live := r.api("GET", "remote-access?probe_gateway=true", nil)["acme_status"].(object)["production"].(object)
	check(t, live, "gateway_installed_sha256", "drift")
	failed := r.api("POST", base+"acme/renew-now", object{})
	check(t, failed, "ok", false)
	check(t, failed, "action", "delivery_retried")
	check(t, failed["gateway_delivery"].(object), "ok", false)
	pending := r.read("acme/production/state")
	check(t, pending, "last_error_code", "RA_ACME_DELIVERY_FAILED")
	check(t, pending, "pending_delivery_generation", current["generation"])
	r.f.mu.Lock()
	r.f.rejectInstall = false
	r.f.mu.Unlock()
	retry := r.api("POST", base+"acme/renew-now", object{})
	check(t, retry, "ok", true)
	check(t, retry, "action", "delivery_retried")
	if r.f.deliveries.Load() <= installs {
		t.Fatal("lost certificate was not reinstalled")
	}
	if r.f.count.Load() != n {
		t.Fatal("unnecessary new order")
	}
	check(t, r.api("POST", base+"acme/renew-now", object{"force_renew": true}), "action", "issued")
	if r.f.deliveries.Load() < 2 {
		t.Fatal("missing gateway delivery")
	}
	r.f.mu.Lock()
	r.f.txt = "pending-cleanup"
	r.f.mu.Unlock()
	write(t, filepath.Join(r.secrets, "remote-access/acme/pending_txt_cleanups.json"), body(object{"schema_version": 1, "entries": []object{{"id": "leftover", "environment": "staging", "provider": "cloudflare", "zone_id": "zone", "zone_name": "fixture.example", "fqdn": fq, "challenge_fqdn": "_acme-challenge." + fq, "record_id": "fixture-id", "expected_value": "pending-cleanup", "created_at": time.Now().UTC()}}}))
	check(t, r.api("POST", base+"acme/cleanup-txt", object{}), "cleaned", 1)
	r.f.limit.Store(429)
	for range 2 {
		res := r.expect(t, 429, "POST", "/api/"+base+"acme/issue", `{"environment":"staging","tos_accepted":true,"force_renew":true,"reset_circuit":true}`, "X-Admin-Token", admin)
		if res.header.Get("Retry-After") == "" || !strings.Contains(res.body, "next_allowed_at") {
			t.Fatal("backoff")
		}
	}
	r.scan()
}

func TestCT08Remote(t *testing.T) {
	v := seed(t)
	f := mockRemote(t)
	if !t.Run("publish", func(t *testing.T) {
		r := launchRemote(t, v, f)
		r.activate()
		r.managed()
		tid := firstRow(t, r.read("tokens"), "tokens")["token_id"].(string)
		r.api("DELETE", "remote-access/tokens/"+tid, nil)
		r.expect(t, 403, "GET", "/sub?target=clash&device=phone&token="+r.token, "")
		r.api("POST", "remote-access/grants/"+r.grant+"/revoke", object{})
		r.expect(t, 409, "POST", "/api/publish/reapply?sha="+fmt.Sprint(r.api("GET", "status", nil)["live"].(object)["commit_sha"]), "{}", "X-Admin-Token", admin)
	}) {
		return
	}
	s := start(t, v)
	s.expect(t, 403, "GET", "/api/auth/status", "").check(t, "code", "RA_ADMIN_AUTH_MISSING")
	for _, stream := range streams {
		wsCheck(t, s, stream, nil, 1008, "RA_ADMIN_AUTH_MISSING")
	}
	const sentinel = "one-use-fixture-sentinel"
	write(t, filepath.Join(v.secrets, "remote-access/emergency_disable.token"), sentinel)
	payload := body(object{"confirm": true, "sentinel_token": sentinel})
	for _, header := range []string{"X-Real-IP", "Forwarded", "X-Forwarded-Host"} {
		res := s.expect(t, 403, "POST", raPath+"/emergency-disable", payload, header, "proxy", "Origin", "https://other.example")
		check(t, res.json(t)["detail"].(object), "code", "RA_EMERGENCY_LOCAL_ONLY")
	}
	s.expect(t, 200, "POST", raPath+"/emergency-disable", payload)
	s.expect(t, 403, "POST", raPath+"/emergency-disable", payload)
	s.expect(t, 403, "GET", "/sub?token=contract-sub&target=clash", "")
}

func TestCT08Reconcile(t *testing.T) {
	v := seed(t)
	f := mockRemote(t)
	var r *remote
	if !t.Run("issue", func(t *testing.T) {
		r = launchRemote(t, v, f)
		r.activate()
	}) {
		return
	}
	r.t = t
	i := r.read("intent")
	i["status"] = "gateway_applied"
	intent := filepath.Join(v.secrets, "remote-access/intent.json")
	write(t, intent, body(i))
	if !t.Run("recover", func(t *testing.T) {
		r.t = t
		r.instance = start(t, v, raEnv(f)...)
		check(t, r.read("intent"), "status", "committed")
		if r.delivery() != r.variant {
			t.Fatal("recovery changed private generation")
		}
		r.api("POST", "remote-access/grants/"+r.grant+"/revoke", object{})
	}) {
		return
	}
	// Replay the pre-revocation journal. Reconciliation must preserve the deny list.
	write(t, intent, body(i))
	r.t = t
	r.instance = start(t, v, raEnv(f)...)
	check(t, r.read("intent"), "status", "uncertain")
	r.expect(t, 403, "GET", "/sub?device=phone&target=clash&token="+r.token, "")
	r.scan()
}

func TestCT08ReconcileAfterRenewal(t *testing.T) {
	v := seed(t)
	f := mockRemote(t)
	r := launchRemote(t, v, f)
	r.activate()
	const base = "remote-access/managed/"
	r.api("PUT", base+"credentials", object{"provider": "cloudflare", "api_token": dnsSecret})
	d := r.read("draft")
	d["expected_revision"] = d["revision"]
	delete(d, "revision")
	d["mode"] = "managed"
	d["cert_source"] = object{"provider": "cloudflare", "environment": "production"}
	r.api("PUT", "remote-access", d)
	first := r.api("POST", base+"acme/issue", object{"environment": "production", "tos_accepted": true})
	r.publish()
	journal := r.read("intent")
	check(t, journal, "expected_cert_leaf_sha256", first["leaf_sha256"])
	check(t, journal, "expected_cert_source_generation", first["generation"])

	// Advance the production index but leave the gateway on the published leaf.
	f.mu.Lock()
	f.rejectInstall = true
	f.mu.Unlock()
	next := r.api("POST", base+"acme/renew-now", object{"force_renew": true})
	check(t, next, "ok", false)
	if next["leaf_sha256"] == first["leaf_sha256"] || next["generation"] == first["generation"] {
		t.Fatal("renewal did not advance the production certificate")
	}
	check(t, r.read("acme/production/current"), "leaf_sha256", next["leaf_sha256"])
	retryAt := r.read("acme/production/state")["delivery_next_retry_at"]
	// Replay both the new journal and an older leaf-only journal after a crash.
	for _, legacy := range []bool{false, true} {
		journal["status"] = "gateway_applied"
		if legacy {
			delete(journal, "expected_cert_source_generation")
		}
		write(t, filepath.Join(v.secrets, "remote-access/intent.json"), body(journal))
		check(t, r.api("GET", "remote-access", nil)["intent"].(object), "status", "committed")
		check(t, r.read("intent"), "status", "committed")
		s := r.read("acme/production/state")
		check(t, s, "gateway_installed_fqdn", fq)
		check(t, s, "gateway_installed_generation", first["generation"])
		check(t, s, "gateway_installed_sha256", first["leaf_sha256"])
		check(t, s, "gateway_last_reload_mode", "publish")
		check(t, s, "pending_delivery_generation", next["generation"])
		check(t, s, "pending_delivery_leaf_sha256", next["leaf_sha256"])
		check(t, s, "delivery_next_retry_at", retryAt)
		check(t, s, "status", "delivery_pending")
		check(t, s["pending_delivery_by_fqdn"].(object)[fq].(object), "leaf_sha256", next["leaf_sha256"])
		r.delivery()
	}
	f.mu.Lock()
	f.rejectInstall = false
	f.mu.Unlock()
	check(t, r.api("POST", base+"acme/renew-now", object{}), "ok", true)
	s := r.read("acme/production/state")
	check(t, s, "gateway_installed_sha256", next["leaf_sha256"])
	check(t, s, "pending_delivery_generation", "")
	if _, found := s["pending_delivery_by_fqdn"].(object)[fq]; found {
		t.Fatal("matching pending certificate not cleared")
	}
}

func TestCT08FailedReapplyEviction(t *testing.T) {
	v := seed(t)
	f := mockRemote(t)
	r := launchRemote(t, v, f)
	r.activate()
	entered, release := make(chan struct{}), make(chan struct{})
	f.mu.Lock()
	f.rejectEvict = true
	f.duringApply = func() {
		close(entered)
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			t.Error("revocation blocked on gateway I/O")
		}
	}
	f.mu.Unlock()
	done := make(chan result, 1)
	go func() { done <- r.request(t, "POST", "/api/publish/reapply?sha="+r.sha, "{}", "X-Admin-Token", admin) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reapply never reached gateway")
	}
	r.api("POST", "remote-access/grants/"+r.grant+"/revoke", object{})
	close(release)
	if res := <-done; res.status != 409 || !strings.Contains(res.body, "RA_PUBLISH_UNCERTAIN_LOCKED") {
		t.Fatalf("reapply status %d", res.status)
	}
	check(t, r.read("intent"), "status", "uncertain")
	check(t, r.api("GET", "remote-access", nil)["intent"].(object), "status", "uncertain")
	r.expect(t, 403, "GET", "/sub?device=phone&target=clash&token="+r.token, "")
}

func TestCT08LegacyAnyTLSTakeover(t *testing.T) {
	v := seed(t)
	write(t, filepath.Join(v.secrets, "singbox-overlay.json"), `{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7893},
			{
				"type": "anytls",
				"tag": "anytls-in",
				"listen": "192.0.2.19",
				"listen_port": 4443,
				"users": [{"name": "legacy-user", "password": "legacy-overlay-secret-0123456789"}],
				"tls": {"enabled": true, "certificate_path": "/etc/ssl/chain.pem", "key_path": "/etc/ssl/key.pem"}
			}
		]
	}`)
	f := mockRemote(t)
	r := launchRemote(t, v, f)
	p := r.api("GET", "policy", nil)["policy"].(object)
	p["devices"] = object{"phone": object{"clients": []string{"clash", "surge"}}}
	r.api("PUT", "policy", object{"policy": p})

	inv := r.api("GET", "remote-access/legacy-import", nil)
	check(t, inv, "found", true)
	ib := firstRow(t, inv, "inbounds")
	check(t, ib, "tag", "anytls-in")
	check(t, ib, "type", "anytls")
	check(t, ib, "strategy", "isomorphic_takeover")
	if strings.Contains(body(inv), "legacy-overlay-secret-0123456789") {
		t.Fatal("legacy-import leaked overlay secret")
	}

	get := r.expect(t, 200, "GET", raPath, "", "X-Admin-Token", admin)
	draft := object{
		"enabled":     true,
		"fqdn":        fq,
		"cert_source": object{"external_chain_relpath": "chain.pem", "external_key_relpath": "key.pem"},
		"endpoints":   []object{{"id": "home-anytls", "protocol": "anytls", "bind_address": "192.0.2.19", "listen_port": 4443, "lan_cidrs": []string{"192.0.2.0/24"}}},
		"grants":      []object{{"device_id": "phone", "endpoint_id": "home-anytls", "targets": []string{"clash", "surge"}}},
		"legacy_takeover": object{
			"taken_over":              true,
			"source_tag":              "anytls-in",
			"source_protocol":         "anytls",
			"source_fingerprint":      ib["source_fingerprint"],
			"strategy":                "isomorphic_takeover",
			"suppress_legacy_inbound": true,
		},
	}
	r.expect(t, 200, "PUT", raPath, body(draft), "X-Admin-Token", admin, "If-Match", get.header.Get("ETag"))

	chk := r.api("POST", "remote-access/check", object{})
	check(t, chk, "ok", true)
	f.mu.Lock()
	pfLT, _ := f.lastPreflight["legacy_takeover"].(object)
	f.mu.Unlock()
	check(t, pfLT, "source_tag", "anytls-in")
	check(t, pfLT, "source_protocol", "anytls")

	r.publish()
	f.mu.Lock()
	appliedCfg := f.lastConfig
	f.mu.Unlock()
	if strings.Contains(appliedCfg, `"anytls-in"`) || strings.Contains(appliedCfg, "legacy-overlay-secret-0123456789") {
		t.Fatal("legacy anytls-in was not stripped from published gateway config")
	}
	if !strings.Contains(appliedCfg, `"ra-home-anytls"`) {
		t.Fatal("managed ra-home-anytls inbound missing from published gateway config")
	}
	r.scan("legacy-overlay-secret-0123456789")
}

func TestCT09GatewayMgmtPortsOptIn(t *testing.T) {
	v := seed(t)
	f := mockRemote(t)
	r := launchRemote(t, v, f, "GATEWAY_LAN_IP=192.0.2.10")
	r.activate()

	// Reject hard-blacklisted and own listen ports with RA_GATEWAY_PORT_FORBIDDEN.
	for _, badPort := range []int{53, 7895, 9095, 4443} {
		d := r.read("draft")
		d["expected_revision"] = d["revision"]
		delete(d, "revision")
		ep := d["endpoints"].([]any)[0].(object)
		ep["allowed_gateway_ports"] = []int{badPort}
		resp := r.expect(t, 422, "PUT", raPath, body(d), "X-Admin-Token", admin)
		if !strings.Contains(resp.body, "RA_GATEWAY_PORT_FORBIDDEN") {
			t.Fatalf("port %d: expected RA_GATEWAY_PORT_FORBIDDEN, got %s", badPort, resp.body)
		}
	}

	// Enable explicit opt-in host management TCP ports [8080, 22] and publish.
	d := r.read("draft")
	d["expected_revision"] = d["revision"]
	delete(d, "revision")
	ep := d["endpoints"].([]any)[0].(object)
	ep["allowed_gateway_ports"] = []int{8080, 22}
	saved := r.api("PUT", "remote-access", d)
	gotEp := saved["draft"].(object)["endpoints"].([]any)[0].(object)
	if gotJSON, _ := json.Marshal(gotEp["allowed_gateway_ports"]); string(gotJSON) != "[22,8080]" {
		t.Fatalf("unexpected draft allowed_gateway_ports: %s", gotJSON)
	}
	r.publish()

	f.mu.Lock()
	delivered := f.lastConfig
	f.mu.Unlock()
	var doc struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	must(t, json.Unmarshal([]byte(delivered), &doc))
	if len(doc.Route.Rules) < 4 {
		t.Fatalf("expected managed ACL rules in delivered config, got %d", len(doc.Route.Rules))
	}
	if doc.Route.Rules[0]["action"] != "reject" || doc.Route.Rules[0]["domain_regex"] == nil {
		t.Fatalf("expected rules[0] domain_regex reject, got %+v", doc.Route.Rules[0])
	}
	mgmt := doc.Route.Rules[1]
	if mgmt["network"] != "tcp" || mgmt["outbound"] != "ra-lan" || mgmt["ip_version"] != float64(4) {
		t.Fatalf("expected rules[1] TCP host allowlist to ra-lan, got %+v", mgmt)
	}
	if gotPorts, _ := json.Marshal(mgmt["port"]); string(gotPorts) != "[22,8080]" {
		t.Fatalf("unexpected delivered mgmt ports: %s", gotPorts)
	}
	if gotCIDRs, _ := json.Marshal(mgmt["ip_cidr"]); string(gotCIDRs) != `["192.0.2.10/32","192.0.2.19/32"]` {
		t.Fatalf("unexpected delivered mgmt host CIDRs: %s", gotCIDRs)
	}
	prot := doc.Route.Rules[2]
	if prot["action"] != "reject" || prot["ip_cidr"] == nil {
		t.Fatalf("expected rules[2] protected reject, got %+v", prot)
	}
	protJSON, _ := json.Marshal(prot["ip_cidr"])
	for _, want := range []string{"192.0.2.10/32", "192.0.2.19/32", "127.0.0.0/8"} {
		if !strings.Contains(string(protJSON), want) {
			t.Fatalf("delivered protected reject missing %s: %s", want, protJSON)
		}
	}
	r.scan()
}

func TestCT10AllowDomainTargetsOptIn(t *testing.T) {
	v := seed(t)
	f := mockRemote(t)
	r := launchRemote(t, v, f, "GATEWAY_LAN_IP=192.0.2.10")
	r.activate()

	// 1. Enabling allow_domain_targets on lan_only MUST fail with 422 RA_EXIT_DOMAIN_SCOPE_INVALID.
	d := r.read("draft")
	d["expected_revision"] = d["revision"]
	delete(d, "revision")
	ep := d["endpoints"].([]any)[0].(object)
	ep["scope"] = "lan_only"
	ep["allow_domain_targets"] = true
	badResp := r.expect(t, 422, "PUT", raPath, body(d), "X-Admin-Token", admin)
	if !strings.Contains(badResp.body, "RA_EXIT_DOMAIN_SCOPE_INVALID") {
		t.Fatalf("expected RA_EXIT_DOMAIN_SCOPE_INVALID, got %s", badResp.body)
	}

	// 2. Switch endpoint to lan_direct_exit + allow_domain_targets=true, verify check forwards scope/flag and publish renders resolve + exitDeny.
	d = r.read("draft")
	d["expected_revision"] = d["revision"]
	delete(d, "revision")
	ep = d["endpoints"].([]any)[0].(object)
	ep["scope"] = "lan_direct_exit"
	ep["allow_domain_targets"] = true
	saved := r.api("PUT", "remote-access", d)
	gotEp := saved["draft"].(object)["endpoints"].([]any)[0].(object)
	if gotEp["allow_domain_targets"] != true {
		t.Fatalf("expected saved draft allow_domain_targets=true, got %+v", gotEp)
	}

	chk := r.api("POST", "remote-access/check", object{})
	check(t, chk, "ok", true)
	f.mu.Lock()
	pfEps, _ := f.lastPreflight["endpoints"].([]any)
	f.mu.Unlock()
	if len(pfEps) != 1 {
		t.Fatalf("expected 1 preflight endpoint, got %+v", pfEps)
	}
	pfEp0 := pfEps[0].(object)
	check(t, pfEp0, "scope", "lan_direct_exit")
	check(t, pfEp0, "allow_domain_targets", true)

	r.publish()
	f.mu.Lock()
	delivered := f.lastConfig
	f.mu.Unlock()
	var doc struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	must(t, json.Unmarshal([]byte(delivered), &doc))

	foundUDPReject, foundResolve, foundExitDeny, foundExitPrivate := false, false, false, false
	for _, rule := range doc.Route.Rules {
		if rule["action"] == "reject" && rule["network"] == "udp" && rule["domain_regex"] != nil {
			foundUDPReject = true
		}
		if rule["action"] == "resolve" {
			foundResolve = true
			if rule["network"] != "tcp" || rule["strategy"] != "ipv4_only" || rule["disable_cache"] != true {
				t.Fatalf("unexpected resolve rule fields: %+v", rule)
			}
		}
		if foundResolve && rule["action"] == "reject" && rule["ip_cidr"] != nil {
			rawCIDRs, _ := json.Marshal(rule["ip_cidr"])
			if strings.Contains(string(rawCIDRs), "::/0") && strings.Contains(string(rawCIDRs), "100.64.0.0/10") {
				foundExitDeny = true
			}
		}
		if foundResolve && rule["action"] == "reject" && rule["ip_is_private"] == true {
			foundExitPrivate = true
		}
	}
	if !foundUDPReject || !foundResolve || !foundExitDeny || !foundExitPrivate {
		t.Fatalf("missing expected allow_domain_targets rules (udp=%v resolve=%v deny=%v priv=%v): %+v", foundUDPReject, foundResolve, foundExitDeny, foundExitPrivate, doc.Route.Rules)
	}

	// Client subscription delivery stays clean and never leaks allow_domain_targets into device YAML.
	subYAML := r.delivery()
	if strings.Contains(subYAML, "allow_domain_targets") {
		t.Fatal("device subscription unexpectedly contained allow_domain_targets")
	}
	r.scan()
}
