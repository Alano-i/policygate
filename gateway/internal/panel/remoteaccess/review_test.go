package remoteaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/store"
)

func TestAliDNSRFC3986(t *testing.T) {
	q := url.Values{"Value": {"~* a/b+"}, "Action": {"AddDomainRecord"}}
	if got := aliQuery(q); got != "Action=AddDomainRecord&Value=~%2A%20a%2Fb%2B" {
		t.Fatal(got)
	}
	// Independent HMAC-SHA1 vector for the above canonical form.
	if got := aliSignature(q, "fixture"); got != "Eb/GzT8cs/6GHOZ7Tn578pGSkA0=" {
		t.Fatal("AliDNS signing vector mismatch")
	}
}

func TestCloudflarePaginationAndTTL(t *testing.T) {
	for _, withTotal := range []bool{true, false} {
		a := service(t)
		a.credentials("PUT", M{"provider": "cloudflare", "api_token": "fixture"})
		offline(t, a, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				var b M
				if json.NewDecoder(r.Body).Decode(&b) != nil || num(b["ttl"]) != 90 {
					t.Error("configured TTL lost")
				}
				json.NewEncoder(w).Encode(M{"success": true, "result": M{"id": "rec"}})
				return
			}
			page := r.URL.Query().Get("page")
			if page != "1" && page != "2" {
				t.Error("unexpected page")
				w.WriteHeader(500)
				return
			}
			info := M{}
			rows := []M{{"id": "last", "name": "test.example"}}
			if withTotal {
				info["total_pages"] = 2
			}
			if page == "1" {
				rows = []M{{"id": "first", "name": "example.org"}}
				if !withTotal {
					for len(rows) < 50 {
						rows = append(rows, rows[0])
					}
				}
			}
			json.NewEncoder(w).Encode(M{"success": true, "result": rows, "result_info": info})
		})
		p := a.provider(context.Background())
		rows, err := p.list(nil, "")
		if err != nil || len(rows) < 2 || rows[len(rows)-1]["id"] != "last" {
			t.Fatal("incomplete zones", err)
		}
		if _, err = p.write(M{"zone_id": "zone", "zone_name": "test.example"}, "api.test.example", "A", "1.1.1.1", "", 90); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"cloudflare", "alidns", "tencentcloud"} {
			ttl := 599
			if kind == "cloudflare" {
				ttl = 59
			}
			p.kind = kind
			if _, err = p.write(M{}, "api.test.example", "A", "1.1.1.1", "", ttl); err == nil || err.Error() != "DNS_TTL_TOO_LOW" {
				t.Error("TTL minimum", kind)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := a.provider(ctx).list(nil, ""); err == nil || err.Error() != "DNS_NETWORK_ERROR" {
			t.Error("transport classification", err)
		}
	}
}

func TestLegacyProxySources(t *testing.T) {
	a := service(t)
	for _, doc := range []any{
		[]M{{"type": "trojan", "server_address": "1.1.1.1"}},
		M{"nodes": []M{{"outbound": M{"server_address": "1.1.1.1"}}}},
		[]M{{"outbound": M{"server": "1.1.1.1"}}},
	} {
		if e := store.WriteJSON(filepath.Join(a.SecretsDir, "nodes.json"), doc); e != nil {
			t.Fatal(e)
		}
		if got := a.proxyGuard(netip.MustParseAddr("1.1.1.1")); got != "DDNS_PROXY_IP_DETECTED" {
			t.Fatal(got)
		}
		if got := a.proxyGuard(netip.MustParseAddr("8.8.8.8")); got != "" {
			t.Fatal(got)
		}
	}
}

func TestWANCheckAndBackoff(t *testing.T) {
	c := M{"ddns_unifi_wan": "wan1", "families": []string{"ipv4", "ipv6"}}
	data := M{"configured": true, "ok": false}
	want := func(code string) {
		t.Helper()
		if got := wanCheck(c, data); got["error_code"] != code || got["ok"] != (code == "") {
			t.Fatalf("got %v want %s", got, code)
		}
	}
	want("DDNS_UNIFI_API_ERROR")
	data["ok"] = true
	want("DDNS_UNIFI_WAN_NOT_FOUND")
	w := M{"wan_key": "wan1", "enable": true, "up": false}
	data["wans"] = []M{w}
	want("DDNS_UNIFI_WAN_DOWN")
	w["up"] = true
	want("DDNS_UNIFI_WAN_NOT_PUBLIC")
	w["is_public_ipv4"] = true
	want("")
	if len(wanCheck(c, data)["warnings"].([]string)) != 1 {
		t.Fatal("missing IPv6 warning")
	}
	a := service(t)
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	a.Config.UnifiEnvPath = filepath.Join(a.SecretsDir, "unifi.env")
	if err := os.WriteFile(a.Config.UnifiEnvPath, []byte("UNIFI_HOST="+srv.URL+"\nUNIFI_API_KEY=fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a.credentials("PUT", M{"provider": "cloudflare", "api_token": "fixture"})
	cfg := defaults()
	cfg["mode"] = "managed"
	cfg["fqdn"] = "wan.example"
	cfg["ddns_ip_source"] = "unifi_wan"
	cfg["ddns_unifi_wan"] = "wan1"
	a.save("draft", cfg)
	a.save("ddns_state", M{"provider": "alidns", "provider_next_retry_at": later(3600)})
	run := func() M {
		t.Helper()
		out, f := a.syncDNS(context.Background(), M{}, false)
		if f != nil {
			t.Fatal(f)
		}
		return obj(obj(obj(out["ddns_status"])["families"])["ipv4"])
	}
	if state := run(); state["last_error_code"] != "DDNS_UNIFI_API_ERROR" || time.Until(date(state["next_retry_at"])) < 58*time.Second {
		t.Fatal(state)
	}
	if run()["status"] != "backoff" || probes.Load() != 1 {
		t.Fatal("unexpected second probe")
	}
	cfg["ddns_enabled"] = false
	a.save("draft", cfg)
	if run()["status"] != "disabled" || probes.Load() != 1 {
		t.Fatal("disabled manual probe")
	}
}

func TestTXTJournalMergeAndLockScope(t *testing.T) {
	a := service(t)
	if err := a.mkdir("acme/staging"); err != nil {
		t.Fatal(err)
	}
	a.credentials("PUT", M{"provider": "cloudflare", "api_token": "fixture"})
	const fq = "service.example.org"
	name := "_acme-challenge." + fq
	ctx := context.Background()
	var merged atomic.Bool
	offline(t, a, func(w http.ResponseWriter, r *http.Request) {
		for _, path := range []string{"acme/.pending_txt_cleanups.lock", "acme/staging/.env.lock"} {
			if f, err := a.flock(path); err != nil {
				t.Error("network I/O inside", path)
			} else {
				f.Close()
			}
		}
		var result any = []M{}
		switch {
		case r.URL.Path == "/dns-query" || r.URL.Path == "/resolve":
			json.NewEncoder(w).Encode(M{"Status": 0, "Answer": []M{{"type": 16, "name": strings.ToUpper(name) + ".", "data": `"abc" "def"`}}})
			return
		case r.URL.Path == "/client/v4/zones":
			result = []M{{"name": "example.org", "id": "zone"}}
		case r.Method == "POST":
			result = M{"id": "record"}
		case r.URL.Query().Get("name") == name && len(a.entries()) > 0:
			result = []M{{"id": "record", "type": "TXT", "name": name, "content": "different"}}
			if merged.CompareAndSwap(false, true) {
				if e := a.editCleanups(func(rows []any) []any { return append(rows, M{"id": "concurrent"}) }); e != nil {
					t.Error(e)
				}
			}
		case r.Method == "DELETE":
			t.Error("mismatched TXT removed")
		}
		json.NewEncoder(w).Encode(M{"success": true, "result": result})
	})
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	o := order{provider: a.provider(ctx), env: "staging", root: "acme/staging", fq: fq}
	if err := o.provisionTXT("abcdef"); err != nil {
		t.Fatal(err)
	}
	summary := a.cleanup(ctx)
	if num(summary["skipped_mismatch"]) != 1 || len(a.entries()) != 1 || obj(a.entries()[0])["id"] != "concurrent" {
		t.Fatal("journal merge", summary)
	}
}

func TestRetentionAndBackgroundSafety(t *testing.T) {
	a := service(t)
	a.Config.ACMEAutoRenew = true
	a.credentials("PUT", M{"provider": "cloudflare", "api_token": "fixture"})
	active := a.load("active")
	c := obj(active["config"])
	c["enabled"] = true
	c["mode"] = "managed"
	c["fqdn"] = "service.example.org"
	a.save("active", active)
	offline(t, a, func(w http.ResponseWriter, r *http.Request) { t.Error("unrequested traffic"); w.WriteHeader(400) })
	a.BackgroundACME(context.Background())
	if a.load("acme/production/state") != nil {
		t.Fatal("unsolicited renewal")
	}
	const root = "acme/production"
	for i := 0; i < 26; i++ {
		path := fmt.Sprintf("%s/orders/order-%02d", root, i)
		if e := a.mkdir(path); e != nil {
			t.Fatal(e)
		}
		a.save(path+"/order", M{"status": "completed"})
	}
	a.mkdir(root + "/orders/order-00-pending")
	a.save(root+"/orders/order-00-pending/order", M{"status": "processing"})
	a.pruneOrders(root)
	if a.load(root+"/orders/order-00/order") != nil || a.load(root+"/orders/order-00-pending/order") == nil {
		t.Fatal("order retention")
	}
	for i := 0; i < 10; i++ {
		if e := a.mkdir(fmt.Sprintf("%s/certs/acme-prod-%02d", root, i)); e != nil {
			t.Fatal(e)
		}
	}
	a.pruneCerts(root, M{"generation": "acme-prod-00"}, M{"pending_delivery_by_fqdn": M{"other.example": M{"generation": "acme-prod-01"}}})
	for _, i := range []int{0, 1, 2, 9} {
		_, e := os.Stat(a.path(fmt.Sprintf("%s/certs/acme-prod-%02d", root, i)))
		if (e == nil) != (i != 2) {
			t.Fatal("cert retention", i)
		}
	}
	a.saveEntries([]any{M{"environment": "production", "provider": "cloudflare", "fqdn": "service.example.org", "challenge_fqdn": "_acme-challenge.service.example.org", "expected_value": "fixture"}})
	active["emergency_disabled"] = true
	a.save("active", active)
	a.BackgroundACME(context.Background())
	if boundCert(M{"cert_status": M{"leaf_sha256": "leaf", "mode": "managed", "fqdn": "service.example.org", "status": "expired"}}, "leaf", "service.example.org") {
		t.Fatal("expired certificate accepted")
	}
}

func TestLiveCertificateStatusRequiresActiveManagedName(t *testing.T) {
	a := service(t)
	const fq = "service.example.org"
	if err := a.mkdir("acme/production"); err != nil {
		t.Fatal(err)
	}
	if err := a.save("acme/production/current", M{"fqdn": fq, "generation": "new", "leaf_sha256": "new-leaf", "environment": "production"}); err != nil {
		t.Fatal(err)
	}
	gw := M{"ok": true, "ready": true, "cert_status": M{"mode": "managed", "fqdn": fq, "leaf_sha256": "live-leaf", "source_generation": "live"}}
	for _, cfg := range []M{
		{"enabled": false, "mode": "managed", "fqdn": fq},
		{"enabled": true, "mode": "external", "fqdn": fq},
		{"enabled": true, "mode": "managed", "fqdn": "other.example.org"},
	} {
		if err := a.save("active", M{"config": cfg}); err != nil {
			t.Fatal(err)
		}
		status := obj(a.acmeStatus(fq, gw)["production"])
		if status["pending_delivery_generation"] != "" || status["gateway_installed_sha256"] != "" {
			t.Fatalf("live probe affected an inactive target %v", cfg)
		}
	}
	if err := a.save("active", M{"config": M{"enabled": true, "mode": "managed", "fqdn": fq}}); err != nil {
		t.Fatal(err)
	}
	status := obj(a.acmeStatus(fq, gw)["production"])
	if status["pending_delivery_generation"] != "new" || status["gateway_installed_sha256"] != "live-leaf" || status["gateway_installed_generation"] != "live" {
		t.Fatal("missing live certificate mismatch")
	}
}

func TestForbiddenBindAddress(t *testing.T) {
	for _, addr := range []string{"192.0.2.19", "198.18.1.1", "0.1.2.3", "240.0.0.1"} {
		b := M{"endpoints": []any{M{"id": "main", "bind_address": addr, "listen_port": float64(4443)}}}
		if normalize(defaults(), b, defaults()) != (addr == "192.0.2.19") {
			t.Errorf("unexpected validation result for %s", addr)
		}
	}
}

func TestManagedCertificateAlerts(t *testing.T) {
	a := service(t)
	const fq = "service.example.org"
	if err := a.mkdir("acme/production"); err != nil {
		t.Fatal(err)
	}
	if err := a.save("active", M{"emergency_disabled": false, "config": M{"enabled": true, "mode": "managed", "fqdn": fq}}); err != nil {
		t.Fatal(err)
	}
	if err := a.save("acme/production/current", M{"environment": "production", "fqdn": fq, "not_after": time.Now().Add(24 * time.Hour).Format(time.RFC3339), "not_before": time.Now().Add(-60 * 24 * time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	var warning, failure bool
	a.CertAlert = func(name string, failed bool) {
		if name != fq {
			t.Error("wrong target")
		}
		if failed {
			failure = true
		} else {
			warning = true
		}
	}
	a.BackgroundACME(context.Background())
	if !warning {
		t.Fatal("missing expiry notification")
	}
	if _, err := a.acme(context.Background(), M{}, true, false); err == nil || !failure {
		t.Fatal("missing renewal failure notification")
	}
}

func TestACMEPropagationDoHPriorityAndFallback(t *testing.T) {
	const name = "_acme-challenge.service.example.org"
	const want = "token-value-123"

	cases := []struct {
		name      string
		succeedOn string
		wantHosts []string
	}{
		{
			name:      "domestic_alidns_first",
			succeedOn: "dns.alidns.com",
			wantHosts: []string{"dns.alidns.com"},
		},
		{
			name:      "fallback_to_doh_pub",
			succeedOn: "doh.pub",
			wantHosts: []string{"dns.alidns.com", "doh.pub"},
		},
		{
			name:      "fallback_to_cloudflare",
			succeedOn: "cloudflare-dns.com",
			wantHosts: []string{"dns.alidns.com", "doh.pub", "cloudflare-dns.com"},
		},
		{
			name:      "fallback_to_google",
			succeedOn: "dns.google",
			wantHosts: []string{"dns.alidns.com", "doh.pub", "cloudflare-dns.com", "dns.google"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := service(t)
			var mu sync.Mutex
			var seen []string
			offline(t, a, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.Host)
				mu.Unlock()
				if r.Host != tc.succeedOn {
					http.Error(w, "upstream unavailable", http.StatusBadGateway)
					return
				}
				json.NewEncoder(w).Encode(M{
					"Status": 0,
					"Answer": []M{{"type": 16, "name": name + ".", "data": `"` + want + `"`}},
				})
			})
			o := order{provider: &provider{a: a, ctx: context.Background()}}
			if !o.propagated(name, want) {
				t.Fatalf("expected propagation check to succeed on %s", tc.succeedOn)
			}
			mu.Lock()
			got := append([]string(nil), seen...)
			mu.Unlock()
			if !slices.Equal(got, tc.wantHosts) {
				t.Fatalf("DoH query order = %v, want %v", got, tc.wantHosts)
			}
		})
	}
}

func TestACMEPropagationPerEndpointTimeout(t *testing.T) {
	prev := acmeDoHRequestTimeout
	acmeDoHRequestTimeout = 100 * time.Millisecond
	t.Cleanup(func() { acmeDoHRequestTimeout = prev })

	const name = "_acme-challenge.service.example.org"
	const want = "timeout-fallback-token"

	a := service(t)
	var mu sync.Mutex
	var seen []string
	offline(t, a, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host)
		mu.Unlock()
		if r.Host == "dns.alidns.com" {
			<-r.Context().Done()
			return
		}
		json.NewEncoder(w).Encode(M{
			"Status": 0,
			"Answer": []M{{"type": 16, "name": name + ".", "data": `"` + want + `"`}},
		})
	})

	start := time.Now()
	o := order{provider: &provider{a: a, ctx: context.Background()}}
	if !o.propagated(name, want) {
		t.Fatal("expected fallback DoH endpoint to succeed after first endpoint timed out")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("per-endpoint timeout did not isolate stalled DoH endpoint: elapsed=%v", elapsed)
	}
	mu.Lock()
	got := append([]string(nil), seen...)
	mu.Unlock()
	if wantHosts := []string{"dns.alidns.com", "doh.pub"}; !slices.Equal(got, wantHosts) {
		t.Fatalf("DoH query order = %v, want %v", got, wantHosts)
	}
}
