package gwdriver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
)

func TestNativeAuthenticationAndRedirect(t *testing.T) {
	const key = "unit-control-token"
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("missing bearer")
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/unexpected", 302)
		case "/v1/info":
			fmt.Fprintf(w, `{"private_key":"forbidden","msg":"%s","version":"1.13.2"}`, key)
		case "/v1/validate", "/v1/apply":
			var payload api.M
			if json.NewDecoder(r.Body).Decode(&payload) != nil || payload["config_json"] != "{}" {
				t.Error("missing configuration")
			}
			if r.URL.Path == "/v1/apply" && payload["commit_sha"] != "unit" {
				t.Error("wrong revision")
			}
			fmt.Fprint(w, `{"ok":true,"applied":true}`)
		default:
			t.Error("unexpected request")
		}
	}))
	defer srv.Close()
	d := NativeAgentDriver{config.Runtime{GatewayDriver: "native_agent", GatewayCtlURL: srv.URL}}
	ctx := context.Background()
	if _, e := d.Call(ctx, "GET", "/v1/info", nil); e == nil || count.Load() != 0 {
		t.Fatal("unauthenticated dial")
	}
	d.Runtime.GatewayCtlToken = key
	if _, e := d.Call(ctx, "GET", "/redirect", nil); e == nil || count.Load() != 1 {
		t.Fatal("redirect followed")
	}
	info, e := d.Call(ctx, "GET", "/v1/info", nil)
	if e != nil || strings.Contains(fmt.Sprint(info), key) || info["private_key"] != nil {
		t.Fatal("failed redaction")
	}
	if d.Validate(ctx, []byte("{}")) != nil || d.Apply(ctx, "unit", []byte("{}")) != nil {
		t.Fatal("control failure")
	}
}

func TestHealthAllowsRedactedDegradationOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		fmt.Fprint(w, `{"ok":false,"status":"degraded","error":"unit-token","singbox":{"running":false},"last_apply":{"error":"unit-secret","private_key":"unsafe"}}`)
	}))
	defer srv.Close()
	d := NativeAgentDriver{config.Runtime{GatewayCtlURL: srv.URL, GatewayCtlToken: "unit-token", GatewayAPISecret: "unit-secret"}}
	data, err := d.Call(context.Background(), "GET", "/v1/healthz", nil)
	if err != nil || data["ok"] != false || api.Obj(data["singbox"])["running"] != false || data["error"] != "[redacted]" || api.Obj(data["last_apply"])["error"] != "[redacted]" || api.Obj(data["last_apply"])["private_key"] != nil {
		t.Fatal("degraded snapshot lost or leaked credentials")
	}
	if _, err := d.Call(context.Background(), "GET", "/v1/info", nil); err != ErrUnavailable {
		t.Fatal("503 accepted outside health endpoint")
	}
}

func TestWebSocketURL(t *testing.T) {
	for raw, want := range map[string]string{"HTTP://example.org/HTTP": "ws://example.org/HTTP", "hTtpS://example.org/Path": "wss://example.org/Path", "": ""} {
		d := NativeAgentDriver{config.Runtime{GatewayAPIURL: raw}}
		if d.Metadata()["ws_base_url"] != want {
			t.Fatalf("wrong WS scheme for %s", raw)
		}
	}
}

func TestReadOnlyLegacyHostKey(t *testing.T) {
	d := &LegacySSHDriver{Root: t.TempDir(), legacyDir: t.TempDir()}
	const addr = "router.example:2222"
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}
	newKey := func() ssh.PublicKey {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key, changed := newKey(), newKey()
	path := filepath.Join(d.legacy(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.HashHostname(knownhosts.Normalize(addr))}, key) + "\n"
	if err := os.WriteFile(path, []byte(line), 0400); err != nil {
		t.Fatal(err)
	}
	saved := false
	if !slices.Equal(d.hostAlgorithms(addr, remote), []string{ssh.KeyAlgoED25519}) || d.verify(addr, remote, key, false, &saved) != nil {
		t.Fatal("hashed legacy host entry not recognized")
	}
	if d.verify(addr, remote, changed, true, &saved) == nil || saved {
		t.Fatal("legacy key mismatch enrolled")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != line {
		t.Fatal("legacy file changed")
	}
	if _, err := os.Stat(filepath.Join(d.dir(), "known_hosts")); !os.IsNotExist(err) {
		t.Fatal("unexpected managed enrollment")
	}
	if err := os.Mkdir(d.dir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.dir(), "known_hosts"), []byte(knownhosts.Line([]string{addr}, changed)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if d.verify(addr, remote, key, true, &saved) == nil || saved {
		t.Fatal("legacy file overrode managed key pin")
	}
}

func TestTargetValidation(t *testing.T) {
	for _, target := range []string{"user@host:0", "-option", "name@host:65536", "host; id", "host\nline", "host/path", "user@@host"} {
		if _, addr := Target(target); addr != "" {
			t.Error("accepted invalid target")
		}
	}
	if user, addr := Target("user@[::1]:2200"); user != "user" || addr != "[::1]:2200" {
		t.Error("invalid parsed endpoint")
	}
}

func TestRemoteFailureDiagnostics(t *testing.T) {
	for _, status := range []int{200, 422, 503} {
		rr := httptest.NewRecorder()
		rr.WriteHeader(status)
		json.NewEncoder(rr).Encode(api.M{
			"ok": false, "error_code": "RA_CERT_LIVE_FINGERPRINT_MISMATCH",
			"cert":  api.M{"status": "expired", "private_key": "never-return", "subject_cn": "sensitive-text"},
			"ports": []api.M{{"listen_port": 443}}, "endpoint_id": "main", "protocol": "trojan",
			"matches_disk": false, "leaf_sha256": "live", "disk_leaf_sha256": "disk",
			"handshake_ok": true, "quic_supported": true, "tls_version": "1.3",
			"error": "never-return", "debug": "never-return", "token": "never-return",
		})
		got, err := controlResult("/v1/remote-access/probe", rr.Result(), nil, "sensitive-text")
		raw, _ := json.Marshal(got)
		if err == nil || got["error_code"] != "RA_CERT_LIVE_FINGERPRINT_MISMATCH" || got["handshake_ok"] != true || got["matches_disk"] != false || len(api.Arr(got["ports"])) != 1 || api.Obj(got["cert"])["status"] != "expired" || strings.Contains(string(raw), "never-return") || strings.Contains(string(raw), "sensitive-text") {
			t.Fatalf("unexpected redaction at %d", status)
		}
	}
}

func TestDNSUpstreamsControlResultErrors(t *testing.T) {
	// 1. Passes through gateway error field on 400/409/422 and drops extra fields.
	const errMsg = `invalid DNS upstream "127.0.0.1:53": points to built-in DNS listen address (self-loop)`
	for _, status := range []int{400, 409, 422} {
		rr := httptest.NewRecorder()
		rr.WriteHeader(status)
		_ = json.NewEncoder(rr).Encode(api.M{
			"ok":    false,
			"error": errMsg,
			"extra": "should-not-leak",
		})
		got, err := controlResult("/v1/dns/upstreams", rr.Result(), nil, "ctl-secret", "api-secret")
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("status %d: got err=%v, want ErrInvalid", status, err)
		}
		if api.S(got, "error") != errMsg || got["extra"] != nil {
			t.Fatalf("status %d: unexpected payload %#v", status, got)
		}
	}

	// 2. Redacts configured secrets inside the error message.
	rrSecret := httptest.NewRecorder()
	rrSecret.WriteHeader(400)
	_ = json.NewEncoder(rrSecret).Encode(api.M{
		"ok":    false,
		"error": "invalid DNS upstream containing super-ctl-token and super-api-secret",
	})
	gotSecret, err := controlResult("/v1/dns/upstreams", rrSecret.Result(), nil, "super-ctl-token", "super-api-secret")
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("secret redaction: got err=%v, want ErrInvalid", err)
	}
	redactedMsg := api.S(gotSecret, "error")
	if strings.Contains(redactedMsg, "super-ctl-token") || strings.Contains(redactedMsg, "super-api-secret") || !strings.Contains(redactedMsg, "[redacted]") {
		t.Fatalf("secret was not redacted in error message: %q", redactedMsg)
	}

	// 3. Truncates error messages longer than 256 bytes.
	longMsg := strings.Repeat("x", 400)
	rrLong := httptest.NewRecorder()
	rrLong.WriteHeader(400)
	_ = json.NewEncoder(rrLong).Encode(api.M{
		"ok":    false,
		"error": longMsg,
	})
	gotLong, err := controlResult("/v1/dns/upstreams", rrLong.Result(), nil)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("truncation: got err=%v, want ErrInvalid", err)
	}
	truncated := api.S(gotLong, "error")
	if len(truncated) != 256 || truncated != longMsg[:256] {
		t.Fatalf("expected error truncated to 256 bytes, got len=%d", len(truncated))
	}

	// 4. Empty error field returns nil map with ErrInvalid.
	rrEmpty := httptest.NewRecorder()
	rrEmpty.WriteHeader(400)
	_ = json.NewEncoder(rrEmpty).Encode(api.M{"ok": false})
	gotEmpty, err := controlResult("/v1/dns/upstreams", rrEmpty.Result(), nil)
	if !errors.Is(err, ErrInvalid) || gotEmpty != nil {
		t.Fatalf("empty error: got (%#v, %v), want (nil, ErrInvalid)", gotEmpty, err)
	}
}
