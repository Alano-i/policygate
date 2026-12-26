package subdelivery

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

const (
	sampleSurgeBody   = "[General]\nloglevel = notify\n\n[Rule]\nFINAL,DIRECT\n"
	sampleClashBody   = "mixed-port: 7890\nrules:\n  - MATCH,DIRECT\n"
	sampleSingboxBody = "{\"log\":{\"level\":\"info\"},\"route\":{\"final\":\"direct\"}}\n"
)

type fixture struct {
	state   *api.State
	mux     *http.ServeMux
	token   string
	digests map[string]string
}

func newFixture(t *testing.T, surgeBody string, mutateCfg func(*config.Settings)) *fixture {
	t.Helper()
	cfg := config.Settings{
		DataDir:         t.TempDir(),
		SecretsDir:      t.TempDir(),
		LegacySubPrefix: "legacy/prefix",
		Runtime:         config.Runtime{DNSProvider: "auto"},
	}
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	st, err := store.New(cfg.DataDir, cfg.SecretsDir)
	if err != nil {
		t.Fatal(err)
	}
	tokensData, err := st.LoadTokens()
	if err != nil {
		t.Fatal(err)
	}
	token := api.S(api.Obj(api.Arr(tokensData["tokens"])[0]), "token")
	if token == "" {
		t.Fatal("missing default subscription token")
	}

	artifacts := map[string][]byte{
		"surge":   []byte(surgeBody),
		"clash":   []byte(sampleClashBody),
		"singbox": []byte(sampleSingboxBody),
	}
	digests := map[string]string{}
	for key, body := range artifacts {
		digests[key] = fmt.Sprintf("%x", sha256.Sum256(body))
		p := filepath.Join(cfg.DataDir, "live", "rendered", Filename(key))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := api.M{
		"commit_sha": "1234567890abcdef",
		"short_sha":  "1234567",
		"digests":    digests,
	}
	if err := store.WriteJSON(filepath.Join(cfg.DataDir, "live", "manifest.json"), manifest); err != nil {
		t.Fatal(err)
	}

	rt := config.NewRuntimeSettingsStore(cfg, st)
	state := &api.State{PolicyStore: st, Config: cfg, Settings: rt}
	mux := http.NewServeMux()
	Register(mux, state, http.NotFoundHandler())
	return &fixture{state: state, mux: mux, token: token, digests: digests}
}

func TestSurgeManagedConfigPublicBaseAndArtifactIntegrity(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, func(c *config.Settings) {
		c.Runtime.SubBaseURL = "https://public.example.com/pg"
	})

	req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token+"&extra=omit&token=ignore", nil)
	req.Header.Set("X-Forwarded-Host", "other.example.com")
	req.Header.Set("X-Forwarded-Prefix", "/other")
	req.Header.Set("X-Forwarded-Proto", "http")
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	want := "#!MANAGED-CONFIG https://public.example.com/pg/sub?target=surge&token=" + f.token + " interval=86400 strict=false\n" + sampleSurgeBody
	if rec.Body.String() != want {
		t.Fatalf("body mismatch:\ngot:\n%s\nwant:\n%s", rec.Body.String(), want)
	}

	// Disk artifact and SHA256 verification must remain untouched.
	diskBytes, err := store.ReadFile(f.state.DataDir, "live/rendered/surge.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(diskBytes) != sampleSurgeBody {
		t.Fatalf("on-disk surge.conf was mutated: %q", string(diskBytes))
	}
	if verified := Verified(f.state, f.state.Manifest(), "surge"); !bytes.Equal(verified, []byte(sampleSurgeBody)) {
		t.Fatalf("Verified() failed or returned unexpected content")
	}
}

func TestSurgeManagedConfigForwardedHeaders(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, nil)

	tests := []struct {
		name    string
		url     string
		tls     bool
		headers map[string]string
		wantURL string
	}{
		{
			name: "single proxy headers",
			url:  "http://127.0.0.1:8080/sub?target=surge&token=" + f.token,
			headers: map[string]string{
				"X-Forwarded-Proto": "https",
				"X-Forwarded-Host":  "sub.example.com",
			},
			wantURL: "https://sub.example.com/sub?target=surge&token=" + f.token,
		},
		{
			name: "multi-hop comma separated headers",
			url:  "http://127.0.0.1:8080/sub?target=surge&token=" + f.token,
			headers: map[string]string{
				"X-Forwarded-Proto": "https, http",
				"X-Forwarded-Host":  "sub.example.com:8443, internal.local:8080",
			},
			wantURL: "https://sub.example.com:8443/sub?target=surge&token=" + f.token,
		},
		{
			name: "forwarded prefix added once",
			url:  "http://127.0.0.1:8080/sub?target=surge&token=" + f.token,
			headers: map[string]string{
				"X-Forwarded-Proto":  "https",
				"X-Forwarded-Host":   "sub.example.com",
				"X-Forwarded-Prefix": "/policygate/",
			},
			wantURL: "https://sub.example.com/policygate/sub?target=surge&token=" + f.token,
		},
		{
			name: "forwarded prefix not duplicated when already present",
			url:  "http://127.0.0.1:8080/legacy/prefix/share/file/proxy-config?target=surge",
			headers: map[string]string{
				"X-Forwarded-Proto":  "https",
				"X-Forwarded-Host":   "sub.example.com",
				"X-Forwarded-Prefix": "/legacy",
			},
			wantURL: "https://sub.example.com/legacy/prefix/share/file/proxy-config?target=surge",
		},
		{
			name:    "tls request without X-Forwarded-Proto uses https",
			url:     "https://router.lan:8443/sub?target=surge&token=" + f.token,
			tls:     true,
			headers: map[string]string{},
			wantURL: "https://router.lan:8443/sub?target=surge&token=" + f.token,
		},
		{
			name:    "ipv6 literal host",
			url:     "http://[::1]:8080/sub?target=surge&token=" + f.token,
			headers: map[string]string{},
			wantURL: "http://[::1]:8080/sub?target=surge&token=" + f.token,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.url, nil)
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			want := "#!MANAGED-CONFIG " + tc.wantURL + " interval=86400 strict=false\n" + sampleSurgeBody
			if rec.Body.String() != want {
				t.Fatalf("got:\n%s\nwant:\n%s", rec.Body.String(), want)
			}
		})
	}
}

func TestSurgeManagedConfigUserAgentBearerAndLegacyRoutes(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, nil)

	t.Run("user-agent auto detect with bearer auth does not leak token into URL", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub", nil)
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Set("User-Agent", "Surge iOS/3200")
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		want := sampleSurgeBody
		if rec.Body.String() != want {
			t.Fatalf("got:\n%s\nwant:\n%s", rec.Body.String(), want)
		}
		if strings.Contains(rec.Body.String(), f.token) {
			t.Fatalf("bearer token must not be copied into managed-config URL")
		}
	})

	t.Run("unverified query token with bearer", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/sub?target=surge&token=ignored", nil)
		req.Header.Set("Authorization", "Bearer "+f.token)
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != sampleSurgeBody {
			t.Fatal("unexpected managed config for mismatched credentials")
		}
	})

	t.Run("legacy share and api routes", func(t *testing.T) {
		for _, suffix := range []string{"/share/file/proxy-config", "/api/file/proxy-config"} {
			path := "/legacy/prefix" + suffix + "?target=surge"
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080"+path, nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Forwarded-Host", "sub.example.com")
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("%s status = %d, body = %s", suffix, rec.Code, rec.Body.String())
			}
			want := "#!MANAGED-CONFIG https://sub.example.com" + path + " interval=86400 strict=false\n" + sampleSurgeBody
			if rec.Body.String() != want {
				t.Fatalf("%s got:\n%s\nwant:\n%s", suffix, rec.Body.String(), want)
			}
		}
	})

	t.Run("legacy route with Surge User-Agent and no target param", func(t *testing.T) {
		path := "/legacy/prefix/share/file/proxy-config"
		req := httptest.NewRequest("GET", "http://198.51.100.10:8080"+path, nil)
		req.Header.Set("User-Agent", "Surge Mac/5.0")
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		want := "#!MANAGED-CONFIG http://198.51.100.10:8080" + path + " interval=86400 strict=false\n" + sampleSurgeBody
		if rec.Body.String() != want {
			t.Fatalf("got:\n%s\nwant:\n%s", rec.Body.String(), want)
		}
	})
}

func TestSurgeManagedConfigNoDuplicateInjection(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "already starts with managed-config",
			body: "#!MANAGED-CONFIG https://existing.example/sub interval=3600 strict=true\n" + sampleSurgeBody,
		},
		{
			name: "utf8 bom and leading whitespace before managed-config",
			body: "\xef\xbb\xbf  \n#!MANAGED-CONFIG https://existing.example/sub interval=3600 strict=false\n" + sampleSurgeBody,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.body, nil)
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token, nil)
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			if rec.Body.String() != tc.body {
				t.Fatalf("existing managed-config body was altered:\ngot:\n%q\nwant:\n%q", rec.Body.String(), tc.body)
			}
		})
	}

	t.Run("utf8 bom without managed-config keeps bom at start", func(t *testing.T) {
		bomBody := "\xef\xbb\xbf" + sampleSurgeBody
		f := newFixture(t, bomBody, nil)
		req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token, nil)
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		want := "\xef\xbb\xbf#!MANAGED-CONFIG http://198.51.100.10:8080/sub?target=surge&token=" + f.token + " interval=86400 strict=false\n" + sampleSurgeBody
		if rec.Body.String() != want {
			t.Fatalf("got %q, want %q", rec.Body.String(), want)
		}
	})
}

func TestSurgeManagedConfigSanitizationAndFallback(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, nil)

	malformedHosts := []struct {
		name  string
		value string
	}{
		{name: "crlf injection", value: "evil.example\r\n[Rule]\r\nFINAL,REJECT"},
		{name: "lf injection", value: "evil.example\n#!MANAGED-CONFIG https://evil.example"},
		{name: "directive parameter injection via space", value: "evil.example interval=1 strict=true"},
		{name: "userinfo injection", value: "user:pass@evil.example"},
		{name: "path injection", value: "evil.example/evil"},
		{name: "invalid port", value: "evil.example:99999"},
		{name: "trailing colon", value: "evil.example:"},
	}
	for _, tc := range malformedHosts {
		t.Run("malformed X-Forwarded-Host: "+tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token, nil)
			req.Header.Set("X-Forwarded-Host", tc.value)
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			if rec.Body.String() != sampleSurgeBody {
				t.Fatalf("malformed host should skip injection; got:\n%q", rec.Body.String())
			}
		})
	}

	malformedProtos := []struct {
		name  string
		value string
	}{
		{name: "crlf injection", value: "https\r\n[Rule]\r\nFINAL,REJECT"},
		{name: "trailing crlf", value: "https\r\n"},
		{name: "non-http scheme", value: "javascript"},
		{name: "space separated injection", value: "https interval=1"},
	}
	for _, tc := range malformedProtos {
		t.Run("malformed X-Forwarded-Proto: "+tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token, nil)
			req.Header.Set("X-Forwarded-Proto", tc.value)
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			// Invalid X-Forwarded-Proto falls back safely to r.TLS ("http"), never injecting header bytes.
			want := "#!MANAGED-CONFIG http://198.51.100.10:8080/sub?target=surge&token=" + f.token + " interval=86400 strict=false\n" + sampleSurgeBody
			if rec.Body.String() != want {
				t.Fatalf("got:\n%q\nwant:\n%q", rec.Body.String(), want)
			}
		})
	}

	t.Run("malformed X-Forwarded-Prefix skips injection", func(t *testing.T) {
		for _, bad := range []string{"//evil.example", "/../etc", "/pg\r\nFINAL,REJECT", "/pg bad", "/pg?x=1"} {
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token, nil)
			req.Header.Set("X-Forwarded-Prefix", bad)
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.String() != sampleSurgeBody {
				t.Fatalf("bad prefix %q: code=%d body=%q", bad, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("empty host without SubBaseURL skips injection", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/sub?target=surge&token="+f.token, nil)
		req.Host = ""
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != sampleSurgeBody {
			t.Fatalf("expected raw body when host is missing, got code=%d body=%q", rec.Code, rec.Body.String())
		}
	})

	t.Run("empty host falls back to SubBaseURL when configured", func(t *testing.T) {
		fb := newFixture(t, sampleSurgeBody, func(c *config.Settings) {
			c.Runtime.SubBaseURL = "https://sub.example.com/pg"
		})
		req := httptest.NewRequest("GET", "/sub?target=surge&token="+fb.token, nil)
		req.Host = ""
		rec := httptest.NewRecorder()
		fb.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		want := "#!MANAGED-CONFIG https://sub.example.com/pg/sub?target=surge&token=" + fb.token + " interval=86400 strict=false\n" + sampleSurgeBody
		if rec.Body.String() != want {
			t.Fatalf("got:\n%s\nwant:\n%s", rec.Body.String(), want)
		}
	})
}

func TestNonSurgeTargetsUntouched(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, nil)

	tests := []struct {
		target string
		want   string
	}{
		{target: "clash", want: sampleClashBody},
		{target: "mihomo", want: sampleClashBody},
		{target: "singbox", want: sampleSingboxBody},
		{target: "sing-box", want: sampleSingboxBody},
	}

	for _, tc := range tests {
		t.Run(tc.target, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target="+tc.target+"&token="+f.token, nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Forwarded-Host", "sub.example.com")
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if rec.Body.String() != tc.want {
				t.Fatalf("target %s body changed:\ngot:\n%q\nwant:\n%q", tc.target, rec.Body.String(), tc.want)
			}
		})
	}
}

func TestSurgeManagedConfigIsolatedRemoteAccessPath(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, nil)

	// Enable isolated delivery using base_fallback generation so remoteaccess.Deliver serves both surge and clash.
	raDir := filepath.Join(f.state.SecretsDir, "remote-access")
	fallbackDir := filepath.Join(raDir, "base_fallback")
	if err := os.MkdirAll(fallbackDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(raDir, "active.json"), api.M{
		"enabled":      false,
		"ever_enabled": true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(raDir, "intent.json"), api.M{
		"status": "clean",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fallbackDir, "surge.conf"), []byte(sampleSurgeBody), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fallbackDir, "clash.yaml"), []byte(sampleClashBody), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(fallbackDir, "index.json"), api.M{
		"commit_sha": "1234567890abcdef",
		"digests": api.M{
			"surge": f.digests["surge"],
			"clash": f.digests["clash"],
		},
	}); err != nil {
		t.Fatal(err)
	}
	if !f.state.PrivateIsolation() {
		t.Fatal("expected PrivateIsolation() to be true")
	}

	surgeReq := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=surge&token="+f.token, nil)
	surgeReq.Header.Set("X-Forwarded-Proto", "https")
	surgeReq.Header.Set("X-Forwarded-Host", "sub.example.com")
	surgeRec := httptest.NewRecorder()
	f.mux.ServeHTTP(surgeRec, surgeReq)

	if surgeRec.Code != http.StatusOK {
		t.Fatalf("isolated surge status = %d, body = %s", surgeRec.Code, surgeRec.Body.String())
	}
	if surgeRec.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("expected isolated Cache-Control header, got %q", surgeRec.Header().Get("Cache-Control"))
	}
	if got := surgeRec.Header().Get("Content-Disposition"); got != `attachment; filename="PolicyGate.conf"` {
		t.Fatalf("isolated surge Content-Disposition = %q, want %q", got, `attachment; filename="PolicyGate.conf"`)
	}
	wantSurge := "#!MANAGED-CONFIG https://sub.example.com/sub?target=surge&token=" + f.token + " interval=86400 strict=false\n" + sampleSurgeBody
	if surgeRec.Body.String() != wantSurge {
		t.Fatalf("isolated surge body mismatch:\ngot:\n%s\nwant:\n%s", surgeRec.Body.String(), wantSurge)
	}

	clashReq := httptest.NewRequest("GET", "http://198.51.100.10:8080/sub?target=clash&token="+f.token, nil)
	clashRec := httptest.NewRecorder()
	f.mux.ServeHTTP(clashRec, clashReq)
	if clashRec.Code != http.StatusOK || clashRec.Body.String() != sampleClashBody {
		t.Fatalf("isolated clash mismatch: code=%d body=%q", clashRec.Code, clashRec.Body.String())
	}
	if got := clashRec.Header().Get("Content-Disposition"); got != `attachment; filename="PolicyGate.yaml"` {
		t.Fatalf("isolated clash Content-Disposition = %q, want %q", got, `attachment; filename="PolicyGate.yaml"`)
	}
}

func TestSubscriptionContentDispositionHeaders(t *testing.T) {
	f := newFixture(t, sampleSurgeBody, nil)

	// 补充设备专属制品与 manifest device_sizes，覆盖 ?device=iphone 场景
	devicesDir := filepath.Join(f.state.DataDir, "live", "rendered", "devices")
	if err := os.MkdirAll(devicesDir, 0700); err != nil {
		t.Fatal(err)
	}
	devSurge := []byte("[General]\nloglevel = notify\n")
	devClash := []byte("mixed-port: 7890\n")
	if err := os.WriteFile(filepath.Join(devicesDir, "iphone.conf"), devSurge, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devicesDir, "iphone.yaml"), devClash, 0600); err != nil {
		t.Fatal(err)
	}
	devSurgeDigest := fmt.Sprintf("%x", sha256.Sum256(devSurge))
	devClashDigest := fmt.Sprintf("%x", sha256.Sum256(devClash))
	f.digests["device:iphone:surge"] = devSurgeDigest
	f.digests["device:iphone:clash"] = devClashDigest
	if err := store.WriteJSON(filepath.Join(f.state.DataDir, "live", "manifest.json"), api.M{
		"short_sha": "abc1234",
		"digests":   f.digests,
		"device_sizes": api.M{
			"iphone:surge": len(devSurge),
			"iphone:clash": len(devClash),
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		url  string
		want string
	}{
		{name: "通用 Surge", url: "/sub?target=surge&token=" + f.token, want: `attachment; filename="PolicyGate.conf"`},
		{name: "通用 Clash", url: "/sub?target=clash&token=" + f.token, want: `attachment; filename="PolicyGate.yaml"`},
		{name: "通用 sing-box", url: "/sub?target=singbox&token=" + f.token, want: `attachment; filename="PolicyGate.json"`},
		{name: "设备专属 Surge", url: "/sub?target=surge&device=iphone&token=" + f.token, want: `attachment; filename="PolicyGate-iphone.conf"`},
		{name: "设备专属 Clash", url: "/sub?target=clash&device=iphone&token=" + f.token, want: `attachment; filename="PolicyGate-iphone.yaml"`},
		{name: "设备专属 sing-box", url: "/sub?target=singbox&device=iphone&token=" + f.token, want: `attachment; filename="PolicyGate-iphone.json"`},
		{name: "Legacy 路径 Surge", url: "/legacy/prefix/share/file/proxy-config?target=surge", want: `attachment; filename="PolicyGate.conf"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://198.51.100.10:8080"+tc.url, nil)
			rec := httptest.NewRecorder()
			f.mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Disposition"); got != tc.want {
				t.Fatalf("Content-Disposition = %q, want %q", got, tc.want)
			}
		})
	}

	// 防御性校验：非法设备标识或未知目标绝不拼接进响应头
	if got := downloadFilename("surge", `bad"name`); got != "PolicyGate.conf" {
		t.Fatalf("非法设备名应回落为 PolicyGate.conf，实际: %q", got)
	}
	if got := downloadFilename("surge", "../evil"); got != "PolicyGate.conf" {
		t.Fatalf("路径穿越设备名应回落为 PolicyGate.conf，实际: %q", got)
	}
	if got := downloadFilename("unknown", ""); got != "" {
		t.Fatalf("未知 target 应返回空文件名，实际: %q", got)
	}
}
