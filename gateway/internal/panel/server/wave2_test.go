package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestLiveReaders(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), SecretsDir: t.TempDir(), Runtime: config.Runtime{DNSProvider: "auto"}}
	st, e := store.New(cfg.DataDir, cfg.SecretsDir)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := st.LoadTokens()
	token := data["tokens"].([]any)[0].(map[string]any)["token"].(string)
	h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	apply := func() {
		w := call("POST", "/api/publish/apply?check_remote=false&reload_gateway=false", "")
		if !strings.Contains(w.Body.String(), `"applied":true`) {
			t.Fatal("publish failed")
		}
	}
	apply()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				w := call("GET", "/sub?target=singbox&token="+token, "")
				if w.Code != 200 || !json.Valid(w.Body.Bytes()) || len(w.Header().Get("X-Policy-Commit")) != 7 {
					t.Error("inconsistent snapshot")
					return
				}
			}
		}()
	}
	for i := range 3 {
		call("POST", "/api/policy/quick-add", fmt.Sprintf(`{"mode":"new_inline","to":"DIRECT","domain":"d%d.example"}`, i))
		apply()
	}
	wg.Wait()
	dir := filepath.Join(cfg.SecretsDir, "remote-access")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicWrite(filepath.Join(dir, "active.json"), []byte(`{"enabled":true}`)); e != nil {
		t.Fatal(e)
	}
	if w := call("GET", "/sub?target=singbox&token="+token, ""); w.Code != 403 || !strings.Contains(w.Body.String(), "RA_SINGBOX_SUB_DISABLED") {
		t.Fatal("isolation not enforced")
	}
}

func TestUnpublishedRemoteAccessWithAdmin(t *testing.T) {
	for path, raw := range map[string]string{
		"draft.json":                   `{"enabled":true}`,
		"dns_credentials.json":         `{"provider":"cloudflare","credentials":{"api_token":"fixture"}}`,
		"acme/staging/account_key.pem": "fixture",
	} {
		t.Run(path, func(t *testing.T) {
			cfg := config.Settings{DataDir: t.TempDir(), SecretsDir: t.TempDir(), AdminToken: "fixture-admin", Runtime: config.Runtime{DNSProvider: "auto"}}
			st, err := store.New(cfg.DataDir, cfg.SecretsDir)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(cfg.SecretsDir, "remote-access", path)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := store.AtomicWrite(file, []byte(raw)); err != nil {
				t.Fatal(err)
			}
			if !auth.Locked(cfg.SecretsDir) {
				t.Fatal("test marker must require admin")
			}
			data, _ := st.LoadTokens()
			token := data["tokens"].([]any)[0].(map[string]any)["token"].(string)
			h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
			call := func(method, path string) string {
				r := httptest.NewRequest(method, path, nil)
				if strings.HasPrefix(path, "/api/") {
					r.Header.Set("X-Admin-Token", cfg.AdminToken)
				}
				r.Header.Set("X-Forwarded-Proto", "https, http")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 200 {
					t.Fatalf("%s returned %d", r.URL.Path, w.Code)
				}
				return w.Body.String()
			}
			// A manual publish now validates the remote-access draft. A malformed
			// enabled draft must be corrected before it can be published.
			if path == "draft.json" {
				if !strings.Contains(call("POST", "/api/publish/apply?check_remote=false"), `"applied":false`) {
					t.Fatal("invalid enabled draft accepted")
				}
				if err := store.AtomicWrite(file, []byte(`{"enabled":false}`)); err != nil {
					t.Fatal(err)
				}
			}
			if !strings.Contains(call("POST", "/api/publish/apply?check_remote=false"), `"applied":true`) {
				t.Fatal("unpublished marker blocked apply")
			}
			if body := call("GET", "/api/features"); !strings.Contains(body, `"remote_access_enabled":false`) || !strings.Contains(body, `"remote_access_locked":false`) {
				t.Fatal("unpublished marker changed features")
			}
			if links := call("GET", "/api/nodes/subscription-links"); !strings.Contains(links, `"target":"singbox"`) || !strings.Contains(links, "https://example.com/sub?") {
				t.Fatal("incorrect links or scheme")
			}
			if !json.Valid([]byte(call("GET", "/sub?target=singbox&token="+token))) {
				t.Fatal("invalid singbox artifact")
			}
		})
	}
}

func TestAutomationRoutesRequireAdmin(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), SecretsDir: t.TempDir(), AdminToken: "fixture-admin", Runtime: config.Runtime{DNSProvider: "auto"}}
	st, err := store.New(cfg.DataDir, cfg.SecretsDir)
	if err != nil {
		t.Fatal(err)
	}
	h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	for _, path := range []string{"/api/notifications/config", "/api/notifications/history", "/api/quota-guard/rules"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 401 {
			t.Fatal(path, w.Code)
		}
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Admin-Token", cfg.AdminToken)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(path, w.Code)
		}
	}
	for _, path := range []string{"/api/notifications/test", "/api/quota-guard/rules"} {
		r := httptest.NewRequest("POST", path, nil)
		r.Header.Set("X-Admin-Token", cfg.AdminToken)
		r.Header.Set("Origin", "https://192.0.2.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(path, w.Code)
		}
	}
}
