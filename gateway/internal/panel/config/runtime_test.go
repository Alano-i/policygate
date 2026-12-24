package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/store"
)

func TestRuntimeReload(t *testing.T) {
	dir := t.TempDir()
	for k, v := range map[string]string{
		"ADMIN_TOKEN": "  primary-value ", "ADMIN_AUTH_TOKEN": "fallback-value", "SECRETS_DIR": dir, "DATA_DIR": t.TempDir(),
		"GATEWAY_CTL_TOKEN": "env-control", "GATEWAY_CTL_TOKEN_FILE": filepath.Join(dir, "ctl"),
		"GATEWAY_CTL_SOCKET": "", "GATEWAY_CTL_URL": "http://localhost:1234/", "GATEWAY_DRIVER": "",
		"SUBSCRIPTION_ALLOW_PRIVATE_CIDRS": "192.0.2.0/24,2001:db8::1", "DIAG_PBR_PROBE_ENABLED": "1", "SUB_BASE_URL": "https://example.org/",
		"DELAY_TEST_URL": "https://example.org/?q=%20", "DNS_PROVIDER": "Builtin",
	} {
		t.Setenv(k, v)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdminToken != "primary-value" || cfg.DNSProvider != "builtin" || len(cfg.SubscriptionAllowPrivateCIDRs) != 2 {
		t.Fatal("environment")
	}
	s, err := store.New(cfg.DataDir, dir)
	if err != nil {
		t.Fatal(err)
	}
	settings := NewRuntimeSettingsStore(cfg, s)
	if err := store.AtomicWrite(cfg.GatewayCtlTokenFile, []byte("mounted-value")); err != nil {
		t.Fatal(err)
	}
	if err := settings.SavePanelData(map[string]any{"deployment_mode": "side_router", "diag_pbr_probe_enabled": nil, "gateway_ctl_token": "", "delay_test_url": "invalid", "sub_base_url": "", "setup_completed": false}); err != nil {
		t.Fatal(err)
	}
	v, err := settings.Snapshot()
	if err != nil || settings.Generation() != 1 || v.SetupCompleted == nil || *v.SetupCompleted || v.GatewayCtlToken != "" || settings.EffectiveGatewayCtlToken(v) != "mounted-value" || v.SubBaseURL != "" || v.DiagPBRProbeEnabled || v.DelayTestURL != cfg.DelayTestURL || v.GatewayDriver != "native_agent" || v.GatewayCtlSocket != "" {
		t.Fatal("explicit clear", err)
	}
	path := filepath.Join(dir, runtimeFile)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("mode")
	}
	if err := store.AtomicWrite(path, []byte(`{"diag_pbr_probe_enabled":false,"delay_test_url":""}`)); err != nil {
		t.Fatal(err)
	}
	updated, err := settings.Snapshot()
	if err != nil || updated.DiagPBRProbeEnabled || updated.GatewayCtlToken != "env-control" || updated.SubBaseURL != "https://example.org" || updated.DelayTestURL != DefaultDelayURL {
		t.Fatal("hot reload", err)
	}
	t.Setenv("SUBSCRIPTION_ALLOW_PRIVATE_CIDRS", "192.0.2.1/24")
	if _, err = Load(); err == nil {
		t.Fatal("accepted host bits")
	}
}

func TestRedactor(t *testing.T) {
	dir := t.TempDir()
	cfg := Settings{SecretsDir: dir, AdminToken: "admin-value", AGHEnvPath: filepath.Join(dir, "agh.env")}
	if err := store.AtomicWrite(cfg.AGHEnvPath, []byte("AGH_PASSWORD=service-value")); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(dir, "nodes.json"), map[string]any{"nodes": []any{map[string]string{"uuid": "node-value"}}}); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(dir, "session_state.json"), map[string]any{"epoch": 1, "secret": "session-value"}); err != nil {
		t.Fatal(err)
	}
	redact := cfg.CollectSecrets(map[string]any{"password": "input-value"})
	if strings.Contains(redact("session-value pg_session=cookie-value"), "-value") {
		t.Fatal("session redaction missed sensitive text")
	}
	raw := "admin-value service-value node-value input-value ?token=query-value https://user:proxy-value@example.org/ Bearer bearer-value -----BEGIN " + "PRIVATE KEY-----\npem-value\n-----END PRIVATE KEY-----"
	if strings.Contains(redact(raw), "-value") {
		t.Fatal("redaction missed sensitive text")
	}
}

func TestNotificationSecretsRedacted(t *testing.T) {
	cfg := Settings{SecretsDir: t.TempDir()}
	channels := map[string]map[string]string{
		"telegram": {"bot_token": "bot-fixture"},
		"feishu":   {"webhook_url": "https://192.0.2.1/feishu-fixture", "secret": "signing-fixture"},
		"bark":     {"device_key": "device-fixture"},
		"webhook":  {"url": "https://192.0.2.1/hook-fixture", "auth_header": "custom-fixture"},
	}
	if err := store.WriteJSON(filepath.Join(cfg.SecretsDir, "notifications.json"), channels); err != nil {
		t.Fatal(err)
	}
	redact := cfg.CollectSecrets()
	for channel, fields := range channels {
		for field, value := range fields {
			if redact("delivery "+value) != "delivery ***" {
				t.Errorf("missing redaction for %s.%s", channel, field)
			}
		}
	}
}

func TestRedactionBoundaries(t *testing.T) {
	cfg := Settings{SecretsDir: t.TempDir(), AdminToken: "req"}
	redact := cfg.CollectSecrets(map[string]any{"secret": "e", "key": "Fi", "password": "配置"})
	for before, want := range map[string]string{
		"Field required 配置":                     "Field required 配置",
		"monkey: value":                         "monkey: value",
		"[key: example]; signature=value; done": "[key: ***]; signature=***; done",
		"Bearer example] more":                  "Bearer ***] more",
		"api_token=example; ok":                 "api_token=***; ok",
	} {
		if got := redact(before); got != want {
			t.Errorf("redaction got %q, want %q", got, want)
		}
	}
}

func TestRedactPrivateKeyFragmentsAndURLs(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := store.AtomicWrite(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Settings{SecretsDir: dir}
	cfg.SubFetchProxy = "https://proxy.example.org/p/fixture-path"
	const sub = "https://sub.example.org/link/fixture-path"
	write("subscriptions.json", `{"subscriptions":[{"url":"`+sub+`"}]}`)
	write("remote-access/emergency_disable.token", "emergency-fixture\n")
	values := []string{sub, cfg.SubFetchProxy, "emergency-fixture"}
	keys := []string{"ssh/id_ed25519"}
	for _, env := range []string{"staging", "production"} {
		for _, rel := range []string{"account_key.pem", "certs/gen/key.pem", "orders/order/pending_key.pem"} {
			keys = append(keys, filepath.Join("remote-access/acme", env, rel))
		}
	}
	for i, path := range keys {
		line := strings.Repeat(string(rune('A'+i)), 16)
		key := "-----BEGIN " + "PRIVATE KEY-----\n" + line + "\nZW5k\n-----END PRIVATE KEY-----"
		write(path, key)
		values = append(values, line, line+"ZW5k", key)
	}
	redact := cfg.CollectSecrets()
	for i, v := range values {
		if redact("before "+v+" after") != "before *** after" {
			t.Errorf("missed secret fixture %d", i)
		}
	}
}

func TestRedactionDoesNotFollowKeyLinks(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	path := filepath.Join(outside, "id_ed25519")
	const marker = "outside-fixture-marker"
	if err := store.AtomicWrite(path, []byte(marker)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "ssh")); err != nil {
		t.Fatal(err)
	}
	acme := filepath.Join(dir, "remote-access/acme/staging")
	if err := os.MkdirAll(acme, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(acme, "account_key.pem")); err != nil {
		t.Fatal(err)
	}
	if redact := (Settings{SecretsDir: dir}).CollectSecrets(); redact(marker) != marker {
		t.Fatal("collected a private key through a symlink")
	}
}

func TestDirectDelayURL(t *testing.T) {
	for raw, want := range map[string]string{"http://example.test/": DefaultDirectDelayTestURL, "": DefaultDirectDelayTestURL, "https://example.test/probe": "https://example.test/probe"} {
		t.Setenv("DIRECT_DELAY_TEST_URL", raw)
		cfg, err := Load()
		if err != nil || cfg.DirectDelayTestURL != want {
			t.Fatalf("probe %q: %v", raw, err)
		}
		rt, err := NewRuntimeSettingsStore(cfg, nil).Preview(map[string]any{"direct_delay_test_url": "http://example.test/"})
		if err != nil || rt.DirectDelayTestURL != DefaultDirectDelayTestURL {
			t.Fatal("unsafe override")
		}
	}
}
