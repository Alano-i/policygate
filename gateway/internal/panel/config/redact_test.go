package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestCollectSecretsRedactsPluginOptsPassword(t *testing.T) {
	b64JSON := base64.RawStdEncoding.EncodeToString([]byte(`{"host":"b64.example.com","password":"stls-b64-secret","version":3}`))
	s := Settings{SecretsDir: t.TempDir()}
	redact := s.CollectSecrets(
		map[string]any{
			"type":        "shadowsocks",
			"tag":         "HK-STLS",
			"server":      "198.51.100.10",
			"server_port": 443,
			"password":    "ss-top-secret-value",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=www.example.com;password=stls-hidden-secret;version=3",
		},
		map[string]any{
			"type":        "shadowsocks",
			"tag":         "HK-STLS-Passwd",
			"server":      "198.51.100.11",
			"server_port": 443,
			"password":    "ss-second-secret",
			"plugin":      "shadow-tls",
			"plugin_opts": "host=alias.example.com;passwd=stls-passwd-alias;version=3",
		},
		map[string]any{
			"type":        "shadowsocks",
			"tag":         "HK-STLS-RawJSON",
			"server":      "198.51.100.12",
			"server_port": 443,
			"password":    "ss-third-secret",
			"plugin":      "shadow-tls",
			"plugin_opts": `{"host":"json.example.com","password":"stls;semi-secret","version":3}`,
		},
		map[string]any{
			"type":        "shadowsocks",
			"tag":         "HK-STLS-B64",
			"server":      "198.51.100.13",
			"server_port": 443,
			"password":    "ss-fourth-secret",
			"plugin":      "shadow-tls",
			"plugin_opts": b64JSON,
		},
	)

	out := redact("err stls-hidden-secret stls-passwd-alias stls;semi-secret stls-b64-secret ss-top-secret-value on www.example.com")
	for _, secret := range []string{"stls-hidden-secret", "stls-passwd-alias", "stls;semi-secret", "stls-b64-secret", "ss-top-secret-value"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked after redaction: %s", secret, out)
		}
	}
	if !strings.Contains(out, "www.example.com") {
		t.Fatalf("non-secret host unexpectedly redacted: %s", out)
	}
}

func TestRedactTextMasksSnellCredentials(t *testing.T) {
	raw := `snell outbound failed: server=198.51.100.20, psk=snell-psk-secret, userkey=snell-v6-userkey, payload={"psk":"json-psk-secret","userkey":"json-userkey-secret","host":"edge.example.com"}`
	out := RedactText(raw)
	for _, secret := range []string{"snell-psk-secret", "snell-v6-userkey", "json-psk-secret", "json-userkey-secret"} {
		if strings.Contains(out, secret) {
			t.Fatalf("Snell credential %q leaked after RedactText: %s", secret, out)
		}
	}
	for _, safe := range []string{"198.51.100.20", "edge.example.com"} {
		if !strings.Contains(out, safe) {
			t.Fatalf("non-secret value %q unexpectedly redacted: %s", safe, out)
		}
	}
}
