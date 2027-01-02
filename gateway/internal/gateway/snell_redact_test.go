package gateway

import (
	"slices"
	"testing"
)

func TestValidationSecretsIncludesSnellPSKAndUserKey(t *testing.T) {
	doc := map[string]any{
		"outbounds": []any{
			map[string]any{
				"type":        "snell",
				"tag":         "uk-snell",
				"server":      "198.51.100.10",
				"server_port": 47781,
				"psk":         "SnellTopSecretPSK123",
				"userkey":     "SnellUserKey456",
				"version":     6,
			},
		},
	}
	secrets := validationSecrets(doc)
	if !slices.Contains(secrets, "SnellTopSecretPSK123") || !slices.Contains(secrets, "SnellUserKey456") {
		t.Fatalf("expected validationSecrets to collect psk and userkey, got: %v", secrets)
	}
}
