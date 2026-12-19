package remoteaccess

import (
	"encoding/json"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/store"
)

func TestTailscaleValidation(t *testing.T) {
	for _, raw := range []string{
		`{"control_url":"http://192.168.1.1:8080"}`, `{"control_url":"https://headscale.example.com"}`,
		`{"advertise_routes":["192.168.1.0/24","2001:db8::/64"]}`,
	} {
		c, err := ParseTailscale([]byte(raw))
		if err != nil || c.Hostname != "policygate-gateway" || c.Enabled || c.Exit || c.Accept || c.Ephemeral {
			t.Fatal(raw, err)
		}
	}
	for _, raw := range []string{
		`{"advertise_routes":["::/0"]}`, `{"advertise_routes":["0.0.0.0/0"]}`, `{"advertise_routes":["bad"]}`,
		`{"hostname":"-bad"}`, `{"hostname":"bad.host"}`, `{"hostname":""}`,
		`{"control_url":"ftp://example.com"}`, `{"control_url":"https://user@example.com"}`, `{"control_url":"http://bad host"}`,
		`{"control_url":"http://example.com:65536"}`, `{"state_directory":"/tmp/../etc"}`, `{"auth_key":"key\nvalue"}`,
	} {
		if _, err := ParseTailscale([]byte(raw)); err == nil {
			t.Fatal(raw)
		}
	}
}

func TestTailscaleSecrets(t *testing.T) {
	a := service(t)
	c := defaultTS()
	c.Enabled = true
	c.AuthKey = "custom-headscale-secret"
	if e := store.WriteJSON(a.path("tailscale.json"), c); e != nil {
		t.Fatal(e)
	}
	public, _ := json.Marshal(c.Public())
	if strings.Contains(string(public), c.AuthKey) || strings.Contains(a.Config.CollectSecrets()("log "+c.AuthKey), c.AuthKey) {
		t.Fatal("key exposed")
	}
	config := []byte(`{"endpoints":[{"type":"tailscale","tag":"ra-tailscale"}]}`)
	compat := M{"tailscale_fingerprint": c.Fingerprint()}
	raw, e := GatewayConfig(config, c, compat)
	if e != nil || !strings.Contains(string(raw), c.AuthKey) {
		t.Fatal("key missing on apply")
	}
	c.AuthKey = "different-unpublished-key"
	raw, e = GatewayConfig(config, c, compat)
	if e != nil || string(raw) != string(config) {
		t.Fatal("reapply picked up a draft key")
	}
}
