package backup

import (
	"os"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func TestPoolBackupRoundTrip(t *testing.T) {
	_, svc, st := newBackupHTTPTestEnv(t)
	const pool = "secrets/gateways.json"
	const dns = "data/dns_upstreams.json"
	path := filepath.Join(st.SecretsDir, "gateways.json")
	if store.AtomicWrite(path, []byte(`{"schema_version":1,"pool_revision":2,"gateways":[{"id":"gw-primary","role":"primary","driver":"native_agent","enabled":true,"name":"主网关","ha_priority":120,"ctl_token":"test-key"}]}`)) != nil {
		t.Fatal("write")
	}
	if store.WriteJSON(filepath.Join(st.DataDir, "dns_upstreams.json"), api.M{"upstream": "192.0.2.1:53", "fallback_upstreams": []string{}}) != nil {
		t.Fatal("write")
	}
	for _, secrets := range []bool{false, true} {
		b, e := svc.export(secrets)
		if e != nil {
			t.Fatal(e)
		}
		if (b.Files[pool] != "") != secrets || b.Files[dns] == "" {
			t.Fatal("allowlist")
		}
		if _, e := svc.validate(b); e != nil {
			t.Fatal(e)
		}
		if secrets {
			if e := os.Remove(path); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := svc.restore(b, secrets, true); e != nil {
			t.Fatal(e)
		}
		if stat, e := os.Stat(path); e != nil || stat.Mode().Perm() != 0600 {
			t.Fatal("mode")
		}
	}
}
