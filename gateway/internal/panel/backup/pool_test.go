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

func TestHAClusterBackupRoundTrip(t *testing.T) {
	_, s, st := newBackupHTTPTestEnv(t)
	const key = "secrets/ha_cluster.json"
	path := filepath.Join(st.SecretsDir, "ha_cluster.json")
	raw := []byte(`{"schema_version":1,"cluster_id":"cluster","cluster_psk":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","standby_gateway_id":"gw-backup","revision":1,"heartbeat_port":5394,"advertise_interval_ms":1000,"dead_interval_ms":3000,"reload_hold_sec":10,"preempt_delay_sec":300,"vip_bindings":[{"iface":"eth0","vip_cidr":"192.0.2.250/24","role":"lan"}]}`)
	if e := store.AtomicWrite(path, raw); e != nil {
		t.Fatal(e)
	}
	for _, secrets := range []bool{false, true} {
		b, e := s.export(secrets)
		if e != nil || (b.Files[key] != "") != secrets {
			t.Fatal("backup secret gate", e)
		}
		if _, e = s.validate(b); e != nil {
			t.Fatal(e)
		}
		if secrets {
			if e = os.Remove(path); e != nil {
				t.Fatal(e)
			}
			if _, e = s.restore(b, true, true); e != nil {
				t.Fatal(e)
			}
			got, e := os.ReadFile(path)
			if e != nil || string(got) != string(raw) {
				t.Fatal("roundtrip", e)
			}
			st, e := os.Stat(path)
			if e != nil || st.Mode().Perm() != 0600 {
				t.Fatal("mode")
			}
			b.Files[key] = `{"schema_version":2}`
			b.Hash = checksum(b.Files)
			if _, e := s.validate(b); e == nil {
				t.Fatal("invalid schema accepted")
			}
		}
	}
}
