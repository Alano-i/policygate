package subscriptions

import (
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestParseShadowTLSSubscriptions(t *testing.T) {
	t.Run("clash_yaml", func(t *testing.T) {
		body := `proxies:
  - name: "HK-STLS-01"
    type: ss
    server: 198.51.100.10
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: "AAAAAAAAAAAAAAAAAAAAAA=="
    plugin: shadow-tls
    plugin-opts:
      host: www.example.com
      password: stls-password
      version: 3
`
		nodes, meta, err := parse(body, api.M{})
		if err != nil {
			t.Fatalf("parse clash shadow-tls failed: %v", err)
		}
		if len(nodes) != 1 || meta["format"] != "clash_yaml" {
			t.Fatalf("unexpected parse result: nodes=%+v meta=%+v", nodes, meta)
		}
		if nodes[0]["plugin"] != "shadow-tls" || nodes[0]["plugin_opts"] != "host=www.example.com;password=stls-password;version=3" {
			t.Fatalf("unexpected shadow-tls node: %+v", nodes[0])
		}
	})

	t.Run("singbox_json_folds_shadowtls_pair", func(t *testing.T) {
		body := `{
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "HK-STLS-JSON",
      "method": "2022-blake3-aes-128-gcm",
      "password": "AAAAAAAAAAAAAAAAAAAAAA==",
      "detour": "hk-stls-carrier"
    },
    {
      "type": "shadowtls",
      "tag": "hk-stls-carrier",
      "server": "198.51.100.20",
      "server_port": 443,
      "version": 3,
      "password": "stls-json-password",
      "tls": {
        "enabled": true,
        "server_name": "cdn.example.com",
        "utls": {"enabled": true, "fingerprint": "chrome"}
      },
      "detour": "Relay-SG"
    },
    {
      "type": "socks",
      "tag": "Relay-SG",
      "server": "198.51.100.21",
      "server_port": 1080
    }
  ]
}`
		nodes, meta, err := parse(body, api.M{})
		if err != nil {
			t.Fatalf("parse sing-box json shadow-tls failed: %v", err)
		}
		if len(nodes) != 2 || meta["format"] != "singbox_json" || meta["skipped_unsupported_count"] != 0 {
			t.Fatalf("unexpected sing-box json result: len=%d meta=%+v nodes=%+v", len(nodes), meta, nodes)
		}
		st := nodes[0]
		if st["type"] != "shadowsocks" || st["tag"] != "HK-STLS-JSON" || st["server"] != "198.51.100.20" || st["plugin"] != "shadow-tls" || st["detour"] != "Relay-SG" {
			t.Fatalf("folded shadow-tls node mismatch: %+v", st)
		}
		if st["plugin_opts"] != "host=cdn.example.com;password=stls-json-password;version=3;client-fingerprint=chrome" {
			t.Fatalf("unexpected folded plugin_opts: %v", st["plugin_opts"])
		}
		relay := nodes[1]
		if relay["type"] != "socks" || relay["tag"] != "Relay-SG" {
			t.Fatalf("expected Relay-SG socks outbound preserved and carrier excluded, got %+v", relay)
		}
	})

	t.Run("singbox_json_preserves_carrier_dial_options_and_semicolon_password", func(t *testing.T) {
		body := `{
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "HK-STLS-Dial",
      "method": "2022-blake3-aes-128-gcm",
      "password": "AAAAAAAAAAAAAAAAAAAAAA==",
      "detour": "hk-stls-carrier"
    },
    {
      "type": "shadowtls",
      "tag": "hk-stls-carrier",
      "server": "node.example.test",
      "server_port": 443,
      "version": 3,
      "password": "stls;semi;password",
      "domain_resolver": "dns_direct",
      "routing_mark": 255,
      "bind_interface": "eth0",
      "tls": {"enabled": true, "server_name": "cdn.example.com"}
    }
  ]
}`
		nodes, meta, err := parse(body, api.M{})
		if err != nil {
			t.Fatalf("parse failed: %v", err)
		}
		if len(nodes) != 1 || meta["skipped_unsupported_count"] != 0 {
			t.Fatalf("unexpected result: len=%d meta=%+v", len(nodes), meta)
		}
		st := nodes[0]
		if st["domain_resolver"] != "dns_direct" || st["bind_interface"] != "eth0" || api.Int(st["routing_mark"]) != 255 {
			t.Fatalf("carrier direct-dial options lost during folding: %+v", st)
		}
		if !strings.HasPrefix(api.S(st, "plugin_opts"), "{") || !strings.Contains(api.S(st, "plugin_opts"), "stls;semi;password") {
			t.Fatalf("semicolon password not preserved losslessly: %v", st["plugin_opts"])
		}
	})

	t.Run("singbox_json_rejects_nested_shadowtls_carriers", func(t *testing.T) {
		body := `{
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "HK-STLS-Nested",
      "method": "aes-256-gcm",
      "password": "ss-password",
      "detour": "stls-inner"
    },
    {
      "type": "shadowtls",
      "tag": "stls-inner",
      "server": "198.51.100.30",
      "server_port": 443,
      "version": 3,
      "password": "inner-password",
      "tls": {"enabled": true, "server_name": "inner.example.com"},
      "detour": "stls-outer"
    },
    {
      "type": "shadowtls",
      "tag": "stls-outer",
      "server": "198.51.100.31",
      "server_port": 443,
      "version": 3,
      "password": "outer-password",
      "tls": {"enabled": true, "server_name": "outer.example.com"}
    },
    {
      "type": "socks",
      "tag": "Relay-Keep",
      "server": "198.51.100.32",
      "server_port": 1080
    }
  ]
}`
		nodes, meta, err := parse(body, api.M{})
		if err != nil {
			t.Fatalf("parse nested shadowtls failed: %v", err)
		}
		if len(nodes) != 1 || nodes[0]["tag"] != "Relay-Keep" || meta["skipped_unsupported_count"] != 3 {
			t.Fatalf("expected nested shadowtls skipped cleanly: nodes=%+v meta=%+v", nodes, meta)
		}
	})

	t.Run("singbox_json_skips_orphan_shadowtls", func(t *testing.T) {
		body := `{
  "outbounds": [
    {
      "type": "shadowtls",
      "tag": "orphan-stls",
      "server": "198.51.100.22",
      "server_port": 443,
      "version": 3,
      "password": "stls-orphan-password",
      "tls": {"enabled": true, "server_name": "cdn.example.com"}
    },
    {
      "type": "socks",
      "tag": "Relay-SG",
      "server": "198.51.100.21",
      "server_port": 1080
    }
  ]
}`
		nodes, meta, err := parse(body, api.M{})
		if err != nil {
			t.Fatalf("parse sing-box json with orphan shadowtls failed: %v", err)
		}
		if len(nodes) != 1 || meta["skipped_unsupported_count"] != 1 {
			t.Fatalf("expected 1 node and 1 skipped orphan shadowtls: len=%d meta=%+v", len(nodes), meta)
		}
	})
}
