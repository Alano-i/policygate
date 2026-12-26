package nodeparser

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestKeepSecrets(t *testing.T) {
	old := Parse("vless://hidden-uuid@a.example:443?security=reality&pbk=hidden-public-key&sid=hidden-id#hk")
	m := api.M{
		"type":               "vless",
		"tag":                "hk",
		"server":             "b.example",
		"server_port":        443,
		"reality_enabled":    true,
		"uuid":               "",
		"reality_public_key": "",
		"reality_short_id":   "",
	}
	next := Build(m, old)
	real := api.Obj(api.Obj(next["tls"])["reality"])
	if next["uuid"] != "hidden-uuid" || real["public_key"] != "hidden-public-key" || real["short_id"] != "hidden-id" {
		t.Fatal("credentials lost")
	}
	b, _ := json.Marshal(Mask(next, nil))
	if strings.Contains(string(b), "hidden") {
		t.Fatal("secret in masked view")
	}
}

func TestConversions(t *testing.T) {
	for _, scheme := range []string{"http", "socks5"} {
		if o := Parse(scheme + "://fixture:test@a.example:80"); o["username"] != "fixture" || o["password"] != "test" {
			t.Error(scheme)
		}
	}
	o := Clash(api.M{
		"type":     "hysteria2",
		"name":     "test",
		"server":   "a.example",
		"port":     443,
		"password": "fixture",
		"up":       "1.5 Gbps",
		"ports":    "1000-900,2000",
	})
	if o["up_mbps"] != 1500 || strings.Join(api.Strings(o["server_ports"]), ",") != "900:1000,2000:2000" {
		t.Fatal("bandwidth or port conversion")
	}
}

func TestNodeNormalization(t *testing.T) {
	o := Parse("VLESS://fixture@a.example:443?security=TLS&type=WS&path=/ws#hk")
	if api.Obj(o["tls"])["enabled"] != true || api.Obj(o["transport"])["path"] != "/ws" {
		t.Fatal("mixed case TLS/WS")
	}
	for _, tt := range []struct {
		cc, mode         string
		wantCC, wantMode any
	}{
		{"BBR", "QUIC", "bbr", "quic"},
		{"New-Reno", "NATIVE", "new_reno", "native"},
		{"CuBic", "quic", "cubic", "quic"},
		{"unrecognized", "invalid", nil, nil},
	} {
		o := Parse("tuic://fixture:test@a.example:443?congestion_control=" + tt.cc + "&udp_relay_mode=" + tt.mode)
		if o == nil || o["congestion_control"] != tt.wantCC || o["udp_relay_mode"] != tt.wantMode {
			t.Errorf("unexpected TUIC enums %s/%s", tt.cc, tt.mode)
		}
	}
	o = Build(api.M{"type": "VMess", "server": "a.example", "server_port": 443, "tag": "a", "uuid": "fixture", "security": "AUTO"}, nil)
	if o["security"] != "auto" {
		t.Fatal("VMess security")
	}
}

func TestLegacyShadowsocks(t *testing.T) {
	raw := "aes-256-gcm:f@ke%40@a.example:8388/?plugin=simple-obfs%3Bobfs%3Dhttp"
	o := Parse("ss://" + base64.RawURLEncoding.EncodeToString([]byte(raw)) + "#entry")
	if o["server"] != "a.example" || o["password"] != "f@ke%40" || o["plugin"] != "obfs-local" || o["plugin_opts"] != "obfs=http" || o["tag"] != "entry" {
		t.Fatal("legacy credentials or embedded query")
	}
}

func TestClashAliases(t *testing.T) {
	ss := api.M{"type": "SS", "name": "test", "server": "a.example", "port": 443, "method": "aes-128-gcm", "password": "fixture", "plugin": "Simple-Obfs", "plugin_opts": api.M{"mode": "http", "host": "a.example"}}
	o := Clash(ss)
	if o["method"] != "aes-128-gcm" || o["plugin"] != "obfs-local" || o["plugin_opts"] != "obfs=http;obfs-host=a.example" {
		t.Fatal("SS method or plugin")
	}
	ss["plugin-opts"] = "obfs=tls;obfs-host=b.example"
	ss["cipher"] = "aes-192-gcm"
	if o = Clash(ss); o["plugin_opts"] != ss["plugin-opts"] || o["method"] != ss["cipher"] {
		t.Fatal("string options or cipher precedence")
	}
	for _, typ := range []string{"VLESS", "Trojan", "VMess", "AnyTLS"} {
		o := Clash(api.M{"type": typ, "name": "test", "server": "a.example", "port": 443, "tls": true, "password": "fixture", "uuid": "fixture", "fingerprint": "firefox", "reality_opts": api.M{"public_key": "fixture", "short_id": "test"}, "network": "GRPC", "grpc_opts": api.M{"service_name": "svc"}, "dialer_proxy": "hop"})
		tls := api.Obj(o["tls"])
		if api.Obj(tls["utls"])["fingerprint"] != "firefox" || o["detour"] != "hop" {
			t.Errorf("%s uTLS/detour", typ)
		}
		if typ == "VLESS" && (api.Obj(tls["reality"])["short_id"] != "test" || api.Obj(o["transport"])["service_name"] != "svc") {
			t.Fatal("Reality/gRPC")
		}
	}
	numericSID := Clash(api.M{"type": "vless", "name": "num-sid", "server": "a.example", "port": 443, "uuid": "fixture", "reality-opts": api.M{"public-key": "pbk", "short-id": "", "short_id": 12345678}})
	if api.Obj(api.Obj(numericSID["tls"])["reality"])["short_id"] != "12345678" {
		t.Fatalf("numeric reality short-id or alias fallback lost: %v", numericSID)
	}
	o = Clash(api.M{"type": "HY2", "name": "test", "server": "a.example", "port": 443, "password": "fixture", "obfs": "SaLaMaNdEr", "up_mbps": 10, "down_mbps": 15, "fingerprint": "fixture"})
	if o["up_mbps"] != 10 || o["down_mbps"] != 15 || api.Obj(o["obfs"])["type"] != "salamander" || o["_tls_pin_sha256"] != "fixture" || api.Obj(o["tls"])["utls"] != nil {
		t.Fatal("hy2 aliases or pin")
	}
}

func TestSOCKS5ParseClashAndCompat(t *testing.T) {
	openNode := Parse("socks5://a.example:1080#OpenResi")
	if openNode == nil || openNode["type"] != "socks" || openNode["tag"] != "OpenResi" || openNode["tls"] != nil {
		t.Fatalf("unexpected open socks5 node: %+v", openNode)
	}
	if c := Compat(openNode); c["singbox"] != true || c["clash"] != true || c["surge"] != true {
		t.Fatalf("expected open socks5 to be compatible with all 3 clients, got: %+v", c)
	}

	if half := Parse("socks5://onlyuser@a.example:1080#Half"); half != nil {
		t.Fatalf("expected half-credential socks5 URI to be rejected, got: %+v", half)
	}

	clashAuth := Clash(api.M{"type": "socks5", "name": "ResiNum", "server": "a.example", "port": 1080, "username": 123456, "password": 654321, "udp": false})
	if clashAuth == nil || clashAuth["username"] != "123456" || clashAuth["password"] != "654321" || clashAuth["network"] != "tcp" || clashAuth["tls"] != nil {
		t.Fatalf("unexpected numeric-cred / tcp-only clash socks5 node: %+v", clashAuth)
	}
	maskedBytes, _ := json.Marshal(Mask(clashAuth, []string{"家宽专线"}))
	if strings.Contains(string(maskedBytes), "123456") || strings.Contains(string(maskedBytes), "654321") || !strings.Contains(string(maskedBytes), `"has_secret":true`) {
		t.Fatalf("socks5 credentials leaked or has_secret missing in Mask: %s", string(maskedBytes))
	}

	// 显式开启 TLS 的 socks5 节点必须保留 tls（禁止静默降级为明文），且仅标记 Clash / Surge 兼容。
	clashTLS := Clash(api.M{"type": "socks5", "name": "ResiTLS", "server": "a.example", "port": 443, "tls": true, "sni": "s.example"})
	if clashTLS == nil || api.Obj(clashTLS["tls"])["enabled"] != true {
		t.Fatalf("expected socks5 tls to be preserved without downgrade, got: %+v", clashTLS)
	}
	if c := Compat(clashTLS); c["singbox"] != false || c["clash"] != true || c["surge"] != true {
		t.Fatalf("unexpected socks5-tls compat: %+v", c)
	}

	// 编辑仅 TCP 的 SOCKS5 节点（未传 socks_tcp_only）时必须保留原 network == "tcp" 与凭据。
	editedTCP := Build(api.M{"type": "socks", "tag": "ResiNumRenamed", "server": "b.example", "server_port": 1081, "tls_enabled": false}, clashAuth)
	if editedTCP == nil || editedTCP["network"] != "tcp" || editedTCP["username"] != "123456" || editedTCP["password"] != "654321" {
		t.Fatalf("editing tcp-only socks5 lost network or credentials: %+v", editedTCP)
	}
}
