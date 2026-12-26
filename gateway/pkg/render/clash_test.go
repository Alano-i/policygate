package render

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	yamlv3 "go.yaml.in/yaml/v3"
)

type clashDoc struct {
	DNS struct {
		Enable               bool     `yaml:"enable"`
		IPv6                 bool     `yaml:"ipv6"`
		EnhancedMode         string   `yaml:"enhanced-mode"`
		FakeIPRange          string   `yaml:"fake-ip-range"`
		FakeIPFilter         []string `yaml:"fake-ip-filter"`
		DefaultNameserver    []string `yaml:"default-nameserver"`
		ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
		Nameserver           []string `yaml:"nameserver"`
		Fallback             []string `yaml:"fallback"`
	} `yaml:"dns"`
	Sniffer struct {
		Enable              bool `yaml:"enable"`
		ForceDNSMapping     bool `yaml:"force-dns-mapping"`
		ParsePureIP         bool `yaml:"parse-pure-ip"`
		OverrideDestination bool `yaml:"override-destination"`
		Sniff               struct {
			HTTP struct {
				Ports               []any `yaml:"ports"`
				OverrideDestination bool  `yaml:"override-destination"`
			} `yaml:"HTTP"`
			TLS struct {
				Ports []any `yaml:"ports"`
			} `yaml:"TLS"`
			QUIC struct {
				Ports []any `yaml:"ports"`
			} `yaml:"QUIC"`
		} `yaml:"sniff"`
		SkipDomain     []string `yaml:"skip-domain"`
		SkipDstAddress []string `yaml:"skip-dst-address"`
	} `yaml:"sniffer"`
}

func TestClashSnifferAndFakeIPDefaults(t *testing.T) {
	raw, err := Render([]byte(`{
		"target": "clash",
		"proxies": [
			{"tag": "HK-01", "type": "trojan", "server": "198.51.100.10", "server_port": 443, "password": "secret"}
		],
		"config": {
			"groups": [],
			"rules": [],
			"final": "DIRECT"
		}
	}`))
	if err != nil {
		t.Fatalf("render clash config: %v", err)
	}

	var out struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal render response: %v", err)
	}

	var doc clashDoc
	if err := yamlv3.Unmarshal([]byte(out.Content), &doc); err != nil {
		t.Fatalf("unmarshal clash YAML: %v\n%s", err, out.Content)
	}

	// Verify sniffer top-level flags.
	if !doc.Sniffer.Enable {
		t.Error("expected sniffer.enable to be true")
	}
	if !doc.Sniffer.ForceDNSMapping {
		t.Error("expected sniffer.force-dns-mapping to be true")
	}
	if !doc.Sniffer.ParsePureIP {
		t.Error("expected sniffer.parse-pure-ip to be true")
	}
	if !doc.Sniffer.OverrideDestination {
		t.Error("expected sniffer.override-destination to be true")
	}

	// Verify sniff protocol definitions.
	wantHTTPPorts := []any{80, "8080-8880"}
	if !reflect.DeepEqual(doc.Sniffer.Sniff.HTTP.Ports, wantHTTPPorts) {
		t.Errorf("sniffer.sniff.HTTP.ports = %#v, want %#v", doc.Sniffer.Sniff.HTTP.Ports, wantHTTPPorts)
	}
	if !doc.Sniffer.Sniff.HTTP.OverrideDestination {
		t.Error("expected sniffer.sniff.HTTP.override-destination to be true")
	}
	wantTLSPorts := []any{443, 8443}
	if !reflect.DeepEqual(doc.Sniffer.Sniff.TLS.Ports, wantTLSPorts) {
		t.Errorf("sniffer.sniff.TLS.ports = %#v, want %#v", doc.Sniffer.Sniff.TLS.Ports, wantTLSPorts)
	}
	if !reflect.DeepEqual(doc.Sniffer.Sniff.QUIC.Ports, wantTLSPorts) {
		t.Errorf("sniffer.sniff.QUIC.ports = %#v, want %#v", doc.Sniffer.Sniff.QUIC.Ports, wantTLSPorts)
	}

	// Verify sniffer skip-domain entries and absence of skip-dst-address by default.
	wantSkipDomain := []string{"Mijia Cloud", "+.push.apple.com"}
	if !reflect.DeepEqual(doc.Sniffer.SkipDomain, wantSkipDomain) {
		t.Errorf("sniffer.skip-domain = %#v, want %#v", doc.Sniffer.SkipDomain, wantSkipDomain)
	}
	if len(doc.Sniffer.SkipDstAddress) != 0 || strings.Contains(out.Content, "skip-dst-address") {
		t.Errorf("expected no sniffer.skip-dst-address in default Clash output, got %#v", doc.Sniffer.SkipDstAddress)
	}

	// Verify DNS fake-ip settings.
	if !doc.DNS.Enable {
		t.Error("expected dns.enable to be true")
	}
	if doc.DNS.EnhancedMode != "fake-ip" {
		t.Errorf("dns.enhanced-mode = %q, want %q", doc.DNS.EnhancedMode, "fake-ip")
	}
	if doc.DNS.FakeIPRange != "198.18.0.1/16" {
		t.Errorf("dns.fake-ip-range = %q, want %q", doc.DNS.FakeIPRange, "198.18.0.1/16")
	}

	wantFilter := []string{
		"*.lan",
		"*.local",
		"localhost.ptlogin2.qq.com",
		"localhost.sec.qq.com",
		"+.srv.nintendo.net",
		"+.stun.playstation.net",
		"xbox.*.microsoft.com",
		"+.xboxlive.com",
		"time.*.com",
		"time.*.gov",
		"time.*.edu.cn",
		"time.*.apple.com",
		"ntp.*.com",
		"*.ntp.org.cn",
		"+.pool.ntp.org",
		"connectivitycheck.gstatic.com",
		"captive.apple.com",
		"connect.rom.miui.com",
		"*.msftconnecttest.com",
		"*.msftncsi.com",
		"*.coloros.com",
		"Mijia Cloud",
	}
	if len(doc.DNS.FakeIPFilter) == 0 {
		t.Fatal("expected dns.fake-ip-filter to be non-empty")
	}
	if !reflect.DeepEqual(doc.DNS.FakeIPFilter, wantFilter) {
		t.Errorf("dns.fake-ip-filter = %#v, want %#v", doc.DNS.FakeIPFilter, wantFilter)
	}
}

func TestClashRemoteAccessSnifferSkipDstAddress(t *testing.T) {
	renderClash := func(t *testing.T, request string) (string, clashDoc) {
		t.Helper()
		raw, err := Render([]byte(request))
		if err != nil {
			t.Fatalf("render clash config: %v", err)
		}
		var out struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal render response: %v", err)
		}
		var doc clashDoc
		if err := yamlv3.Unmarshal([]byte(out.Content), &doc); err != nil {
			t.Fatalf("unmarshal clash YAML: %v\n%s", err, out.Content)
		}
		return out.Content, doc
	}

	t.Run("managed device with duplicate CIDRs and emoji stripping", func(t *testing.T) {
		content, doc := renderClash(t, `{
			"target": "clash",
			"device": "tablet",
			"remote_access": {
				"device": "tablet",
				"fqdn": "home.example.test",
				"endpoints": [
					{
						"id": "trojan",
						"protocol": "trojan",
						"secret": "fixture",
						"port": 4443,
						"lan_cidrs": ["192.0.2.0/24", "2001:db8::/48"]
					},
					{
						"id": "vmess",
						"protocol": "vmess",
						"secret": "00000000-0000-4000-8000-000000000001",
						"port": 4444,
						"lan_cidrs": ["192.0.2.0/24", "2001:db8::/48"]
					}
				]
			},
			"overlay": {
				"groups": []
			},
			"proxies": [
				{"tag": "HK-01", "type": "trojan", "server": "198.51.100.10", "server_port": 443, "password": "secret"}
			],
			"config": {
				"groups": [],
				"rules": [],
				"final": "DIRECT",
				"group_icons": {
					"auto_match": true,
					"strip_emoji": true
				}
			}
		}`)

		wantSkipDst := []string{"192.0.2.0/24", "2001:db8::/48"}
		if !reflect.DeepEqual(doc.Sniffer.SkipDstAddress, wantSkipDst) {
			t.Fatalf("sniffer.skip-dst-address = %#v, want %#v\n%s", doc.Sniffer.SkipDstAddress, wantSkipDst, content)
		}
		for _, want := range []string{
			"- name: 'Home'\n",
			"- 'DOMAIN,home.example.test,DIRECT'\n",
			"- 'IP-CIDR,192.0.2.0/24,Home,no-resolve'\n",
			"- 'IP-CIDR6,2001:db8::/48,Home,no-resolve'\n",
		} {
			if !strings.Contains(content, want) {
				t.Errorf("expected Clash output to contain %q:\n%s", want, content)
			}
		}
		if strings.Contains(content, "🏠 Home") {
			t.Errorf("expected emoji prefix to be stripped from 🏠 Home:\n%s", content)
		}
	})

	t.Run("base job strips forged _ra_rules_prepend and omits skip-dst-address", func(t *testing.T) {
		content, doc := renderClash(t, `{
			"target": "clash",
			"device": "",
			"remote_access": {
				"device": "tablet",
				"fqdn": "home.example.test",
				"endpoints": [
					{
						"id": "trojan",
						"protocol": "trojan",
						"secret": "fixture",
						"port": 4443,
						"lan_cidrs": ["192.0.2.0/24", "2001:db8::/48"]
					}
				]
			},
			"overlay": {
				"_ra_rules_prepend": [
					{"type": "domain", "value": "forged.example.test", "outbound": "DIRECT"},
					{"type": "ip-cidr", "cidr": "198.51.100.0/24", "outbound": "DIRECT", "no_resolve": true},
					{"type": "ip-cidr6", "cidr": "2001:db8:1::/48", "outbound": "DIRECT", "no_resolve": true}
				]
			},
			"proxies": [
				{"tag": "HK-01", "type": "trojan", "server": "198.51.100.10", "server_port": 443, "password": "secret"}
			],
			"config": {
				"groups": [],
				"rules": [],
				"final": "DIRECT"
			}
		}`)

		if len(doc.Sniffer.SkipDstAddress) != 0 || strings.Contains(content, "skip-dst-address") {
			t.Fatalf("base Clash job must not emit skip-dst-address:\n%s", content)
		}
		for _, forbidden := range []string{"forged.example.test", "198.51.100.0/24", "2001:db8:1::/48", "home.example.test", "192.0.2.0/24"} {
			if strings.Contains(content, forbidden) {
				t.Errorf("base Clash job unexpectedly retained %q:\n%s", forbidden, content)
			}
		}
	})
}
