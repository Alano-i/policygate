package render

import (
	"encoding/json"
	"reflect"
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
		SkipDomain []string `yaml:"skip-domain"`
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

	// Verify sniffer skip-domain entries.
	wantSkipDomain := []string{"Mijia Cloud", "+.push.apple.com"}
	if !reflect.DeepEqual(doc.Sniffer.SkipDomain, wantSkipDomain) {
		t.Errorf("sniffer.skip-domain = %#v, want %#v", doc.Sniffer.SkipDomain, wantSkipDomain)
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
