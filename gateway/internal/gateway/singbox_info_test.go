package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSingBoxVersionOutput(t *testing.T) {
	raw := `sing-box version 1.12.25

Environment: go1.23.6 linux/amd64
Tags: with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api
Revision: abcdef123456
CGO: disabled`

	info := ParseSingBoxVersionOutput(raw)
	if info.Version != "1.12.25" {
		t.Fatalf("expected version 1.12.25, got %q", info.Version)
	}
	if len(info.Tags) != 7 {
		t.Fatalf("expected 7 build tags, got %d (%v)", len(info.Tags), info.Tags)
	}
	if info.Capabilities.Profile != "v1.12" {
		t.Fatalf("expected profile v1.12, got %q", info.Capabilities.Profile)
	}
	if !info.Capabilities.RuleActions || !info.Capabilities.TypedDNS || !info.Capabilities.DefaultDomainResolver {
		t.Fatalf("expected 1.12 capabilities to be true: %+v", info.Capabilities)
	}
	if info.Capabilities.LegacyOutboundFieldsRemoved || info.Capabilities.LegacyInboundFieldsRemoved {
		t.Fatalf("expected legacy removal flags=false for 1.12: %+v", info.Capabilities)
	}
	if info.Capabilities.OptimisticDNS || info.Capabilities.KTLS {
		t.Fatalf("expected 1.13/1.14 flags=false for 1.12: %+v", info.Capabilities)
	}

	// Verify 1.13 capability detection (DNSEvaluate is 1.14+, NOT 1.13)
	info13 := ParseSingBoxVersionOutput("sing-box version 1.13.1\nTags: with_clash_api")
	if info13.Capabilities.Profile != "v1.13" || !info13.Capabilities.LegacyOutboundFieldsRemoved || !info13.Capabilities.LegacyInboundFieldsRemoved || !info13.Capabilities.KTLS {
		t.Fatalf("unexpected 1.13 capabilities: %+v", info13.Capabilities)
	}
	if info13.Capabilities.DNSEvaluate {
		t.Fatalf("expected DNSEvaluate=false for 1.13.1 (introduced in 1.14.0): %+v", info13.Capabilities)
	}
	if info13.Capabilities.OptimisticDNS || info13.Capabilities.LegacyDomainStrategyRemoved {
		t.Fatalf("expected 1.14-only capabilities=false for 1.13: %+v", info13.Capabilities)
	}

	// Verify real sing-box 1.14.9 output parsing and capabilities
	raw14 := `sing-box version 1.14.9

Environment: go1.26.11 linux/arm64
Tags: with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego
Revision: 45705f2fd5aaece9b64ee55802b5ec04e658c6a0
CGO: disabled`
	info14 := ParseSingBoxVersionOutput(raw14)
	if info14.Version != "1.14.9" {
		t.Fatalf("expected version 1.14.9, got %q", info14.Version)
	}
	if len(info14.Tags) != 18 {
		t.Fatalf("expected 18 build tags for 1.14.9, got %d (%v)", len(info14.Tags), info14.Tags)
	}
	c14 := info14.Capabilities
	if c14.Major != 1 || c14.Minor != 14 || c14.Patch != 9 || c14.Profile != "v1.14" {
		t.Fatalf("unexpected 1.14.9 version/profile: %+v", c14)
	}
	if !c14.RuleActions || !c14.TypedDNS || !c14.TypedDNSServers || !c14.DefaultDomainResolver || !c14.TunAddressArray {
		t.Fatalf("expected 1.12 base capabilities preserved for 1.14.9: %+v", c14)
	}
	if !c14.LegacyOutboundFieldsRemoved || !c14.LegacyInboundFieldsRemoved || !c14.LegacyDomainStrategyRemoved || !c14.LegacyDNSOutboundRuleRemoved || !c14.StoreRDRCDeprecated {
		t.Fatalf("expected 1.13/1.14 deprecation/removal flags true for 1.14.9: %+v", c14)
	}
	if !c14.KTLS || !c14.DNSEvaluate || !c14.OptimisticDNS || !c14.RulesetInitialPath || !c14.SourceMACRule {
		t.Fatalf("expected 1.13/1.14 feature capabilities true for 1.14.9: %+v", c14)
	}

	// Verify 1.15+ forward profile
	info15 := ParseSingBoxVersionOutput("sing-box version 1.15.0-beta.1\nTags: with_clash_api")
	if info15.Capabilities.Profile != "v1.14+" || info15.Capabilities.Minor != 15 {
		t.Fatalf("unexpected 1.15 capabilities: %+v", info15.Capabilities)
	}
}

func TestParseConfigOverlayRedactsSecret(t *testing.T) {
	rawConfig := `{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 1053},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}
		],
		"experimental": {
			"cache_file": {"enabled": true, "path": "/var/lib/policygate-gateway/cache.db"},
			"clash_api": {
				"external_controller": "0.0.0.0:9095",
				"secret": "super-top-secret-clash-key"
			}
		}
	}`

	summary, clash := ParseConfigOverlay([]byte(rawConfig))
	if summary.TProxyPort == nil || *summary.TProxyPort != 7895 {
		t.Fatalf("expected tproxy_port 7895, got %v", summary.TProxyPort)
	}
	if summary.DNSPort == nil || *summary.DNSPort != 1053 {
		t.Fatalf("expected dns_port 1053, got %v", summary.DNSPort)
	}
	if summary.MixedPort == nil || *summary.MixedPort != 7890 {
		t.Fatalf("expected mixed_port 7890, got %v", summary.MixedPort)
	}
	if summary.ClashAPIListen == nil || *summary.ClashAPIListen != "0.0.0.0:9095" {
		t.Fatalf("expected clash_api_listen 0.0.0.0:9095, got %v", summary.ClashAPIListen)
	}
	if !summary.ClashAPISecretSet {
		t.Fatalf("expected clash_api_secret_set=true")
	}
	if summary.CacheFilePath == nil || *summary.CacheFilePath != "/var/lib/policygate-gateway/cache.db" {
		t.Fatalf("expected cache_file_path, got %v", summary.CacheFilePath)
	}
	if clash.Secret != "super-top-secret-clash-key" {
		t.Fatalf("internal clash secret should be parsed for probing")
	}

	serialized, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal summary: %v", err)
	}
	if strings.Contains(string(serialized), "super-top-secret-clash-key") {
		t.Fatalf("serialized overlay summary leaked clash secret: %s", string(serialized))
	}
}

func TestProbeSingBoxRuntimeHints(t *testing.T) {
	tmp := t.TempDir()

	// Empty environment -> graceful false / empty without error
	empty := probeSingBoxRuntimeHintsWithPaths(
		nil,
		filepath.Join(tmp, "missing-sing-box"),
		[]string{filepath.Join(tmp, "no-lib")},
		filepath.Join(tmp, "no-sys-tls"),
		filepath.Join(tmp, "no-proc-modules"),
		filepath.Join(tmp, "no-osrelease"),
	)
	if empty.HasLibcronet || empty.KernelTLSModule || empty.OSKernel != "" {
		t.Fatalf("expected zero hints on missing paths, got %+v", empty)
	}

	// Libcronet beside binary + /proc/modules tls entry + osrelease file
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	binPath := filepath.Join(binDir, "sing-box")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write sing-box: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "libcronet.so"), []byte("elf"), 0o644); err != nil {
		t.Fatalf("write libcronet.so: %v", err)
	}
	procModules := filepath.Join(tmp, "modules")
	if err := os.WriteFile(procModules, []byte("nf_tables 344064 4 - Live 0x0\ntls 131072 0 - Live 0x0\n"), 0o644); err != nil {
		t.Fatalf("write modules: %v", err)
	}
	osRel := filepath.Join(tmp, "osrelease")
	if err := os.WriteFile(osRel, []byte("6.8.12-generic\n"), 0o644); err != nil {
		t.Fatalf("write osrelease: %v", err)
	}

	got := probeSingBoxRuntimeHintsWithPaths(
		context.Background(),
		binPath,
		[]string{},
		filepath.Join(tmp, "no-sys-tls"),
		procModules,
		osRel,
	)
	if !got.HasLibcronet {
		t.Fatalf("expected HasLibcronet=true, got %+v", got)
	}
	if !got.KernelTLSModule {
		t.Fatalf("expected KernelTLSModule=true from /proc/modules, got %+v", got)
	}
	if got.OSKernel != "6.8.12-generic" {
		t.Fatalf("expected OSKernel=6.8.12-generic, got %q", got.OSKernel)
	}

	// Check /sys/module/tls directory detection and libDir detection
	libDir := filepath.Join(tmp, "usr-lib")
	sysTLS := filepath.Join(tmp, "sys-tls")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatalf("mkdir libDir: %v", err)
	}
	if err := os.MkdirAll(sysTLS, 0o755); err != nil {
		t.Fatalf("mkdir sysTLS: %v", err)
	}
	if err := os.WriteFile(filepath.Join(libDir, "libcronet.so"), []byte("elf"), 0o644); err != nil {
		t.Fatalf("write libcronet.so in libDir: %v", err)
	}

	got2 := probeSingBoxRuntimeHintsWithPaths(
		nil,
		filepath.Join(tmp, "other-bin", "sing-box"),
		[]string{libDir},
		sysTLS,
		filepath.Join(tmp, "no-proc-modules"),
		osRel,
	)
	if !got2.HasLibcronet || !got2.KernelTLSModule || got2.OSKernel != "6.8.12-generic" {
		t.Fatalf("expected libDir + /sys/module/tls detection to succeed, got %+v", got2)
	}
}

func TestRejectEnvironmentVersion(t *testing.T) {
	for _, raw := range []string{"sing-box version unknown\nEnvironment: go1.26.11", "Environment: go1.26.11", "sing-box version unknown 1.26.11"} {
		if info := ParseSingBoxVersionOutput(raw); info.Version != "unknown" || info.Capabilities.DNSEvaluate {
			t.Fatalf("unexpected version for %q: %+v", raw, info)
		}
	}
}

func TestDHCPLeaseFilesReady(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	lease := filepath.Join(dir, "dhcp.leases")
	if err := os.WriteFile(path, []byte(`{"route":{"dhcp_lease_files":["`+lease+`"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	sup := &Supervisor{activePath: path}
	ready := func() bool {
		return sup.InfoSnapshot("", "")["singbox"].(SingBoxVersionInfo).Runtime.DHCPLeaseFilesReady
	}
	if ready() {
		t.Fatal("absent lease file")
	}
	if err := os.WriteFile(lease, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !ready() {
		t.Fatal("mounted lease file not detected")
	}
	if err := os.Remove(lease); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lease, 0700); err != nil {
		t.Fatal(err)
	}
	if ready() {
		t.Fatal("directory is not a lease file")
	}
}
