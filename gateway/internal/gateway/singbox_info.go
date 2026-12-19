package gateway

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SingBoxCapabilities describes version-derived feature capabilities of the local sing-box binary.
type SingBoxCapabilities struct {
	TailscaleEndpoint            bool   `json:"tailscale_endpoint"`
	Semver                       string `json:"semver"`
	Major                        int    `json:"major"`
	Minor                        int    `json:"minor"`
	Patch                        int    `json:"patch"`
	Profile                      string `json:"profile"`
	RuleActions                  bool   `json:"rule_actions"`
	TypedDNS                     bool   `json:"typed_dns"`
	TypedDNSServers              bool   `json:"typed_dns_servers"`
	DefaultDomainResolver        bool   `json:"default_domain_resolver"`
	TunAddressArray              bool   `json:"tun_address_array"`
	LegacyOutboundFieldsRemoved  bool   `json:"legacy_outbound_fields_removed"`
	LegacyInboundFieldsRemoved   bool   `json:"legacy_inbound_fields_removed"`
	LegacyDomainStrategyRemoved  bool   `json:"legacy_domain_strategy_removed"`
	LegacyDNSOutboundRuleRemoved bool   `json:"legacy_dns_outbound_rule_removed"`
	StoreRDRCDeprecated          bool   `json:"store_rdrc_deprecated"`
	KTLS                         bool   `json:"ktls"`
	DNSEvaluate                  bool   `json:"dns_evaluate"`
	OptimisticDNS                bool   `json:"optimistic_dns"`
	RulesetInitialPath           bool   `json:"ruleset_initial_path"`
	SourceMACRule                bool   `json:"source_mac_rule"`
}

// SingBoxRuntimeHints captures lightweight, read-only runtime prerequisites on the gateway host/container.
type SingBoxRuntimeHints struct {
	RulesetSeeds        map[string]string `json:"ruleset_seeds,omitempty"`
	LANPrefix           string            `json:"lan_prefix,omitempty"`
	DHCPLeaseFilesReady bool              `json:"dhcp_lease_files_ready"`
	HasLibcronet        bool              `json:"has_libcronet"`
	KernelTLSModule     bool              `json:"kernel_tls_module"`
	OSKernel            string            `json:"os_kernel"`
}

// SingBoxVersionInfo summarizes `sing-box version` output.
type SingBoxVersionInfo struct {
	Version      string               `json:"version"`
	Raw          string               `json:"raw"`
	Tags         []string             `json:"tags"`
	Capabilities SingBoxCapabilities  `json:"capabilities"`
	Runtime      *SingBoxRuntimeHints `json:"runtime,omitempty"`
}

// ConfigOverlaySummary contains ONLY non-secret runtime parameters parsed from active config.json.
type ConfigOverlaySummary struct {
	TProxyPort        *int    `json:"tproxy_port"`
	DNSPort           *int    `json:"dns_port"`
	MixedPort         *int    `json:"mixed_port"`
	ClashAPIListen    *string `json:"clash_api_listen"`
	ClashAPISecretSet bool    `json:"clash_api_secret_set"`
	CacheFilePath     *string `json:"cache_file_path"`
}

var (
	semverRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$`)
)

// ProbeSingBoxVersion runs `<singbox_bin> version` and parses version, tags, and capabilities.
func ProbeSingBoxVersion(ctx context.Context, singboxBin string) SingBoxVersionInfo {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(tctx, singboxBin, "version").CombinedOutput()
	hints := ProbeSingBoxRuntimeHints(tctx, singboxBin)
	if err != nil {
		return SingBoxVersionInfo{
			Version: "unknown",
			Raw:     strings.TrimSpace(string(out)),
			Tags:    []string{},
			Runtime: &hints,
		}
	}
	info := ParseSingBoxVersionOutput(string(out))
	info.Runtime = &hints
	return info
}

// ProbeSingBoxRuntimeHints inspects read-only host/container runtime hints without failing.
func ProbeSingBoxRuntimeHints(ctx context.Context, singboxBin string) SingBoxRuntimeHints {
	stdLibDirs := []string{
		"/usr/lib",
		"/usr/local/lib",
		"/lib",
		"/usr/lib/x86_64-linux-gnu",
		"/usr/lib/aarch64-linux-gnu",
	}
	return probeSingBoxRuntimeHintsWithPaths(
		ctx,
		singboxBin,
		stdLibDirs,
		"/sys/module/tls",
		"/proc/modules",
		"/proc/sys/kernel/osrelease",
	)
}

func probeSingBoxRuntimeHintsWithPaths(
	ctx context.Context,
	singboxBin string,
	libDirs []string,
	tlsModuleDir string,
	procModulesPath string,
	osReleasePath string,
) SingBoxRuntimeHints {
	hints := SingBoxRuntimeHints{}

	// 1. Check libcronet.so beside sing-box binary or in standard library paths.
	candidateDirs := make([]string, 0, len(libDirs)+2)
	if strings.TrimSpace(singboxBin) != "" {
		binPath := singboxBin
		if !filepath.IsAbs(binPath) {
			if resolved, err := exec.LookPath(binPath); err == nil {
				binPath = resolved
			}
		}
		if filepath.IsAbs(binPath) {
			candidateDirs = append(candidateDirs, filepath.Dir(binPath))
			if realPath, err := filepath.EvalSymlinks(binPath); err == nil && realPath != binPath {
				candidateDirs = append(candidateDirs, filepath.Dir(realPath))
			}
		}
	}
	candidateDirs = append(candidateDirs, libDirs...)
	for _, dir := range candidateDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(dir, "libcronet.so")); err == nil && !st.IsDir() {
			hints.HasLibcronet = true
			break
		}
	}

	// 2. Check Linux kTLS kernel module via /sys/module/tls or /proc/modules.
	if tlsModuleDir != "" {
		if st, err := os.Stat(tlsModuleDir); err == nil && st.IsDir() {
			hints.KernelTLSModule = true
		}
	}
	if !hints.KernelTLSModule && procModulesPath != "" {
		if raw, err := os.ReadFile(procModulesPath); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) > 0 && fields[0] == "tls" {
					hints.KernelTLSModule = true
					break
				}
			}
		}
	}

	// 3. Read kernel release string (/proc/sys/kernel/osrelease with uname -r fallback).
	if osReleasePath != "" {
		if raw, err := os.ReadFile(osReleasePath); err == nil {
			hints.OSKernel = strings.TrimSpace(string(raw))
		}
	}
	if hints.OSKernel == "" && ctx != nil {
		uCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(uCtx, "uname", "-r").Output(); err == nil {
			hints.OSKernel = strings.TrimSpace(string(out))
		}
	}

	return hints
}

// Inspect only file readiness, never lease contents. Explicit paths override discovery.
func dhcpLeaseFilesReady(configPath string) bool {
	var config struct {
		Route struct {
			LeaseFiles []string `json:"dhcp_lease_files"`
		} `json:"route"`
	}
	raw, err := os.ReadFile(configPath)
	if err != nil || json.Unmarshal(raw, &config) != nil {
		return false
	}
	files := config.Route.LeaseFiles
	explicit := len(files) > 0
	if !explicit {
		files = []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/var/lib/dhcp/dhcpd.leases"}
	}
	for _, path := range files {
		st, err := os.Stat(path)
		if filepath.IsAbs(path) && err == nil && st.Mode().IsRegular() {
			if f, openErr := os.Open(path); openErr == nil {
				f.Close()
				if !explicit {
					return true
				}
				continue
			}
		}
		if explicit {
			return false
		}
	}
	return explicit
}

// ParseSingBoxVersionOutput parses the stdout of `sing-box version`.
func ParseSingBoxVersionOutput(raw string) SingBoxVersionInfo {
	trimmed := strings.TrimSpace(raw)
	info := SingBoxVersionInfo{
		Version: "unknown",
		Raw:     trimmed,
		Tags:    []string{},
	}
	lines := strings.Split(trimmed, "\n")
	for _, line := range lines {
		ln := strings.TrimSpace(line)
		lower := strings.ToLower(ln)
		if strings.HasPrefix(lower, "sing-box version ") && info.Version == "unknown" {
			if m := semverRe.FindStringSubmatch(strings.TrimSpace(ln[len("sing-box version "):])); len(m) >= 4 {
				info.Version = m[0]
				major, _ := strconv.Atoi(m[1])
				minor, _ := strconv.Atoi(m[2])
				patch, _ := strconv.Atoi(m[3])
				info.Capabilities = buildCapabilities(info.Version, major, minor, patch)
			}
		} else if strings.HasPrefix(lower, "tags:") {
			rawTags := strings.TrimSpace(ln[len("tags:"):])
			for _, part := range strings.Split(rawTags, ",") {
				tag := strings.TrimSpace(part)
				if tag != "" {
					info.Tags = append(info.Tags, tag)
				}
			}
		}
	}
	c := &info.Capabilities
	c.TailscaleEndpoint = (c.Major > 1 || c.Major == 1 && c.Minor >= 12) && !strings.HasPrefix(info.Version, "1.12.0-") && slices.Contains(info.Tags, "with_tailscale")
	return info
}

func buildCapabilities(semver string, major, minor, patch int) SingBoxCapabilities {
	ge111 := major > 1 || (major == 1 && minor >= 11)
	ge112 := major > 1 || (major == 1 && minor >= 12)
	ge113 := major > 1 || (major == 1 && minor >= 13)
	ge114 := major > 1 || (major == 1 && minor >= 14)
	gt114 := major > 1 || (major == 1 && minor > 14)
	profile := "legacy"
	switch {
	case gt114:
		profile = "v1.14+"
	case ge114:
		profile = "v1.14"
	case ge113:
		profile = "v1.13"
	case ge112:
		profile = "v1.12"
	case ge111:
		profile = "v1.11"
	}
	return SingBoxCapabilities{
		Semver:                       semver,
		Major:                        major,
		Minor:                        minor,
		Patch:                        patch,
		Profile:                      profile,
		RuleActions:                  ge111,
		TypedDNS:                     ge112,
		TypedDNSServers:              ge112,
		DefaultDomainResolver:        ge112,
		TunAddressArray:              ge111,
		LegacyOutboundFieldsRemoved:  ge113,
		LegacyInboundFieldsRemoved:   ge113,
		LegacyDomainStrategyRemoved:  ge114,
		LegacyDNSOutboundRuleRemoved: ge114,
		StoreRDRCDeprecated:          ge114,
		KTLS:                         ge113,
		DNSEvaluate:                  ge114,
		OptimisticDNS:                ge114,
		RulesetInitialPath:           ge114 && !strings.HasPrefix(semver, "1.14.0-"),
		SourceMACRule:                ge114,
	}
}

type clashAPIInfo struct {
	Listen string
	Secret string
}

// ParseConfigOverlay extracts ONLY non-secret overlay parameters from sing-box JSON bytes.
// It also returns the parsed clash_api listen/secret internally for local health probing only.
func ParseConfigOverlay(raw []byte) (ConfigOverlaySummary, clashAPIInfo) {
	var summary ConfigOverlaySummary
	var clashInfo clashAPIInfo

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return summary, clashInfo
	}

	var dnsTaggedPort *int
	var dnsWellKnownPort *int
	var dnsFirstDirectPort *int
	var socksPort *int
	var httpPort *int

	if inbounds, ok := doc["inbounds"].([]any); ok {
		for _, item := range inbounds {
			ib, ok := item.(map[string]any)
			if !ok {
				continue
			}
			itype := strings.ToLower(strings.TrimSpace(asString(ib["type"])))
			itag := strings.ToLower(strings.TrimSpace(asString(ib["tag"])))
			port, ok := asPort(ib["listen_port"])
			if !ok {
				continue
			}
			p := port
			switch itype {
			case "tproxy":
				if summary.TProxyPort == nil {
					summary.TProxyPort = &p
				}
			case "direct":
				if dnsFirstDirectPort == nil {
					dnsFirstDirectPort = &p
				}
				if strings.Contains(itag, "dns") && dnsTaggedPort == nil {
					dnsTaggedPort = &p
				}
				if (p == 53 || p == 1053 || p == 5353 || p == 7874) && dnsWellKnownPort == nil {
					dnsWellKnownPort = &p
				}
			case "mixed":
				if summary.MixedPort == nil {
					summary.MixedPort = &p
				}
			case "socks":
				if socksPort == nil {
					socksPort = &p
				}
			case "http":
				if httpPort == nil {
					httpPort = &p
				}
			}
		}
	}

	if dnsTaggedPort != nil {
		summary.DNSPort = dnsTaggedPort
	} else if dnsWellKnownPort != nil {
		summary.DNSPort = dnsWellKnownPort
	} else {
		summary.DNSPort = dnsFirstDirectPort
	}

	if summary.MixedPort == nil {
		if socksPort != nil {
			summary.MixedPort = socksPort
		} else if httpPort != nil {
			summary.MixedPort = httpPort
		}
	}

	if exp, ok := doc["experimental"].(map[string]any); ok {
		if capi, ok := exp["clash_api"].(map[string]any); ok {
			listen := strings.TrimSpace(asString(capi["external_controller"]))
			if listen != "" {
				summary.ClashAPIListen = &listen
				clashInfo.Listen = listen
			}
			secret := strings.TrimSpace(asString(capi["secret"]))
			if secret != "" {
				summary.ClashAPISecretSet = true
				clashInfo.Secret = secret
			}
		}
		if cfile, ok := exp["cache_file"].(map[string]any); ok {
			path := strings.TrimSpace(asString(cfile["path"]))
			if path != "" {
				summary.CacheFilePath = &path
			}
		}
	}

	return summary, clashInfo
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asPort(v any) (int, bool) {
	switch val := v.(type) {
	case float64:
		p := int(val)
		if p >= 1 && p <= 65535 && float64(p) == val {
			return p, true
		}
	case int:
		if val >= 1 && val <= 65535 {
			return val, true
		}
	case string:
		if p, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && p >= 1 && p <= 65535 {
			return p, true
		}
	}
	return 0, false
}
