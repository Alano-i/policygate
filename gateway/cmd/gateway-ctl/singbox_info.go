package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SingBoxCapabilities describes version-derived feature capabilities of the local sing-box binary.
type SingBoxCapabilities struct {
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

// SingBoxVersionInfo summarizes `sing-box version` output.
type SingBoxVersionInfo struct {
	Version      string              `json:"version"`
	Raw          string              `json:"raw"`
	Tags         []string            `json:"tags"`
	Capabilities SingBoxCapabilities `json:"capabilities"`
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
	semverRe = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?`)
)

// ProbeSingBoxVersion runs `<singbox_bin> version` and parses version, tags, and capabilities.
func ProbeSingBoxVersion(ctx context.Context, singboxBin string) SingBoxVersionInfo {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(tctx, singboxBin, "version").CombinedOutput()
	if err != nil {
		return SingBoxVersionInfo{
			Version: "unknown",
			Raw:     strings.TrimSpace(string(out)),
			Tags:    []string{},
		}
	}
	return ParseSingBoxVersionOutput(string(out))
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
		if strings.HasPrefix(lower, "sing-box version") && info.Version == "unknown" {
			if m := semverRe.FindStringSubmatch(ln); len(m) >= 4 {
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
	if info.Version == "unknown" {
		if m := semverRe.FindStringSubmatch(trimmed); len(m) >= 4 {
			info.Version = m[0]
			major, _ := strconv.Atoi(m[1])
			minor, _ := strconv.Atoi(m[2])
			patch, _ := strconv.Atoi(m[3])
			info.Capabilities = buildCapabilities(info.Version, major, minor, patch)
		}
	}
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
		DNSEvaluate:                  ge113,
		OptimisticDNS:                ge114,
		RulesetInitialPath:           ge114,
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
