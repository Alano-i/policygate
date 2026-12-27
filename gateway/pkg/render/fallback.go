package render

import (
	"bytes"
	"encoding/json"
	"strings"

	"policygate/gateway/internal/fallbackspec"
)

// ExtractFallbackSpec builds a secret-free FallbackSpec from compiled rules and
// the final rendered sing-box JSON. It inspects the actual sing-box outbounds
// so group membership and ordering match the live selector definitions 1:1.
func ExtractFallbackSpec(rules map[string]any, singboxJSON []byte, defaultDelayURL string) (*fallbackspec.Spec, error) {
	if len(singboxJSON) == 0 || len(rules) == 0 {
		return nil, nil
	}
	var doc struct {
		Outbounds []struct {
			Type      string   `json:"type"`
			Tag       string   `json:"tag"`
			Outbounds []string `json:"outbounds"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(singboxJSON, &doc); err != nil {
		return nil, err
	}
	selectorMembers := make(map[string][]string, len(doc.Outbounds))
	for _, ob := range doc.Outbounds {
		if strings.EqualFold(ob.Type, "selector") && ob.Tag != "" && len(ob.Outbounds) > 0 {
			selectorMembers[ob.Tag] = ob.Outbounds
		}
	}
	if len(selectorMembers) == 0 {
		return nil, nil
	}

	rawRules, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	parsed, err := decode(json.NewDecoder(bytes.NewReader(rawRules)), 0)
	if err != nil {
		return nil, err
	}
	cfg := asObj(parsed)
	if cfg == nil {
		return nil, nil
	}
	if strings.TrimSpace(defaultDelayURL) != "" {
		cfg.set("delayTestUrl", strings.TrimSpace(defaultDelayURL))
	}

	fbCfg := cfg.sub("fallback")
	defaultInterval := fallbackspec.DefaultIntervalSec
	defaultMaxFailed := fallbackspec.DefaultMaxFailedTimes
	defaultRecover := fallbackspec.DefaultRecoverSuccessTimes
	defaultCooldown := fallbackspec.DefaultSwitchCooldownSec
	defaultAutoFailback := true
	defaultOverrideMode := fallbackspec.ManualOverrideRescue
	if fbCfg != nil {
		if fbCfg.has("interval") {
			defaultInterval = seconds(fbCfg.get("interval"), defaultInterval)
		}
		if n := int(fbCfg.num("max_failed_times", 0)); n > 0 {
			defaultMaxFailed = n
		}
		if n := int(fbCfg.num("recover_success_times", 0)); n > 0 {
			defaultRecover = n
		}
		if fbCfg.has("switch_cooldown") {
			defaultCooldown = seconds(fbCfg.get("switch_cooldown"), defaultCooldown)
		}
		if b, ok := fbCfg.get("auto_failback").(bool); ok {
			defaultAutoFailback = b
		}
		if m := fbCfg.trim("manual_override_mode"); m != "" {
			defaultOverrideMode = m
		}
	}

	j := job{target: "singbox", cfg: cfg}
	spec := &fallbackspec.Spec{
		Version:      fallbackspec.SchemaVersion,
		ConfigSHA256: fallbackspec.ConfigDigest(singboxJSON),
		Groups:       []fallbackspec.GroupSpec{},
	}

	seen := map[string]bool{}
	collect := func(items []obj, kind string) {
		for _, item := range items {
			if item.s("type") != "fallback" {
				continue
			}
			tag := item.s("id")
			if tag == "" || seen[tag] {
				continue
			}
			members := selectorMembers[tag]
			if len(members) == 0 {
				continue
			}
			seen[tag] = true
			probeURL := fallbackspec.DefaultProbeURL
			if raw := strings.TrimSpace(item.or("url", j.cfg.s("delayTestUrl"))); raw != "" {
				// sing-box 1.14.9 Clash API /proxies/{node}/delay rewrites plain HTTP
				// default probe URLs to www.gstatic.com:443; upgrade the legacy HTTP
				// default to HTTPS for native gateway fallback probes while leaving
				// Clash/Surge client configs untouched.
				if strings.EqualFold(raw, defaultURL) {
					probeURL = fallbackspec.DefaultProbeURL
				} else {
					probeURL = raw
				}
			}
			intervalSec := defaultInterval
			if item.has("interval") {
				intervalSec = seconds(item.get("interval"), defaultInterval)
			}
			maxFailed := defaultMaxFailed
			if n := int(item.num("max_failed_times", 0)); n > 0 {
				maxFailed = n
			}
			recoverTimes := defaultRecover
			if n := int(item.num("recover_success_times", 0)); n > 0 {
				recoverTimes = n
			}
			cooldownSec := defaultCooldown
			if item.has("switch_cooldown") {
				cooldownSec = seconds(item.get("switch_cooldown"), defaultCooldown)
			}
			autoFailback := defaultAutoFailback
			if b, ok := item.get("auto_failback").(bool); ok {
				autoFailback = b
			}
			overrideMode := defaultOverrideMode
			if m := item.trim("manual_override_mode"); m != "" {
				overrideMode = m
			}
			spec.Groups = append(spec.Groups, fallbackspec.GroupSpec{
				Tag:                 tag,
				Kind:                kind,
				Members:             append([]string(nil), members...),
				URL:                 probeURL,
				IntervalSec:         intervalSec,
				TimeoutMs:           fallbackspec.DefaultTimeoutMs,
				MaxFailedTimes:      maxFailed,
				RecoverSuccessTimes: recoverTimes,
				SwitchCooldownSec:   cooldownSec,
				AutoFailback:        autoFailback,
				ManualOverrideMode:  overrideMode,
			})
		}
	}

	// Collect regions first, then scenes (consumer also runs TopologicalOrder).
	collect(cfg.objects("regions"), "region")
	collect(cfg.objects("groups"), "scene")

	if len(spec.Groups) == 0 {
		return nil, nil
	}
	spec.Normalize()
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return spec, nil
}
