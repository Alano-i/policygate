package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// DeviceRoute is applied to a verified gateway generation only. The original
// bytes stay immutable for publish diffs and client subscriptions.
type DeviceRoute struct {
	Source netip.Prefix
	Target string
}

func DeviceTargets(raw []byte) []string {
	var doc struct{ Outbounds []struct{ Type, Tag string } }
	out := []string{}
	if json.Unmarshal(raw, &doc) != nil {
		return out
	}
	for _, o := range doc.Outbounds {
		switch strings.ToLower(NormalizeSystemGroupName(o.Tag)) {
		case "", "dns", "dns-out", "global", "compatible", "block", "reject", helper:
			continue
		}
		if !managedTag(o.Tag) && (o.Type == "direct" || o.Type == "selector" || o.Type == "urltest") {
			out = append(out, o.Tag)
		}
	}
	return out
}

// WithDeviceRoutes inserts after the mode guards from singbox(), leaving any
// managed inbound ACL, sniffing, DNS hijack and private bypass ahead of them.
func WithDeviceRoutes(raw []byte, boosts []DeviceRoute) ([]byte, error) {
	if len(boosts) == 0 {
		return raw, nil
	}
	invalid := errors.New("invalid device route or gateway policy")
	targets := DeviceTargets(raw)
	directTag := direct
	if !slices.Contains(targets, directTag) {
		if slices.Contains(targets, "🎯 全球直连") {
			directTag = "🎯 全球直连"
		} else {
			return nil, invalid
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := decode(d, 0)
	if err != nil {
		return nil, err
	}
	route := asObj(v).sub("route")
	rules := route.objects("rules")
	at := 0
	for i := 2; i < len(rules); i++ {
		if rules[i].s("clash_mode") == "global" && rules[i-1].s("clash_mode") == "direct" && rules[i-2].yes("ip_is_private") {
			at = i + 1
			break
		}
	}
	if at == 0 {
		return nil, invalid
	}
	// Explicitly cover discovery and broadcast destinations even on kernels
	// whose private-address predicate only covers unicast ranges.
	sources := make([]string, 0, len(boosts))
	bypass := newObj("ip_cidr", []string{"224.0.0.0/4", "255.255.255.255/32", "ff00::/8", "169.254.0.0/16", "fe80::/10"}, "outbound", directTag)
	extra := []obj{bypass}
	// Honor an individual device override inside a boosted subnet.
	slices.SortStableFunc(boosts, func(a, b DeviceRoute) int { return b.Source.Bits() - a.Source.Bits() })
	for _, b := range boosts {
		target := b.Target
		if !slices.Contains(targets, target) {
			if norm := NormalizeSystemGroupName(target); slices.Contains(targets, norm) {
				target = norm
			} else if target == direct && directTag != direct {
				target = directTag
			}
		}
		if !b.Source.IsValid() || b.Source.Bits() == 0 || !slices.Contains(targets, target) {
			return nil, invalid
		}
		source := b.Source.Masked().String()
		sources = append(sources, source)
		extra = append(extra, newObj("source_ip_cidr", []string{source}, "outbound", target))
	}
	bypass.set("source_ip_cidr", sources)
	route.set("rules", slices.Insert(rules, at, extra...))
	return []byte(pretty(asObj(v))), nil
}
