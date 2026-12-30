package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// RouteRule pairs one emitted rule with its original position before filtering
// and reordering. Synthetic rules have no editable position.
type RouteRule struct {
	Source      string
	SourceIndex int
	Kind        string
	Rule        map[string]any
}

// SingboxRoutePreview contains only the routing data needed by draft simulation.
type SingboxRoutePreview struct {
	Rules    []RouteRule
	RuleSets map[string]map[string]any
	Geosite  map[string]string // rendered tag -> indexed category
	Final    string
}

// Object identity survives the overlay split, compatibility adjustments and
// managed rule insertion. Never put internal metadata into the published JSON.
type routeOrigins map[obj]RouteRule

func (o routeOrigins) builtin(kind string, r obj) obj {
	if o != nil {
		o[r] = RouteRule{Source: "builtin", SourceIndex: -1, Kind: kind}
	}
	return r
}

func (o routeOrigins) record(items []any, source, kind string) {
	for i, item := range items {
		if r := asObj(item); r != nil {
			o[r] = RouteRule{Source: source, SourceIndex: i, Kind: kind}
		}
	}
}

// BuildSingboxRoutePreview takes one render job (config, proxies, overlay,
// compat and optionally remote_access). It owns a copy of the input, performs
// no I/O and never needs the publish pipeline or a live gateway.
func BuildSingboxRoutePreview(input map[string]any) (preview SingboxRoutePreview, err error) {
	defer func() {
		if recover() != nil {
			preview = SingboxRoutePreview{}
			err = errors.New("invalid route preview")
		}
	}()
	raw, err := json.Marshal(input)
	if err != nil {
		return preview, errors.New("invalid route preview input")
	}
	value, err := decode(json.NewDecoder(bytes.NewReader(raw)), 0)
	in := asObj(value)
	if err != nil || in == nil {
		return preview, errors.New("invalid route preview input")
	}
	j := job{target: "singbox", cfg: in.ensure("config"), overlay: in.ensure("overlay"), nodes: in.objects("proxies"), meta: newObj()}
	j.overlay.del("_ra_rules_prepend")
	origins := routeOrigins{}
	origins.record(j.overlay.arr("route_prepend_rules"), "overlay", "overlay_prepend")
	origins.record(j.cfg.sub("route").arr("rules"), "native", "native_route")
	doc := j.buildSingbox(in.get("compat"), in.sub("remote_access"), nil, origins)
	route := doc.sub("route")
	preview.Final = route.s("final")
	preview.RuleSets = map[string]map[string]any{}
	preview.Geosite = map[string]string{}
	for _, def := range route.objects("rule_set") {
		tag := def.s("tag")
		preview.RuleSets[tag] = plainRule(def)
		if category := j.geositeCategory(def); category != "" {
			preview.Geosite[tag] = category
		}
	}
	for _, r := range route.objects("rules") {
		origin, ok := origins[r]
		if !ok {
			// Only sniff insertion (including legacy inbound adaptation) and
			// the managed ACL can add new objects after the policy split.
			switch {
			case r.s("action") == "sniff":
				origins.builtin("builtin_sniff", r)
			case in.sub("remote_access").yes("enabled"):
				origins.builtin("remote_access_acl", r)
			default:
				fail("missing route provenance")
			}
			origin = origins[r]
		}
		origin.Rule = plainRule(r)
		preview.Rules = append(preview.Rules, origin)
	}
	return preview, nil
}

func plainRule(rule obj) map[string]any {
	var result map[string]any
	if json.Unmarshal(encode(rule, false), &result) != nil {
		fail("invalid route rule")
	}
	return result
}

// A native definition may use an arbitrary tag. Only the actual indexed
// source (including the configured mirror) identifies a geosite category.
func (j job) geositeCategory(def obj) string {
	if def.s("type") != "remote" {
		return ""
	}
	raw := def.s("url")
	name := raw[strings.LastIndexByte(raw, '/')+1:]
	category, ok := strings.CutSuffix(name, ".srs")
	if !ok || category == "" {
		return ""
	}
	_, urls := j.source(newObj("type", "geosite", "category", category))
	if raw == urls[0] || raw == j.github(urls[0], j.downloadDetour()) {
		return category
	}
	return ""
}
