package compiler

import (
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/pkg/render"
)

type matchState uint8

const (
	matchFalse matchState = iota
	matchUnknown
	matchTrue
)

// Keep the evidence for the decisive predicate, or the first unknown one.
type ruleMatch struct {
	state        matchState
	field, value string
	indexed      bool
}

func unknown(reason string) ruleMatch {
	return ruleMatch{state: matchUnknown, field: reason}
}

func (m ruleMatch) and(n ruleMatch) ruleMatch {
	if n.state < m.state || m.state == matchTrue && (m.field == "" || n.indexed) {
		return n
	}
	return m
}

func (m ruleMatch) or(n ruleMatch) ruleMatch {
	if n.state > m.state || m.state == matchFalse && m.field == "" {
		return n
	}
	return m
}

type domainMatcher struct {
	host               string
	ip, sourceAddr     netip.Addr
	preview            render.SingboxRoutePreview
	geosite            func(string) (bool, string)
	headless, sourceIP bool
}

func (m domainMatcher) domain(key, raw string) ruleMatch {
	result := ruleMatch{field: key, value: raw}
	if m.ip.IsValid() {
		return result
	}
	value := strings.ToLower(strings.TrimSpace(raw))
	var ok bool
	switch key {
	case "domain":
		ok = m.host == strings.TrimSuffix(value, ".")
	case "domain_suffix":
		value = strings.TrimSuffix(value, ".")
		if strings.HasPrefix(value, ".") {
			ok = strings.HasSuffix(m.host, value)
		} else {
			ok = m.host == value || strings.HasSuffix(m.host, "."+value)
		}
	case "domain_keyword":
		ok = value != "" && strings.Contains(m.host, value)
	case "domain_regex":
		re, err := regexp.Compile(raw)
		if err != nil {
			return unknown("domain_regex 无效")
		}
		ok = re.MatchString(m.host)
	}
	if ok {
		result.state = matchTrue
	}
	return result
}

func matchCIDR(key string, v any, addr netip.Addr) ruleMatch {
	if !addr.IsValid() {
		return unknown(key)
	}
	result := ruleMatch{field: key}
	for _, cidr := range api.Strings(v) {
		prefix, err := netip.ParsePrefix(cidr)
		if ip, e := netip.ParseAddr(cidr); e == nil {
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		} else if err != nil {
			result = unknown(key)
			continue
		}
		if prefix.Contains(addr) {
			return ruleMatch{state: matchTrue, field: key, value: cidr}
		}
	}
	return result
}

func (m domainMatcher) destination(key string, v any) ruleMatch {
	switch key {
	case "ip_is_private":
		result := ruleMatch{field: key, value: "true"}
		if m.ip.IsValid() && (m.ip.IsPrivate() || !m.ip.IsGlobalUnicast()) {
			result.state = matchTrue
		}
		return result
	case "ip_cidr":
		return matchCIDR(key, v, m.ip)
	case "geoip", "geosite":
		return unknown(key)
	}
	values := api.Arr(v)
	if values == nil {
		values = []any{v}
	}
	var result ruleMatch
	for _, item := range values {
		raw, ok := item.(string)
		if !ok {
			result = result.or(unknown(key))
			continue
		}
		result = result.or(m.domain(key, raw))
		if result.state == matchTrue {
			break
		}
	}
	return result
}

// sing-box combines destination domains and IPs in one OR group. Source,
// port and other constraints must also hold. A single non-inverted default
// rule in a rule-set contributes its fields to these same groups.
// https://sing-box.sagernet.org/en/docs/configuration/route/rule/
type matchGroups struct {
	dest     ruleMatch
	hasDest  bool
	required ruleMatch
}

func (g matchGroups) result() ruleMatch {
	if g.hasDest {
		return g.dest.and(g.required)
	}
	return g.required
}

func (g matchGroups) empty() bool { return !g.hasDest && g.required.field == "" }

func (m domainMatcher) fields(r api.M) matchGroups {
	g := matchGroups{required: ruleMatch{state: matchTrue}}
	// Stable iteration makes match details and uncertainty reasons deterministic.
	for _, key := range slices.Sorted(maps.Keys(r)) {
		v := r[key]
		if a := api.Arr(v); a != nil && len(a) == 0 || v == nil || v == false {
			continue
		}
		switch key {
		case "type", "invert", "action", "outbound", "rule_set", "rule_set_ip_cidr_match_source", "rule_set_ipcidr_match_source",
			"method", "no_drop", "override_address", "override_port", "network_strategy", "fallback_delay",
			"udp_disable_domain_unmapping", "udp_connect", "udp_timeout", "tls_fragment", "tls_fragment_fallback_delay", "tls_record_fragment":
			continue
		case "source_ip_cidr":
			g.required = g.required.and(matchCIDR(key, v, m.sourceAddr))
			continue
		case "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_is_private", "ip_cidr", "geoip", "geosite":
			if key == "ip_cidr" && m.sourceIP {
				g.required = g.required.and(matchCIDR("source_ip_cidr", v, m.sourceAddr))
			} else {
				g.hasDest = true
				if g.dest.state != matchTrue {
					g.dest = g.dest.or(m.destination(key, v))
				}
			}
			continue
		case "protocol", "inbound":
			list := api.Strings(v)
			if len(list) == 1 && (key == "protocol" && list[0] == "dns" || key == "inbound" && list[0] == "dns-in") {
				g.required = ruleMatch{field: key, value: list[0]}
				return g
			}
		case "clash_mode":
			mode := strings.ToLower(api.Str(v))
			if mode == "direct" || mode == "global" {
				g.required = ruleMatch{field: key, value: mode}
				return g
			}
			if mode == "rule" {
				g.required = g.required.and(ruleMatch{state: matchTrue, field: key, value: mode})
				continue
			}
		}
		g.required = g.required.and(unknown(key))
	}
	return g
}

func (m domainMatcher) ruleSet(tag string, outer matchGroups, sourceIP bool) ruleMatch {
	// Headless rules may contain logical children, but no further rule-set
	// references. Reject cycles even in a malformed, unpublished draft.
	if m.headless {
		return outer.result().and(unknown(tag))
	}
	m.headless, m.sourceIP = true, sourceIP
	def := m.preview.RuleSets[tag]
	if category := m.preview.Geosite[tag]; category != "" {
		result := unknown(tag)
		if loaded, hit := m.geosite(category); loaded {
			result = ruleMatch{indexed: true, field: "geosite", value: category}
			if hit != "" {
				result.state = matchTrue
				result.value += "（geosite.dat 索引命中 " + hit + "）"
			}
		}
		outer.hasDest = true
		outer.dest = outer.dest.or(result)
		return outer.result()
	}
	if typ := api.S(def, "type"); def == nil || typ != "" && typ != "inline" {
		// Opaque sets may add destinations or impose other constraints.
		return outer.required.and(unknown(tag))
	}
	children := api.Arr(def["rules"])
	if len(children) == 1 {
		child := api.Obj(children[0])
		if child != nil && child["invert"] != true && child["rule_set"] == nil && (child["type"] == nil || child["type"] == "default") {
			inner := m.fields(child)
			if inner.empty() {
				return unknown("rules")
			}
			outer.hasDest = outer.hasDest || inner.hasDest
			outer.dest = outer.dest.or(inner.dest)
			outer.required = outer.required.and(inner.required)
			return outer.result()
		}
	}
	return outer.result().and(m.logical("or", children))
}

func (m domainMatcher) logical(mode string, children []any) ruleMatch {
	if len(children) == 0 || mode != "and" && mode != "or" {
		return unknown("rules")
	}
	result := ruleMatch{state: matchFalse}
	if mode == "and" {
		result.state = matchTrue
	}
	for _, child := range children {
		next := m.match(api.Obj(child))
		if mode == "and" {
			result = result.and(next)
			if result.state == matchFalse {
				break
			}
		} else {
			result = result.or(next)
			if result.state == matchTrue {
				break
			}
		}
	}
	return result
}

func (m domainMatcher) match(r api.M) ruleMatch {
	if r == nil {
		return unknown("rules")
	}
	var result ruleMatch
	switch api.S(r, "type") {
	case "logical":
		result = m.logical(api.S(r, "mode"), api.Arr(r["rules"]))
	case "", "default":
		g := m.fields(r)
		tags := api.Strings(r["rule_set"])
		if m.headless && g.empty() && len(tags) == 0 {
			return unknown("rules")
		}
		if len(tags) == 0 || g.required.state == matchFalse {
			result = g.result()
			if r["rule_set"] != nil && len(tags) == 0 {
				result = result.and(unknown("rule_set"))
			}
		} else {
			source := r["rule_set_ip_cidr_match_source"] == true || r["rule_set_ipcidr_match_source"] == true
			for _, tag := range tags {
				result = result.or(m.ruleSet(tag, g, source))
				if result.state == matchTrue {
					break
				}
			}
		}
	default:
		return unknown("type")
	}
	if r["invert"] == true && result.state != matchUnknown {
		if result.state == matchTrue {
			result.state = matchFalse
		} else {
			result.state = matchTrue
		}
	}
	return result
}
