package remoteaccess

import (
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"policygate/gateway/internal/panel/api"
)

func defaults() M {
	return M{
		"schema_version":  1,
		"revision":        0,
		"enabled":         false,
		"mode":            "external",
		"fqdn":            "",
		"families":        []any{"ipv4"},
		"ddns_enabled":    true,
		"ddns_ttl":        600,
		"ddns_ip_source":  "public_probe",
		"ddns_unifi_wan":  "",
		"cert_source":     M{"external_chain_relpath": "", "external_key_relpath": "", "provider": "", "zone": "", "record_id": "", "account_ref": "", "environment": "staging"},
		"endpoints":       []any{},
		"grants":          []any{},
		"legacy_takeover": M{"taken_over": false, "source_tag": "", "source_protocol": "", "source_fingerprint": "", "strategy": "", "taken_over_at": nil, "suppress_legacy_inbound": true},
	}
}

func strict(dst, src M) bool {
	if src == nil {
		return false
	}
	for k, v := range src {
		orig, ok := dst[k]
		if !ok {
			return false
		}
		switch x := orig.(type) {
		case M:
			if !strict(x, obj(v)) {
				return false
			}
			continue
		case bool:
			if _, ok := v.(bool); !ok {
				return false
			}
		case int:
			if n, ok := v.(float64); !ok || n != float64(int(n)) {
				return false
			}
		case string:
			if _, ok := v.(string); !ok || v != api.Str(v) {
				return false
			}
		case []any:
			if arr(v) == nil {
				return false
			}
		}
		dst[k] = v
	}
	return true
}

func one(x any, vs ...string) bool { s, ok := x.(string); return ok && slices.Contains(vs, s) }
func clean(x string) bool {
	return strings.IndexFunc(x, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

var uuidRE = regexp.MustCompile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func compatible(doc M, proto any) bool {
	raw := str(doc, "secret")
	if raw == "" || raw != doc["secret"] || !clean(raw) || strings.ContainsAny(raw, ",=") {
		return false
	}
	if proto == "vmess" {
		return (str(doc, "protocol") == "" || doc["protocol"] == "vmess") && uuidRE.MatchString(raw)
	}
	return one(proto, "trojan", "hysteria2", "anytls") && doc["protocol"] != "vmess" && len(raw) >= 16
}

func legacyProtocol(p any) bool {
	return one(strings.ToLower(api.Str(p)), "vmess", "trojan", "hysteria2", "anytls")
}

func effectiveLegacyProtocol(lt M) string {
	p := strings.ToLower(str(lt, "source_protocol"))
	if p == "" {
		return "vmess"
	}
	return p
}

var legacyTag = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
var legacyDigest = regexp.MustCompile("^[a-f0-9]{64}$")
var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var endpointID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,31}$")
var grantID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,47}$")
var wanID = regexp.MustCompile("^wan[1-9][0-9]?$")

func domain(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) < 2 || len(name) > 253 || strings.Trim(parts[len(parts)-1], "0123456789") == "" {
		return false
	}
	for _, p := range parts {
		if !label.MatchString(p) {
			return false
		}
	}
	return true
}

func validPort(x any) bool {
	n, ok := x.(float64)
	return ok && n >= 1 && n <= 65535 && n == float64(int(n))
}

func portInts(v any) []int {
	if xs, ok := v.([]int); ok {
		return xs
	}
	var out []int
	for _, x := range arr(v) {
		if p := num(x); p > 0 {
			out = append(out, p)
		}
	}
	return out
}

var forbidden = []string{
	"0.0.0.0/8",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"::ffff:0:0/96",
	"64:ff9b::/96",
	"fe80::/10",
	"ff00::/8",
	"fd00:ec2::254/128",
}

func overlaps(p netip.Prefix, nets []string) bool {
	for _, n := range nets {
		if p.Overlaps(netip.MustParsePrefix(n)) {
			return true
		}
	}
	return false
}

func normalize(c, b, old M) bool {
	if b["legacy_takeover"] == nil {
		delete(b, "legacy_takeover")
	}
	if _, ok := b["revision"]; ok || !strict(c, b) || num(c["schema_version"]) != 1 ||
		!one(c["mode"], "external", "managed") || !one(c["ddns_ip_source"], "public_probe", "unifi_wan") ||
		num(c["ddns_ttl"]) < 60 || num(c["ddns_ttl"]) > 86400 {
		return false
	}
	enabled := c["enabled"] == true
	fq := strings.ToLower(str(c, "fqdn"))
	if (enabled || fq != "") && !domain(fq) {
		return false
	}
	c["fqdn"] = fq
	wan := strings.ToLower(str(c, "ddns_unifi_wan"))
	if (wan != "" || enabled && c["mode"] == "managed" && c["ddns_enabled"] == true && c["ddns_ip_source"] == "unifi_wan") && !wanID.MatchString(wan) {
		return false
	}
	c["ddns_unifi_wan"] = wan
	cert := obj(c["cert_source"])
	if !one(cert["environment"], "staging", "production") || !one(cert["provider"], "", "cloudflare", "alidns", "tencentcloud") {
		return false
	}
	for k, v := range cert {
		s := api.Str(v)
		if !clean(s) || strings.Contains(s, "\\") || strings.HasSuffix(k, "relpath") && s != "" && (!fs.ValidPath(s) ||
			s == ".") || !strings.HasSuffix(k, "relpath") && len(s) > 128 {
			return false
		}
	}
	takeover := obj(c["legacy_takeover"])
	tag, fp := str(takeover, "source_tag"), strings.ToLower(str(takeover, "source_fingerprint"))
	proto := strings.ToLower(str(takeover, "source_protocol"))
	if tag != "" && (!legacyTag.MatchString(tag) || strings.HasPrefix(strings.ToLower(tag), "ra-")) ||
		proto != "" && !legacyProtocol(proto) ||
		fp != "" && !legacyDigest.MatchString(fp) ||
		!one(takeover["strategy"], "", "isomorphic_takeover", "parallel_migration") ||
		takeover["taken_over_at"] != nil && date(takeover["taken_over_at"]).IsZero() {
		return false
	}
	takeover["source_protocol"] = proto
	takeover["source_fingerprint"] = fp
	if b["legacy_takeover"] == nil || !enabled && takeover["taken_over"] != true && obj(old["legacy_takeover"])["taken_over"] == true {
		c["legacy_takeover"] = old["legacy_takeover"]
	} else if takeover["taken_over"] == true {
		if tag == "" || fp == "" {
			return false
		}
		if takeover["taken_over_at"] == nil {
			takeover["taken_over_at"] = now()
		}
	}
	families := api.Strings(c["families"])
	if len(families) != len(arr(c["families"])) || enabled && (len(families) == 0 || len(arr(c["endpoints"])) == 0) {
		return false
	}
	for _, f := range families {
		if !one(f, "ipv4", "ipv6") {
			return false
		}
	}
	c["families"] = api.Unique(families)
	seen := map[string]bool{}
	for i, v := range arr(c["endpoints"]) {
		ep := M{
			"id":                    "",
			"protocol":              "trojan",
			"bind_address":          "",
			"listen_port":           0,
			"public_port":           nil,
			"family":                "ipv4",
			"scope":                 "lan_only",
			"allow_domain_targets":  false,
			"lan_cidrs":             []any{},
			"allowed_ports":         []any{},
			"allowed_gateway_ports": []any{},
		}
		if !strict(ep, obj(v)) {
			return false
		}
		id := str(ep, "id")
		bind, e := netip.ParseAddr(str(ep, "bind_address"))
		port := num(ep["listen_port"])
		key := fmt.Sprint(ep["family"], ":", ep["protocol"] == "hysteria2", ":", port)
		if !endpointID.MatchString(id) || strings.HasPrefix(id, "ra-") || seen[id] || seen[key] ||
			!one(ep["protocol"], "trojan", "vmess", "hysteria2", "anytls") || !one(ep["scope"], "lan_only", "lan_direct_exit") ||
			!one(ep["family"], "ipv4", "ipv6") || len(families) > 0 && !slices.Contains(families, str(ep, "family")) || e != nil ||
			bind.Zone() != "" || bind.Is4In6() || !bind.IsGlobalUnicast() || overlaps(netip.PrefixFrom(bind, bind.BitLen()), forbidden) ||
			bind.Is4() != (ep["family"] == "ipv4") || !validPort(ep["listen_port"]) || port == 53 || port == 8080 {
			return false
		}
		seen[id] = true
		seen[key] = true
		ep["bind_address"] = bind.String()
		ep["public_port"] = api.Default(ep["public_port"], ep["listen_port"])
		if !validPort(ep["public_port"]) || num(ep["public_port"]) == 53 {
			return false
		}
		cidrs := []string{}
		for _, x := range arr(ep["lan_cidrs"]) {
			p, e := netip.ParsePrefix(api.Str(x))
			if e != nil || p.Masked() != p || overlaps(p, forbidden) {
				return false
			}
			cidrs = append(cidrs, p.String())
		}
		if enabled && len(cidrs) == 0 {
			return false
		}
		ep["lan_cidrs"] = api.Unique(cidrs)
		ports := []int{}
		for _, x := range arr(ep["allowed_ports"]) {
			if !validPort(x) {
				return false
			}
			ports = append(ports, num(x))
		}
		slices.Sort(ports)
		ep["allowed_ports"] = slices.Compact(ports)
		gwPorts := []int{}
		for _, x := range arr(ep["allowed_gateway_ports"]) {
			if !validPort(x) {
				return false
			}
			gwPorts = append(gwPorts, num(x))
		}
		slices.Sort(gwPorts)
		ep["allowed_gateway_ports"] = slices.Compact(gwPorts)
		arr(c["endpoints"])[i] = ep
	}
	seen = map[string]bool{}
	for i, v := range arr(c["grants"]) {
		g := M{"id": "", "device_id": "", "targets": []any{}, "endpoint_id": "", "opaque_user_id": "", "credential_ref": "", "enabled": true, "expires_at": nil}
		if !strict(g, obj(v)) || find(c, "endpoints", str(g, "endpoint_id")) == nil || !api.Device(str(g, "device_id")) ||
			g["expires_at"] != nil && date(g["expires_at"]).IsZero() {
			return false
		}
		g["device_id"] = strings.ToLower(str(g, "device_id"))
		targets := api.Strings(g["targets"])
		if len(targets) == 0 || len(targets) != len(arr(g["targets"])) {
			return false
		}
		for _, t := range targets {
			if !one(t, "clash", "surge") {
				return false
			}
		}
		g["targets"] = api.Unique(targets)
		id := api.Or(str(g, "id"), "grant-"+api.ID())
		if !grantID.MatchString(id) {
			return false
		}
		g["id"] = id
		prev := find(old, "grants", id)
		for field, prefix := range map[string]string{"opaque_user_id": "ra-u-", "credential_ref": "cred-"} {
			ref := api.Or(str(g, field), str(prev, field), prefix+api.ID()+api.ID()[:4])
			if !refRE.MatchString(ref) {
				return false
			}
			g[field] = ref
		}
		for _, k := range []string{"id", "opaque_user_id", "credential_ref"} {
			key := k + ":" + str(g, k)
			if seen[key] {
				return false
			}
			seen[key] = true
		}
		arr(c["grants"])[i] = g
	}
	return true
}

func missing(c M) bool {
	cert := obj(c["cert_source"])
	return c["enabled"] == true && c["mode"] == "external" && (str(cert, "external_chain_relpath") == "" || str(cert, "external_key_relpath") == "")
}

// SuppressesLegacy requires the exact inbound approved by the takeover.
func SuppressesLegacy(lt, in M) bool {
	proto := effectiveLegacyProtocol(lt)
	return lt["taken_over"] == true && lt["suppress_legacy_inbound"] == true &&
		legacyProtocol(proto) &&
		str(in, "tag") != "" && in["tag"] == lt["source_tag"] &&
		strings.EqualFold(str(in, "type"), proto) &&
		digest([]byte(canonical(in))) == lt["source_fingerprint"]
}

func (a *Service) forbiddenGatewayPorts(c, overlay M) map[int]bool {
	ports := map[int]bool{53: true, 1053: true, 7890: true, 7895: true, 9095: true}
	add := func(p int) {
		if p >= 1 && p <= 65535 {
			ports[p] = true
		}
	}
	addHostPort := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if u, e := url.Parse(raw); e == nil && u.Hostname() != "" {
			if u.Port() != "" {
				add(num(u.Port()))
			} else if strings.EqualFold(u.Scheme, "http") {
				add(80)
			} else if strings.EqualFold(u.Scheme, "https") {
				add(443)
			}
			return
		}
		if _, p, e := net.SplitHostPort(raw); e == nil && p != "" {
			add(num(p))
		}
	}
	rt := a.Runtime()
	addHostPort(rt.GatewayCtlURL)
	addHostPort(rt.GatewayAPIURL)
	addHostPort(str(obj(obj(overlay["experimental"])["clash_api"]), "external_controller"))
	for _, envKey := range []string{"GATEWAY_DNS_PORT", "GATEWAY_TPROXY_PORT"} {
		if p, err := strconv.Atoi(strings.TrimSpace(os.Getenv(envKey))); err == nil {
			add(p)
		}
	}
	if b := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_BUILTIN_DNS_ENABLED"))); b == "1" || b == "true" {
		addHostPort(os.Getenv("GATEWAY_BUILTIN_DNS_LISTEN"))
	}
	lt := obj(c["legacy_takeover"])
	for _, v := range arr(overlay["inbounds"]) {
		in := obj(v)
		if SuppressesLegacy(lt, in) {
			continue
		}
		add(num(in["listen_port"]))
	}
	for _, v := range arr(c["endpoints"]) {
		add(num(obj(v)["listen_port"]))
	}
	return ports
}

func (a *Service) validate(c, policy, overlay M) string {
	if missing(c) {
		return "RA_CERT_MISSING"
	}
	ports := map[int]bool{53: true, 8080: true, 7895: true, 1053: true, 7890: true, 9095: true}
	if u, e := url.Parse(a.Runtime().GatewayCtlURL); e == nil {
		ports[num(u.Port())] = true
	}
	_, port, _ := net.SplitHostPort(str(obj(obj(overlay["experimental"])["clash_api"]), "external_controller"))
	ports[num(port)] = true
	lt := obj(c["legacy_takeover"])
	taken := false
	for _, v := range arr(overlay["inbounds"]) {
		in := obj(v)
		tag := str(in, "tag")
		if lt["taken_over"] == true && lt["suppress_legacy_inbound"] == true && tag != "" && tag == lt["source_tag"] {
			if taken || !SuppressesLegacy(lt, in) {
				return "RA_LEGACY_TAKEOVER_MISMATCH"
			}
			taken = true
			continue
		}
		if strings.HasPrefix(tag, "ra-") {
			return "RA_OVERLAY_CONFLICT"
		}
		ports[num(in["listen_port"])] = true
	}
	for _, v := range arr(overlay["outbounds"]) {
		if one(obj(v)["tag"], "ra-lan", "ra-exit") {
			return "RA_OVERLAY_CONFLICT"
		}
	}
	for _, rules := range []any{overlay["route_prepend_rules"], obj(overlay["route"])["rules"]} {
		for _, v := range arr(rules) {
			rule := obj(v)
			if one(rule["outbound"], "ra-lan", "ra-exit") {
				return "RA_OVERLAY_CONFLICT"
			}
			for _, tag := range api.Strings(rule["inbound"]) {
				if strings.HasPrefix(tag, "ra-") {
					return "RA_OVERLAY_CONFLICT"
				}
			}
		}
	}
	for _, v := range arr(c["endpoints"]) {
		if ports[num(obj(v)["listen_port"])] {
			return "RA_OVERLAY_CONFLICT"
		}
	}
	gwForbidden := a.forbiddenGatewayPorts(c, overlay)
	for _, v := range arr(c["endpoints"]) {
		ep := obj(v)
		if ep["allow_domain_targets"] == true && ep["scope"] != "lan_direct_exit" {
			return "RA_EXIT_DOMAIN_SCOPE_INVALID"
		}
		for _, p := range portInts(ep["allowed_gateway_ports"]) {
			if gwForbidden[p] {
				return "RA_GATEWAY_PORT_FORBIDDEN"
			}
		}
	}
	for _, v := range arr(c["grants"]) {
		g := obj(v)
		allowed := map[string]bool{}
		for id, x := range obj(policy["devices"]) {
			if strings.EqualFold(id, str(g, "device_id")) {
				for _, client := range api.Strings(obj(x)["clients"]) {
					if strings.EqualFold(client, "surge") {
						allowed["surge"] = true
					} else {
						allowed["clash"] = true
					}
				}
			}
		}
		for _, t := range api.Strings(g["targets"]) {
			if !allowed[t] {
				return "RA_VALIDATION_FAILED"
			}
		}
	}
	return ""
}

func (a *Service) put(b M, h string) (M, *api.Failure) {
	a.ConfigWrite.Lock()
	defer a.ConfigWrite.Unlock()
	a.Remote.Lock()
	defer a.Remote.Unlock()
	old := a.load("draft")
	if old == nil {
		return storage()
	}
	h = strings.TrimSpace(h)
	if h == "" && b["expected_revision"] == nil {
		return failure(428, "RA_PRECONDITION_REQUIRED")
	}
	rev := num(old["revision"])
	if h != "" {
		h = strings.TrimSpace(strings.TrimPrefix(h, "W/"))
		if len(h) >= 2 && h[0] == '"' && h[len(h)-1] == '"' {
			h = h[1 : len(h)-1]
		}
		n, e := strconv.Atoi(h)
		if e != nil || n != rev || strings.HasPrefix(h, "+") {
			return failure(412, "RA_REVISION_CONFLICT")
		}
	}
	if x := b["expected_revision"]; x != nil && x != float64(rev) {
		return failure(412, "RA_REVISION_CONFLICT")
	}
	delete(b, "expected_revision")
	c := defaults()
	if !normalize(c, b, old) {
		return invalid()
	}
	c["revision"] = rev + 1
	if missing(c) {
		return failure(422, "RA_CERT_MISSING")
	}
	if c["enabled"] == true {
		if a.Config.AdminToken == "" {
			return failure(403, "RA_ADMIN_AUTH_REQUIRED")
		}
		if !local(a.Drivers.Current()) {
			return failure(409, a.blockCode())
		}
	}
	p, _, e := a.Policy()
	o, err := a.LoadOverlay()
	if e != nil || err != nil {
		return invalid()
	}
	if code := a.validate(c, p, o); code != "" {
		return failure(422, code)
	}
	r := a.load("revocations")
	for _, v := range arr(c["grants"]) {
		g := obj(v)
		if g["enabled"] == true && revoked(g, r) {
			return failure(409, "RA_GRANT_REVOKED_OR_INACTIVE")
		}
		proto := find(c, "endpoints", str(g, "endpoint_id"))["protocol"]
		ref := str(g, "credential_ref")
		doc := a.load("credentials/" + ref)
		if doc != nil && doc["grant_id"] == g["id"] && doc["opaque_user_id"] == g["opaque_user_id"] && compatible(doc, proto) {
			continue
		}
		if doc != nil {
			ref = "cred-" + api.ID() + api.ID()[:4]
			g["credential_ref"] = ref
		}
		raw := secret()
		if proto == "vmess" {
			raw = uuid()
		}
		doc = api.Copy(g, "opaque_user_id", "credential_ref")
		maps.Copy(doc, M{
			"grant_id":          g["id"],
			"protocol":          proto,
			"secret":            raw,
			"fingerprint_short": digest([]byte("policygate:ra:cred-fp:v1:" + raw))[:12],
			"created_at":        now(),
		})
		if a.save("credentials/"+ref, doc) != nil {
			return storage()
		}
	}
	if a.save("draft", c) != nil {
		return storage()
	}
	return a.state(nil), nil
}
