package remoteaccess

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

const (
	prefix           = "/v1/remote-access/"
	commitTimeout    = 90 * time.Second
	reconcileTimeout = 15 * time.Second
)

var uncertain = errors.New("RA_PUBLISH_UNCERTAIN_LOCKED")
var denied = errors.New("RA_REVOKED_CREDENTIAL_IN_ARTIFACT")

type Plan struct {
	Tailscale                          Tailscale `json:"-"`
	Config, Server, Binding, rev, base M
	Devices                            map[string]M
	scope                              map[string][]M
	secrets                            map[string]map[string]bool
	driver                             gwdriver.GatewayController
	settings                           uint64
	prior                              M
	leaf                               string
	useActive                          bool
}

func (a *Service) preflight(ctx context.Context, d gwdriver.GatewayController, c, o M, stage bool) (M, M) {
	if !local(d) {
		return M{"ok": false, "error_code": "RA_UDS_TRANSPORT_REQUIRED"}, nil
	}
	b := api.Copy(c, "mode", "fqdn")
	maps.Copy(b, api.Copy(obj(c["cert_source"]), "external_chain_relpath", "external_key_relpath"))
	binding := maps.Clone(b)
	eps := []M{}
	for _, v := range arr(c["endpoints"]) {
		eps = append(eps, api.Copy(obj(v), "id", "protocol", "bind_address", "listen_port", "family", "scope", "allow_domain_targets"))
	}
	b["endpoints"] = eps
	lt := obj(c["legacy_takeover"])
	for _, v := range arr(o["inbounds"]) {
		ib := obj(v)
		if SuppressesLegacy(lt, ib) {
			b["legacy_takeover"] = M{
				"taken_over":              true,
				"source_tag":              ib["tag"],
				"source_protocol":         effectiveLegacyProtocol(lt),
				"source_bind_address":     ib["listen"],
				"source_listen_port":      ib["listen_port"],
				"suppress_legacy_inbound": true,
			}
			break
		}
	}
	path := "preflight"
	b["install_cert"] = stage
	if c["mode"] == "managed" && stage {
		cert := a.production(str(c, "fqdn"))
		if cert == nil {
			return M{"ok": false, "error_code": "RA_ACME_PRODUCTION_CERT_REQUIRED"}, nil
		}
		path = "certs/stage-managed"
		maps.Copy(cert, api.Copy(b, "endpoints", "legacy_takeover"))
		b = cert
		binding = M{"mode": "managed", "fqdn": c["fqdn"], "source_generation": b["source_generation"]}
	}
	out, e := d.Call(ctx, "POST", prefix+path, b)
	if e != nil || out == nil {
		if _, ok := messages[str(out, "error_code")]; ok {
			return out, nil
		}
		return M{"ok": false, "error_code": "RA_CERT_INVALID"}, nil
	}
	gen := api.Or(str(out, "candidate_generation"), str(out, "cert_generation"))
	if gen == "" || out["ok"] != true {
		return out, nil
	}
	binding["generation"] = gen
	return out, binding
}

func (a *Service) protected(c, o M) []string {
	ips := []string{}
	add := func(x string) {
		if u, e := url.Parse(x); e == nil && u.Hostname() != "" {
			x = u.Hostname()
		} else if h, _, e := net.SplitHostPort(x); e == nil {
			x = h
		}
		if ip, e := netip.ParseAddr(x); e == nil && !ip.IsUnspecified() {
			ips = append(ips, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	for _, v := range arr(c["endpoints"]) {
		add(str(obj(v), "bind_address"))
	}
	for _, v := range arr(o["inbounds"]) {
		add(str(obj(v), "listen"))
	}
	add(str(obj(obj(o["experimental"])["clash_api"]), "external_controller"))
	add(os.Getenv("GATEWAY_LAN_IP"))
	add(os.Getenv("GATEWAY_PBR_GW"))
	rt := a.Runtime()
	add(rt.GatewayAPIURL)
	add(rt.GatewayCtlURL)
	return api.Unique(ips)
}

func (a *Service) gatewayHostCIDRs() []string {
	raw := strings.TrimSpace(os.Getenv("GATEWAY_LAN_IP"))
	if raw == "" {
		return nil
	}
	if u, e := url.Parse(raw); e == nil && u.Hostname() != "" {
		raw = u.Hostname()
	} else if h, _, e := net.SplitHostPort(raw); e == nil {
		raw = h
	}
	ip, e := netip.ParseAddr(raw)
	if e != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() {
		return nil
	}
	p := netip.PrefixFrom(ip, ip.BitLen())
	if overlaps(p, forbidden) {
		return nil
	}
	return []string{p.String()}
}

func (a *Service) Prepare(ctx context.Context, active bool, policy M) (*Plan, error) {
	a.Reconcile(ctx)
	a.Live.RLock()
	a.Remote.RLock()
	base, rev, c := a.load("active"), a.load("revocations"), a.load("draft")
	if active {
		c = obj(base["config"])
	}
	intent := a.load("intent")
	locked := pending(intent)
	private := a.PrivateIsolation()
	a.Remote.RUnlock()
	a.Live.RUnlock()
	if intent == nil || locked && active || base == nil || c == nil || !validRev(rev) {
		return nil, uncertain
	}
	if base["emergency_disabled"] == true && (active || c["enabled"] == true) {
		return nil, errors.New("RA_EMERGENCY_DISABLED_LOCKED")
	}
	if !private && c["enabled"] != true && obj(c["legacy_takeover"])["taken_over"] != true {
		return nil, nil
	}
	if a.Config.AdminToken == "" {
		return nil, errors.New("RA_ADMIN_AUTH_REQUIRED")
	}
	p := &Plan{Config: c, rev: rev, base: base, Devices: map[string]M{}, scope: map[string][]M{}, secrets: map[string]map[string]bool{}, settings: a.Settings.Generation(), driver: a.Drivers.Current()}
	p.useActive = active
	if locked {
		p.prior = intent
	}
	if !local(p.driver) {
		return nil, errors.New(api.Or(a.blockCode(), "RA_UDS_TRANSPORT_REQUIRED"))
	}
	o, e := a.LoadOverlay()
	if e != nil {
		return nil, uncertain
	}
	if code := a.validate(c, policy, o); code != "" {
		return nil, errors.New(code)
	}
	var pre M
	if c["enabled"] == true {
		pre, p.Binding = a.preflight(ctx, p.driver, c, o, true)
		if p.Binding == nil {
			return nil, errors.New(api.Or(str(pre, "error_code"), "RA_CERT_INVALID"))
		}
		if c["mode"] == "managed" {
			m := a.current("acme/production", str(c, "fqdn"))
			p.leaf = str(m, "leaf_sha256")
			if p.leaf == "" || pre["leaf_sha256"] != p.leaf || p.Binding["source_generation"] != m["generation"] {
				return nil, errors.New("RA_ACME_PRODUCTION_CERT_REQUIRED")
			}
		}
	}
	strip := []M{}
	lt := obj(c["legacy_takeover"])
	if lt["taken_over"] == true && lt["suppress_legacy_inbound"] == true {
		strip = append(strip, M{"tag": lt["source_tag"], "type": effectiveLegacyProtocol(lt), "source_fingerprint": lt["source_fingerprint"]})
	}
	users := map[string][]M{}
	eps := []M{}
	for _, v := range arr(c["grants"]) {
		g := obj(v)
		if c["enabled"] != true || g["enabled"] != true {
			continue
		}
		if revoked(g, rev) {
			return nil, denied
		}
		if !eligible(g, rev) {
			continue
		}
		ref := str(g, "credential_ref")
		if !refRE.MatchString(ref) {
			return nil, denied
		}
		doc := a.load("credentials/" + ref)
		raw := str(doc, "secret")
		id := str(g, "endpoint_id")
		ep := find(c, "endpoints", id)
		if doc["grant_id"] != g["id"] || doc["opaque_user_id"] != g["opaque_user_id"] || ep == nil || !compatible(doc, ep["protocol"]) {
			return nil, errors.New("RA_CREDENTIAL_PROTOCOL_MISMATCH")
		}
		users[id] = append(users[id], M{"name": g["opaque_user_id"], "secret": raw})
		if p.secrets[raw] != nil {
			return nil, denied
		}
		p.secrets[raw] = map[string]bool{"singbox": true}
		for _, target := range api.Strings(g["targets"]) {
			k := str(g, "device_id") + ":" + target
			entry := p.Devices[k]
			if entry == nil {
				entry = M{"device": g["device_id"], "fqdn": c["fqdn"]}
				p.Devices[k] = entry
			}
			client := api.Copy(ep, "id", "protocol", "family", "scope", "lan_cidrs")
			client["port"] = ep["public_port"]
			client["proxy_name"] = "Home-" + id
			client["secret"] = raw
			entry["endpoints"] = append(arr(entry["endpoints"]), client)
			p.secrets[raw]["device:"+k] = true
			p.scope[k] = append(p.scope[k], M{"grant_id": g["id"], "opaque_user_id": g["opaque_user_id"], "credential_ref": ref})
		}
	}
	for _, v := range arr(c["endpoints"]) {
		ep := obj(v)
		id := str(ep, "id")
		if len(users[id]) == 0 {
			continue
		}
		sv := maps.Clone(ep)
		sv["users"] = users[id]
		sv["tag"] = "ra-" + id
		eps = append(eps, sv)
	}
	p.Server = M{
		"enabled":                 len(eps) > 0,
		"fqdn":                    c["fqdn"],
		"endpoints":               eps,
		"legacy_strip_targets":    strip,
		"cert_chain_path":         api.Or(str(pre, "installed_chain_path"), "/secrets/tls/active/chain.pem"),
		"cert_key_path":           api.Or(str(pre, "installed_key_path"), "/secrets/tls/active/key.pem"),
		"protected_cidrs":         a.protected(c, o),
		"gateway_host_cidrs":      a.gatewayHostCIDRs(),
		"forbidden_gateway_ports": slices.Sorted(maps.Keys(a.forbiddenGatewayPorts(c, o))),
	}
	return p, nil
}

func (p *Plan) Check(rendered map[string]string) bool {
	for secret, keys := range p.secrets {
		for k := range keys {
			if !strings.Contains(rendered[k], secret) {
				return false
			}
		}
		for k, b := range rendered {
			if !keys[k] && strings.Contains(b, secret) {
				return false
			}
		}
	}
	return true
}

func (p *Plan) payload(raw string) M {
	b := M{"config_json": raw, "managed_remote_access": true, "revoked_users": append([]string{}, slices.Sorted(maps.Keys(obj(p.rev["opaque_user_ids"])))...)}
	if p.Binding != nil {
		b["cert_binding"] = p.Binding
	}
	return b
}

func (p *Plan) Validate(ctx context.Context, b []byte) error {
	req := p.payload(string(b))
	req["substitute_missing_certs"] = false
	out, e := p.driver.Call(ctx, "POST", "/v1/validate", req)
	if e != nil || out["ok"] != true {
		return uncertain
	}
	return nil
}

func ready(g M) bool {
	return g["ok"] == true && g["ready"] == true && g["singbox_running"] != false && g["apply_in_progress"] != true
}

func (a *Service) lock()   { a.Live.Lock(); a.Remote.Lock() }
func (a *Service) unlock() { a.Remote.Unlock(); a.Live.Unlock() }
func (a *Service) guard(p *Plan) bool {
	r := a.load("revocations")
	return validRev(r) && num(r["revocation_version"]) == num(p.rev["revocation_version"]) && canonical(a.load("active")) == canonical(p.base) && a.Settings.Generation() == p.settings && !a.AdminLocked()
}

func (a *Service) begin(p *Plan, i M, rendered map[string]string) error {
	a.lock()
	defer a.unlock()
	intent := a.load("intent")
	if !a.guard(p) || pending(intent) && p.prior == nil || p.prior != nil && canonical(intent) != canonical(p.prior) ||
		!p.useActive && num(a.load("draft")["revision"]) != num(p.Config["revision"]) {
		return uncertain
	}
	if p.leaf != "" && a.current("acme/production", str(p.Config, "fqdn"))["leaf_sha256"] != p.leaf {
		return uncertain
	}
	if e := a.stage(str(i, "generation"), p, rendered); e != nil {
		return e
	}
	if e := a.fallback(a.Manifest()); e != nil {
		return e
	}
	p.base["ever_enabled"] = true
	if a.save("active", p.base) != nil || a.purge() != nil {
		return uncertain
	}
	return a.save("intent", i)
}

// Publish never holds a volume lock while waiting on gateway I/O.
func (a *Service) Publish(ctx context.Context, p *Plan, i M, rendered map[string]string) (M, error) {
	if !a.publishing.CompareAndSwap(false, true) {
		return nil, uncertain
	}
	defer a.publishing.Store(false)
	pre, e := p.driver.Call(ctx, "GET", prefix+"status", nil)
	if e != nil || pre["managed_remote_access_supported"] != true || pre["apply_in_progress"] == true {
		return nil, uncertain
	}
	gen := generation()
	// Keep the immutable generation digest separate from the exact bytes
	// verified on the gateway, including across crash reconciliation.
	raw, err := devices.Overlay(a.State, []byte(rendered["singbox"]))
	if err != nil {
		return nil, err
	}
	raw, err = GatewayConfig(raw, p.Tailscale, obj(i["singbox_compat"]))
	if err != nil {
		return nil, err
	}
	sha := digest(raw)
	maps.Copy(i, M{
		"intent_id":                   "intent-" + api.ID(),
		"status":                      "pending",
		"generation":                  gen,
		"candidate_sha256":            digest([]byte(rendered["singbox"])),
		"gateway_sha256":              sha,
		"previous_active_generation":  p.base["active_generation"],
		"previous_active_sha256":      p.base["active_sha256"],
		"gateway_previous_generation": str(pre, "generation"),
		"gateway_previous_sha256":     str(pre, "active_sha256"),
		"gateway_first_managed":       str(pre, "generation") == "",
		"base_revocation_version":     num(p.rev["revocation_version"]),
		"remote_access_revision":      p.Config["revision"],
		"remote_access_enabled":       p.Config["enabled"],
		"candidate_config":            p.Config,
		"created_at":                  now(),
		"updated_at":                  now(),
	})
	i["prior_uncertain_intent"] = p.prior
	i["convergent_recovery"] = p.prior != nil
	if p.leaf != "" {
		i["expected_cert_leaf_sha256"] = p.leaf
		i["expected_cert_source_generation"] = p.Binding["source_generation"]
	}
	if e = a.begin(p, i, rendered); e != nil {
		return nil, e
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	req := p.payload(string(raw))
	maps.Copy(req, M{"generation": gen, "commit_sha": "ra:" + gen, "verify_timeout_sec": 10, "expected_active_sha256": i["gateway_previous_sha256"]})
	if spec := bindFallbackSpecValue(i["fallback_spec"], raw); spec != nil {
		req["fallback_spec"] = spec
	}
	out, applyErr := p.driver.Call(commitCtx, "POST", "/v1/apply", req)
	post, _ := p.driver.Call(commitCtx, "GET", prefix+"status", nil)
	// A simultaneous revocation or emergency shutdown supersedes the
	// candidate. Only a previously confirmed policy may be used for eviction.
	compensate := false
	defer func() {
		if compensate {
			a.evict(commitCtx, p, post, sha)
		}
	}()
	a.lock()
	defer a.unlock()
	compensate = a.load("active")["emergency_disabled"] != p.base["emergency_disabled"] || num(a.load("revocations")["revocation_version"]) != num(p.rev["revocation_version"])
	if a.load("intent")["intent_id"] != i["intent_id"] {
		return nil, uncertain
	}
	confirmed := applyErr == nil && out["applied"] == true && out["generation"] == gen && out["active_sha256"] == sha || errors.Is(applyErr, gwdriver.ErrUnavailable)
	if !a.guard(p) || !confirmed || !boundCert(post, p.leaf, str(p.Config, "fqdn")) || !ready(post) || post["generation"] != gen || post["active_sha256"] != sha {
		i["status"] = "uncertain"
		if errors.Is(applyErr, gwdriver.ErrInvalid) && ready(post) && previous(i, post) {
			i["status"] = "aborted"
			if p.prior != nil {
				i = p.prior
			}
		}
		a.save("intent", i)
		return nil, uncertain
	}
	return a.finish(i, p.driver.Metadata())
}

func previous(i, g M) bool {
	return str(g, "generation") == str(i, "gateway_previous_generation") && str(g, "active_sha256") == str(i, "gateway_previous_sha256") && (str(g, "active_sha256") != "" || i["gateway_first_managed"] == true)
}

func (a *Service) finish(i, meta M) (M, error) {
	c := obj(i["candidate_config"])
	gen := str(i, "generation")
	r := a.load("revocations")
	if !genRE.MatchString(gen) || c == nil || num(i["base_revocation_version"]) != num(r["revocation_version"]) {
		return nil, denied
	}
	idx := a.load("generations/" + gen + "/index")
	if !safeScope(c, r, idx, "") || idx["singbox_sha256"] != i["candidate_sha256"] || idx["remote_access_enabled"] != c["enabled"] {
		return nil, denied
	}
	for k := range obj(idx["digests"]) {
		if a.artifact(gen, k, idx) == nil {
			return nil, denied
		}
	}
	raw := a.artifact(gen, "singbox", idx)
	if raw == nil || digest(raw) != i["candidate_sha256"] {
		return nil, denied
	}
	for uid := range obj(r["opaque_user_ids"]) {
		if strings.Contains(string(raw), uid) {
			return nil, denied
		}
	}
	i["status"] = "gateway_applied"
	if a.save("intent", i) != nil {
		return nil, uncertain
	}
	m := a.Manifest()
	if m["private_generation"] != gen {
		sync := M{
			"endpoint":      meta["control_endpoint"],
			"driver":        meta["driver_name"],
			"ok":            true,
			"applied_at":    now(),
			"generation":    gen,
			"active_sha256": api.Default(i["gateway_sha256"], i["candidate_sha256"]),
		}
		var err error
		m, err = a.Install(i, idx, sync)
		if err != nil {
			return nil, err
		}
	}
	act := M{
		"config":             c,
		"active_generation":  gen,
		"active_sha256":      i["candidate_sha256"],
		"activated_at":       now(),
		"migrated":           true,
		"ever_enabled":       true,
		"emergency_disabled": false,
	}
	if a.save("active", act) != nil {
		return nil, uncertain
	}
	if leaf := str(i, "expected_cert_leaf_sha256"); leaf != "" {
		if _, err := a.recordDelivery(str(c, "fqdn"), str(i, "expected_cert_source_generation"), leaf, "publish", true); err != nil {
			return nil, uncertain
		}
	}
	i["status"] = "committed"
	i["updated_at"] = now()
	if a.save("intent", i) != nil {
		return nil, uncertain
	}
	os.RemoveAll(a.path("base_fallback"))
	a.prune(gen)
	return m, nil
}

func (a *Service) Reconcile(ctx context.Context) {
	needsReconcile := func() (M, bool) {
		a.Remote.RLock()
		i := a.load("intent")
		a.Remote.RUnlock()
		return i, i != nil && pending(i) && i["reapply_eviction_failed"] != true && !a.AdminLocked()
	}
	if _, ok := needsReconcile(); !ok {
		return
	}
	if !a.publishing.CompareAndSwap(false, true) {
		return
	}
	defer a.publishing.Store(false)
	i, ok := needsReconcile()
	if !ok {
		return
	}
	d := a.Drivers.Current()
	if !local(d) {
		return
	}
	reconcileCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reconcileTimeout)
	defer cancel()
	g, _ := d.Call(reconcileCtx, "GET", prefix+"status", nil)
	a.lock()
	defer a.unlock()
	if canonical(i) != canonical(a.load("intent")) || a.load("active")["emergency_disabled"] == true {
		return
	}
	if ready(g) && boundCert(g, str(i, "expected_cert_leaf_sha256"), str(obj(i["candidate_config"]), "fqdn")) && g["generation"] == i["generation"] && g["active_sha256"] == api.Default(i["gateway_sha256"], i["candidate_sha256"]) {
		// Older journals pinned only the leaf. Recover its source from the
		// verified live binding, since the current ACME index may have advanced.
		if str(i, "expected_cert_leaf_sha256") != "" && str(i, "expected_cert_source_generation") == "" {
			i["expected_cert_source_generation"] = str(obj(g["cert_status"]), "source_generation")
		}
		if _, e := a.finish(i, d.Metadata()); e == nil {
			return
		}
	} else if ready(g) && previous(i, g) {
		if prior := obj(i["prior_uncertain_intent"]); prior != nil {
			i = prior
		} else {
			i["status"] = "aborted"
		}
		a.save("intent", i)
		return
	}
	i["status"] = "uncertain"
	i["updated_at"] = now()
	a.save("intent", i)
}

func (a *Service) Reapply(ctx context.Context, m, policy M) (M, *api.Failure) {
	fail := func() (M, *api.Failure) { return failure(409, "RA_PUBLISH_UNCERTAIN_LOCKED") }
	a.Reconcile(ctx)
	if !a.publishing.CompareAndSwap(false, true) {
		return fail()
	}
	defer a.publishing.Store(false)
	p, e := a.Prepare(ctx, true, policy)
	if e != nil {
		return failure(409, e.Error())
	}
	if p == nil {
		return fail()
	}
	gen := str(m, "private_generation")
	if !genRE.MatchString(gen) || gen != p.base["active_generation"] {
		return fail()
	}
	idx := a.load("generations/" + gen + "/index")
	raw := a.artifact(gen, "singbox", idx)
	if raw == nil || digest(raw) != p.base["active_sha256"] || !safeScope(p.Config, p.rev, idx, "") {
		return failure(409, "RA_REVOKED_CREDENTIAL_IN_ARTIFACT")
	}
	for uid := range obj(p.rev["opaque_user_ids"]) {
		if strings.Contains(string(raw), uid) {
			return failure(409, denied.Error())
		}
	}
	if p.leaf != "" {
		if a.current("acme/production", str(p.Config, "fqdn"))["leaf_sha256"] != p.leaf {
			return fail()
		}
	}
	raw, e = devices.Overlay(a.State, raw)
	if e == nil {
		raw, e = RecheckGateway(raw, a.Kernel)
	}
	if e != nil || p.Validate(ctx, raw) != nil {
		return fail()
	}
	pre, e := p.driver.Call(ctx, "GET", prefix+"status", nil)
	if e != nil || pre["apply_in_progress"] == true {
		return fail()
	}
	a.lock()
	ok := a.guard(p) && !pending(a.load("intent")) && m["commit_sha"] == a.Manifest()["commit_sha"]
	a.unlock()
	if !ok {
		return fail()
	}
	ts, _ := LoadTailscale(a.SecretsDir)
	raw, e = GatewayConfig(raw, ts, obj(m["singbox_compat"]))
	if e != nil || ctx.Err() != nil {
		return fail()
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commitTimeout)
	defer cancel()
	b := p.payload(string(raw))
	maps.Copy(b, M{"commit_sha": m["commit_sha"], "generation": gen, "expected_active_sha256": pre["active_sha256"], "verify_timeout_sec": 10})
	if spec := a.loadLiveFallbackSpec(raw); spec != nil {
		b["fallback_spec"] = spec
	}
	out, e := p.driver.Call(commitCtx, "POST", "/v1/apply", b)
	post, _ := p.driver.Call(commitCtx, "GET", prefix+"status", nil)
	a.lock()
	if !a.guard(p) {
		compensate := a.load("active")["emergency_disabled"] != p.base["emergency_disabled"] || num(a.load("revocations")["revocation_version"]) != num(p.rev["revocation_version"])
		a.unlock()
		if compensate && !a.evict(commitCtx, p, post, digest(raw)) {
			a.lock()
			// This journal cannot be committed by reconciliation. Only a fresh,
			// validated publication can lift the lock after failed eviction.
			a.save("intent", M{"intent_id": "intent-" + api.ID(), "status": "uncertain", "generation": gen,
				"last_error_code": denied.Error(), "reapply_eviction_failed": true, "updated_at": now()})
			a.unlock()
		}
		return fail()
	}
	defer a.unlock()
	if pending(a.load("intent")) || m["commit_sha"] != a.Manifest()["commit_sha"] {
		return fail()
	}
	if e != nil || out["applied"] != true || !ready(post) || !boundCert(post, p.leaf, str(p.Config, "fqdn")) ||
		post["active_sha256"] != digest(raw) || post["generation"] != gen {
		return fail()
	}
	meta := p.driver.Metadata()
	sync := M{"config_sha256": digest(raw), "driver": meta["driver_name"], "endpoint": meta["control_endpoint"], "sha": m["commit_sha"], "generation": gen, "ok": true, "applied_at": now()}
	m["gateway_sync"] = sync
	if peers := obj(m["gateway_syncs"]); peers != nil {
		peers[gwdriver.PrimaryID] = sync
	}
	if p.leaf != "" {
		if _, err := a.recordDelivery(str(p.Config, "fqdn"), str(p.Binding, "source_generation"), p.leaf, "reapply", true); err != nil {
			return fail()
		}
	}
	if a.SaveSync(m) != nil {
		return fail()
	}
	return sync, nil
}

func boundCert(g M, leaf, fq string) bool {
	if leaf == "" {
		return true
	}
	cert := obj(g["cert_status"])
	return cert["mode"] == "managed" && cert["leaf_sha256"] == leaf && cert["fqdn"] == fq && !one(cert["status"], "invalid", "drift", "unconfigured", "expired")
}

// DraftChanged is called with the live snapshot locked and performs no RPC.
func (a *Service) DraftChanged() bool {
	a.Remote.RLock()
	defer a.Remote.RUnlock()
	ts, err := LoadTailscale(a.SecretsDir)
	var expected string
	if ts.Enabled && a.Kernel != nil && a.Kernel.CachedFeature("tailscale_endpoint") {
		expected = ts.Fingerprint()
	}
	if err != nil || expected != str(obj(a.Manifest()["singbox_compat"]), "tailscale_fingerprint") {
		return true
	}
	d, active := a.load("draft"), a.load("active")
	return pending(a.load("intent")) || active["emergency_disabled"] == true || (d["enabled"] == true || a.PrivateIsolation() || obj(d["legacy_takeover"])["taken_over"] == true) && canonical(d) != canonical(active["config"])
}

func (p *Plan) Changed(m M) bool {
	return p.prior != nil || p.base["emergency_disabled"] == true || m["artifact_storage"] != "private" || canonical(p.Config) != canonical(p.base["config"])
}

// evict is a best-effort compensation after a concurrent deny-list change.
// Both the source generation and the replacement target must be known.
func (a *Service) evict(parent context.Context, p *Plan, post M, sha string) bool {
	gen := str(p.base, "active_generation")
	if !genRE.MatchString(gen) || post["active_sha256"] != sha {
		return false
	}
	idx := a.load("generations/" + gen + "/index")
	raw := a.artifact(gen, "singbox", idx)
	var config M
	if raw == nil || digest(raw) != p.base["active_sha256"] || json.Unmarshal(raw, &config) != nil {
		return false
	}
	rev := a.load("revocations")
	if !validRev(rev) {
		return false
	}
	for _, k := range []string{"inbounds", "outbounds"} {
		config[k] = slices.DeleteFunc(arr(config[k]), func(v any) bool { return strings.HasPrefix(str(obj(v), "tag"), "ra-") })
	}
	if route := obj(config["route"]); route != nil {
		route["rules"] = slices.DeleteFunc(arr(route["rules"]), func(v any) bool {
			rule := obj(v)
			for _, id := range api.Strings(rule["inbound"]) {
				if strings.HasPrefix(id, "ra-") {
					return true
				}
			}
			return one(rule["outbound"], "ra-lan", "ra-exit")
		})
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 25*time.Second)
	defer cancel()
	clean := canonical(config)
	out, err := p.driver.Call(ctx, "POST", "/v1/apply", M{
		"managed_remote_access":  true,
		"expected_active_sha256": sha,
		"commit_sha":             "ra:eviction",
		"config_json":            clean,
		"revoked_users":          slices.Sorted(maps.Keys(obj(rev["opaque_user_ids"]))),
	})
	expected := digest([]byte(clean))
	if err != nil || out["applied"] != true || expected == sha || out["active_sha256"] != expected {
		return false
	}
	after, err := p.driver.Call(ctx, "GET", prefix+"status", nil)
	return err == nil && ready(after) && after["active_sha256"] == expected
}

func bindFallbackSpecValue(rawSpec any, configBytes []byte) *fallbackspec.Spec {
	if rawSpec == nil {
		return nil
	}
	if sp, ok := rawSpec.(*fallbackspec.Spec); ok && sp != nil && len(sp.Groups) > 0 {
		bound := sp.BindConfig(configBytes)
		bound.Normalize()
		if bound.Validate() == nil {
			return bound
		}
		return nil
	}
	encoded, err := json.Marshal(rawSpec)
	if err != nil {
		return nil
	}
	var spec fallbackspec.Spec
	if json.Unmarshal(encoded, &spec) != nil || len(spec.Groups) == 0 {
		return nil
	}
	bound := spec.BindConfig(configBytes)
	bound.Normalize()
	if bound.Validate() != nil {
		return nil
	}
	return bound
}

func (a *Service) loadLiveFallbackSpec(configBytes []byte) *fallbackspec.Spec {
	if a.DataDir == "" {
		return nil
	}
	a.Live.RLock()
	raw, err := store.ReadFile(a.DataDir, "live/fallback_spec.json")
	// Legacy private generations must use published rules, never the draft.
	var liveRules M
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(raw) == 0) {
		_ = store.ReadJSON(a.DataDir, "live/rules.json", &liveRules)
	}
	a.Live.RUnlock()
	if err == nil && len(raw) > 0 {
		var spec fallbackspec.Spec
		if json.Unmarshal(raw, &spec) != nil || len(spec.Groups) == 0 {
			return nil
		}
		return bindFallbackSpecValue(&spec, configBytes)
	}
	if len(liveRules) == 0 || len(configBytes) == 0 {
		return nil
	}
	delayURL := ""
	if a.Settings != nil {
		delayURL = a.Runtime().DelayTestURL
	}
	spec, err := render.ExtractFallbackSpec(liveRules, configBytes, delayURL)
	if err != nil || spec == nil {
		return nil
	}
	return bindFallbackSpecValue(spec, configBytes)
}
