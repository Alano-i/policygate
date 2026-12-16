package remoteaccess

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

var families = []string{"ipv4", "ipv6"}

func familyState(f string) M {
	return M{
		"family":                   f,
		"status":                   "disabled",
		"current_ip":               "",
		"pending_candidate_ip":     "",
		"consecutive_hits":         0,
		"first_seen_at":            nil,
		"last_seen_at":             nil,
		"last_updated_at":          nil,
		"last_remote_verified_at":  nil,
		"next_retry_at":            nil,
		"consecutive_errors":       0,
		"owned_record_id":          "",
		"owned_provider":           "",
		"owned_fqdn":               "",
		"zone_id":                  "",
		"zone_name":                "",
		"last_error_code":          "",
		"last_error_message":       "",
		"evidence_level":           "unavailable",
		"sources_succeeded":        0,
		"sources_agreed":           0,
		"sources_total":            3,
		"direct_interface_match":   false,
		"matched_interface":        "",
		"source_reverify_required": false,
		"conflicts":                []M{},
	}
}

func (a *Service) dnsState() M {
	d := M{
		"schema_version":                   1,
		"updated_at":                       nil,
		"last_sync_at":                     nil,
		"fqdn":                             "",
		"provider":                         "",
		"ip_source":                        "public_probe",
		"unifi_wan":                        "",
		"provider_next_retry_at":           nil,
		"provider_consecutive_rate_limits": 0,
		"provider_last_rate_limit_code":    "",
	}
	maps.Copy(d, a.load("ddns_state"))
	states := M{}
	for _, f := range families {
		s := familyState(f)
		maps.Copy(s, obj(obj(d["families"])[f]))
		if str(s, "last_error_message") != "" {
			s["last_error_message"] = Message(str(s, "last_error_code"))
		}
		states[f] = s
	}
	d["families"] = states
	return d
}

func (a *Service) BackgroundDNS(ctx context.Context) {
	if !a.Config.DDNSAutoSync || a.AdminLocked() {
		return
	}
	c, src := a.target()
	if src == "active" && c["ddns_enabled"] == true {
		a.syncDNS(ctx, M{}, true)
	}
}

func (a *Service) wan(ctx context.Context, c M) M {
	if c["ddns_ip_source"] != "unifi_wan" {
		out, _ := a.call(ctx, "GET", prefix+"wan-probe", nil)
		return out
	}
	data := a.wans(ctx)
	if data["configured"] != true {
		return M{"error_code": "DDNS_UNIFI_UNCONFIGURED"}
	}
	if data["ok"] != true {
		return data
	}
	wans, _ := data["wans"].([]M)
	for _, w := range wans {
		if w["wan_key"] != c["ddns_unifi_wan"] {
			continue
		}
		if w["enable"] != true || w["up"] != true {
			return M{"error_code": "DDNS_UNIFI_WAN_DOWN"}
		}
		out := M{"ok": true, "probed_at": now()}
		for _, f := range families {
			ip := str(w, f)
			if f == "ipv6" {
				if ips := api.Strings(w[f]); len(ips) > 0 {
					ip = ips[0]
				}
			}
			out[f] = M{
				"candidate_ip":           ip,
				"sources_succeeded":      1,
				"sources_agreed":         1,
				"sources_total":          1,
				"direct_interface_match": true,
				"matched_interface":      w["wan_key"],
				"evidence_level":         "unifi_gateway_api",
			}
		}
		return out
	}
	return M{"error_code": "DDNS_UNIFI_WAN_NOT_FOUND"}
}

func (a *Service) proxyGuard(ip netip.Addr) string {
	nodes, e := a.Nodes(a.State)
	if e != nil {
		return "DDNS_PROXY_LIST_UNAVAILABLE"
	}
	for _, file := range []string{"nodes.json", "subscriptions.json"} {
		var v any
		if err := store.ReadJSON(a.SecretsDir, file, &v); err != nil {
			if file == "subscriptions.json" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "DDNS_PROXY_LIST_UNAVAILABLE"
		}
		rows := arr(v)
		if obj(v) != nil {
			rows = arr(obj(v)["nodes"])
		}
		if file == "nodes.json" && rows == nil {
			return "DDNS_PROXY_LIST_UNAVAILABLE"
		}
		for _, n := range rows {
			nodes = append(nodes, obj(obj(n)["outbound"]), obj(n))
		}
	}
	entries, e := store.ReadDir(a.SecretsDir, "subscriptions_cache")
	if e != nil {
		return "DDNS_PROXY_LIST_UNAVAILABLE"
	}
	for _, file := range entries {
		if !strings.HasSuffix(file.Name(), ".json") {
			continue
		}
		var doc M
		if store.ReadJSON(a.SecretsDir, "subscriptions_cache/"+file.Name(), &doc) != nil {
			return "DDNS_PROXY_LIST_UNAVAILABLE"
		}
		for _, v := range arr(doc["outbounds"]) {
			nodes = append(nodes, obj(v))
		}
	}
	for _, n := range nodes {
		for _, field := range []string{"server", "server_address"} {
			host, e := netip.ParseAddr(strings.Trim(str(n, field), "[]"))
			if e == nil && host.Unmap() == ip.Unmap() {
				return "DDNS_PROXY_IP_DETECTED"
			}
		}
	}
	return ""
}

func (a *Service) evidence(w, c M, f string) (netip.Addr, string) {
	v := obj(w[f])
	ip, e := netip.ParseAddr(str(v, "candidate_ip"))
	unifi := c["ddns_ip_source"] == "unifi_wan"
	level := str(v, "evidence_level")
	if w["ok"] != true {
		return ip, api.Or(str(w, "error_code"), "DDNS_WAN_UNAVAILABLE")
	}
	if e != nil || !public(ip) || ip.Is4() != (f == "ipv4") {
		if unifi {
			return ip, "DDNS_UNIFI_WAN_NOT_PUBLIC"
		}
		if level == "inconsistent" {
			return ip, "DDNS_WAN_INCONSISTENT"
		}
		if level == "cgnat_or_private" {
			return ip, "DDNS_WAN_CGNAT_OR_PRIVATE"
		}
		if e != nil {
			return ip, "DDNS_WAN_UNAVAILABLE"
		}
		return ip, "DDNS_NON_PUBLIC_IP_REJECTED"
	}
	if code := a.proxyGuard(ip); code != "" {
		return ip, code
	}
	if unifi && level == "unifi_gateway_api" {
		return ip, ""
	}
	if num(v["sources_succeeded"]) < 2 {
		return ip, "DDNS_WAN_UNAVAILABLE"
	}
	if v["sources_agreed"] != v["sources_succeeded"] || level == "inconsistent" {
		return ip, "DDNS_WAN_INCONSISTENT"
	}
	if f == "ipv6" && (v["direct_interface_match"] != true || v["temporary_or_deprecated_only"] == true || level != "verified_direct") {
		return ip, "DDNS_IPV6_UNVERIFIED_INTERFACE"
	}
	if level != "verified_direct" && (level != "consensus_public" || v["local_cgnat_detected"] == true) {
		return ip, "DDNS_WAN_UNVERIFIED_UPSTREAM"
	}
	return ip, ""
}

func sameAddress(a, b string) bool {
	x, e := netip.ParseAddr(a)
	y, f := netip.ParseAddr(b)
	return e == nil && f == nil && x == y
}

func pause(s M, code string) {
	maps.Copy(s, M{
		"status":               "paused_unverified_wan",
		"last_error_code":      code,
		"last_error_message":   Message(code),
		"pending_candidate_ip": "",
		"consecutive_hits":     0,
		"first_seen_at":        nil,
	})
}

func clearCandidate(s M) {
	s["pending_candidate_ip"] = ""
	s["consecutive_hits"] = 0
	s["first_seen_at"] = nil
}

func ddnsBackoff(s M, code string, retry int) {
	n := max(0, num(s["consecutive_errors"])) + 1
	delay := max(retry, min(3600, 60<<min(n-1, 6)))
	maps.Copy(s, M{"status": "backoff", "last_error_code": code, "last_error_message": Message(code),
		"consecutive_errors": n, "next_retry_at": later(delay)})
}

func later(n int) string {
	return time.Now().UTC().Add(time.Duration(n) * time.Second).Format(time.RFC3339Nano)
}

func (a *Service) syncDNS(ctx context.Context, b M, auto bool) (M, *api.Failure) {
	if !a.syncing.CompareAndSwap(false, true) {
		return failure(409, "DDNS_SYNC_IN_PROGRESS")
	}
	defer a.syncing.Store(false)
	if a.load("active")["emergency_disabled"] == true {
		return failure(409, "RA_EMERGENCY_DISABLED_LOCKED")
	}
	p := a.provider(ctx)
	if p == nil {
		return failure(400, "DNS_CREDENTIALS_MISSING")
	}
	c, source := a.target()
	fq := str(c, "fqdn")
	if c["mode"] != "managed" || !domain(fq) {
		return failure(400, "RA_VALIDATION_FAILED")
	}
	state := a.dnsState()
	states := obj(state["families"])
	var probe M
	if state["provider"] != p.kind {
		state["provider_next_retry_at"] = nil
		state["provider_consecutive_rate_limits"] = 0
		state["provider_last_rate_limit_code"] = ""
	}
	changed := state["provider"] != p.kind || state["fqdn"] != fq
	sourceChanged := state["ip_source"] != c["ddns_ip_source"] || state["unifi_wan"] != c["ddns_unifi_wan"]
	maps.Copy(state, M{"updated_at": now(), "last_sync_at": now(), "provider": p.kind, "fqdn": fq, "ip_source": c["ddns_ip_source"], "unifi_wan": c["ddns_unifi_wan"]})
	wrote, synced, ok := false, false, true
	for _, f := range families {
		s := obj(states[f])
		if changed {
			s = familyState(f)
			states[f] = s
		}
		if sourceChanged {
			s["pending_candidate_ip"] = ""
			s["source_reverify_required"] = true
		}
		if !slices.Contains(api.Strings(c["families"]), f) || c["ddns_enabled"] != true {
			s["status"] = "disabled"
			clearCandidate(s)
			continue
		}
		if b["families"] != nil && !slices.Contains(api.Strings(b["families"]), f) {
			continue
		}
		if date(state["provider_next_retry_at"]).After(time.Now()) || date(s["next_retry_at"]).After(time.Now()) {
			s["status"] = "backoff"
			ok = false
			continue
		}
		if probe == nil {
			probe = a.wan(ctx, c)
		}
		maps.Copy(s, api.Copy(obj(probe[f]), "evidence_level", "sources_succeeded", "sources_total", "sources_agreed", "direct_interface_match", "matched_interface"))
		addr, code := a.evidence(probe, c, f)
		if code != "" {
			pause(s, code)
			if code == "DDNS_UNIFI_API_ERROR" {
				ddnsBackoff(s, code, 0)
			}
			ok = false
			continue
		}
		ip := addr.String()
		s["last_seen_at"] = now()
		if ip == s["current_ip"] && one(s["status"], "synced", "paused_conflict") && s["source_reverify_required"] != true {
			clearCandidate(s)
			if auto && s["status"] == "synced" && time.Since(date(s["last_remote_verified_at"])) < 30*time.Minute {
				synced = true
				continue
			}
		} else {
			if s["pending_candidate_ip"] != ip || date(s["first_seen_at"]).IsZero() {
				s["pending_candidate_ip"] = ip
				s["first_seen_at"] = now()
				s["consecutive_hits"] = 0
				s["last_error_code"] = ""
				s["last_error_message"] = ""
			}
			s["consecutive_hits"] = num(s["consecutive_hits"]) + 1
			if ip != s["current_ip"] && time.Since(date(s["last_updated_at"])) < 5*time.Minute {
				s["status"] = "idle"
				s["last_error_code"] = "DDNS_COOLDOWN_ACTIVE"
				s["last_error_message"] = Message("DDNS_COOLDOWN_ACTIVE")
				continue
			}
			if num(s["consecutive_hits"]) < 2 || time.Since(date(s["first_seen_at"])) < time.Minute {
				s["status"] = "idle"
				continue
			}
		}
		z, e := p.zone(fq)
		var rows []M
		if e == nil {
			rows, e = p.records(z, fq)
		}
		if e == nil {
			pv := preview(z, rows, f, s)
			code := str(pv, "conflict_code")
			if code != "" && !(pv["takeover_required"] == true && b["allow_takeover"] == true && !auto) {
				s["status"] = "paused_conflict"
				s["last_error_code"] = code
				s["last_error_message"] = Message(code)
				s["conflicts"] = pv["conflicts"]
				ok = false
				continue
			}
			var id string
			existing := pv["existing_records"].([]M)
			if len(existing) == 1 {
				id = str(existing[0], "record_id")
			}
			if len(existing) == 0 && str(s, "owned_record_id") != "" {
				// A deleted record requires new WAN evidence before re-creation.
				maps.Copy(s, M{"status": "idle", "owned_record_id": "", "current_ip": "", "pending_candidate_ip": ip, "consecutive_hits": 1, "first_seen_at": now()})
				continue
			}
			if len(existing) == 0 || !sameAddress(str(existing[0], "value"), ip) {
				current, src := a.target()
				if !p.fresh() {
					pause(s, "DDNS_CREDENTIALS_CHANGED")
					ok = false
					continue
				}
				if src != source || canonical(current) != canonical(c) || a.load("active")["emergency_disabled"] == true {
					pause(s, "DDNS_CONFIG_CHANGED")
					ok = false
					continue
				}
				if code := a.proxyGuard(addr); code != "" {
					pause(s, code)
					ok = false
					continue
				}
				id, e = p.write(z, fq, str(pv, "record_type"), ip, id, num(c["ddns_ttl"]))
				if e == nil {
					wrote = true
					s["last_updated_at"] = now()
				}
			}
			if e == nil {
				maps.Copy(s, M{
					"status":                   "synced",
					"owned_record_id":          id,
					"zone_id":                  z["zone_id"],
					"zone_name":                z["zone_name"],
					"owned_provider":           p.kind,
					"owned_fqdn":               fq,
					"current_ip":               ip,
					"last_remote_verified_at":  now(),
					"last_error_code":          "",
					"last_error_message":       "",
					"conflicts":                []M{},
					"next_retry_at":            nil,
					"consecutive_errors":       0,
					"source_reverify_required": false,
				})
				clearCandidate(s)
				synced = true
				continue
			}
		}
		ok = false
		ddnsBackoff(s, e.Error(), p.retry)
		if e.Error() == "DNS_RATE_LIMITED" {
			state["provider_next_retry_at"] = s["next_retry_at"]
			state["provider_last_rate_limit_code"] = e.Error()
			state["provider_consecutive_rate_limits"] = num(state["provider_consecutive_rate_limits"]) + 1
		}
	}
	if a.save("ddns_state", state) != nil {
		return storage()
	}
	return M{"ok": ok, "synced_any": synced, "wrote_any": wrote, "ddns_status": state, "wan_probe": probe}, nil
}
