package remoteaccess

import (
	"context"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
)

func issuanceBlocked(s M) bool {
	return s["circuit_open"] == true || date(s["next_allowed_at"]).After(time.Now())
}

// A confirmed installation describes the gateway, even when a renewal has
// advanced the production index while the gateway RPC was in flight.
func (a *Service) recordDelivery(fq, gen, leaf, mode string, ok bool) (M, error) {
	if fq == "" || leaf == "" {
		return nil, uncertain
	}
	lock, s, err := a.lockState("production")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	pm := obj(s["pending_delivery_by_fqdn"])
	if pm == nil {
		pm = M{}
		s["pending_delivery_by_fqdn"] = pm
	}
	code := ""
	if ok {
		if gen == "" {
			if current := a.current("acme/production", fq); current["leaf_sha256"] == leaf {
				gen = str(current, "generation")
			}
		}
		s["gateway_installed_fqdn"] = fq
		s["gateway_installed_generation"] = gen
		s["gateway_installed_sha256"] = leaf
		s["gateway_last_reload_mode"] = mode
		s["gateway_delivered_at"] = now()
		matches := func(pendingLeaf, pendingGen string) bool {
			if pendingLeaf != "" {
				return strings.EqualFold(leaf, pendingLeaf)
			}
			return gen != "" && gen == pendingGen
		}
		entry := obj(pm[fq])
		if matches(str(entry, "leaf_sha256"), str(entry, "generation")) {
			delete(pm, fq)
		}
		if one(s["pending_delivery_fqdn"], "", fq) &&
			matches(str(s, "pending_delivery_leaf_sha256"), str(s, "pending_delivery_generation")) {
			s["pending_delivery_generation"] = ""
			s["pending_delivery_fqdn"] = ""
			s["pending_delivery_leaf_sha256"] = ""
			s["delivery_consecutive_failures"] = 0
			s["delivery_next_retry_at"] = nil
		}
		pending := pm[fq] != nil || str(s, "pending_delivery_generation") != "" || str(s, "pending_delivery_leaf_sha256") != ""
		if !pending && !issuanceBlocked(s) && s["status"] != "issuing" {
			s["status"] = "valid"
			if one(s["last_error_code"], "RA_ACME_DELIVERY_FAILED", "RA_ACME_DELIVERY_DRIFT", "RA_ACME_DELIVERY_UNVERIFIED") {
				s["last_error_code"] = ""
				s["last_error_message"] = ""
			}
		}
	} else {
		// A stale failure cannot replace a newer pending delivery.
		meta := a.current("acme/production", fq)
		if gen == "" || meta["environment"] != "production" || meta["fqdn"] != fq || meta["generation"] != gen || meta["leaf_sha256"] != leaf {
			return nil, uncertain
		}
		code = "RA_ACME_DELIVERY_FAILED"
		pm[fq] = api.Copy(meta, "generation", "leaf_sha256", "not_before", "not_after", "total_lifetime_days")
		obj(pm[fq])["marked_at"] = now()
		n := max(0, num(s["delivery_consecutive_failures"])) + 1
		s["pending_delivery_generation"] = gen
		s["pending_delivery_fqdn"] = fq
		s["pending_delivery_leaf_sha256"] = leaf
		s["delivery_consecutive_failures"] = n
		s["delivery_next_retry_at"] = later(min(3600, 60<<min(n-1, 6)))
		if !issuanceBlocked(s) && s["status"] != "issuing" {
			s["status"] = "delivery_pending"
			s["last_error_code"] = code
			s["last_error_message"] = Message(code)
		}
	}
	if err := a.saveState(s); err != nil {
		return nil, err
	}
	return M{"ok": ok, "delivered": ok, "mode": mode, "generation": gen, "leaf_sha256": leaf, "error_code": code,
		"delivery_next_retry_at": s["delivery_next_retry_at"]}, nil
}

func (a *Service) deliver(ctx context.Context, meta M) M {
	fq, leaf := str(meta, "fqdn"), str(meta, "leaf_sha256")
	if meta["environment"] != "production" || leaf == "" {
		return nil
	}
	if !a.publishing.CompareAndSwap(false, true) {
		return M{"ok": false, "delivered": false, "mode": "deferred", "error_code": "RA_PUBLISH_UNCERTAIN_LOCKED", "delivery_next_retry_at": nil}
	}
	defer a.publishing.Store(false)
	act := a.load("active")
	c := obj(act["config"])
	if c["enabled"] != true || c["mode"] != "managed" || c["fqdn"] != fq || act["emergency_disabled"] == true || pending(a.load("intent")) {
		return nil
	}
	status := func() bool {
		gw, _ := a.call(ctx, "GET", prefix+"status", nil)
		return ready(gw) && boundCert(gw, leaf, fq)
	}
	ok := status()
	mode := "reconciled"
	if !ok {
		mode = "install"
		cert := a.production(fq)
		if cert != nil && cert["source_generation"] == meta["generation"] && canonical(a.load("active")) == canonical(act) && !pending(a.load("intent")) {
			out, e := a.call(ctx, "POST", prefix+"certs/install-managed", cert)
			mode = api.Or(str(out, "reload_mode"), mode)
			ok = e == nil && out["ok"] == true && status()
		}
	}
	result, err := a.recordDelivery(fq, str(meta, "generation"), leaf, mode, ok)
	if err != nil {
		return M{"ok": false, "delivered": false, "mode": mode, "error_code": "RA_ACME_DELIVERY_FAILED", "delivery_next_retry_at": nil}
	}
	if ok && mode == "reconciled" {
		return nil
	}
	return result
}
