package remoteaccess

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

const cleanupDoc = "acme/pending_txt_cleanups"

func (a *Service) flock(name string) (*os.File, error) {
	f, e := os.OpenFile(a.path(name), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func lockName(root, fq string) string { return root + "/.lock." + digest([]byte(fq))[:16] }
func (a *Service) entries() []any     { return arr(a.load(cleanupDoc)["entries"]) }
func (a *Service) saveEntries(entries []any) error {
	return a.save(cleanupDoc, M{"schema_version": 1, "updated_at": now(), "entries": entries})
}

func txtData(data string) string {
	data = strings.TrimSpace(data)
	if !strings.HasPrefix(data, "\"") {
		return data
	}
	var b strings.Builder
	for data != "" {
		if data[0] != '"' {
			return ""
		}
		q, err := strconv.QuotedPrefix(data)
		if err != nil {
			return ""
		}
		chunk, err := strconv.Unquote(q)
		if err != nil {
			return ""
		}
		b.WriteString(chunk)
		data = strings.TrimSpace(data[len(q):])
	}
	return b.String()
}

var (
	acmeDoHEndpoints = []string{
		"https://dns.alidns.com/resolve",
		"https://doh.pub/resolve",
		"https://cloudflare-dns.com/dns-query",
		"https://dns.google/resolve",
	}
	acmeDoHRequestTimeout = 5 * time.Second
)

func (o *order) propagated(name, value string) bool {
	for _, endpoint := range acmeDoHEndpoints {
		if o.ctx.Err() != nil {
			return false
		}
		reqCtx, cancel := context.WithTimeout(o.ctx, acmeDoHRequestTimeout)
		req, err := http.NewRequestWithContext(reqCtx, "GET", endpoint+"?name="+url.QueryEscape(name)+"&type=TXT", nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, e := o.a.client.Do(req)
		if e != nil {
			cancel()
			continue
		}
		var doc M
		e = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&doc)
		resp.Body.Close()
		cancel()
		if e == nil && resp.StatusCode == 200 && num(doc["Status"]) == 0 {
			for _, v := range arr(doc["Answer"]) {
				x := obj(v)
				if num(x["type"]) == 16 && strings.EqualFold(strings.TrimSuffix(str(x, "name"), "."), name) && txtData(str(x, "data")) == value {
					return true
				}
			}
		}
	}
	return false
}

func (o *order) provisionTXT(value string) error {
	z, e := o.zone(o.fq)
	if e != nil {
		return e
	}
	name := "_acme-challenge." + o.fq
	rows, e := o.records(z, name)
	if e != nil {
		return e
	}
	for _, r := range rows {
		if one(r["type"], "CNAME", "NS") {
			return errors.New("DNS_RECORD_CONFLICT_CNAME")
		}
	}
	if e := o.guard(); e != nil {
		return e
	}
	id, e := o.write(z, name, "TXT", value, "", 600)
	if e == nil {
		entry := M{
			"id":             "txt-" + api.ID() + api.ID()[:4],
			"provider":       o.kind,
			"zone_id":        z["zone_id"],
			"zone_name":      z["zone_name"],
			"fqdn":           o.fq,
			"challenge_fqdn": name,
			"record_id":      id,
			"expected_value": value,
			"environment":    o.env,
			"created_at":     now(),
		}
		if o.a.editCleanups(func(rows []any) []any { return append(rows, entry) }) != nil {
			e = protocolErr
			o.write(z, name, "TXT", "", id, 0)
		}
	}
	if e != nil {
		return e
	}
	deadline := time.Now().Add(180 * time.Second)
	for time.Now().Before(deadline) {
		if e := o.guard(); e != nil {
			return e
		}
		if o.propagated(name, value) {
			return nil
		}
		if e = o.wait(5); e != nil {
			return e
		}
	}
	return errors.New("RA_ACME_DNS_PROPAGATION_TIMEOUT")
}

func (a *Service) cleanup(ctx context.Context) M {
	out := M{"ok": true, "cleaned": 0, "already_absent": 0, "skipped_mismatch": 0, "skipped_active": 0, "failed": 0, "remaining": len(a.entries())}
	defer func() { out["acme_status"] = a.acmeStatus("") }()
	if len(a.entries()) == 0 {
		return out
	}
	if !a.cleaning.CompareAndSwap(false, true) {
		out["skipped_active"] = len(a.entries())
		return out
	}
	defer a.cleaning.Store(false)
	p := a.provider(ctx)
	done := map[string]bool{}
	for _, v := range a.entries() {
		x := obj(v)
		result := func() string {
			if p == nil || p.kind != x["provider"] || !one(x["environment"], "staging", "production") {
				return "failed"
			}
			fq := str(x, "fqdn")
			name := "_acme-challenge." + fq
			if !domain(fq) || name != x["challenge_fqdn"] || str(x, "expected_value") == "" {
				return "skipped_mismatch"
			}
			root := "acme/" + str(x, "environment")
			if a.mkdir(root) != nil {
				return "failed"
			}
			guard, e := a.flock(lockName(root, fq))
			if e != nil {
				return "skipped_active"
			}
			guard.Close() // The immutable record ID and TXT value fence the delete.
			z, e := p.zone(fq)
			if e != nil {
				return "failed"
			}
			if z["zone_id"] != x["zone_id"] || z["zone_name"] != x["zone_name"] {
				return "skipped_mismatch"
			}
			rows, e := p.records(z, name)
			if e != nil {
				return "failed"
			}
			for _, rec := range rows {
				if rec["record_id"] == x["record_id"] {
					if rec["type"] != "TXT" || txtData(str(rec, "value")) != x["expected_value"] {
						return "skipped_mismatch"
					}
					if _, e = p.write(z, name, "TXT", "", str(rec, "record_id"), 0); e != nil {
						return "failed"
					}
					return "cleaned"
				}
			}
			return "already_absent"
		}()
		out[result] = num(out[result]) + 1
		if one(result, "cleaned", "already_absent", "skipped_mismatch") {
			done[canonical(v)] = true
		}
	}
	// Merge against the latest journal, retaining entries appended during DNS I/O.
	if len(done) > 0 && a.editCleanups(func(rows []any) []any {
		return slices.DeleteFunc(rows, func(v any) bool { return done[canonical(v)] })
	}) != nil {
		out["failed"] = num(out["failed"]) + 1
	}
	out["remaining"] = len(a.entries())
	out["ok"] = out["failed"] == 0
	return out
}

func (a *Service) envState(env string) M {
	s := M{
		"schema_version":                2,
		"environment":                   env,
		"status":                        "unconfigured",
		"fqdn":                          "",
		"active_generation":             "",
		"generation_seq":                0,
		"next_allowed_at":               nil,
		"consecutive_failures":          0,
		"circuit_open":                  false,
		"circuit_reason":                "",
		"circuit_cred_fingerprint":      "",
		"circuit_cred_digest":           "",
		"last_error_code":               "",
		"last_error_message":            "",
		"last_attempt_at":               nil,
		"last_success_at":               nil,
		"pending_delivery_generation":   "",
		"pending_delivery_fqdn":         "",
		"pending_delivery_leaf_sha256":  "",
		"pending_delivery_by_fqdn":      M{},
		"delivery_next_retry_at":        nil,
		"delivery_consecutive_failures": 0,
		"gateway_installed_fqdn":        "",
		"gateway_installed_sha256":      "",
		"gateway_installed_generation":  "",
		"gateway_last_reload_mode":      "",
	}
	maps.Copy(s, a.load("acme/"+env+"/state"))
	return s
}

func (a *Service) current(root, fq string) M {
	m := a.load(root + "/current")
	if fq == "" {
		fq = api.Or(str(m, "latest_fqdn"), str(m, "fqdn"))
	}
	if x := obj(obj(m["by_fqdn"])[fq]); x != nil {
		return x
	}
	if m["fqdn"] == fq {
		return m
	}
	return nil
}

func (a *Service) acmeStatus(fq string, gateway ...M) M {
	entries := []M{}
	for _, v := range a.entries() {
		entries = append(entries, api.Copy(obj(v), "id", "provider", "zone_name", "fqdn", "challenge_fqdn", "environment", "created_at"))
	}
	out := M{"pending_txt_cleanups": entries, "pending_txt_cleanup_count": len(entries)}
	for _, env := range []string{"staging", "production"} {
		root := "acme/" + env
		s := a.envState(env)
		m := a.current(root, fq)
		acct := a.load(root + "/account")
		x := api.Copy(s, "status", "gateway_installed_sha256", "gateway_installed_generation", "pending_delivery_generation", "delivery_next_retry_at", "next_allowed_at", "consecutive_failures", "circuit_open", "circuit_reason", "last_error_code", "last_attempt_at", "last_success_at")
		valid := date(m["not_after"]).After(time.Now()) && !date(m["not_before"]).After(time.Now()) && m["environment"] == env
		maps.Copy(x, M{
			"environment":           env,
			"fqdn":                  api.Or(str(m, "fqdn"), fq, str(s, "fqdn")),
			"has_account":           str(acct, "account_url") != "",
			"account_registered_at": acct["created_at"],
			"active_generation":     str(m, "generation"),
			"by_fqdn_count":         len(obj(a.load(root + "/current")["by_fqdn"])),
			"leaf_sha256":           str(m, "leaf_sha256"),
			"not_before":            m["not_before"],
			"not_after":             m["not_after"],
			"total_lifetime_days":   m["total_lifetime_days"],
			"days_remaining":        nil,
			"cert_valid":            valid,
			"last_error_message":    Message(str(s, "last_error_code")),
		})
		if m != nil {
			x["days_remaining"] = int(time.Until(date(m["not_after"])).Hours() / 24)
		}
		if pending := obj(obj(s["pending_delivery_by_fqdn"])[fq]); pending != nil {
			x["pending_delivery_generation"] = pending["generation"]
		}
		out[env] = x
		if env == "production" {
			if fq != "" && a.CertAlert != nil && m != nil && due(m) {
				if active, src := a.target(); src == "active" && active["fqdn"] == fq {
					a.CertAlert(fq, false)
				}
			}
			out["production_ready_for_fqdn"] = valid && a.production(str(m, "fqdn")) != nil
			if len(gateway) > 0 && gateway[0]["ok"] == true && m != nil {
				active := obj(a.load("active")["config"])
				if active["enabled"] != true || active["mode"] != "managed" || active["fqdn"] != fq {
					continue
				}
				gw := gateway[0]
				if ready(gw) && boundCert(gw, str(m, "leaf_sha256"), fq) {
					x["gateway_installed_sha256"] = m["leaf_sha256"]
					x["gateway_installed_generation"] = m["generation"]
					x["pending_delivery_generation"] = ""
					x["delivery_next_retry_at"] = nil
					if x["status"] == "delivery_pending" {
						x["status"] = "valid"
					}
				} else {
					x["gateway_installed_sha256"] = ""
					x["gateway_installed_generation"] = ""
					if cert := obj(gw["cert_status"]); cert["mode"] == "managed" {
						x["gateway_installed_sha256"] = str(cert, "leaf_sha256")
						x["gateway_installed_generation"] = str(cert, "source_generation")
					}
					x["pending_delivery_generation"] = m["generation"]
				}
			}
		}
	}
	return out
}

func (a *Service) persistCert(root string, meta M, chain, key []byte) error {
	env := str(meta, "environment")
	l, s, err := a.lockState(env)
	if err != nil {
		return err
	}
	defer l.Close()
	prefix := "acme-stg-"
	if env == "production" {
		prefix = "acme-prod-"
	}
	gen := prefix + generation()[4:]
	meta["generation"] = gen
	meta["generation_seq"] = max(num(s["generation_seq"]), num(a.load(root + "/current")["generation_seq"])) + 1
	tmp := root + "/certs/.tmp-" + gen
	if e := a.mkdir(tmp); e != nil {
		return e
	}
	defer os.RemoveAll(a.path(tmp))
	if store.AtomicWrite(a.path(tmp+"/chain.pem"), chain) != nil || store.AtomicWrite(a.path(tmp+"/key.pem"), key) != nil ||
		a.save(tmp+"/meta", meta) != nil || os.Rename(a.path(tmp), a.path(root+"/certs/"+gen)) != nil ||
		syncDir(a.path(root+"/certs")) != nil {
		return os.ErrInvalid
	}
	old := a.load(root + "/current")
	by := obj(old["by_fqdn"])
	if by == nil {
		by = M{}
		if str(old, "generation") != "" {
			by[str(old, "fqdn")] = old
		}
	}
	by[str(meta, "fqdn")] = meta
	index := maps.Clone(meta)
	index["schema_version"] = 2
	index["by_fqdn"] = by
	index["latest_fqdn"] = meta["fqdn"]
	if err := a.save(root+"/current", index); err != nil {
		return err
	}
	a.pruneCerts(root, index, s)
	return nil
}

// The production path is deliberately constant. No request parameter can
// select a different environment or turn a staging key into a gateway key.
func (a *Service) production(fq string) M {
	const root = "acme/production"
	m := a.current(root, fq)
	gen := str(m, "generation")
	if m["environment"] != "production" || m["fqdn"] != fq || !strings.HasPrefix(gen, "acme-prod-") || !refRE.MatchString(gen) {
		return nil
	}
	path := root + "/certs/" + gen
	meta := a.load(path + "/meta")
	chain, key := a.read(path+"/chain.pem"), a.read(path+"/key.pem")
	check := validateChain(chain, key, fq)
	if check == nil || meta["generation"] != gen || meta["environment"] != "production" || meta["fqdn"] != fq ||
		check["leaf_sha256"] != m["leaf_sha256"] || check["bundle_sha256"] != m["bundle_sha256"] ||
		meta["bundle_sha256"] != check["bundle_sha256"] {
		return nil
	}
	return M{"fqdn": fq, "chain_pem": string(chain), "key_pem": string(key), "source_generation": gen}
}

func (a *Service) BackgroundACME(ctx context.Context) {
	if a.AdminLocked() || a.load("active")["emergency_disabled"] != false {
		return
	}
	if !a.Config.ACMEAutoRenew {
		if active, src := a.target(); src == "active" {
			a.acmeStatus(str(active, "fqdn"))
		}
		return
	}
	a.cleanup(ctx)
	if _, src := a.target(); src == "active" {
		a.acme(ctx, M{}, true, true)
	}
}

func due(m M) bool {
	end, start := date(m["not_after"]), date(m["not_before"])
	return start.IsZero() || start.After(time.Now()) || time.Until(end) <= min(30*24*time.Hour, end.Sub(start)/3)
}

var emailRE = regexp.MustCompile("^[^@\\s<>\"']+@[^@\\s<>\"']+\\.[^@\\s<>\"']+$")

func (a *Service) acme(ctx context.Context, b M, renew, auto bool) (result M, fail *api.Failure) {
	if a.load("active")["emergency_disabled"] == true {
		return failure(409, "RA_EMERGENCY_DISABLED_LOCKED")
	}
	c, source := a.target()
	env := api.Or(str(b, "environment"), "staging")
	fq := strings.ToLower(api.Str(api.Default(b["fqdn"], c["fqdn"])))
	email := str(b, "contact_email")
	if renew {
		env = "production"
		fq = str(c, "fqdn")
		if c["mode"] != "managed" || !domain(fq) {
			return failure(400, "RA_VALIDATION_FAILED")
		}
		defer func() {
			if a.CertAlert != nil && ctx.Err() == nil && (fail != nil || result["ok"] == false) {
				a.CertAlert(fq, true)
			}
		}()
	}
	if !one(env, "production", "staging") || email != "" && (!emailRE.MatchString(email) || len(email) > 128) {
		return invalid()
	}
	root := "acme/" + env
	p := a.provider(ctx)
	if !renew && p == nil {
		return failure(400, "DNS_CREDENTIALS_MISSING")
	}
	if !domain(fq) {
		return invalid()
	}
	if a.mkdir(root+"/orders") != nil || a.mkdir(root+"/certs") != nil {
		return storage()
	}
	guard, e := a.flock(lockName(root, fq))
	if e != nil {
		return failure(409, "RA_ACME_ORDER_IN_PROGRESS")
	}
	defer func() {
		guard.Close()
		if ctx.Err() == nil && a.load("active")["emergency_disabled"] != true && len(a.entries()) > 0 {
			a.cleanup(ctx)
			if result != nil {
				result["acme_status"] = a.acmeStatus(fq)
			}
		}
	}()
	l, s, e := a.lockState(env)
	if e != nil {
		return storage()
	}
	release := func() {
		if l != nil {
			l.Close()
			l = nil
		}
	}
	defer release()
	save := func() bool { return a.saveState(s) == nil }
	meta := a.current(root, fq)
	if auto {
		// Check the actual target and generation under the order guard, in
		// case the active configuration changed since the background tick.
		pendingDelivery := obj(obj(s["pending_delivery_by_fqdn"])[fq]) != nil ||
			(s["pending_delivery_fqdn"] == fq && str(s, "pending_delivery_generation") != "")
		if source != "active" || meta == nil && !pendingDelivery {
			return nil, nil
		}
	}
	finish := func(action string) (M, *api.Failure) {
		release()
		out := api.Copy(meta, "generation", "leaf_sha256", "not_before", "not_after", "days_remaining", "total_lifetime_days", "recovered_order")
		out["ok"] = true
		out["action"] = action
		out["environment"] = env
		out["fqdn"] = fq
		out["gateway_delivery"] = nil
		if env == "production" && (!auto || !date(s["delivery_next_retry_at"]).After(time.Now())) {
			if delivery := a.deliver(ctx, meta); delivery != nil {
				out["gateway_delivery"] = delivery
				out["ok"] = delivery["ok"] == true
				if action == "skipped_not_due" {
					out["action"] = "delivery_retried"
				}
			}
		}
		out["acme_status"] = a.acmeStatus(fq)
		return out, nil
	}
	if renew && b["force_renew"] != true && !due(meta) {
		return finish("skipped_not_due")
	}
	if renew {
		acct := a.load(root + "/account")
		b["tos_accepted"] = acct["tos_accepted"]
		email = str(acct, "contact_email")
	}
	if p == nil {
		return failure(400, "DNS_CREDENTIALS_MISSING")
	}
	if next := date(s["next_allowed_at"]); next.After(time.Now()) {
		return api.Fail(429, M{
			"code":            "RA_ACME_BACKOFF_ACTIVE",
			"detail":          Message("RA_ACME_BACKOFF_ACTIVE"),
			"next_allowed_at": s["next_allowed_at"],
			"retry_after":     max(1, int(time.Until(next).Seconds())),
		})
	}
	fp := str(a.load("dns_credentials"), "credential_fingerprint_short")
	hash := digest([]byte(canonical(M{"provider": p.kind, "credentials": p.creds})))
	if s["circuit_open"] == true {
		old := str(s, "circuit_cred_digest")
		changed := strings.HasPrefix(str(s, "circuit_reason"), "DNS_") && (old != "" && old != hash || old == "" && str(s, "circuit_cred_fingerprint") != "" && s["circuit_cred_fingerprint"] != fp)
		if !changed && b["reset_circuit"] != true {
			return failure(409, "RA_ACME_CIRCUIT_OPEN")
		}
		s["circuit_open"] = false
		s["circuit_reason"] = ""
		s["status"] = "idle"
		if !save() {
			return storage()
		}
	}
	if !due(meta) && b["force_renew"] != true {
		return finish("skipped_not_due")
	}
	if b["tos_accepted"] != true {
		return failure(400, "RA_ACME_TOS_REQUIRED")
	}
	s["last_attempt_at"] = now()
	s["fqdn"] = fq
	s["status"] = "issuing"
	if !save() {
		return storage()
	}
	o := &order{provider: p, dir: directoryURL(env), env: env, fq: fq, root: root}
	if renew || b["fqdn"] == nil {
		o.targetSnapshot = source + canonical(c)
	}
	release()
	meta, e = o.issue(email)
	var lockErr error
	l, s, lockErr = a.lockState(env)
	if lockErr != nil {
		return storage()
	}
	blocked := issuanceBlocked(s)
	previousRetry := s["next_allowed_at"]
	if e != nil {
		if blocked && one(e.Error(), "RA_ACME_BACKOFF_ACTIVE", "RA_ACME_CIRCUIT_OPEN") {
			if d := date(previousRetry); d.After(time.Now()) {
				return api.Fail(429, M{"code": "RA_ACME_BACKOFF_ACTIVE", "detail": Message("RA_ACME_BACKOFF_ACTIVE"), "next_allowed_at": previousRetry, "retry_after": max(1, int(time.Until(d).Seconds()))})
			}
			return failure(409, "RA_ACME_CIRCUIT_OPEN")
		}
		code := e.Error()
		if one(code, "RA_ACME_ABORTED_SHUTDOWN", "RA_ACME_CREDENTIALS_CHANGED", "RA_ACME_CONFIG_CHANGED", "RA_EMERGENCY_DISABLED_LOCKED") {
			if !blocked {
				s["status"] = "idle"
				s["last_error_code"] = code
			}
			if !save() {
				return storage()
			}
			if code == "RA_ACME_ABORTED_SHUTDOWN" {
				return failure(503, code)
			}
			return failure(409, code)
		}
		n := max(0, num(s["consecutive_failures"])) + 1
		status := 502
		retry := max(o.retryAfter, p.retry)
		maps.Copy(s, M{"last_error_code": code, "last_error_message": Message(code), "consecutive_failures": n})
		if one(code, "DNS_AUTH_FAILED", "DNS_PERMISSION_DENIED", "DNS_ZONE_NOT_FOUND", "DNS_ZONE_DELEGATED_UNOWNED", "DNS_CREDENTIALS_INVALID", "RA_ACME_CAA_REJECTED", "RA_ACME_ACCOUNT_REJECTED", "RA_ACME_POLICY_REJECTED") {
			status = 400
			if code == "RA_ACME_ACCOUNT_REJECTED" {
				status = 403
			}
			maps.Copy(s, M{"status": "circuit_open", "circuit_open": true, "circuit_reason": code, "circuit_cred_fingerprint": fp, "circuit_cred_digest": hash})
			if retry > 0 {
				s["next_allowed_at"] = later(retry)
			}
		} else {
			s["status"] = "backoff"
			s["next_allowed_at"] = later(max(retry, min(86400, 900<<min(n-1, 7))))
			if one(code, "RA_ACME_RATE_LIMITED", "DNS_RATE_LIMITED") {
				status = 429
			} else if o.status == 503 {
				status = 503
			} else if code == "RA_ACME_CHALLENGE_FAILED" {
				status = 400
			}
		}
		if date(previousRetry).After(date(s["next_allowed_at"])) {
			s["next_allowed_at"] = previousRetry
		}
		if !save() {
			return storage()
		}
		detail := M{"code": code, "detail": Message(code), "next_allowed_at": s["next_allowed_at"]}
		if retry > 0 {
			detail["retry_after"] = retry
		}
		return api.Fail(status, detail)
	}
	if !blocked {
		maps.Copy(s, M{
			"last_success_at":      now(),
			"last_error_code":      "",
			"last_error_message":   "",
			"status":               "valid",
			"consecutive_failures": 0,
			"next_allowed_at":      nil,
			"active_generation":    meta["generation"],
			"generation_seq":       meta["generation_seq"],
		})
	}
	if latest := a.load(root + "/current"); latest != nil {
		s["active_generation"] = latest["generation"]
		s["generation_seq"] = latest["generation_seq"]
		s["fqdn"] = latest["fqdn"]
	}
	if env == "production" {
		pm := obj(s["pending_delivery_by_fqdn"])
		if pm == nil {
			pm = M{}
			s["pending_delivery_by_fqdn"] = pm
		}
		entry := api.Copy(meta, "generation", "leaf_sha256", "not_before", "not_after", "total_lifetime_days")
		entry["marked_at"] = now()
		if s["gateway_installed_generation"] != meta["generation"] {
			pm[fq] = entry
		}
	}
	if !save() {
		return storage()
	}
	return finish("issued")
}
