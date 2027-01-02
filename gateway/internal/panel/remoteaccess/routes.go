package remoteaccess

import (
	"context"
	"crypto/subtle"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/devices"
)

const baseURL = "/api/remote-access"

func (a *Service) Register(m *http.ServeMux) {
	for _, route := range []string{
		"GET ",
		"PUT ",
		"POST /grants/{grant}/tokens",
		"POST /grants/{grant}/revoke",
		"DELETE /tokens/{token}",
		"POST /emergency-disable",
		"POST /check",
		"POST /probe",
		"GET /legacy-import",
		"PUT /managed/credentials",
		"DELETE /managed/credentials",
		"POST /managed/verify-provider",
		"GET /managed/unifi-wans",
		"POST /managed/ddns/sync",
		"POST /managed/acme/issue",
		"POST /managed/acme/renew-now",
		"POST /managed/acme/cleanup-txt",
	} {
		method, path, _ := strings.Cut(route, " ")
		m.HandleFunc(method+" "+baseURL+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			b, ok := api.Body(w, r)
			if !ok {
				return
			}
			if r.Method != "GET" && path != "/emergency-disable" && !auth.SameOrigin(r) {
				auth.WriteJSON(w, 403, M{"detail": M{"code": "RA_CSRF_REJECTED", "detail": Message("RA_CSRF_REJECTED")}})
				return
			}
			if path != "" && r.Method != "GET" && r.Method != "DELETE" && !validPayload(path, b) {
				auth.WriteJSON(w, 422, M{"code": "REQUEST_VALIDATION_FAILED", "detail": []M{{"loc": []string{"body"}, "type": "value_error", "msg": "Invalid remote access request"}}})
				return
			}
			out, f := a.handle(r, path, b)
			if f != nil {
				if n := num(obj(f.Detail)["retry_after"]); n > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(n))
				}
				auth.WriteJSON(w, f.Status, M{"detail": f.Detail})
				return
			}
			if path == "" {
				w.Header().Set("ETag", fmt.Sprintf("\"%d\"", num(obj(out["draft"])["revision"])))
			}
			if path == "/grants/{grant}/tokens" {
				w.Header().Set("Cache-Control", "no-store, private")
				w.Header().Set("Pragma", "no-cache")
			}
			auth.WriteJSON(w, 200, out)
		})
	}
}

func (a *Service) handle(r *http.Request, path string, b M) (M, *api.Failure) {
	ctx := r.Context()
	if strings.HasPrefix(path, "/managed/") && a.Config.AdminToken == "" {
		return failure(403, "RA_ADMIN_AUTH_REQUIRED")
	}
	if fq, ok := b["fqdn"].(string); ok && fq != "" {
		ascii, err := api.ASCIIHost(fq)
		if err != nil || !clean(fq) || !domain(ascii) {
			return invalid()
		}
		b["fqdn"] = ascii
	}
	switch path {
	case "":
		if r.Method == "PUT" {
			return a.put(b, r.Header.Get("If-Match"))
		}
		a.Reconcile(ctx)
		var gw M
		if probe, _ := strconv.ParseBool(r.URL.Query().Get("probe_gateway")); probe && local(a.Drivers.Current()) {
			gw, _ = a.call(ctx, "GET", prefix+"status", nil)
			if gw == nil {
				gw = M{"ok": false, "error_code": "GW_UNREACHABLE"}
			}
		}
		a.Remote.RLock()
		defer a.Remote.RUnlock()
		return a.state(gw), nil
	case "/grants/{grant}/tokens":
		return a.issue(r.PathValue("grant"), b)
	case "/grants/{grant}/revoke", "/tokens/{token}":
		reason := api.Or(str(b, "reason"), "manual_revoke")
		if !clean(reason) || len(reason) > 64 {
			return invalid()
		}
		a.lock()
		defer a.unlock()
		return a.revoke(r.PathValue("grant"), r.PathValue("token"), reason, false)
	case "/emergency-disable":
		return a.emergency(r, b)
	case "/legacy-import":
		o, _ := a.LoadOverlay()
		return a.inventory(o, a.load("draft")), nil
	case "/probe":
		if len(b) != 1 || !endpointID.MatchString(str(b, "endpoint_id")) {
			return invalid()
		}
		return a.probe(ctx, str(b, "endpoint_id"))
	case "/check":
		return a.check(ctx, b), nil
	case "/managed/credentials":
		return a.credentials(r.Method, b)
	case "/managed/unifi-wans":
		return a.wans(ctx), nil
	case "/managed/verify-provider":
		return a.verifyProvider(ctx, b)
	case "/managed/ddns/sync":
		return a.syncDNS(ctx, b, false)
	case "/managed/acme/cleanup-txt":
		return a.cleanup(ctx), nil
	case "/managed/acme/issue", "/managed/acme/renew-now":
		return a.acme(ctx, b, strings.HasSuffix(path, "renew-now"), false)
	}
	return invalid()
}

func (a *Service) emergency(r *http.Request, b M) (M, *api.Failure) {
	const code = "RA_EMERGENCY_LOCAL_ONLY"
	for header := range r.Header {
		k := strings.ToLower(header)
		if strings.HasPrefix(k, "x-forwarded-") || one(k, "forwarded", "x-real-ip", "via") {
			return failure(403, code)
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !net.ParseIP(host).IsLoopback() {
		return failure(403, code)
	}
	if !auth.SameOrigin(r) {
		return failure(403, "RA_CSRF_REJECTED")
	}
	if b["confirm"] != true {
		return failure(400, code)
	}
	token := api.Or(strings.TrimSpace(r.Header.Get("X-Emergency-Disable-Token")), str(b, "sentinel_token"))
	a.lock()
	defer a.unlock()
	const name = "emergency_disable.token"
	if len(token) < 16 || !clean(token) ||
		subtle.ConstantTimeCompare([]byte(token), []byte(strings.TrimSpace(string(a.read(name))))) != 1 ||
		os.Remove(a.path(name)) != nil || syncDir(a.path("")) != nil {
		return failure(403, code)
	}
	return a.revoke("", "", "emergency_disable", true)
}

func (a *Service) blockCode() string {
	rt := a.Runtime()
	switch {
	case a.Config.AdminToken == "":
		return "RA_ADMIN_AUTH_REQUIRED"
	case rt.DeploymentMode == "client_only":
		return "RA_CLIENT_ONLY_UNSUPPORTED"
	case rt.GatewayDriver != "native_agent":
		return "RA_NATIVE_DRIVER_REQUIRED"
	case !local(a.Drivers.Current()):
		return "RA_UDS_TRANSPORT_REQUIRED"
	}
	return ""
}

func (a *Service) caps(gw M) M {
	m := a.Drivers.Current().Metadata()
	reasons := []M{}
	for _, x := range []struct {
		bad  bool
		code string
	}{{a.Config.AdminToken == "", "RA_ADMIN_AUTH_REQUIRED"}, {m["deployment_mode"] == "client_only", "RA_CLIENT_ONLY_UNSUPPORTED"}, {m["driver_name"] != "native_agent", "RA_NATIVE_DRIVER_REQUIRED"}, {m["driver_name"] == "native_agent" && m["is_uds_transport"] != true, "RA_UDS_TRANSPORT_REQUIRED"}} {
		if x.bad {
			reasons = append(reasons, M{"code": x.code, "message": Message(x.code)})
		}
	}
	return M{
		"ready_to_enable":           len(reasons) == 0,
		"admin_auth_configured":     a.Config.AdminToken != "",
		"driver_is_native_agent":    m["driver_name"] == "native_agent",
		"gateway_driver":            m["driver_name"],
		"deployment_mode":           m["deployment_mode"],
		"deployment_mode_supported": m["deployment_mode"] != "client_only",
		"transport_is_uds":          m["is_uds_transport"],
		"unifi_configured":          devices.Load(a.Config.UnifiEnvPath).Configured(),
		"panel_platform":            runtime.GOOS,
		"is_linux":                  runtime.GOOS == "linux",
		"blocking_reasons":          reasons,
		"gateway_status":            gw,
	}
}

// Restrict public config to known schema fields, including after upgrades.
func viewConfig(src M) M {
	if src == nil {
		return nil
	}
	schema := defaults()
	dst := M{}
	for k := range schema {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
	for _, k := range []string{"cert_source", "legacy_takeover"} {
		dst[k] = M{}
		for field := range obj(schema[k]) {
			if v, ok := obj(src[k])[field]; ok {
				obj(dst[k])[field] = v
			}
		}
	}
	for k, fields := range map[string]string{
		"grants":    "id device_id targets endpoint_id opaque_user_id credential_ref enabled expires_at",
		"endpoints": "id protocol bind_address listen_port public_port family scope allow_domain_targets lan_cidrs allowed_ports allowed_gateway_ports",
	} {
		rows := []any{}
		for _, v := range arr(src[k]) {
			rows = append(rows, api.Copy(obj(v), strings.Fields(fields)...))
		}
		dst[k] = rows
	}
	return dst
}

func (a *Service) state(gw M) M {
	d, act, r, i := a.load("draft"), a.load("active"), a.load("revocations"), a.load("intent")
	c := viewConfig(obj(act["config"]))
	d = viewConfig(d)
	counts := map[string]int{}
	tokens := []M{}
	summary := M{}
	for _, k := range []string{"opaque_user_ids", "grant_ids", "credential_refs", "token_ids"} {
		summary[k] = len(obj(r[k]))
	}
	for _, v := range arr(a.load("tokens")["tokens"]) {
		t := api.Copy(obj(v), "token_id", "grant_id", "target", "device_id", "generation_policy", "created_at", "expires_at", "revoked", "revoked_at")
		if x := obj(obj(r["token_ids"])[str(t, "token_id")]); x != nil {
			t["revoked"] = true
			t["revoked_at"] = x["revoked_at"]
		}
		if t["revoked"] != true && date(t["expires_at"]).After(time.Now()) {
			counts[str(t, "grant_id")]++
		}
		tokens = append(tokens, t)
	}
	for _, cfg := range []M{d, c} {
		if cfg == nil {
			continue
		}
		cfg["needs_cert_source"] = missing(cfg)
		for _, v := range arr(cfg["grants"]) {
			g := obj(v)
			if g == nil {
				continue
			}
			ref := str(g, "credential_ref")
			var doc M
			if refRE.MatchString(ref) {
				doc = a.load("credentials/" + ref)
			}
			g["revoked"] = revoked(g, r)
			delete(g, "credential_ref")
			g["has_credential"] = str(doc, "secret") != ""
			g["credential_fingerprint_short"] = doc["fingerprint_short"]

			g["enabled"] = g["enabled"] == true && g["revoked"] != true
			g["active_token_count"] = counts[str(g, "id")]
		}
	}
	warnings := []M{}
	if missing(d) {
		warnings = append(warnings, M{"code": "RA_CERT_MISSING", "message": "缺少外部证书路径"})
	}
	fq := str(d, "fqdn")
	if c["enabled"] == true && c["mode"] == "managed" {
		fq = str(c, "fqdn")
	}
	out := api.Copy(act, "active_generation", "activated_at", "migrated", "emergency_disabled")
	maps.Copy(out, M{
		"draft":                   d,
		"active":                  c,
		"needs_cert_source":       missing(d),
		"warnings":                warnings,
		"tokens":                  tokens,
		"capabilities":            a.caps(gw),
		"revocations_summary":     summary,
		"intent":                  M{"status": i["status"], "generation": str(i, "generation"), "updated_at": i["updated_at"]},
		"dns_credentials_summary": a.dnsSummary(),
		"ddns_status":             a.dnsState(),
		"acme_status":             a.acmeStatus(fq, gw),
		"locked":                  a.AdminLocked(),
		"lock_code":               nil,
	})
	return out
}

func (a *Service) wans(ctx context.Context) M {
	u := devices.Load(a.Config.UnifiEnvPath)
	m, e := u.WANInterfaces(ctx)
	if e != nil {
		return M{
			"ok":          false,
			"configured":  u.Configured(),
			"error_code":  "DDNS_UNIFI_API_ERROR",
			"error":       "UniFi WAN unavailable",
			"device_name": "",
			"wans":        []M{},
			"fetched_at":  nil,
		}
	}
	m["ok"] = true
	m["error_code"] = ""
	m["error"] = ""
	return m
}

func validPayload(path string, b M) bool {
	fields := map[string]string{
		"/grants/{grant}/tokens":   "target expires_in_days generation_policy",
		"/grants/{grant}/revoke":   "reason",
		"/check":                   "use_active install_cert",
		"/probe":                   "endpoint_id",
		"/emergency-disable":       "sentinel_token confirm",
		"/managed/credentials":     "provider api_token access_key_id access_key_secret secret_id secret_key",
		"/managed/verify-provider": "fqdn",
		"/managed/ddns/sync":       "families allow_takeover",
		"/managed/acme/issue":      "environment tos_accepted contact_email force_renew reset_circuit fqdn",
		"/managed/acme/renew-now":  "force_renew reset_circuit",
	}
	for k, v := range b {
		if !strings.Contains(" "+fields[path]+" ", " "+k+" ") || k == "" || !clean(k) {
			return false
		}
		switch k {
		case "use_active", "install_cert", "confirm", "allow_takeover", "tos_accepted", "force_renew", "reset_circuit":
			if _, ok := v.(bool); !ok {
				return false
			}
		case "families":
			if v != nil && arr(v) == nil {
				return false
			}
			for _, x := range arr(v) {
				if !one(x, "ipv4", "ipv6") {
					return false
				}
			}
		case "expires_in_days":
			if !validPort(v) || num(v) > 365 {
				return false
			}
		default:
			if v == nil && (k == "fqdn" || k == "contact_email" || path == "/managed/credentials" && k != "provider") {
				continue
			}
			if _, ok := v.(string); !ok || k != "contact_email" && v != api.Str(v) {
				return false
			}
			if k == "environment" && !one(v, "staging", "production") || one(k, "reason", "generation_policy") && v == "" {
				return false
			}
		}
	}
	return true
}
