package remoteaccess

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func (a *Service) inventory(o, c M) M {
	path, _ := a.OverlayPath()
	items := []M{}
	for _, v := range arr(o["inbounds"]) {
		ib := obj(v)
		typ := strings.ToLower(str(ib, "type"))
		rawTag := str(ib, "tag")
		if !legacyProtocol(typ) || strings.HasPrefix(strings.ToLower(rawTag), "ra-") {
			continue
		}
		tag := api.Or(rawTag, typ+"-in")
		tls := obj(ib["tls"])
		users := arr(ib["users"])
		alter := false
		if typ == "vmess" {
			for _, u := range users {
				if num(api.Default(obj(u)["alterId"], obj(u)["alter_id"])) != 0 {
					alter = true
				}
			}
		}
		cert, key := str(tls, "certificate_path") != "", str(tls, "key_path") != ""
		transport := obj(ib["transport"])
		hasFallback := ib["fallback"] != nil || ib["fallback_for_alpn"] != nil
		hasUnsupportedExtra := ib["obfs"] != nil || ib["masquerade"] != nil
		strategy := "parallel_migration"
		reasons := []string{"建议并行迁移并轮换凭据"}
		if rawTag != "" && tls["enabled"] == true && cert && key && len(users) > 0 && !alter && len(transport) == 0 && !hasFallback && !hasUnsupportedExtra {
			strategy = "isomorphic_takeover"
			reasons = []string{"支持同形接管"}
		}
		items = append(items, M{
			"tag":                  tag,
			"type":                 typ,
			"listen":               ib["listen"],
			"listen_port":          ib["listen_port"],
			"user_count":           len(users),
			"tls_enabled":          tls["enabled"] == true,
			"tls_cert_path_set":    cert,
			"tls_key_path_set":     key,
			"has_transport":        len(transport) > 0,
			"transport_type":       transport["type"],
			"has_legacy_sniff":     ib["sniff"] != nil || ib["domain_strategy"] != nil || ib["sniff_override_destination"] != nil,
			"has_nonzero_alter_id": alter,
			"source_fingerprint":   digest([]byte(canonical(ib))),
			"strategy":             strategy,
			"strategy_reasons":     reasons,
		})
	}
	slices.SortFunc(items, func(a, b M) int {
		if a["tag"] != b["tag"] {
			if a["tag"] == "vmess-in" {
				return -1
			}
			if b["tag"] == "vmess-in" {
				return 1
			}
		}
		return strings.Compare(str(a, "tag"), str(b, "tag"))
	})
	return M{"found": len(items) > 0, "overlay_file": filepath.Base(path), "inbounds": items, "takeover_state": c["legacy_takeover"]}
}

func guide(c M) M {
	rules := []M{}
	lines := []string{}
	hasExitDomain := false
	for _, v := range arr(c["endpoints"]) {
		ep := obj(v)
		if ep["allow_domain_targets"] == true {
			hasExitDomain = true
		}
		r := api.Copy(ep, "protocol", "family", "public_port", "bind_address", "listen_port", "scope")
		r["endpoint_id"] = ep["id"]
		r["transport"] = "TCP"
		if ep["protocol"] == "hysteria2" {
			r["transport"] = "UDP"
		}
		line := fmt.Sprintf("%s %v → %s", r["transport"], ep["public_port"], net.JoinHostPort(str(ep, "bind_address"), fmt.Sprint(ep["listen_port"])))
		r["note"] = "仅开放指定端口"
		if ep["family"] == "ipv6" {
			line = "IPv6 允许入站 " + line
		}
		r["rule_text"] = line
		lines = append(lines, line)
		rules = append(rules, r)
	}
	warnings := []string{"禁止向公网开放管理端口"}
	if hasExitDomain {
		warnings = append(warnings, "已开启公网出口域名目标解析（仅限 TCP 公网目标，UDP 域名仍拒绝；需网关 sing-box >= 1.12.0 与直连非 FakeIP DNS；若需外网域名流量走本出口，请在客户端额外配置域名分流规则；若宿主机启用了 policygate_ra_acl，请确保出口路由与本机 DNS 放行一致）")
	}
	return M{
		"rules":                      rules,
		"fqdn":                       c["fqdn"],
		"copyable_text":              strings.Join(lines, "\n"),
		"ipv6_guidance":              "IPv6 请仅放行指定地址及端口",
		"forbidden_management_ports": []int{53, 1053, 7890, 7895, 8080, 9095},
		"security_warnings":          warnings,
	}
}

func (a *Service) conflicts(c M) []M {
	var o M
	store.ReadJSON(a.SecretsDir, "client-overlay.json", &o)
	out := []M{}
	for _, v := range arr(o["groups"]) {
		g := obj(v)
		children := api.Strings(g["children"])
		if g["id"] == "🏠 Home" && (!one(g["type"], "select", "") || slices.Contains(children, "DIRECT") || slices.Contains(children, "🎯 全球直连")) {
			out = append(out, M{"code": "RA_CLIENT_HOME_GROUP_CONFLICT", "severity": "warning", "message": "受管分组将自动改名", "managed_group": "🏠 Home (Remote)"})
		}
	}
	for _, t := range []string{"clash", "surge"} {
		for _, v := range arr(obj(o["nodes"])[t]) {
			name := str(obj(v), "name")
			if strings.HasPrefix(name, "Home-") && find(c, "endpoints", name[5:]) != nil {
				out = append(out, M{"code": "RA_CLIENT_PROXY_NAME_CONFLICT", "severity": "warning", "proxy_name": name, "message": "受管节点将自动改名"})
			}
		}
	}
	return out
}

func wanCheck(c, data M) M {
	key := str(c, "ddns_unifi_wan")
	out := M{"ok": false, "configured": data["configured"] == true, "wan_key": key, "error_code": "", "warnings": []string{}, "wan": nil}
	fail := func(code string) M { out["error_code"] = code; out["message"] = Message(code); return out }
	if data["configured"] != true {
		return fail("DDNS_UNIFI_UNCONFIGURED")
	}
	if key == "" {
		return fail("DDNS_UNIFI_WAN_NOT_FOUND")
	}
	if data["ok"] != true {
		return fail("DDNS_UNIFI_API_ERROR")
	}
	rows, _ := data["wans"].([]M)
	for _, v := range arr(data["wans"]) {
		rows = append(rows, obj(v))
	}
	for _, w := range rows {
		if !strings.EqualFold(str(w, "wan_key"), key) {
			continue
		}
		out["wan"] = w
		if w["enable"] != true || w["up"] != true {
			return fail("DDNS_UNIFI_WAN_DOWN")
		}
		families := api.Strings(c["families"])
		v4, v6 := len(families) == 0 || slices.Contains(families, "ipv4"), slices.Contains(families, "ipv6")
		if v4 && w["is_public_ipv4"] != true || !v4 && v6 && w["is_public_ipv6"] != true {
			return fail("DDNS_UNIFI_WAN_NOT_PUBLIC")
		}
		if v6 && w["is_public_ipv6"] != true {
			out["warnings"] = []string{"当前没有公网 IPv6 地址，暂缓更新 AAAA 记录"}
		}
		out["ok"] = true
		out["message"] = "UniFi 网关 " + key + " 在线且具备公网 IP"
		return out
	}
	return fail("DDNS_UNIFI_WAN_NOT_FOUND")
}

func (a *Service) check(ctx context.Context, b M) M {
	c := a.load("draft")
	if b["use_active"] == true {
		c = obj(a.load("active")["config"])
	}
	o, e := a.LoadOverlay()
	policy, _, err := a.Policy()
	errs := []M{}
	add := func(code string) {
		if code != "" {
			errs = append(errs, M{"code": code, "message": Message(code)})
		}
	}
	if e != nil || err != nil || c == nil {
		add("RA_VALIDATION_FAILED")
	} else {
		add(a.validate(c, policy, o))
		hasExitDomain := false
		for _, v := range arr(c["endpoints"]) {
			if obj(v)["allow_domain_targets"] == true {
				hasExitDomain = true
				break
			}
		}
		if hasExitDomain && !render.HasStrictDirectExitDNS(policy, a.protected(c, o)) {
			add("RA_EXIT_DOMAIN_DNS_UNAVAILABLE")
		}
	}
	caps := a.caps(nil)
	var pre, binding, zone, wans M
	fq := str(c, "fqdn")
	managed := c["mode"] == "managed"
	canStage := !missing(c)
	if managed {
		if a.provider(ctx) == nil {
			add("DNS_CREDENTIALS_MISSING")
		} else if fq != "" {
			result, f := a.verifyProvider(ctx, M{"fqdn": fq})
			if f != nil {
				add(str(obj(f.Detail), "code"))
			} else if result["ok"] != true {
				add(str(result, "error_code"))
			} else {
				zone = api.Copy(obj(result["zone"]), "zone_id", "zone_name", "rr_name", "provider", "fqdn")
				zone["verified"] = true
			}
		}
		if c["ddns_enabled"] == true && c["ddns_ip_source"] == "unifi_wan" {
			wans = wanCheck(c, a.wans(ctx))
			add(str(wans, "error_code"))
		}
		canStage = a.production(fq) != nil
		if !canStage {
			add("RA_ACME_PRODUCTION_CERT_REQUIRED")
		}
	}
	if caps["ready_to_enable"] == true && canStage && fq != "" && len(arr(c["endpoints"])) > 0 {
		pre, binding = a.preflight(ctx, a.Drivers.Current(), c, o, b["install_cert"] == true || managed)
	}
	code := a.blockCode()
	if code == "" && len(errs) > 0 {
		code = str(errs[0], "code")
	}
	if code == "" && pre != nil && pre["ok"] != true {
		code = api.Or(str(pre, "error_code"), "RA_CERT_INVALID")
	}
	conflicts := a.conflicts(c)
	out := M{
		"ok":                       code == "",
		"error_code":               code,
		"checked_at":               now(),
		"capabilities":             caps,
		"config_errors":            errs,
		"dns_zone":                 zone,
		"unifi_wan_check":          wans,
		"cert_binding":             binding,
		"acme_status":              a.acmeStatus(str(c, "fqdn")),
		"gateway_preflight":        pre,
		"client_overlay_conflicts": conflicts,
		"legacy_inventory":         a.inventory(o, c),
		"port_forwarding_guide":    guide(c),
	}
	cert := obj(pre["cert"])
	if cert == nil {
		cert = pre
	}
	a.save("last_health", M{
		"source": "check", "ok": code == "", "error_code": code, "checked_at": out["checked_at"],
		"cert_leaf_sha256": api.Or(str(cert, "leaf_sha256"), str(pre, "leaf_sha256")),
		"cert_valid":       cert["valid"] == true || cert["status"] == "valid",
		"cert_status":      cert["status"], "cert_days_remaining": cert["days_remaining"],
		"quic_supported": pre["quic_supported"], "conflict_count": len(conflicts),
	})
	return out
}

func (a *Service) probe(ctx context.Context, id string) (M, *api.Failure) {
	act := a.load("active")
	c := obj(act["config"])
	ep := find(c, "endpoints", id)
	fq := str(c, "fqdn")
	if c["enabled"] != true || ep == nil || !domain(fq) || !genRE.MatchString(str(act, "active_generation")) {
		return failure(404, "RA_ENDPOINT_NOT_PUBLISHED")
	}
	g, _ := a.call(ctx, "POST", prefix+"probe", M{"endpoint_id": id})
	l := api.Copy(g, "leaf_sha256", "disk_leaf_sha256", "matches_disk", "tls_version", "latency_ms", "error_code")
	maps.Copy(l, M{"tier": "local_config", "handshake_ok": g["handshake_ok"] == true, "status": "error", "summary": "本地握手失败"})
	if g["ok"] == true && g["handshake_ok"] == true {
		l["status"] = "ok"
		l["summary"] = "本地握手通过"
	} else if g["error_code"] == "RA_PROBE_QUIC_CLIENT_REQUIRED" {
		l["status"] = "warn"
	}
	sub, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(sub, "ip", fq)
	dns := M{
		"tier":            "dns_and_wan",
		"fqdn":            fq,
		"status":          "warn",
		"summary":         "请核对公网解析",
		"resolved_ipv4":   []string{},
		"resolved_ipv6":   []string{},
		"non_public_ipv4": []string{},
		"non_public_ipv6": []string{},
	}
	bad, pub, match := false, false, false
	for _, ip := range ips {
		ip = ip.Unmap()
		f := "ipv4"
		if ip.Is6() {
			f = "ipv6"
		}
		key := "resolved_" + f
		if !public(ip) {
			bad = true
			key = "non_public_" + f
		} else {
			pub = true
			match = match || ep["family"] == f
		}
		dns[key] = append(api.Strings(dns[key]), ip.String())
	}
	dns["has_private_or_special"] = bad
	dns["mixed_public_private"] = bad && pub
	dns["family_consistent"] = match && !bad
	if match && !bad {
		dns["status"] = "ok"
	}
	ext := M{
		"tier":                        "public_transport",
		"status":                      "unverified_externally",
		"verified_externally":         false,
		"loopback_spoofing_forbidden": true,
		"reason":                      "local_panel_cannot_prove_external_reachability",
		"summary":                     "请使用外网设备验证",
	}
	a.Remote.RLock()
	defer a.Remote.RUnlock()
	if act["active_generation"] != a.load("active")["active_generation"] {
		return failure(404, "RA_ENDPOINT_NOT_PUBLISHED")
	}
	r := a.load("revocations")
	devs := []string{}
	grants := map[string]bool{}
	n := 0
	for _, v := range arr(c["grants"]) {
		g := obj(v)
		if g["endpoint_id"] == id && eligible(g, r) {
			grants[str(g, "id")] = true
			devs = append(devs, str(g, "device_id"))
		}
	}
	for _, v := range arr(a.load("tokens")["tokens"]) {
		t := obj(v)
		if grants[str(t, "grant_id")] && t["revoked"] != true && date(t["expires_at"]).After(time.Now()) && obj(r["token_ids"])[str(t, "token_id")] == nil {
			n++
		}
	}
	auth := M{
		"tier":               "device_auth",
		"status":             "warn",
		"active_generation":  act["active_generation"],
		"active_grant_count": len(grants),
		"active_token_count": n,
		"authorized_devices": api.Unique(devs),
		"summary":            fmt.Sprintf("%d 条授权，%d 个令牌", len(grants), n),
	}
	if n > 0 {
		auth["status"] = "ok"
	}
	ok := l["status"] == "ok" && n > 0
	a.save("last_health", M{
		"source":             "probe",
		"endpoint_id":        id,
		"ok":                 ok,
		"checked_at":         now(),
		"local_status":       l["status"],
		"dns_status":         dns["status"],
		"public_status":      ext["status"],
		"device_auth_status": auth["status"],
		"error_code":         l["error_code"],
		"leaf_sha256":        l["leaf_sha256"],
		"matches_disk":       l["matches_disk"],
	})
	return M{
		"ok":          ok,
		"endpoint_id": id,
		"tag":         "ra-" + id,
		"protocol":    ep["protocol"],
		"fqdn":        fq,
		"probed_at":   now(),
		"tiers":       M{"local_config": l, "dns_and_wan": dns, "public_transport": ext, "device_auth": auth},
	}, nil
}

func public(ip netip.Addr) bool {
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	p := netip.PrefixFrom(ip, ip.BitLen())
	return !overlaps(p, forbidden) && !overlaps(p, []string{
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"2001:db8::/32",
		"2001::/23",
		"2002::/16",
		"3fff::/20",
		"100::/64",
		"64:ff9b:1::/48",
	})
}

// CachedDiagnostics reads public summary fields only. It never runs a probe,
// contacts the DNS provider, or loads private certificate material.
func (a *Service) CachedDiagnostics() M {
	a.Live.RLock()
	defer a.Live.RUnlock()
	a.Remote.RLock()
	defer a.Remote.RUnlock()
	active, draft, intent := a.load("active"), a.load("draft"), a.load("intent")
	c := obj(active["config"])
	enabled := c["enabled"] == true
	health := a.load("last_health")
	var cached M
	if health != nil {
		cached = api.Copy(health, "source", "checked_at", "ok", "error_code", "cert_valid", "cert_status", "cert_days_remaining", "cert_leaf_sha256", "quic_supported", "conflict_count", "endpoint_id", "local_status", "dns_status", "public_status", "device_auth_status", "leaf_sha256", "matches_disk")
	}
	status, summary := "ok", "远程接入已启用，公网可达性需通过外网设备验证"
	switch {
	case active["emergency_disabled"] == true:
		status, summary = "warn", "远程接入已紧急停用"
	case pending(intent):
		status, summary = "warn", "远程接入存在待对账发布，相关设备订阅已锁定"
	case !enabled:
		status, summary = "disabled", "远程接入当前未启用"
	case health["ok"] == false:
		status, summary = "warn", "最近一次远程接入检查未通过"
	}
	count := 0
	for _, v := range arr(c["grants"]) {
		if obj(v)["enabled"] == true {
			count++
		}
	}
	fq := ""
	if enabled {
		fq = str(c, "fqdn")
	}
	ddns := M{}
	for k, v := range obj(a.load("ddns_state")["families"]) {
		if one(k, "ipv4", "ipv6") {
			ddns[k] = api.Copy(obj(v), "status", "last_error_code", "last_updated_at")
		}
	}
	production := a.load("acme/production/state")
	return M{
		"enabled": enabled, "status": status, "summary": summary, "mode": c["mode"], "fqdn": fq,
		"active_generation": active["active_generation"], "endpoint_count": len(arr(c["endpoints"])),
		"active_grant_count": count, "emergency_disabled": active["emergency_disabled"] == true,
		"intent_status": api.Or(str(intent, "status"), "clean"), "cached_probe": cached, "public_network_triggered": false,
		"draft_revision": draft["revision"], "ddns": ddns,
		"acme": api.Copy(production, "status", "last_error_code", "next_allowed_at", "pending_delivery_generation"),
	}
}
