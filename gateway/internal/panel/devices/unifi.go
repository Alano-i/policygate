package devices

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

type UniFi struct {
	Host, Site string
	Key        string `json:"-"`
	Verify     bool
}

func Load(path string) UniFi {
	e := config.ReadEnv(path)
	// Never pair an inherited API key with a different destination.
	if _, err := os.Lstat(path); len(e) == 0 && os.IsNotExist(err) {
		for _, k := range []string{"UNIFI_HOST", "UNIFI_URL", "UNIFI_API_KEY", "UNIFI_SITE", "UNIFI_VERIFY_SSL"} {
			e[k] = strings.TrimSpace(os.Getenv(k))
		}
	}
	h := strings.TrimRight(api.Or(e["UNIFI_HOST"], e["UNIFI_URL"]), "/")
	if h != "" && !strings.Contains(h, "://") {
		h = "https://" + h
	}
	if !gwdriver.ValidURL(h) {
		h = ""
	}
	return UniFi{Host: h, Key: e["UNIFI_API_KEY"], Site: api.Or(e["UNIFI_SITE"], "default"), Verify: slices.Contains([]string{"1", "true", "yes"}, strings.ToLower(e["UNIFI_VERIFY_SSL"]))}
}

func (u UniFi) Configured() bool { return u.Host != "" && u.Key != "" }

func (u UniFi) text(s string) string {
	if u.Key == "" {
		return s
	}
	redact := strings.NewReplacer(u.Key, "***", url.QueryEscape(u.Key), "***", url.PathEscape(u.Key), "***", strings.ReplaceAll(url.QueryEscape(u.Key), "+", "%20"), "***")
	s = strings.Map(func(c rune) rune {
		if unicode.IsSpace(c) {
			return ' '
		}
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, redact.Replace(s))
	return redact.Replace(strings.Join(strings.Fields(s), " "))
}

func (u UniFi) fetch(ctx context.Context, path string) ([]any, int, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", u.Host+"/proxy/network/"+path, nil)
	if e == nil && u.Configured() {
		c := gwdriver.Client(8 * time.Second)
		c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: !u.Verify}
		req.Header.Set("X-API-Key", u.Key)
		req.Header.Set("Accept", "application/json")
		var raw any
		if gwdriver.JSON(c, req, &raw) == nil {
			if rows, ok := raw.([]any); ok {
				return rows, len(rows), nil
			}
			if data := api.Obj(raw); data != nil && api.Arr(data["data"]) != nil {
				return api.Arr(data["data"]), api.Int(data["totalCount"]), nil
			}
		}
	}
	return nil, 0, errors.New("UniFi API 请求失败")
}

func (u UniFi) classic() string { return "api/s/" + url.PathEscape(u.Site) + "/" }
func (u UniFi) v2() string      { return "v2/api/site/" + url.PathEscape(u.Site) + "/" }

// extractUniFiIcon returns the first usable fingerprint ID paired with the
// engine belonging to that candidate. A present but zero or malformed
// candidate falls through to the next one.
func extractUniFiIcon(v M) (id, engine string, rank int) {
	fp := api.Obj(v["fingerprint"])
	explicitEngine := parseIconEngine(v["icon_engine"])
	computedEngine := api.Or(parseIconEngine(fp["computed_engine"]), explicitEngine)
	for _, candidate := range []struct {
		value  any
		engine string
		rank   int
	}{
		{v["dev_id_override"], explicitEngine, 3},
		{fp["dev_id_override"], explicitEngine, 3},
		{fp["computed_dev_id"], computedEngine, 2},
		{v["dev_id"], explicitEngine, 1},
	} {
		if id = parsePositiveIconID(candidate.value); id != "" {
			return id, candidate.engine, candidate.rank
		}
	}
	return "", "", 0
}

func (u UniFi) Clients(ctx context.Context) (map[string]M, error) {
	clients := map[string]M{}
	iconRank := map[string]int{}
	ok := false
	// Visit higher-priority sources first and only backfill missing values.
	collect := func(path, source string, fields ...string) (int, int) {
		rows, total, err := u.fetch(ctx, path)
		if err != nil {
			return 0, 0
		}
		ok = true
		for _, raw := range rows {
			v := api.Obj(raw)
			name, host := u.text(api.S(v, "name")), u.text(api.S(v, "hostname"))
			mac := strings.ToLower(u.text(api.Or(api.S(v, "macAddress"), api.S(v, "mac"))))
			if name == "" && host == "" && mac == "" {
				continue
			}
			fp := api.Obj(v["fingerprint"])
			modelName := u.text(api.Or(api.S(v, "model_name"), api.S(fp, "model_name")))
			iconID, iconEngine, rank := extractUniFiIcon(v)
			for _, k := range fields {
				ip := clean(u.text(api.S(v, k)))
				if ip == "" {
					continue
				}
				c := clients[ip]
				if c == nil {
					c = M{"source": source}
					clients[ip] = c
				}
				c["name"] = api.Or(api.S(c, "name"), name)
				c["hostname"] = api.Or(api.S(c, "hostname"), host)
				c["mac"] = api.Or(api.S(c, "mac"), mac)
				c["vendor"] = api.Or(api.S(c, "vendor"), u.text(api.Or(api.S(v, "oui"), api.S(v, "vendor"), api.S(v, "manufacturer"))))
				c["network"] = api.Or(api.S(c, "network"), u.text(api.Or(api.S(v, "network"), api.S(v, "network_name"), api.S(v, "networkName"), api.S(api.Obj(v["network"]), "name"))))
				if modelName != "" && api.S(c, "model_name") == "" {
					c["model_name"] = modelName
				}
				if rank > 0 {
					if rank > iconRank[ip] {
						c["icon_id"] = iconID
						if iconEngine != "" {
							c["icon_engine"] = iconEngine
						} else {
							delete(c, "icon_engine")
						}
						iconRank[ip] = rank
					} else if rank == iconRank[ip] && api.S(c, "icon_engine") == "" && iconEngine != "" {
						c["icon_engine"] = iconEngine
					}
				}
				if c["vlan"] == nil {
					if n := api.Int(api.Default(v["vlan"], v["vlanId"])); n > 0 {
						c["vlan"] = n
					}
				}
				c["online"] = c["online"] == true || source != "unifi-user" && v["online"] != false
				if c["wired"] == nil {
					if wired, ok := v["is_wired"]; ok {
						c["wired"] = flag(wired)
					} else if t := strings.ToLower(api.S(v, "type")); t == "wired" || t == "wireless" {
						c["wired"] = t == "wired"
					}
				}
				if source == "unifi-integration" {
					break
				}
			}
		}
		return len(rows), total
	}
	sites, _, _ := u.fetch(ctx, "integration/v1/sites")
	for _, raw := range sites[:min(3, len(sites))] {
		id := api.S(api.Obj(raw), "id")
		if !api.Device(id) {
			continue
		}
		for offset := 0; offset < 1000; {
			n, total := collect(fmt.Sprintf("integration/v1/sites/%s/clients?offset=%d&limit=200", id, offset), "unifi-integration", "ipAddress", "ip")
			offset += n
			if n < 200 || total > 0 && offset >= total {
				break
			}
		}
	}
	collect(u.v2()+"clients/active", "unifi-v2", "ip", "fixed_ip", "last_ip")
	collect(u.classic()+"stat/sta", "unifi-sta", "ip", "fixed_ip")
	collect(u.classic()+"rest/user", "unifi-user", "fixed_ip", "last_ip", "ip")
	if !ok {
		return nil, errors.New("UniFi API 请求失败")
	}
	for _, c := range clients {
		if parsePositiveIconID(c["icon_id"]) != "" {
			if parseIconEngine(c["icon_engine"]) == "" {
				c["icon_engine"] = "0"
			}
		} else {
			delete(c, "icon_id")
			delete(c, "icon_engine")
		}
	}
	return clients, nil
}

func in(addr netip.Addr, blocks ...string) bool {
	for _, b := range blocks {
		if netip.MustParsePrefix(b).Contains(addr) {
			return true
		}
	}
	return false
}

func classify(ip string) (string, string) {
	a, _ := netip.ParseAddr(clean(ip))
	switch {
	case !a.Is4():
		return "", "none"
	case a.IsPrivate():
		return a.String(), "private"
	case in(a, "100.64.0.0/10"):
		return a.String(), "cgnat"
	case !a.IsGlobalUnicast() || in(a, "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"):
		return a.String(), "reserved"
	}
	return a.String(), "public"
}

func publicV6(w M) []string {
	ips := []string{}
	var add func(any)
	add = func(raw any) {
		switch v := raw.(type) {
		case M:
			for _, k := range []string{"ip", "address", "ipv6", "ip6"} {
				add(v[k])
			}
		case []any:
			for _, x := range v {
				add(x)
			}
		case string:
			for _, part := range strings.Fields(strings.ReplaceAll(v, ",", " ")) {
				ip, _, _ := strings.Cut(clean(part), "%")
				a, _ := netip.ParseAddr(ip)
				if in(a, "2000::/3") && !in(a, "2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "2002::/16", "3fff::/20") && !slices.Contains(ips, a.String()) {
					ips = append(ips, a.String())
				}
			}
		}
	}
	for _, k := range []string{"ipv6", "ip6", "ipv6_addresses"} {
		add(w[k])
	}
	return ips
}

func flag(v any) bool {
	return v == true || v == float64(1) || slices.Contains([]string{"true", "1", "yes", "on"}, strings.ToLower(api.Str(v)))
}

// WANInterfaces returns only sanitized gateway metadata for remote access.
func (u UniFi) WANInterfaces(ctx context.Context) (M, error) {
	wans := []M{}
	if !u.Configured() {
		return M{"configured": false, "wans": wans}, nil
	}
	rows, _, err := u.fetch(ctx, u.classic()+"stat/device")
	if err != nil {
		return nil, err
	}
	var best M
	var wanKeys map[string]string
	score := 0
	for _, raw := range rows {
		d := api.Obj(raw)
		rank := 0
		if slices.Contains([]string{"udm", "ugw", "uxg"}, strings.ToLower(api.S(d, "type"))) {
			rank++
		}
		keys := make(map[string]string)
		for key, v := range d {
			k := strings.ToLower(strings.TrimSpace(key))
			n := api.Int(strings.TrimPrefix(k, "wan"))
			if n > 0 && n < 100 && k == "wan"+strconv.Itoa(n) && api.Obj(v) != nil {
				// Prefer the canonical spelling, then break ties lexically.
				if prev := keys[k]; prev == "" || key == k || prev != k && key < prev {
					keys[k] = key
				}
				rank |= 2
			}
		}
		if rank > score {
			best = d
			wanKeys = keys
			score = rank
		}
	}
	name := u.text(api.Or(api.S(best, "name"), api.S(best, "model")))
	for i := 1; i <= 99; i++ {
		k := "wan" + strconv.Itoa(i)
		key, ok := wanKeys[k]
		if !ok {
			continue
		}
		w := api.Obj(best[key])
		if w == nil {
			continue
		}
		ip, cat := classify(api.Or(api.S(w, "ip"), api.S(w, "ipv4")))
		v6 := publicV6(w)
		var port any
		if p, ok := w["port_idx"].(float64); ok && float64(int(p)) == p {
			port = int(p)
		}
		wans = append(wans, M{
			"wan_key":        k,
			"ifname":         u.text(api.Or(api.S(w, "ifname"), api.S(w, "name"))),
			"port_idx":       port,
			"up":             flag(w["up"]),
			"enable":         flag(api.Default(w["enable"], true)),
			"ipv4":           ip,
			"ipv4_category":  cat,
			"is_public_ipv4": cat == "public",
			"ipv6":           v6,
			"is_public_ipv6": len(v6) > 0,
			"device_name":    name,
			"isp_name":       u.text(api.S(w, "isp_name")),
		})
	}
	health, _, _ := u.fetch(ctx, u.classic()+"stat/health")
	for _, raw := range health {
		h := api.Obj(raw)
		if !strings.EqualFold(api.S(h, "subsystem"), "wan") || len(wans) == 0 {
			continue
		}
		target := wans[0]
		for _, w := range wans {
			if w["ipv4"] != "" && w["ipv4"] == clean(api.S(h, "wan_ip")) {
				target = w
				break
			}
		}
		if target["isp_name"] == "" {
			target["isp_name"] = u.text(api.Or(api.S(h, "isp_name"), api.S(h, "isp_organization")))
		}
		break
	}
	return M{"configured": true, "device_name": name, "wans": wans, "fetched_at": api.Now()}, nil
}
