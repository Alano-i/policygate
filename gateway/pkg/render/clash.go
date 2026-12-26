package render

import (
	"regexp"
	"strings"
)

func (j job) clash() string {
	j.resolve()
	proxies := []obj{}
	for _, n := range j.nodes {
		proxies = append(proxies, clashProxy(n))
	}
	proxies = append(proxies, j.overlay.sub("nodes").objects("clash")...)
	groups, _, known := j.clientGroups()
	known.add("PASS")
	var skipDst []string
	for _, r := range j.overlay.objects("_ra_rules_prepend") {
		if (r.s("type") == "ip-cidr" || r.s("type") == "ip-cidr6") && known[r.s("outbound")] {
			skipDst = append(skipDst, r.trim("cidr"))
		}
	}
	skipDst = unique(skipDst...)
	rules, providers := j.clientRules(known)
	if renameMap := j.buildEmojiStripMap(groups, nil, nil, proxies); len(renameMap) > 0 {
		applyClientGroupRenames(renameMap, groups, nil, known, rules, proxies, providers, false)
	}
	doc := newObj(
		"mixed-port", 7890,
		"allow-lan", true,
		"mode", "rule",
		"log-level", "info",
		"external-controller", "127.0.0.1:9090",
		"unified-delay", true,
		"proxies", proxies,
		"proxy-groups", groups,
		"rule-providers", providers,
		"rules", rules,
		"dns", clashDNS(j.cfg.sub("dns").sub("servers")),
		"sniffer", clashSniffer(skipDst),
	)
	return yaml(doc, "")
}

func clashSniffer(skipDst []string) obj {
	s := newObj(
		"enable", true,
		"force-dns-mapping", true,
		"parse-pure-ip", true,
		"override-destination", true,
		"sniff", newObj(
			"HTTP", newObj(
				"ports", []any{80, "8080-8880"},
				"override-destination", true,
			),
			"TLS", newObj(
				"ports", []any{443, 8443},
			),
			"QUIC", newObj(
				"ports", []any{443, 8443},
			),
		),
		"skip-domain", []string{
			"Mijia Cloud",
			"+.push.apple.com",
		},
	)
	if len(skipDst) > 0 {
		s.set("skip-dst-address", skipDst)
	}
	return s
}

func clashServer(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	o := asObj(v)
	server := o.trim("server")
	if server == "" {
		return ""
	}
	switch o.low("type") {
	case "https":
		if !strings.HasPrefix(server, "https://") {
			return "https://" + server + "/" + strings.TrimPrefix(o.or("path", "dns-query"), "/")
		}
	case "tls":
		if !strings.HasPrefix(server, "tls://") {
			return "tls://" + server
		}
	}
	return server
}

var ipv4Literal = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

func clashDNS(servers obj) obj {
	local := servers.sub("local").trim("server")
	if !ipv4Literal.MatchString(local) {
		local = ""
	}
	defaults := unique(local, "223.5.5.5", "119.29.29.29")
	ns := unique(clashServer(servers.get("local")), clashServer(servers.get("public")))
	if len(ns) == 0 {
		ns = []string{"223.5.5.5", "https://dns.alidns.com/dns-query"}
	}
	f := servers.sub("foreign")
	foreign := ""
	if f != nil {
		if f.low("type") == "https" || f.low("type") == "tls" {
			foreign = clashServer(f)
		} else if f.trim("server") != "" {
			foreign = "https://" + f.trim("server") + "/dns-query"
		}
	}
	return newObj(
		"enable", true,
		"ipv6", false,
		"enhanced-mode", "fake-ip",
		"fake-ip-range", "198.18.0.1/16",
		"fake-ip-filter", []string{
			"*.lan",
			"*.local",
			"localhost.ptlogin2.qq.com",
			"localhost.sec.qq.com",
			"+.srv.nintendo.net",
			"+.stun.playstation.net",
			"xbox.*.microsoft.com",
			"+.xboxlive.com",
			"time.*.com",
			"time.*.gov",
			"time.*.edu.cn",
			"time.*.apple.com",
			"ntp.*.com",
			"*.ntp.org.cn",
			"+.pool.ntp.org",
			"connectivitycheck.gstatic.com",
			"captive.apple.com",
			"connect.rom.miui.com",
			"*.msftconnecttest.com",
			"*.msftncsi.com",
			"*.coloros.com",
			"Mijia Cloud",
		},
		"default-nameserver", defaults,
		"proxy-server-nameserver", ns,
		"nameserver", ns,
		"fallback", unique(foreign, "https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"),
	)
}

func yamlScalar(v any) (string, bool) {
	switch s := v.(type) {
	case obj, []any, []obj, []string:
		return "", false
	case nil:
		return "null", true
	case string:
		return "'" + strings.ReplaceAll(s, "'", "''") + "'", true
	default:
		return str(s), true
	}
}

func yaml(value any, pad string) string {
	lines := []string{}
	item := func(v any) {
		if s, ok := yamlScalar(v); ok {
			lines = append(lines, pad+"- "+s)
			return
		}
		child := yaml(v, pad+"  ")
		if asObj(v) != nil {
			lines = append(lines, pad+"- "+strings.TrimPrefix(child, pad+"  "))
		} else {
			lines = append(lines, pad+"-\n"+child)
		}
	}
	switch v := value.(type) {
	case obj:
		if len(v.keys) == 0 {
			return pad + "{}"
		}
		for _, k := range v.keys {
			val := v.get(k)
			line := pad + k + ":"
			if s, ok := yamlScalar(val); ok {
				line += " " + s
			} else {
				line += "\n" + yaml(val, pad+"  ")
			}
			lines = append(lines, line)
		}
	case []any:
		for _, x := range v {
			item(x)
		}
	case []obj:
		for _, x := range v {
			item(x)
		}
	case []string:
		for _, x := range v {
			item(x)
		}
	}
	if len(lines) == 0 {
		return pad + "[]"
	}
	return strings.Join(lines, "\n")
}
