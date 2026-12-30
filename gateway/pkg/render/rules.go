package render

import "strings"

var surgeSources = map[string]string{
	"youtube":         "YouTube",
	"google":          "Google",
	"github":          "GitHub",
	"onedrive":        "OneDrive",
	"microsoft":       "Microsoft",
	"apple":           "Apple",
	"telegram":        "Telegram",
	"tiktok":          "TikTok",
	"netflix":         "Netflix",
	"paypal":          "PayPal",
	"steam":           "Steam",
	"steam@cn":        "SteamCN",
	"cn":              "China",
	"geolocation-!cn": "Proxy",
}

var domains = []string{"domain_suffix", "domain", "domain_keyword"}

func ruleTag(r obj) string {
	if r.truth("tag") {
		return r.s("tag")
	}
	if r.truth("category") {
		return r.s("type") + "-" + r.s("category")
	}
	return "unknown"
}

func (j job) downloadDetour() string {
	d := j.cfg.sub("settings").trim("ruleset_download_detour")
	if j.target == "surge" || d == "" || d == "DIRECT" {
		return direct
	}
	return d
}

// GitHubRuleSource reports whether a rule URL supports the policy's gh_proxy prefix.
func GitHubRuleSource(raw string) bool {
	return strings.HasPrefix(raw, "https://raw.githubusercontent.com/") || strings.HasPrefix(raw, "https://github.com/")
}

func (j job) github(raw, detour string) string {
	prefix := j.cfg.sub("settings").s("gh_proxy")
	if detour != direct {
		if upstream, ok := strings.CutPrefix(raw, prefix); ok && prefix != "" {
			if upstream = strings.TrimPrefix(upstream, "/"); GitHubRuleSource(upstream) {
				return upstream
			}
		}
		return raw
	}
	if !strings.HasPrefix(raw, prefix) && GitHubRuleSource(raw) {
		return prefix + raw
	}
	return raw
}

func (j job) source(r obj) (obj, []string) {
	kind, category := r.s("type"), r.s("category")
	switch kind {
	case "inline":
		return r, nil
	case "custom":
		urls := r.sub("urls")
		raw := urls.s(j.target)
		if raw == "" && j.target == "surge" && !strings.EqualFold(r.s("format"), "mrs") {
			cl := urls.s("clash")
			clPath := cl
			if qIdx := strings.IndexAny(clPath, "?#"); qIdx >= 0 {
				clPath = clPath[:qIdx]
			}
			if !strings.HasSuffix(strings.ToLower(clPath), ".mrs") {
				raw = cl
			}
		}
		if raw != "" {
			return nil, []string{raw}
		}
		return nil, nil
	}
	geo := kind == "geosite" || kind == "geoip" || kind == "geoip-lite"
	if j.target == "surge" {
		var lists []string
		if override := r.sub("surge"); override != nil {
			if !override.truth("list") {
				return override, nil
			}
			lists = override.oneOrMany("list")
		} else if geo {
			if category == "category-ai-!cn" {
				lists = []string{"OpenAI", "Claude", "Gemini", "Copilot"}
			} else if n := surgeSources[category]; n != "" {
				lists = []string{n}
			}
		}
		var urls []string
		for _, name := range lists {
			urls = append(urls, "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/"+name+"/"+name+".list")
		}
		return nil, urls
	}
	if !geo || category == "" {
		return nil, nil
	}
	branch, ext := "meta", ".yaml"
	if j.target == "singbox" {
		branch, ext = "sing", ".srs"
	}
	path := "geo/" + kind
	if kind == "geoip-lite" {
		path = "geo-lite/geoip"
	}
	return nil, []string{"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/" + branch + "/" + path + "/" + category + ext}
}

func (j job) ruleSet(r obj) obj {
	tag := ruleTag(r)
	inline, urls := j.source(r)
	if inline != nil {
		rule := newObj()
		for _, k := range domains {
			if len(inline.arr(k)) > 0 {
				rule.set(k, inline.arr(k))
			}
		}
		return newObj("tag", tag, "type", "inline", "rules", []obj{rule})
	}
	if len(urls) == 0 {
		fail("rule_set 缺少有效定义")
	}
	detour := j.downloadDetour()
	return newObj("tag", tag, "type", "remote", "format", "binary", "url", j.github(urls[0], detour), "download_detour", detour)
}

func policyLine(r obj, managed bool) string {
	out, t := r.s("outbound"), r.s("type")
	if out == "" {
		return ""
	}
	switch t {
	case "domain", "domain-suffix":
		if r.truth("value") {
			return strings.ToUpper(t) + "," + r.s("value") + "," + out
		}
	case "ip-cidr", "ip-cidr6":
		cidr := r.s("cidr")
		if cidr == "" || !managed && t == "ip-cidr6" {
			return ""
		}
		if managed {
			cidr = strings.TrimSpace(cidr)
			if strings.Contains(cidr, ":") {
				t = "ip-cidr6"
			}
		}
		if r.truth("no_resolve") {
			out += ",no-resolve"
		}
		return strings.ToUpper(t) + "," + cidr + "," + out
	}
	return ""
}

func (j job) clientRules(known set) ([]string, obj) {
	clash := j.target == "clash"
	extra := j.overlay.sub("surge")
	seen := names()
	rules := []string{}
	add := func(line string) {
		if line != "" && !seen[line] {
			rules = append(rules, line)
		}
	}
	for _, r := range j.overlay.objects("_ra_rules_prepend") {
		if clash && !known[r.s("outbound")] {
			continue
		}
		line := policyLine(r, true)
		add(line)
		seen.add(line)
	}
	if !clash {
		for _, line := range extra.list("extra_rules_prepend") {
			add(line)
		}
	}
	for _, r := range j.overlay.objects("rules_prepend") {
		if !clash || known[r.s("outbound")] {
			add(policyLine(r, false))
		}
	}
	if !clash {
		rules = append(rules, extra.list("process_rules")...)
	}
	blockQUIC := j.cfg.sub("settings").yes("block_quic")
	addQUIC := func() {
		if clash {
			add("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
		} else {
			add("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP")
		}
		blockQUIC = false
	}
	// Choose the provider proxy before rewriting its URL. A target pruned
	// for Clash must keep the direct download mirror.
	detour := j.downloadDetour()
	if clash && (!known[detour] || detour == "REJECT" || detour == "REJECT-DROP" || detour == "PASS") {
		detour = direct
	}
	providers := newObj()
	for _, r := range j.cfg.objects("rules") {
		out, tag, t := r.s("outbound"), ruleTag(r), r.s("type")
		if len(r.arr("protocol")) > 0 || clash && !known[out] {
			continue
		}
		if blockQUIC && !privateDirect(r) {
			addQUIC()
		}
		addMatch := func(base string, noResolve bool) {
			rules = append(rules, clientMatches(r, clash, base, out, noResolve)...)
		}
		if t == "advanced" {
			addMatch("", false)
			continue
		}
		inline, urls := j.source(r)
		if inline != nil {
			for _, key := range domains {
				for _, v := range inline.list(key) {
					addMatch(strings.ToUpper(strings.ReplaceAll(key, "_", "-"))+","+v, false)
				}
			}
		} else if !clash {
			for _, url := range urls {
				addMatch("RULE-SET,"+j.github(url, detour), t == "geoip" || t == "geoip-lite" || r.s("behavior") == "ipcidr")
			}
			if len(urls) == 0 {
				rules = append(rules, "# [no surge source] "+r.or("category", r.or("tag", "?"))+" -> "+out)
			}
		} else if len(urls) > 0 {
			ip := t == "geoip" || t == "geoip-lite"
			behavior, ext := "classical", ".yaml"
			if ip {
				behavior = "ipcidr"
			} else if t == "geosite" {
				behavior = "domain"
			}
			if r.s("format") == "mrs" {
				ext = ".mrs"
			}
			p := newObj("type", "http", "behavior", r.or("behavior", behavior), "url", j.github(urls[0], detour), "path", "./ruleset/"+tag+ext, "interval", 86400)
			if detour != direct {
				p.set("proxy", detour)
			}
			p.optional("format", r, "format")
			providers.set(tag, p)
			addMatch("RULE-SET,"+tag, ip || r.s("behavior") == "ipcidr")
		}
	}
	if blockQUIC {
		addQUIC()
	}
	if clash {
		rules = append(rules, "GEOIP,CN,DIRECT,no-resolve", "MATCH,"+j.final(known, "DIRECT"))
	} else {
		rules = append(rules, "GEOIP,CN,DIRECT", "FINAL,"+j.final(known, "DIRECT"))
	}
	return rules, providers
}
