package devices

import (
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/runtime"
	"policygate/gateway/internal/panel/store"
)

type boostView struct {
	DeviceBoost
	Remaining int64 `json:"remaining_seconds"`
}

type row struct {
	Kind               string     `json:"kind"`
	Name               string     `json:"name"`
	IP                 string     `json:"ip"`
	IconURL            string     `json:"device_icon_url,omitempty"`
	IconCustom         bool       `json:"icon_custom,omitempty"`
	MAC                string     `json:"mac,omitempty"`
	Alias              string     `json:"alias,omitempty"`
	Hostname           string     `json:"hostname,omitempty"`
	Vendor             string     `json:"vendor,omitempty"`
	Network            string     `json:"network,omitempty"`
	VLAN               int        `json:"vlan,omitempty"`
	Wired              any        `json:"wired,omitempty"`
	Online             bool       `json:"online"`
	Host               string     `json:"container_host,omitempty"`
	Shared             bool       `json:"shared_ip,omitempty"`
	Connections        int        `json:"connections"`
	Download           int64      `json:"download"`
	Upload             int64      `json:"upload"`
	Outbound           string     `json:"top_outbound,omitempty"`
	Permanent          string     `json:"permanent_outbound,omitempty"`
	PermanentScope     string     `json:"permanent_scope"`
	PermanentRuleCount int        `json:"permanent_rule_count"`
	Boost              *boostView `json:"boost,omitempty"`
	counts             map[string]int
}

func (d *row) observe(item M) {
	d.Online = true
	d.Connections++
	d.Download += int64(max(0, api.Int(item["download"])))
	d.Upload += int64(max(0, api.Int(item["upload"])))
	if chains := api.Strings(item["chains"]); len(chains) > 0 {
		name := chains[len(chains)-1]
		if d.counts == nil {
			d.counts = map[string]int{}
		}
		d.counts[name]++
		if d.counts[name] > d.counts[d.Outbound] {
			d.Outbound = name
		}
	}
}

func (c *Center) overview(r *http.Request, _ M) (M, *api.Failure) {
	rt := c.Runtime()
	if c.Drivers != nil {
		var ok bool
		rt, ok = c.Drivers.Select(r.URL.Query().Get("gateway_id"))
		if !ok {
			return api.Bad("未找到指定网关")
		}
	}
	snapshot, err := runtime.Clash(r.Context(), rt, "connections", 3*time.Second)
	meta := map[string]M{}
	items := api.Arr(snapshot["connections"])
	for _, v := range items {
		item := api.Obj(v)
		if id := api.S(item, "id"); id != "" {
			meta[id] = api.Obj(item["metadata"])
		}
	}
	var containers M
	if len(rt.ConnAgents) > 0 && c.Enrich != nil && len(meta) > 0 {
		containers = api.Obj(c.Enrich(r.Context(), meta)["results"])
	}
	c.mu.RLock()
	list, e := readBoosts(c.SecretsDir)
	c.mu.RUnlock()
	g := c.Gateway()
	if e != nil {
		g.Unsupported = "读取临时加速失败"
	}
	// The policy badges should reflect the installed generation, not
	// unpublished edits. Before the first publish, show configured devices.
	var policy M
	c.Live.RLock()
	liveErr := store.ReadJSON(c.DataDir, "live/rules.json", &policy)
	c.Live.RUnlock()
	if liveErr != nil {
		policy, _, _ = c.Policy()
	}
	now := time.Now()
	current := active(list, now)
	rows := c.rows(items, containers, policy, current, now)
	summary := map[string]int{"total": len(rows), "online_active": 0, "boosted": 0, "permanent_ruled": 0, "containers": 0}
	for _, d := range rows {
		if d.Online {
			summary["online_active"]++
		}
		if d.Kind == "container" {
			summary["containers"]++
		}
		if d.PermanentRuleCount > 0 {
			summary["permanent_ruled"]++
		}
		if d.Boost != nil {
			summary["boosted"]++
		}
	}
	return M{
		"devices": rows, "summary": summary,
		"boost_supported":          g.Unsupported == "",
		"boost_unsupported_reason": g.Unsupported,
		"outbound_options":         g.Options,
		"connections_available":    err == nil,
		"revert_pending":           len(current) < len(list),
	}, nil
}

func (d *row) matchesSource(addr netip.Addr, match M) bool {
	ips := api.Strings(match["source_ip_cidr"])
	macs := api.Strings(match["source_mac_address"])
	hosts := api.Strings(match["source_hostname"])
	return len(ips)+len(macs)+len(hosts) > 0 &&
		(len(ips) == 0 || slices.ContainsFunc(ips, func(x string) bool { return prefix(x).Contains(addr) })) &&
		(len(macs) == 0 || slices.ContainsFunc(macs, func(x string) bool { return strings.EqualFold(x, d.MAC) })) &&
		(len(hosts) == 0 || slices.ContainsFunc(hosts, func(x string) bool { return strings.EqualFold(x, d.Hostname) }))
}

func permanentScope(rule, match M) string {
	for _, key := range []string{"domain", "domain_suffix", "geosite", "rule_set", "ip_cidr", "port", "port_range", "network"} {
		if len(api.Arr(match[key])) > 0 || len(api.Strings(match[key])) > 0 {
			return "conditional"
		}
	}
	if rule["scope"] == "non_direct" {
		return "non_direct"
	}
	return "all"
}

func (c *Center) rows(items []any, containers, policy M, boosts []DeviceBoost, now time.Time) []*row {
	s := c.Snapshot()
	byIP := map[string]*row{}
	agents := map[string]bool{}
	get := func(ip string) *row {
		if d := byIP[ip]; d != nil {
			return d
		}
		v := s.clients[ip]
		ik := s.ikuaiClients[ip]
		ow := s.openwrtClients[ip]
		as := s.asusClients[ip]
		name, _ := s.Resolve(ip)
		vlan := api.Int(v["vlan"])
		if vlan == 0 {
			vlan = api.Int(ik["vlan"])
		}
		wired := v["wired"]
		if wired == nil {
			wired = ik["wired"]
		}
		if wired == nil {
			wired = as["wired"]
		}
		d := &row{
			Kind: "device", IP: ip, Name: name,
			IconURL:    s.IconURL(ip),
			IconCustom: s.HasCustomIcon(ip),
			MAC:        strings.ToLower(api.Or(api.S(v, "mac"), api.S(ik, "mac"), api.S(ow, "mac"), api.S(as, "mac"))),
			Alias:      api.Or(api.S(s.aliases[ip], "alias"), api.S(v, "name"), api.S(ik, "name"), api.S(ow, "name"), api.S(as, "name")),
			Hostname:   api.Or(api.S(v, "hostname"), api.S(ik, "hostname"), api.S(ow, "hostname"), api.S(as, "hostname")),
			Vendor:     api.Or(api.S(v, "vendor"), api.S(v, "oui"), api.S(ik, "vendor"), api.S(as, "vendor")),
			Network:    api.Or(api.S(v, "network"), api.S(ik, "network"), api.S(ow, "network"), api.S(as, "network")),
			VLAN:       vlan,
			Wired:      wired,
			Online:     v["online"] == true || (ik["online"] == true && s.ikuaiOnlineFresh(now)) || (ow["online"] == true && s.openwrtOnlineFresh(now)) || (as["online"] == true && s.asusOnlineFresh(now)),
		}
		byIP[ip] = d
		return d
	}
	for _, a := range c.Runtime().ConnAgents {
		if p := prefix(a.Name); p.IsSingleIP() {
			agents[displayIP(p)] = true
			get(displayIP(p))
		}
	}
	for _, source := range []map[string]M{s.clients, s.ikuaiClients, s.openwrtClients, s.asusClients, s.aliases} {
		for ip := range source {
			if p := prefix(ip); p.IsSingleIP() {
				get(displayIP(p))
			}
		}
	}
	for ip := range s.wg {
		if p := prefix(ip); p.IsSingleIP() {
			get(displayIP(p))
		}
	}
	// NAT containers share the host's policy. Keep their counters distinct
	// and expose the shared address so the UI cannot imply per-container routing.
	for _, v := range items {
		item := api.Obj(v)
		p := prefix(api.S(api.Obj(item["metadata"]), "sourceIP"))
		if !p.IsSingleIP() {
			continue
		}
		ip := displayIP(p)
		d := get(ip)
		info := api.Obj(containers[api.S(item, "id")])
		if name := api.S(info, "container_name"); name != "" {
			host := api.S(info, "container_host")
			if agents[ip] {
				d.Online = true
				key := ip + "\x00" + host + "\x00" + name
				if byIP[key] == nil {
					byIP[key] = &row{IP: ip, Shared: true}
				}
				d = byIP[key]
			}
			d.Kind, d.Host, d.Name = "container", host, name
			d.IconURL = s.ContainerIconURL(host, name)
			d.IconCustom = s.HasCustomContainerIcon(host, name)
		}
		d.observe(item)
	}
	explicit := map[string]bool{}
	rules := api.Arr(policy["client_routes"])
	for _, v := range rules {
		rule := api.Obj(v)
		if rule["enabled"] == false {
			continue
		}
		match := api.Obj(rule["match"])
		for _, raw := range api.Strings(match["source_ip_cidr"]) {
			if p := prefix(raw); p.IsSingleIP() {
				d := get(displayIP(p))
				explicit[d.IP] = true
				if d.Name == d.IP {
					d.Name = api.Or(api.S(rule, "tag"), d.IP)
				}
			}
		}
		for _, mac := range api.Strings(match["source_mac_address"]) {
			mac = strings.ToLower(mac)
			found := false
			for _, d := range byIP {
				if d.MAC == mac {
					found = true
					break
				}
			}
			if !found {
				byIP["mac:"+mac] = &row{Kind: "device", MAC: mac, Name: api.Or(api.S(rule, "tag"), mac)}
			}
		}
	}
	for _, b := range boosts {
		p := prefix(b.SourceIP)
		if !p.IsSingleIP() {
			continue
		}
		d := get(displayIP(p))
		explicit[d.IP] = true
		if d.MAC == "" {
			d.MAC = b.MAC
		}
		if name, _ := s.Resolve(d.IP); name == d.IP && d.Kind == "device" {
			d.Name = api.Or(b.DeviceName, d.Name)
		}
	}
	// UniFi can return both current and historic DHCP leases for one MAC.
	// Never fold away a separately observed or explicitly targeted address.
	preferred := map[string]*row{}
	for _, key := range slices.Sorted(maps.Keys(byIP)) {
		d := byIP[key]
		if d.MAC == "" || d.Kind == "container" {
			continue
		}
		prev := preferred[d.MAC]
		if prev == nil || d.IP != "" && prev.IP == "" || d.Online && !prev.Online || d.Connections > prev.Connections {
			preferred[d.MAC] = d
		}
	}
	out := []*row{}
	for _, key := range slices.Sorted(maps.Keys(byIP)) {
		d := byIP[key]
		addr, _ := netip.ParseAddr(d.IP)
		for _, v := range rules {
			rule := api.Obj(v)
			if rule["enabled"] == false {
				continue
			}
			match := api.Obj(rule["match"])
			if !d.matchesSource(addr, match) {
				continue
			}
			d.PermanentRuleCount++
			// Use the first whole-device rule in render order (all before non_direct).
			scope := permanentScope(rule, match)
			if d.PermanentScope == "all" || d.PermanentScope == "non_direct" && scope != "all" {
				continue
			}
			d.PermanentScope = scope
			if scope == "conditional" {
				continue
			}
			d.Permanent = api.Or(api.S(rule, "to"), api.S(rule, "outbound"))
			if strings.EqualFold(d.Permanent, "direct") {
				d.Permanent = "🎯 全球直连"
			}
		}
		if d.MAC != "" && preferred[d.MAC] != nil && preferred[d.MAC] != d && d.Connections == 0 && !explicit[d.IP] {
			continue
		}
		out = append(out, d)
	}
	slices.SortStableFunc(boosts, func(a, b DeviceBoost) int { return prefix(b.SourceIP).Bits() - prefix(a.SourceIP).Bits() })
	for _, b := range boosts {
		p := prefix(b.SourceIP)
		view := &boostView{b, int64(b.Expires.Sub(now).Seconds())}
		matched := false
		for _, d := range out {
			a, _ := netip.ParseAddr(d.IP)
			if p.Contains(a) && d.Boost == nil {
				d.Boost = view
				matched = true
			}
		}
		if !matched {
			out = append(out, &row{Kind: "device", Name: api.Or(b.DeviceName, b.DisplayIP), IP: b.DisplayIP, MAC: b.MAC, Boost: view})
		}
	}
	return out
}
