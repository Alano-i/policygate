package traffic

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

type container struct{ host, name, mode string }

func (c container) label(device string) string {
	if c.host != "" && c.name != "" {
		return c.host + " · " + c.name
	}
	return device
}

func call(ctx context.Context, a config.Agent, path string, b M) (M, string) {
	u, e := url.Parse(a.URL)
	if e != nil || !gwdriver.ValidURL(a.PublicURL()) {
		return nil, "无法连接"
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	method, timeout := "GET", 2500*time.Millisecond
	if b != nil {
		method = "POST"
		timeout = 1800 * time.Millisecond
	}
	req, e := gwdriver.Request(ctx, method, u.String(), b)
	if e != nil {
		return nil, "无法连接"
	}
	if a.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.Token)
	}
	resp, e := gwdriver.Client(timeout).Do(req)
	if e != nil {
		return nil, "无法连接"
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	var m M
	if gwdriver.Read(resp, nil, &m) != nil {
		return nil, "无法连接"
	}
	api.Redact(m, a.Secrets()...)
	return m, ""
}

func parallel(list []config.Agent, f func(int, config.Agent)) {
	var wg sync.WaitGroup
	for i, a := range list {
		wg.Add(1)
		go func() { defer wg.Done(); f(i, a) }()
	}
	wg.Wait()
}

// Health serves both diagnostics and the traffic dashboard.
func Health(ctx context.Context, list []config.Agent, diagnostic bool) []M {
	rows := make([]M, len(list))
	parallel(list, func(i int, a config.Agent) {
		start := time.Now()
		data, msg := call(ctx, a, "/health", nil)
		row := M{
			"ip":               a.Name,
			"url":              a.PublicURL(),
			"online":           msg == "",
			"host_label":       api.Or(api.S(data, "host_label"), a.Name),
			"containers_count": api.Int(data["containers_count"]),
			"ctnetlink_ok":     data["ctnetlink_ok"] == true,
			"error":            nil,
		}
		if msg != "" {
			row["error"] = msg
		}
		if diagnostic {
			row["latency_ms"] = time.Since(start).Milliseconds()
		} else {
			row["host_ip"] = api.Or(api.S(data, "host_ip"), a.Name)
			row["conntrack_source"] = api.S(data, "conntrack_source")
			for _, k := range []string{"bridge_ips_count", "mnt_ns_count", "bridge_cache_size", "host_cache_size", "ctnetlink_events"} {
				row[k] = api.Int(data[k])
			}
		}
		rows[i] = row
	})
	return rows
}

func (c *TrafficCollector) syncContainers(ctx context.Context) {
	list := c.Runtime().ConnAgents
	agents := map[string]bool{}
	for _, a := range list {
		agents[a.Name] = true
	}
	rows := make([]M, len(list))
	parallel(list, func(i int, a config.Agent) { rows[i], _ = call(ctx, a, "/containers", nil) })
	direct := map[string]container{}
	for i, r := range rows {
		for _, raw := range api.Arr(r["containers"]) {
			v := api.Obj(raw)
			name := api.S(v, "name")
			if name == "" {
				continue
			}
			for _, ip := range api.Strings(v["ips"]) {
				a, err := netip.ParseAddr(ip)
				// Standard Docker bridge addresses reach the panel via host NAT.
				if err != nil || agents[ip] || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Is4() && a.As4()[0] == 172 && a.As4()[1]>>4 == 1 {
					continue
				}
				direct[ip] = container{api.Or(api.S(r, "host_label"), list[i].Name), name, api.Or(api.S(v, "network_mode"), "bridge")}
			}
		}
	}
	if len(direct) > 0 && slices.Equal(list, c.Runtime().ConnAgents) {
		c.mu.Lock()
		c.direct = direct
		c.mu.Unlock()
	}
}

// enrichmentKeys runs under c.mu. Prefer bare and primary IDs, then
// scan the remaining gateway namespaces once for the entire batch.
func (c *TrafficCollector) enrichmentKeys(items map[string]M, keys map[string]string) {
	for id := range items {
		if _, ok := c.active[id]; ok {
			keys[id] = id
			continue
		}
		primary := gwdriver.PrimaryID + ":" + id
		if _, ok := c.active[primary]; ok {
			keys[id] = primary
		}
	}
	if len(keys) == len(items) {
		return
	}
	for key := range c.active {
		namespace, id, ok := strings.Cut(key, ":")
		if !ok || namespace == gwdriver.PrimaryID {
			continue
		}
		if _, requested := items[id]; !requested {
			continue
		}
		old := keys[id]
		if old == id || old == gwdriver.PrimaryID+":"+id {
			continue
		}
		if old == "" || key < old {
			keys[id] = key
		}
	}
}

// Resolve only the requested keys for each host. An agent cannot supply
// attribution for connections belonging to another host.
func (c *TrafficCollector) resolve(ctx context.Context, items map[string]M, keys map[string]string) map[string]container {
	list := c.Runtime().ConnAgents
	groups := map[string][]M{}
	resolved := map[string]container{}
	c.mu.Lock()
	if keys != nil {
		c.enrichmentKeys(items, keys)
	}
	for id, m := range items {
		ip := api.S(m, "sourceIP")
		key := id
		if keys != nil {
			key = keys[id]
		}
		if tr, ok := c.active[key]; ok {
			if keys == nil {
				continue
			}
			if tr.name != "" {
				resolved[id] = tr.container
				continue
			}
		}
		if v, ok := c.direct[ip]; ok {
			resolved[id] = v
			continue
		}
		if port := api.Int(m["sourcePort"]); port > 0 {
			groups[ip] = append(groups[ip], M{
				"key":      id,
				"proto":    strings.ToLower(api.Or(api.S(m, "network"), "tcp")),
				"src_ip":   ip,
				"src_port": port,
				"dst_ip":   api.S(m, "destinationIP"),
				"dst_port": api.Int(m["destinationPort"]),
			})
		}
	}
	c.mu.Unlock()
	results := make([]map[string]container, len(list))
	parallel(list, func(i int, a config.Agent) {
		group := groups[a.Name]
		if len(group) == 0 {
			return
		}
		data, _ := call(ctx, a, "/resolve", M{"connections": group})
		out := map[string]container{}
		for _, req := range group {
			id := api.S(req, "key")
			v := api.Obj(api.Obj(data["results"])[id])
			if name := api.S(v, "container"); name != "" {
				out[id] = container{api.Or(api.S(v, "host"), a.Name), name, api.Or(api.S(v, "mode"), "bridge")}
			}
		}
		results[i] = out
	})
	for _, r := range results {
		maps.Copy(resolved, r)
	}
	return resolved
}

func (c *TrafficCollector) Enrich(ctx context.Context, items map[string]M) M {
	keys := make(map[string]string, len(items))
	resolved := c.resolve(ctx, items, keys)
	devices := c.devices.Snapshot()
	out := M{}
	for id, m := range items {
		ip := api.S(m, "sourceIP")
		name, source := devices.Resolve(ip)
		v := resolved[id]
		out[id] = M{
			"source_ip":          ip,
			"device_name":        name,
			"device_source":      source,
			"device_icon_url":    devices.IconURL(ip),
			"container_icon_url": devices.ContainerIconURL(v.host, v.name),
			"container_host":     v.host,
			"container_name":     v.name,
			"container_mode":     v.mode,
			"display_label":      v.label(name),
		}
		if v.name != "" {
			c.mu.Lock()
			if tr, ok := c.active[keys[id]]; ok && tr.ip == ip && tr.name == "" {
				tr.container = v
				c.active[keys[id]] = tr
			}
			c.mu.Unlock()
		}
	}
	return M{"results": out}
}
