package traffic

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
)

const historyCapacity = 500

// Access is serialized with active snapshots by TrafficCollector.mu.
// Entries are immutable once published, including across ring wrap and clear.
type closedHistory struct {
	rows        [historyCapacity]M
	next, count int
}

func (c *TrafficCollector) recordClosed(closed []tracked, gen uint64, now time.Time) {
	if len(closed) == 0 {
		return
	}
	// The directory can require disk I/O. A clear during that read wins.
	directory := c.deviceSnapshot()
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.histGen {
		return
	}
	for _, tr := range closed {
		c.history.add(tr, directory, now)
	}
}

func port(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	if n := api.Int(value); n > 0 {
		return strconv.Itoa(n)
	}
	return ""
}

func (h *closedHistory) add(tr tracked, directory devices.Snapshot, now time.Time) {
	item := tr.last
	meta := api.Obj(item["metadata"])
	start := api.S(item, "start")
	var duration int64
	if ts, err := time.Parse(time.RFC3339Nano, start); err == nil {
		duration = max(0, int64(now.Sub(ts)/time.Second))
	}
	name, source := directory.Resolve(tr.ip)
	inbound, tag, _ := strings.Cut(api.S(meta, "type"), "/")
	h.rows[h.next] = M{
		"id":                 api.S(item, "id"),
		"start":              start,
		"closed_at":          now.UTC().Format(time.RFC3339Nano),
		"duration_sec":       duration,
		"download":           tr.down,
		"upload":             tr.up,
		"network":            api.S(meta, "network"),
		"host":               api.S(meta, "host"),
		"destination_ip":     api.S(meta, "destinationIP"),
		"destination_port":   port(meta["destinationPort"]),
		"source_ip":          tr.ip,
		"source_port":        port(meta["sourcePort"]),
		"rule":               api.S(item, "rule"),
		"rule_payload":       api.S(item, "rulePayload"),
		"chains":             api.Strings(item["chains"]),
		"inbound_type":       api.Or(api.S(meta, "inboundType"), inbound),
		"inbound_name":       api.Or(api.S(meta, "inboundName"), tag),
		"dns_mode":           api.S(meta, "dnsMode"),
		"process_path":       api.S(meta, "processPath"),
		"device_name":        name,
		"device_source":      source,
		"device_icon_url":    directory.IconURL(tr.ip),
		"container_icon_url": directory.ContainerIconURL(tr.host, tr.name),
		"container_host":     tr.host,
		"container_name":     tr.name,
		"container_mode":     tr.mode,
		"display_label":      tr.label(name),
	}
	h.next = (h.next + 1) % historyCapacity
	h.count = min(h.count+1, historyCapacity)
}

// ConnectionsClosed records successful single or bulk disconnects immediately.
// Keep the accounting baseline until the stream confirms disappearance.
func (c *TrafficCollector) ConnectionsClosed(id string) {
	c.mu.Lock()
	now, gen := time.Now(), c.histGen
	var closed []tracked
	closeOne := func(key string, tr tracked) {
		if !tr.closed {
			closed = append(closed, tr)
			tr.closed = true
			c.active[key] = tr
		}
	}
	if id == "" || strings.HasPrefix(id, "gw-") && strings.HasSuffix(id, ":") {
		for key, tr := range c.active {
			if strings.HasPrefix(key, id) {
				closeOne(key, tr)
			}
		}
	} else if tr, ok := c.active[id]; ok {
		closeOne(id, tr)
	} else if tr, ok := c.active["gw-primary:"+id]; ok {
		closeOne("gw-primary:"+id, tr)
	}
	c.mu.Unlock()
	c.recordClosed(closed, gen, now)
}

// RecentRoute returns only routing evidence, never client/device metadata.
// Look at connection start times so closing a long-lived connection cannot
// make an unrelated old route appear to be the diagnostic request.
func (c *TrafficCollector) RecentRoute(host, portNumber string, now time.Time) (rule string, chains []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	newest := now.Add(-5 * time.Second)
	consider := func(name, portValue string, item M) {
		if !strings.EqualFold(strings.TrimSuffix(name, "."), host) || portValue != "" && portValue != portNumber {
			return
		}
		start, err := time.Parse(time.RFC3339Nano, api.S(item, "start"))
		if err != nil || !start.After(newest) || start.After(now) {
			return
		}
		newest = start
		rule = api.S(item, "rule")
		payload := api.Or(api.S(item, "rulePayload"), api.S(item, "rule_payload"))
		if payload != "" && !strings.Contains(rule, payload) {
			rule += ":" + payload
		}
		chains = api.Strings(item["chains"])
	}
	for _, tr := range c.active {
		m := api.Obj(tr.last["metadata"])
		if !tr.closed {
			consider(api.S(m, "host"), port(m["destinationPort"]), tr.last)
		}
	}
	h := &c.history
	for i := 0; i < h.count; i++ {
		row := h.rows[(h.next-1-i+historyCapacity)%historyCapacity]
		consider(api.S(row, "host"), api.S(row, "destination_port"), row)
	}
	return
}

func (c *TrafficCollector) closedConnections(r *http.Request, _ M) (M, *api.Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Method == http.MethodDelete {
		c.histGen++
		c.history = closedHistory{}
		return M{"ok": true}, nil
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 200
	}
	h := &c.history
	rows := make([]M, min(limit, h.count))
	for i := range rows {
		rows[i] = h.rows[(h.next-1-i+historyCapacity)%historyCapacity]
	}
	return M{"connections": rows, "total": h.count, "capacity": historyCapacity}, nil
}
