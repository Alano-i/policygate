package gateway

import (
	"strings"
	"sync"
	"time"
)

type dnsLogEntry struct {
	Time     time.Time   `json:"time"`
	Client   string      `json:"client"`
	Question dnsQuestion `json:"question"`
	Status   string      `json:"status"`
	RCode    string      `json:"rcode"`
	Reason   string      `json:"reason"`
	Answer   []dnsAnswer `json:"answer"`
	Elapsed  float64     `json:"elapsed_ms"`
	Upstream string      `json:"upstream"`
	Cached   bool        `json:"cached"`
}

type dnsQueryLog struct {
	mu                         sync.RWMutex
	entries                    []dnsLogEntry
	queries, rewritten, errors uint64
	elapsed                    float64
}

func (l *dnsQueryLog) add(e dnsLogEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries[l.queries%uint64(len(l.entries))] = e
	l.queries++
	if e.Reason == "Rewrite" {
		l.rewritten++
	}
	if e.RCode != "NOERROR" {
		l.errors++
	}
	l.elapsed += e.Elapsed
}

func (l *dnsQueryLog) stats() map[string]any {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return map[string]any{
		"num_dns_queries": l.queries, "num_rewritten": l.rewritten, "num_errors": l.errors,
		"avg_processing_time_ms": l.elapsed / float64(max(l.queries, 1)),
		"log_size":               min(l.queries, uint64(len(l.entries))), "log_capacity": len(l.entries),
	}
}

func (l *dnsQueryLog) query(search, status string, limit int, before time.Time) ([]dnsLogEntry, int) {
	search = strings.ToLower(strings.TrimSpace(search))
	status = strings.ToLower(strings.TrimSpace(status))
	items := make([]dnsLogEntry, 0, limit)
	total := 0
	l.mu.RLock()
	defer l.mu.RUnlock()
	capacity := uint64(len(l.entries))
	for i := uint64(0); i < min(l.queries, capacity); i++ {
		e := l.entries[(l.queries-1-i)%capacity]
		if !before.IsZero() && !e.Time.Before(before) {
			continue
		}
		if search != "" && !strings.Contains(e.Question.Name, search) && !strings.Contains(e.Client, search) {
			continue
		}
		switch status {
		case "", "all":
		case "error":
			if e.RCode == "NOERROR" && e.Reason != "UpstreamError" {
				continue
			}
		case "cached":
			if !e.Cached {
				continue
			}
		case "rewritten", "rewrite":
			if e.Reason != "Rewrite" {
				continue
			}
		case "fallback":
			if e.Reason != "Fallback" {
				continue
			}
		case "processed":
			if (e.Reason != "Upstream" && e.Reason != "Fallback") || e.Cached {
				continue
			}
		default:
			if status != e.Status {
				continue
			}
		}
		total++
		if len(items) < limit {
			items = append(items, e)
		}
	}
	return items, total
}

// Only cache ordinary UDP address queries with a single positive response.
// No sharing of EDNS options, DNSSEC data, negative answers or TCP frames.
type dnsCacheEntry struct {
	wire     []byte
	stored   time.Time
	ttl      uint32
	upstream string
	reason   string
}
type dnsCache struct {
	mu         sync.Mutex
	entries    map[string]dnsCacheEntry
	generation uint64
}

func (c *dnsCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	clear(c.entries)
}

func (c *dnsCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if time.Since(e.stored) >= time.Duration(e.ttl)*time.Second {
			delete(c.entries, k)
		}
	}
	return len(c.entries)
}

func (c *dnsCache) lookup(key string, q dnsMessage) ([]byte, string, string, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		age := uint32(time.Since(e.stored) / time.Second)
		if age < e.ttl {
			pkt := append([]byte(nil), e.wire...)
			dnsBE.PutUint16(pkt, q.id)
			dnsBE.PutUint32(pkt[q.end+6:], e.ttl-age)
			return pkt, e.upstream, e.reason, c.generation
		}
		delete(c.entries, key)
	}
	return nil, "", "", c.generation
}

const maxDNSCacheTTL uint32 = 3600

func (c *dnsCache) put(key string, generation uint64, q, m dnsMessage, pkt []byte, upstream, reason string) {
	if m.flags&(dnsTC|15) != 0 || m.end != q.end || dnsBE.Uint16(pkt[6:]) != 1 ||
		dnsBE.Uint32(pkt[8:]) != 0 || len(m.answers) != 1 || m.answers[0].TTL == 0 || m.answers[0].TTL > 0x7fffffff ||
		dnsBE.Uint16(pkt[q.end:]) != 0xc00c || dnsBE.Uint16(pkt[q.end+2:]) != q.qtype ||
		dnsBE.Uint16(pkt[q.end+4:]) != 1 {
		return
	}
	ttl := m.answers[0].TTL
	if ttl > maxDNSCacheTTL {
		ttl = maxDNSCacheTTL
	}
	wire := append([]byte(nil), pkt...)
	dnsBE.PutUint32(wire[q.end+6:], ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	if generation != c.generation {
		return // clear raced an in-flight request
	}
	if len(c.entries) >= 1024 {
		for k := range c.entries {
			delete(c.entries, k)
			break
		}
	}
	c.entries[key] = dnsCacheEntry{
		wire:     wire,
		stored:   time.Now(),
		ttl:      ttl,
		upstream: upstream,
		reason:   reason,
	}
}
