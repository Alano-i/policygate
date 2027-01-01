package gateway

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type dnsRewrite struct {
	Domain string `json:"domain"`
	Answer string `json:"answer"`
}

func validDNSDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	// Don't interpret malformed dotted IP addresses as CNAMEs.
	return strings.Trim(domain, "0123456789.") != ""
}

func (r *dnsRewrite) normalize() (string, error) {
	r.Domain = strings.TrimSuffix(strings.ToLower(r.Domain), ".")
	if len(r.Domain) > 253 || !validDNSDomain(strings.TrimPrefix(r.Domain, "*.")) {
		return "", errors.New("invalid rewrite domain")
	}
	if ip, err := netip.ParseAddr(r.Answer); err == nil && ip.Zone() == "" {
		r.Answer = ip.String()
		if ip.Is4() {
			return "A", nil
		}
		return "AAAA", nil
	}
	r.Answer = strings.TrimSuffix(strings.ToLower(r.Answer), ".")
	if !validDNSDomain(r.Answer) || r.Domain == r.Answer {
		return "", errors.New("invalid rewrite target")
	}
	return "CNAME", nil
}

type dnsRules struct {
	list     []dnsRewrite
	byDomain map[string][]dnsAnswer
}

func compileDNSRules(items []dnsRewrite) (*dnsRules, error) {
	rules := &dnsRules{items, make(map[string][]dnsAnswer)}
	for i := range items {
		item := &items[i]
		typ, err := item.normalize()
		if err != nil {
			return nil, err
		}
		group := rules.byDomain[item.Domain]
		for _, a := range group {
			if a.Type == typ || a.Type == "CNAME" || typ == "CNAME" {
				return nil, errors.New("duplicate or conflicting DNS rewrite")
			}
		}
		rules.byDomain[item.Domain] = append(group, dnsAnswer{typ, item.Answer, 60})
	}
	return rules, nil
}

func (rules *dnsRules) match(q dnsMessage) ([]dnsAnswer, bool) {
	if q.class != 1 {
		return nil, false
	}
	group := rules.byDomain[q.name]
	for suffix := q.name; len(group) == 0; {
		_, rest, ok := strings.Cut(suffix, ".")
		if !ok {
			return nil, false
		}
		suffix = rest
		group = rules.byDomain["*."+suffix]
	}
	if q.qtype == 255 {
		return group, true
	}
	for i, a := range group {
		if a.Type == "CNAME" || a.Type == dnsType(q.qtype) {
			return group[i : i+1], true
		}
	}
	// This name is local, even if only the other address family exists.
	return nil, true
}

type dnsRuleStore struct {
	path    string
	writer  sync.Mutex
	current atomic.Pointer[dnsRules]
}

func (s *dnsRuleStore) load() error {
	items := []dnsRewrite{}
	data, err := os.ReadFile(s.path)
	if err == nil {
		if json.Unmarshal(data, &items) != nil || items == nil {
			return errors.New("invalid DNS rewrite file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	rules, err := compileDNSRules(items)
	if err == nil {
		s.current.Store(rules)
	}
	return err
}

var errDNSPersist = errors.New("cannot persist DNS rewrites")

// Serialize writers, leaving lookups on the last committed immutable snapshot.
func (s *dnsRuleStore) change(target, update *dnsRewrite) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	items, err := EditDNSRewrites(s.current.Load().list, target, update)
	if err != nil {
		return err
	}
	return s.replace(items)
}

// EditDNSRewrites applies an edit to a copy of a validated snapshot.
func EditDNSRewrites(current []DNSRewrite, target, update *DNSRewrite) ([]DNSRewrite, error) {
	items := slices.Clone(current)
	if target != nil {
		if _, err := target.normalize(); err != nil {
			return nil, err
		}
		i := slices.Index(items, *target)
		if i < 0 {
			return nil, errors.New("DNS rewrite not found")
		}
		items = slices.Delete(items, i, i+1)
	}
	if update != nil {
		if _, err := update.normalize(); err != nil {
			return nil, err
		}
		items = append(items, *update)
	}
	return items, ValidateDNSRewrites(items)
}

// Caller holds writer.
func (s *dnsRuleStore) replace(items []dnsRewrite) error {
	rules, err := compileDNSRules(items)
	if err != nil {
		return err
	}
	data, err := json.Marshal(items)
	if err != nil || atomicWriteFile(s.path, data, 0600) != nil {
		return errDNSPersist
	}
	s.current.Store(rules)
	return nil
}
