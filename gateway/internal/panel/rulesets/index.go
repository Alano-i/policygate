// Package rulesets maintains immutable geosite indexes across refreshes.
package rulesets

import (
	"cmp"
	"encoding/binary"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/idna"

	"policygate/gateway/internal/panel/api"
)

type entry struct {
	kind, value string
	attrs       []string
	re          *regexp.Regexp
}
type hit struct {
	cat string
	e   *entry
}
type Index struct {
	cats   map[string][]entry
	byHost map[string][]hit
	scan   []hit
	names  []string
	count  int
}

var invalid = errors.New("invalid geosite.dat")

func walk(b []byte, visit func(uint64, uint64, []byte) error) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 || tag < 8 {
			return invalid
		}
		b = b[n:]
		var size, val uint64
		switch tag & 7 {
		case 0, 2:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return invalid
			}
			b = b[n:]
			if tag&7 == 0 {
				val = v
			} else {
				size = v
			}
		case 1:
			size = 8
		case 5:
			size = 4
		default:
			return invalid
		}
		if size > uint64(len(b)) {
			return invalid
		}
		if err := visit(tag, val, b[:size]); err != nil {
			return err
		}
		b = b[size:]
	}
	return nil
}

func decode(b []byte) (*Index, error) {
	i := &Index{cats: map[string][]entry{}, byHost: map[string][]hit{}}
	e := walk(b, func(t, _ uint64, v []byte) error {
		if t != 10 {
			return nil
		}
		cat := ""
		a := []entry{}
		err := walk(v, func(t, _ uint64, v []byte) error {
			switch t {
			case 10:
				cat = strings.ToLower(strings.TrimSpace(string(v)))
			case 18:
				d := entry{kind: "keyword", attrs: []string{}}
				if err := walk(v, func(t, n uint64, v []byte) error {
					switch t {
					case 8:
						if n > 3 {
							return invalid
						}
						d.kind = []string{"keyword", "regex", "suffix", "full"}[n]
					case 18:
						d.value = strings.TrimSpace(string(v))
					case 26:
						return walk(v, func(t, _ uint64, v []byte) error {
							if t == 10 {
								d.attrs = append(d.attrs, strings.ToLower(string(v)))
							}
							return nil
						})
					}
					return nil
				}); err != nil {
					return err
				}
				if d.value != "" {
					if d.kind == "regex" {
						d.re, _ = regexp.Compile("(?i)" + d.value)
					} else {
						d.value = strings.ToLower(d.value)
					}
					a = append(a, d)
				}
			}
			return nil
		})
		if cat != "" {
			i.cats[cat] = append(i.cats[cat], a...)
		}
		return err
	})
	if e != nil || len(i.cats) == 0 {
		return nil, invalid
	}
	for c, a := range i.cats {
		i.count += len(a)
		for j := range a {
			d := &a[j]
			h := hit{c, d}
			if d.kind == "full" || d.kind == "suffix" {
				i.byHost[d.value] = append(i.byHost[d.value], h)
			} else {
				i.scan = append(i.scan, h)
			}
		}
	}
	return i, nil
}

func Host(raw string) string {
	raw = strings.TrimSpace(raw)
	if a, e := netip.ParseAddr(raw); e == nil {
		return a.String()
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, e := url.Parse(raw)
	if e != nil {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if _, err := idna.Lookup.ToASCII(h); err != nil {
		return ""
	}
	return h
}

func (i *Index) Ready() bool { return len(i.cats) > 0 }

func (i *Index) split(expr string) (string, string) {
	expr = strings.ToLower(expr)
	if _, ok := i.cats[expr]; ok {
		return expr, ""
	}
	c, a, _ := strings.Cut(expr, "@")
	return c, a
}

func (d entry) accept(attr string) bool {
	return attr == "" || slices.Contains(d.attrs, strings.TrimPrefix(attr, "!")) != strings.HasPrefix(attr, "!")
}

func (i *Index) matches(host string) map[string][]*entry {
	m := map[string][]*entry{}
	if host == "" {
		return m
	}
	for suf := host; suf != ""; {
		for _, h := range i.byHost[suf] {
			if h.e.kind == "suffix" || suf == host {
				m[h.cat] = append(m[h.cat], h.e)
			}
		}
		_, suf, _ = strings.Cut(suf, ".")
	}
	for _, h := range i.scan {
		d := h.e
		if d.kind == "keyword" && strings.Contains(host, d.value) || d.re != nil && d.re.MatchString(host) {
			m[h.cat] = append(m[h.cat], d)
		}
	}
	return m
}

func (i *Index) Matcher(host string) func(string) (bool, string) {
	hits := i.matches(host)
	return func(expr string) (bool, string) {
		c, a := i.split(expr)
		for _, d := range hits[c] {
			if d.accept(a) {
				return true, d.kind + ":" + d.value
			}
		}
		_, ok := i.cats[c]
		return ok, ""
	}
}

var broad = strings.Fields("cn geolocation-cn geolocation-!cn private tld-cn tld-!cn category-ads category-ads-all category-porn gfw")

func (i *Index) info(c string, p api.M, hits []*entry) api.M {
	base, _ := i.split(c)
	n := len(i.cats[base])
	name := Sources[c]
	builtin := name != ""
	if !builtin {
		if len(i.names) == 0 {
			name = aliases[strings.TrimPrefix(base, "google-")]
		}
		for _, x := range i.names {
			if strings.EqualFold(x, base) || strings.EqualFold(x, aliases[strings.TrimPrefix(base, "google-")]) || normKey(x) == normKey(strings.TrimPrefix(base, "category-")) {
				name = x
				break
			}
		}
	}
	m := api.M{
		"category":             c,
		"domain_count":         n,
		"broad":                n > 5000 || slices.Contains(broad, base),
		"in_policy":            false,
		"route_index":          nil,
		"surge_list":           nil,
		"surge_builtin":        builtin,
		"needs_explicit_surge": !builtin && name != "",
	}
	if name != "" {
		m["surge_list"] = name
	}
	if hits != nil {
		m["policy_expr"] = nil
	}
	for j, x := range api.Arr(p["routes"]) {
		expr := api.S(api.Obj(x), "geosite")
		b, a := i.split(expr)
		if expr == c || hits != nil && b == base && slices.ContainsFunc(hits, func(d *entry) bool { return d.accept(a) }) {
			m["in_policy"] = true
			m["route_index"] = j
			if hits != nil {
				m["policy_expr"] = expr
			}
			break
		}
	}
	return m
}

func (i *Index) Lookup(host string, p api.M, limit int) api.M {
	groups := map[string][]api.M{"specific": {}, "broad": {}}
	for c, a := range i.matches(host) {
		m := i.info(c, p, a)
		d := a[0]
		attrs := []string{}
		for _, x := range a {
			if x.kind == "full" {
				d = x
			}
			attrs = append(attrs, x.attrs...)
		}
		m["match_type"] = d.kind
		m["matched_value"] = d.value
		slices.Sort(attrs)
		m["attrs"] = slices.Compact(attrs)
		k := "specific"
		if m["broad"] == true {
			k = "broad"
		}
		groups[k] = append(groups[k], m)
	}
	res := api.M{}
	for k, a := range groups {
		slices.SortFunc(a, func(a, b api.M) int {
			return cmp.Or(api.Int(a["domain_count"])-api.Int(b["domain_count"]), strings.Compare(api.S(a, "category"), api.S(b, "category")))
		})
		res[k] = a[:min(limit, len(a))]
	}
	return res
}

var punctuation = regexp.MustCompile("[^a-z0-9]+")

func normKey(x string) string { return punctuation.ReplaceAllString(strings.ToLower(x), "") }

func (i *Index) search(raw string, p api.M, limit int) api.M {
	host := ""
	if strings.Contains(raw, ".") || strings.Contains(raw, "://") {
		host = Host(raw)
	}
	q := strings.ToLower(raw)
	a := []api.M{}
	if q != "" {
		for c := range i.cats {
			if strings.Contains(c, q) || strings.Contains(strings.ToLower(Sources[c]+aliases[c]), q) || normKey(q) != "" && strings.Contains(normKey(c), normKey(q)) {
				a = append(a, i.info(c, p, nil))
			}
		}
	}
	rank := func(s string) int {
		if s == q {
			return 0
		}
		if strings.HasPrefix(s, q) {
			return 1
		}
		return 2
	}
	slices.SortFunc(a, func(a, b api.M) int {
		x, y := api.S(a, "category"), api.S(b, "category")
		return cmp.Or(rank(x)-rank(y), len(x)-len(y), strings.Compare(x, y))
	})
	return api.M{
		"query":             raw,
		"normalized_domain": host,
		"by_name":           a[:min(limit, len(a))],
		"by_content":        i.Lookup(host, p, limit),
		"index_ready":       i.Ready(),
	}
}

func (i *Index) preview(expr, q string, p api.M, limit int) (api.M, *api.Failure) {
	if !i.Ready() {
		return api.Fail(503, "geosite.dat 尚未加载")
	}
	c, attr := i.split(expr)
	a, ok := i.cats[c]
	if !ok {
		return api.Fail(404, "未找到分类")
	}
	m := i.info(expr, p, nil)
	breakdown := map[string]int{"full": 0, "suffix": 0, "keyword": 0, "regex": 0}
	domains := []api.M{}
	n, f := 0, 0
	for _, d := range a {
		if !d.accept(attr) {
			continue
		}
		n++
		breakdown[d.kind]++
		if strings.Contains(strings.ToLower(d.value), strings.ToLower(q)) {
			f++
			if len(domains) < limit {
				domains = append(domains, api.M{"type": d.kind, "value": d.value, "attrs": d.attrs})
			}
		}
	}
	m["base_category"] = c
	m["domain_count"] = n
	m["filtered_count"] = f
	m["breakdown"] = breakdown
	m["domains"] = domains
	return m, nil
}
