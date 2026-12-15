package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// An ordered object preserves both user-supplied field order and insertion
// order for generated fields. This matters for YAML, DNS selection and hashes.
type object struct {
	keys   []string
	fields map[string]any
}

type obj = *object

// JSON object enumeration places canonical uint32 indices before named
// properties. The largest uint32 is reserved and is not an array index.
func indexKey(k string) uint64 {
	const other = 1<<32 - 1
	if k == "" || k[0] < '0' || k[0] > '9' || len(k) > 1 && k[0] == '0' {
		return other
	}
	n, err := strconv.ParseUint(k, 10, 32)
	if err != nil {
		return other
	}
	return n
}

func newObj(pairs ...any) obj {
	o := &object{fields: make(map[string]any)}
	return o.set(pairs...)
}

func (o obj) set(pairs ...any) obj {
	for i := 0; i < len(pairs); i += 2 {
		k := pairs[i].(string)
		if !o.has(k) {
			i := len(o.keys)
			if n := indexKey(k); n < 1<<32-1 {
				i = sort.Search(i, func(i int) bool { return indexKey(o.keys[i]) > n })
			}
			o.keys = append(o.keys, "")
			copy(o.keys[i+1:], o.keys[i:])
			o.keys[i] = k
		}
		o.fields[k] = pairs[i+1]
	}
	return o
}

func (o obj) get(k string) any {
	if o == nil {
		return nil
	}
	return o.fields[k]
}

func (o obj) has(k string) bool {
	if o == nil {
		return false
	}
	_, ok := o.fields[k]
	return ok
}

func (o obj) del(keys ...string) {
	if o == nil {
		return
	}
	for _, k := range keys {
		delete(o.fields, k)
	}
	kept := o.keys[:0]
	for _, k := range o.keys {
		if o.has(k) {
			kept = append(kept, k)
		}
	}
	o.keys = kept
}

func (o obj) merge(src obj) obj {
	if src == nil {
		return o
	}
	for _, k := range src.keys {
		v := src.get(k)
		if sub, ok := v.(obj); ok {
			v = o.ensure(k).merge(sub)
		}
		o.set(k, v)
	}
	return o
}

func asObj(v any) obj { o, _ := v.(obj); return o }

func (o obj) sub(k string) obj { return asObj(o.get(k)) }

func (o obj) ensure(k string) obj {
	if o.sub(k) == nil {
		o.set(k, newObj())
	}
	return o.sub(k)
}

func str(v any) string {
	if v == nil {
		return ""
	}
	if a, ok := v.([]any); ok {
		return strings.Join(stringList(a), ",")
	}
	if _, ok := v.(obj); ok {
		return "[object Object]"
	}
	if f, ok := v.(float64); ok {
		b, _ := json.Marshal(f)
		return string(b)
	}
	return fmt.Sprint(v)
}

func (o obj) s(k string) string { return str(o.get(k)) }

func (o obj) trim(k string) string { s, _ := o.get(k).(string); return strings.TrimSpace(s) }

func (o obj) low(k string) string { return strings.ToLower(o.trim(k)) }

func (o obj) yes(k string) bool { return o.get(k) == true }

func (o obj) truth(k string) bool {
	v := o.get(k)
	return v != nil && v != "" && v != false && v != float64(0)
}

func (o obj) or(k, def string) string {
	if o.truth(k) {
		return o.s(k)
	}
	return def
}

func (o obj) num(k string, def float64) float64 {
	if n, ok := o.get(k).(float64); ok {
		return n
	}
	return def
}

func (o obj) arr(k string) []any { a, _ := o.get(k).([]any); return a }

func (o obj) push(k string, v any) { o.set(k, append(o.arr(k), v)) }

func (o obj) objects(k string) []obj {
	if items, ok := o.get(k).([]obj); ok {
		return items
	}
	var items []obj
	for _, v := range o.arr(k) {
		if item := asObj(v); item != nil {
			items = append(items, item)
		}
	}
	return items
}

func stringList(a []any) []string {
	r := []string{}
	for _, v := range a {
		r = append(r, str(v))
	}
	return r
}

func (o obj) list(k string) []string { return stringList(o.arr(k)) }

func (o obj) oneOrMany(k string) []string {
	if a, ok := o.get(k).([]string); ok {
		return a
	}
	if _, ok := o.get(k).([]any); ok {
		return o.list(k)
	}
	if o.has(k) {
		return []string{o.s(k)}
	}
	return nil
}

func (o obj) optional(k string, src obj, field string) {
	if src.truth(field) {
		o.set(k, src.get(field))
	}
}

func decode(d *json.Decoder, depth int) (any, error) {
	if depth > 512 {
		return nil, errors.New("nesting too deep")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		o := newObj()
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			value, err := decode(d, depth+1)
			if err != nil {
				return nil, err
			}
			o.set(key.(string), value)
		}
		_, err = d.Token()
		return o, err
	case json.Delim('['):
		a := []any{}
		for d.More() {
			v, err := decode(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err = d.Token()
		return a, err
	}
	return t, nil
}

// Serialize recursively so canonical sorting can be used only for fingerprints.
func encode(v any, canonical bool) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	scalar := func(x any) {
		if err := enc.Encode(x); err != nil {
			panic(err)
		}
		b.Truncate(b.Len() - 1)
	}
	var write func(any)
	write = func(x any) {
		switch a := x.(type) {
		case obj:
			b.WriteByte('{')
			keys := a.keys
			if canonical {
				keys = append([]string(nil), keys...)
				sort.Slice(keys, func(i, j int) bool {
					u, v := utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))
					for n := 0; n < min(len(u), len(v)); n++ {
						if u[n] != v[n] {
							return u[n] < v[n]
						}
					}
					return len(u) < len(v)
				})
			}
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				scalar(k)
				b.WriteByte(':')
				write(a.get(k))
			}
			b.WriteByte('}')
		case []obj:
			b.WriteByte('[')
			for i, item := range a {
				if i > 0 {
					b.WriteByte(',')
				}
				write(item)
			}
			b.WriteByte(']')
		case []any:
			b.WriteByte('[')
			for i, item := range a {
				if i > 0 {
					b.WriteByte(',')
				}
				write(item)
			}
			b.WriteByte(']')
		default:
			scalar(a)
		}
	}
	write(v)
	data := b.Bytes()
	// encoding/json escapes Unicode line separators for JSONP. The policy
	// protocol and canonical fingerprints use the literal UTF-8 characters.
	if !bytes.Contains(data, []byte(`\u202`)) {
		return data
	}
	result := data[:0]
	for len(data) > 0 {
		if data[0] == '\\' && len(data) >= 2 {
			if bytes.HasPrefix(data, []byte(`\u2028`)) || bytes.HasPrefix(data, []byte(`\u2029`)) {
				result = append(result, 0xe2, 0x80, 0xa8+data[5]-'8')
				data = data[6:]
			} else {
				result = append(result, data[:2]...)
				data = data[2:]
			}
			continue
		}
		result = append(result, data[0])
		data = data[1:]
	}
	return result
}

func pretty(v obj) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, encode(v, false), "", "  "); err != nil {
		panic(err)
	}
	return buf.String()
}
