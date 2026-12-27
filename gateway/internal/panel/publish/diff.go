package publish

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
)

type edit struct {
	op   byte
	text string
}

// Linear-space Hirschberg LCS. Large unrelated replacements are represented
// as a single delete/insert block to bound worst-case CPU for uploaded YAML.
func scores(a, b []string, reverse bool) []int {
	row := make([]int, len(b)+1)
	for i := range a {
		diag := 0
		for j := range b {
			x, y := i, j
			if reverse {
				x = len(a) - 1 - i
				y = len(b) - 1 - j
			}
			prev := row[j+1]
			if a[x] == b[y] {
				row[j+1] = diag + 1
			} else {
				row[j+1] = max(prev, row[j])
			}
			diag = prev
		}
	}
	return row
}

func edits(a, b []string, out *[]edit) {
	emit := func(op byte, v []string) {
		for _, s := range v {
			*out = append(*out, edit{op, s})
		}
	}
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		emit(' ', a[:1])
		a = a[1:]
		b = b[1:]
	}
	end := len(a)
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a = a[:len(a)-1]
		b = b[:len(b)-1]
	}
	if len(a) == 0 || len(b) == 0 || int64(len(a))*int64(len(b)) > 32000000 {
		emit('-', a)
		emit('+', b)
	} else if len(a) == 1 {
		if j := slices.Index(b, a[0]); j >= 0 {
			emit('+', b[:j])
			emit(' ', a)
			emit('+', b[j+1:])
		} else {
			emit('-', a)
			emit('+', b)
		}
	} else {
		mid := len(a) / 2
		left, right := scores(a[:mid], b, false), scores(a[mid:], b, true)
		split, best := 0, -1
		for j, n := range left {
			if score := n + right[len(b)-j]; score > best {
				split, best = j, score
			}
		}
		edits(a[:mid], b[:split], out)
		edits(a[mid:], b[split:], out)
	}
	emit(' ', a[len(a):end])
}

func Unified(old, new string) string {
	if old == new {
		return ""
	}
	lines := func(s string) []string {
		a := strings.SplitAfter(s, "\n")
		if a[len(a)-1] == "" {
			a = a[:len(a)-1]
		}
		return a
	}
	var changes []edit
	edits(lines(old), lines(new), &changes)
	var buf strings.Builder
	buf.WriteString("--- live/policy.yaml\n+++ draft/policy.yaml\n")
	span := func(n, count int) string {
		if count == 1 {
			return fmt.Sprint(n + 1)
		}
		if count > 0 {
			n++
		}
		return fmt.Sprintf("%d,%d", n, count)
	}
	x, y, pos := 0, 0, 0
	for i := 0; i < len(changes); {
		if changes[i].op == ' ' {
			i++
			continue
		}
		start := max(0, i-3)
		last := i
		for i < len(changes) && i <= last+7 {
			if changes[i].op != ' ' {
				last = i
			}
			i++
		}
		end := min(len(changes), last+4)
		x += start - pos
		y += start - pos
		dx, dy := 0, 0
		for _, e := range changes[start:end] {
			if e.op != '+' {
				dx++
			}
			if e.op != '-' {
				dy++
			}
		}
		fmt.Fprintf(&buf, "@@ -%s +%s @@\n", span(x, dx), span(y, dy))
		for _, e := range changes[start:end] {
			buf.WriteByte(e.op)
			buf.WriteString(e.text)
			if !strings.HasSuffix(e.text, "\n") {
				buf.WriteByte('\n')
			}
		}
		x += dx
		y += dy
		pos = end
	}
	return buf.String()
}

func diff(s *api.State, raw string, rules, manifest api.M, rendered map[string]string, fp string, candidateFallback *fallbackspec.Spec) api.M {
	old, _ := store.ReadFile(s.DataDir, "live/policy.yaml")
	var live api.M
	store.ReadJSON(s.DataDir, "live/rules.json", &live)
	// Normalize compiled typed slices to the same representation as disk JSON.
	rules = normalize(rules)
	groups := func(m api.M) map[string][]string {
		out := map[string][]string{}
		for _, v := range api.Arr(m["groups"]) {
			g := api.Obj(v)
			out[api.S(g, "id")] = api.Strings(g["children"])
		}
		return out
	}
	a, b := groups(live), groups(rules)
	added, removed, changed := []api.M{}, []api.M{}, []api.M{}
	for _, v := range api.Arr(rules["groups"]) {
		k := api.S(api.Obj(v), "id")
		if before, ok := a[k]; !ok {
			added = append(added, api.M{"id": k, "children": b[k]})
		} else if !slices.Equal(before, b[k]) {
			changed = append(changed, api.M{"id": k, "before": before, "after": b[k]})
		}
	}
	for _, v := range api.Arr(live["groups"]) {
		k := api.S(api.Obj(v), "id")
		if _, ok := b[k]; !ok {
			removed = append(removed, api.M{"id": k, "children": a[k]})
		}
	}
	labels := func(m api.M) []string {
		out := []string{}
		for _, v := range api.Arr(m["rules"]) {
			r := api.Obj(v)
			out = append(out, api.Or(api.S(r, "category"), api.S(r, "tag"))+" → "+api.S(r, "outbound"))
		}
		return out
	}
	split := func(a, b []string) ([]string, []string) {
		only, common := []string{}, []string{}
		seen := map[string]bool{}
		for _, x := range b {
			seen[x] = true
		}
		for _, x := range a {
			if seen[x] {
				common = append(common, x)
			} else {
				only = append(only, x)
			}
		}
		return only, common
	}
	ra, rb := labels(live), labels(rules)
	del, ca := split(ra, rb)
	add, cb := split(rb, ra)
	var final api.M
	if api.S(live, "final") != api.S(rules, "final") {
		final = api.M{"before": api.S(live, "final"), "after": api.S(rules, "final")}
	}
	sizes, devices := api.M{}, api.M{}
	targets := []string{}
	if rendered != nil {
		sizes["devices"] = devices
		for k, content := range rendered {
			if key, ok := strings.CutPrefix(k, "device:"); ok {
				devices[key] = api.M{"draft": len(content), "live": api.Obj(manifest["device_sizes"])[key]}
			} else {
				sizes[k] = api.M{"draft": len(content), "live": api.Obj(manifest["sizes"])[k]}
			}
			if manifest["artifact_storage"] == "private" {
				if !samePrivate(s, manifest, k, content) {
					targets = append(targets, k)
				}
			} else if manifest != nil && string(subdelivery.Verified(s, manifest, k)) != content {
				targets = append(targets, k)
			}
		}
	}
	slices.Sort(targets)
	delta := Unified(string(old), raw)
	nodes := fp != "" && api.S(manifest, "nodes_fingerprint") != "" && fp != api.S(manifest, "nodes_fingerprint") || len(targets) > 0 && delta == ""
	fbChanged := rendered != nil && fallbackSpecChanged(s, candidateFallback, rendered["singbox"])
	return api.M{
		"has_changes":              live == nil || delta != "" || nodes || len(targets) > 0 || len(added)+len(removed)+len(changed)+len(add)+len(del) > 0 || final != nil || !slices.Equal(ca, cb) || fbChanged,
		"has_live":                 live != nil,
		"nodes_changed":            nodes,
		"fallback_spec_changed":    fbChanged,
		"rendered_changed_targets": targets,
		"groups":                   api.M{"added": added, "removed": removed, "changed": changed},
		"rules":                    api.M{"added": add, "removed": del, "order_changed": !slices.Equal(ca, cb)},
		"final_changed":            final,
		"yaml_diff":                delta,
		"sizes":                    sizes,
		"gateway_sync":             manifest["gateway_sync"],
		"gateway_out_of_sync":      false,
	}
}

func fallbackSpecChanged(s *api.State, candidate *fallbackspec.Spec, singboxRendered string) bool {
	raw, err := store.ReadFile(s.DataDir, "live/fallback_spec.json")
	hasLive := err == nil && len(strings.TrimSpace(string(raw))) > 0
	if candidate == nil || len(candidate.Groups) == 0 {
		return hasLive
	}
	if !hasLive {
		return true
	}
	var liveSpec fallbackspec.Spec
	if json.Unmarshal(raw, &liveSpec) != nil {
		return true
	}
	liveSpec.Normalize()
	cand := candidate.Clone()
	if singboxRendered != "" {
		cand = cand.BindConfig([]byte(singboxRendered))
	}
	cand.Normalize()
	return !reflect.DeepEqual(&liveSpec, cand)
}

func samePrivate(s *api.State, m api.M, key, content string) bool {
	gen := api.S(m, "private_generation")
	if !api.Device(gen) || subdelivery.Filename(key) == "" {
		return false
	}
	root := "remote-access/generations/" + gen + "/"
	var index api.M
	if store.ReadJSON(s.SecretsDir, root+"index.json", &index) != nil || index["generation"] != gen || api.Obj(index["digests"])[key] != digest([]byte(content)) {
		return false
	}
	b, e := store.ReadFile(s.SecretsDir, root+subdelivery.Filename(key))
	return e == nil && string(b) == content
}
