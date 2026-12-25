// Package render compiles ordered JSON policy jobs into sing-box, Clash and
// Surge configuration. Each invocation owns its input tree and metadata.
package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

type invalid string

func (e invalid) Error() string { return string(e) }

// Validation failures abort the entire batch. Only fixed messages may cross
// the API boundary; input fields can contain credentials.
func fail(message string) { panic(invalid(message)) }

type job struct {
	target             string
	cfg, overlay, meta obj
	nodes              []obj
}

func (j job) degrade(id, action, target, msg string) {
	j.meta.push("degradations", newObj("capability_id", id, "action", action, "target", target, "message", msg))
}

// DownloadOptions contains only public tags. The direct aliases are handled
// separately by policy clients and do not appear in either list.
type DownloadOptions struct {
	Groups []string `json:"groups"`
	Nodes  []string `json:"nodes"`
}

// ResolveDownloadTargets uses the same eligible nodes and pruned group graph
// as sing-box. The caller supplies a merged snapshot of enabled outbounds.
func ResolveDownloadTargets(config map[string]any, proxies []map[string]any) DownloadOptions {
	j := snapshotJob(config, proxies)
	j.resolveSingbox()
	regions, groups, _ := j.groups()
	return j.downloadOptions(regions, groups)
}

func normalizeLegacySystemGroups(cfg, overlay obj) {
	normField := func(o obj, key string) {
		if o != nil && o.has(key) {
			if s, ok := o.get(key).(string); ok {
				if n := NormalizeSystemGroupName(s); n != s {
					o.set(key, n)
				}
			}
		}
	}
	normArray := func(o obj, key string) {
		if o == nil || !o.has(key) {
			return
		}
		if a := o.arr(key); a != nil {
			changed := false
			next := make([]any, len(a))
			for i, v := range a {
				if s, ok := v.(string); ok {
					if n := NormalizeSystemGroupName(s); n != s {
						next[i] = n
						changed = true
						continue
					}
				}
				next[i] = v
			}
			if changed {
				o.set(key, next)
			}
		} else if list, ok := o.get(key).([]string); ok {
			changed := false
			next := slices.Clone(list)
			for i, s := range next {
				if n := NormalizeSystemGroupName(s); n != s {
					next[i] = n
					changed = true
				}
			}
			if changed {
				o.set(key, next)
			}
		}
	}

	if cfg != nil {
		normField(cfg, "final")
		normField(cfg.sub("settings"), "ruleset_download_detour")
		for _, r := range cfg.objects("regions") {
			normField(r, "id")
		}
		for _, g := range cfg.objects("groups") {
			normField(g, "id")
			normArray(g, "children")
		}
		for _, r := range cfg.objects("rules") {
			normField(r, "outbound")
		}
		for _, r := range cfg.objects("client_routes") {
			normField(r, "outbound")
			normField(r, "to")
		}
		if servers := cfg.sub("dns").sub("servers"); servers != nil {
			for _, k := range servers.keys {
				normField(servers.sub(k), "detour")
			}
		}
		for _, sec := range []string{"route", "dns"} {
			for _, rs := range cfg.sub(sec).objects("rule_set") {
				normField(rs, "download_detour")
			}
			for _, rr := range cfg.sub(sec).objects("rules") {
				normField(rr, "outbound")
			}
		}
		for _, hc := range cfg.objects("http_clients") {
			normField(hc, "detour")
		}
		if ov := cfg.sub("group_icons").sub("system_overrides"); ov != nil {
			for _, k := range slices.Clone(ov.keys) {
				if n := NormalizeSystemGroupName(k); n != k {
					val := ov.get(k)
					ov.del(k)
					if !ov.has(n) {
						ov.set(n, val)
					}
				}
			}
		}
	}
	if overlay != nil {
		for _, g := range overlay.objects("groups") {
			normField(g, "id")
			normArray(g, "children")
		}
		if surgeOverrides := overlay.sub("group_overrides").sub("surge"); surgeOverrides != nil {
			for _, k := range slices.Clone(surgeOverrides.keys) {
				ov := surgeOverrides.sub(k)
				normArray(ov, "children")
				if n := NormalizeSystemGroupName(k); n != k {
					val := surgeOverrides.get(k)
					surgeOverrides.del(k)
					if !surgeOverrides.has(n) {
						surgeOverrides.set(n, val)
					}
				}
			}
		}
		if extraGroups := overlay.sub("surge").arr("extra_groups"); extraGroups != nil {
			for i, raw := range extraGroups {
				line, ok := raw.(string)
				if !ok {
					continue
				}
				lhs, rhs, hasEq := CutSurgeField(line, '=')
				if !hasEq {
					continue
				}
				id := strings.TrimSpace(lhs)
				normID := NormalizeSystemGroupName(id)
				var parts []string
				changed := normID != id
				rest := rhs
				for idx := 0; rest != ""; idx++ {
					tok, tail, more := CutSurgeField(rest, ',')
					t := strings.TrimSpace(tok)
					if idx > 0 && t != "" {
						if k, v, isKV := CutSurgeField(t, '='); isKV {
							if strings.EqualFold(strings.TrimSpace(k), "default") {
								nv := NormalizeSystemGroupName(strings.TrimSpace(v))
								if nv != strings.TrimSpace(v) {
									t = strings.TrimSpace(k) + "=" + nv
									changed = true
								}
							}
						} else if nt := NormalizeSystemGroupName(t); nt != t {
							t = nt
							changed = true
						}
					}
					parts = append(parts, t)
					if !more {
						break
					}
					rest = tail
				}
				if changed {
					extraGroups[i] = normID + " = " + strings.Join(parts, ", ")
				}
			}
		}
		for _, r := range overlay.objects("rules_prepend") {
			normField(r, "outbound")
		}
		for _, r := range overlay.objects("route_prepend_rules") {
			normField(r, "outbound")
		}
		for _, hc := range overlay.objects("http_clients") {
			normField(hc, "detour")
		}
		for _, n := range overlay.sub("nodes").objects("clash") {
			if n.has("dialer_proxy") {
				if !n.has("dialer-proxy") {
					n.set("dialer-proxy", n.get("dialer_proxy"))
				}
				n.del("dialer_proxy")
			}
			normField(n, "dialer-proxy")
		}
	}
}

func snapshotJob(config map[string]any, proxies []map[string]any) job {
	graphConfig := map[string]any{"regions": config["regions"], "groups": config["groups"]}
	raw, err := json.Marshal(map[string]any{"config": graphConfig, "proxies": proxies})
	if err != nil {
		return job{}
	}
	value, err := decode(json.NewDecoder(bytes.NewReader(raw)), 0)
	if err != nil {
		return job{}
	}
	input := asObj(value)
	cfg := input.sub("config")
	normalizeLegacySystemGroups(cfg, nil)
	return job{target: "singbox", cfg: cfg, nodes: input.objects("proxies"), meta: newObj()}
}

func (j job) downloadOptions(regions, groups []group) DownloadOptions {
	options := DownloadOptions{Groups: []string{}, Nodes: []string{}}
	ordered := []string{}
	seen := names("", direct, "DIRECT", "REJECT", auto, manual, "GLOBAL", helper)
	primaryFound := ""
	for _, g := range append(regions, groups...) {
		if !seen[g.id] {
			seen.add(g.id)
			if isPrimaryGroup(g.id) && primaryFound == "" {
				primaryFound = g.id
			} else {
				ordered = append(ordered, g.id)
			}
		}
	}
	options.Groups = append(options.Groups, auto)
	if primaryFound != "" {
		options.Groups = append(options.Groups, primaryFound)
	}
	options.Groups = append(options.Groups, manual)
	options.Groups = append(options.Groups, ordered...)
	options.Groups = append(options.Groups, "GLOBAL", helper)
	for _, n := range j.nodes {
		if tag := n.s("tag"); !seen[tag] {
			options.Nodes = append(options.Nodes, tag)
			seen.add(tag)
		}
	}
	return options
}

// DownloadTarget validates a selection against this exact snapshot.
func (o DownloadOptions) DownloadTarget(tag string) (valid, singleNode bool) {
	singleNode = slices.Contains(o.Nodes, tag)
	return singleNode || slices.Contains(o.Groups, tag), singleNode
}

// DownloadTarget checks a single tag without retaining the resolved options.
func DownloadTarget(config map[string]any, proxies []map[string]any, tag string) (valid, singleNode bool) {
	return ResolveDownloadTargets(config, proxies).DownloadTarget(tag)
}

func renderOne(input, options, meta obj) string {
	if input == nil {
		fail("expected render job")
	}
	j := job{strings.ToLower(input.or("target", "singbox")), input.ensure("config"), input.ensure("overlay"), meta, input.objects("proxies")}
	normalizeLegacySystemGroups(j.cfg, j.overlay)
	j.cfg.optional("delayTestUrl", options, "delayTestUrl")
	device := strings.ToLower(input.s("device"))
	ra := input.sub("remote_access")
	if device != "" && (j.target == "clash" || j.target == "surge") {
		j.homeWG(input.sub("home_wg"), device)
		j.remoteClient(ra)
	}
	switch j.target {
	case "clash":
		return j.clash()
	case "surge":
		return j.surge()
	default:
		j.target = "singbox"
		return pretty(j.singbox(input.get("compat"), ra, input.sub("tailscale")))
	}
}

// Render handles a single job or a batch in the stdin/stdout JSON format.
// It is safe to call concurrently. Errors never include raw policy data.
func Render(request []byte) (response []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			response = nil
			err = errors.New("invalid render input")
			if e, ok := r.(invalid); ok {
				err = e
			}
		}
	}()
	d := json.NewDecoder(bytes.NewReader(request))
	root, e := decode(d, 0)
	input := asObj(root)
	if e != nil || input == nil {
		return nil, errors.New("invalid JSON request")
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errors.New("trailing JSON input")
	}
	meta := newObj("degradations", []any{}, "remote_access_conflicts", []any{})
	output := newObj("ok", true)
	options := input.sub("options")
	if jobs, ok := input.get("batch").([]any); ok {
		results := newObj()
		for _, item := range jobs {
			in := asObj(item)
			id := in.s("id")
			if !in.has("id") {
				id = "undefined"
			}
			results.set(id, renderOne(in, options, meta))
		}
		output.set("results", results)
	} else {
		output.set("content", renderOne(input, options, meta))
	}
	return encode(output.set("meta", meta), false), nil
}
