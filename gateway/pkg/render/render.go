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

func optionalCompat(v []any) compat {
	if len(v) > 0 {
		return compatibility(v[0])
	}
	return compatibility(nil)
}

// ResolveDownloadTargets uses the same eligible nodes and pruned group graph
// as sing-box. The caller supplies a merged snapshot of enabled outbounds.
func ResolveDownloadTargets(config map[string]any, proxies []map[string]any, targetCompat ...any) DownloadOptions {
	j := snapshotJob(config, proxies)
	j.resolveSingbox(optionalCompat(targetCompat))
	regions, groups, _ := j.groups()
	return j.downloadOptions(regions, groups)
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
	return job{target: "singbox", cfg: input.sub("config"), nodes: input.objects("proxies"), meta: newObj()}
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
func DownloadTarget(config map[string]any, proxies []map[string]any, tag string, targetCompat ...any) (valid, singleNode bool) {
	return ResolveDownloadTargets(config, proxies, targetCompat...).DownloadTarget(tag)
}

func renderOne(input, options, meta obj) string {
	if input == nil {
		fail("expected render job")
	}
	j := job{strings.ToLower(input.or("target", "singbox")), input.ensure("config"), input.ensure("overlay"), meta, input.objects("proxies")}
	j.cfg.optional("delayTestUrl", options, "delayTestUrl")
	j.overlay.del("_ra_rules_prepend")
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
