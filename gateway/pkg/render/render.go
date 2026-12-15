// Package render compiles ordered JSON policy jobs into sing-box, Clash and
// Surge configuration. Each invocation owns its input tree and metadata.
package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

func renderOne(input, options, meta obj) string {
	if input == nil {
		fail("expected render job")
	}
	j := job{strings.ToLower(input.or("target", "singbox")), input.ensure("config"), input.ensure("overlay"), meta, input.objects("proxies")}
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
		return pretty(j.singbox(input.get("compat"), ra))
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
