package compiler

import (
	"slices"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/pkg/render"
)

func TestDownloadTargets(t *testing.T) {
	settings := api.M{}
	p := api.M{
		"settings": settings, "final": "DIRECT", "routes": []any{},
		"regions": api.M{"list": []any{api.M{"name": "west", "filter": "^edge"}, api.M{"name": "empty", "filter": "^absent"}}},
		"scenes":  []any{api.M{"name": "media", "options": []any{"west"}}, api.M{"name": "unusable", "options": []any{"empty"}}},
	}
	nodes := []api.M{{"type": "trojan", "tag": "edge-1"}, {"type": "trojan", "tag": "broken", "detour": "absent"}}
	inventory := &nodeparser.Inventory{Nodes: nodes, Subscribed: map[string]bool{"broken": true}}
	if r := Compile(p); !r.OK || api.Obj(r.Rules["settings"])["ruleset_download_detour"] != "" || len(settings) != 0 {
		t.Fatal("missing default or mutated draft")
	}
	for _, v := range []any{"REJECT", "missing", "broken", "empty", "unusable", 123, true, nil} {
		settings["ruleset_download_detour"] = v
		if r := compile(p, inventory); r.OK || !strings.Contains(strings.Join(r.Errors, " "), "settings.ruleset_download_detour") {
			t.Errorf("accepted %v", v)
		}
	}
	for _, v := range []string{"", "DIRECT", direct, manual, auto, "west", "media", "edge-1"} {
		settings["ruleset_download_detour"] = v
		r := compile(p, inventory)
		warnings := strings.Join(r.Warnings, " ")
		if !r.OK || api.Obj(r.Rules["settings"])["ruleset_download_detour"] != v || strings.Contains(warnings, "冷启动") != (v == "edge-1") || v == "media" && strings.Contains(warnings, "media") {
			t.Errorf("%q: %v %v", v, r.Errors, r.Warnings)
		}
	}
	if Compile(p, nil).OK {
		t.Fatal("absent node accepted")
	}
}

func TestSelectableDownloadOptions(t *testing.T) {
	const primary = "🚀 默认代理"
	settings := api.M{}
	p := api.M{
		"settings": settings, "final": primary, "routes": []any{},
		"regions": api.M{"list": []any{
			api.M{"name": "empty", "filter": "^absent"},
			api.M{"name": "unreachable", "filter": "^broken"},
			api.M{"name": "west", "filter": "^edge"},
		}},
		"scenes": []any{
			api.M{"name": "media", "options": []any{"west"}},
			api.M{"name": "parent", "options": []any{"empty", "unreachable"}},
			api.M{"name": primary, "options": []any{manual, "media", "parent"}},
		},
	}
	nodes := []api.M{
		{"tag": "edge", "type": "trojan"},
		{"tag": "broken", "type": "trojan", "detour": "absent"},
		{"tag": "pinned", "type": "hysteria2", "_tls_pin_sha256": "fixture"},
		{"tag": "edge #2", "type": "http"},
	}
	inventory := &nodeparser.Inventory{Nodes: nodes, Subscribed: map[string]bool{"broken": true}}
	resolved := compile(p, inventory)
	opts := resolved.downloadOptions
	if !strings.Contains(strings.Join(resolved.Warnings, " "), "外部订阅") {
		t.Fatal("missing warning for broken subscription node")
	}
	if !resolved.OK || !slices.Equal(opts.Groups, []string{auto, primary, manual, "west", "media", "GLOBAL", "🍃 延迟辅助"}) || !slices.Equal(opts.Nodes, []string{"edge", "edge #2"}) {
		t.Fatalf("unexpected options %+v: %v", opts, resolved.Errors)
	}
	for _, tag := range slices.Concat(opts.Groups, opts.Nodes) {
		settings["ruleset_download_detour"] = tag
		r := compile(p, inventory)
		node := slices.Contains(opts.Nodes, tag)
		valid, single := render.DownloadTarget(r.Rules, nodes, tag)
		if !valid || single != node || !r.OK || strings.Contains(strings.Join(r.Warnings, " "), "冷启动") != node {
			t.Errorf("option %q inconsistent with validation: %v %v", tag, r.Errors, r.Warnings)
		}
	}
	for _, tag := range []string{"empty", "unreachable", "parent", "broken", "pinned"} {
		settings["ruleset_download_detour"] = tag
		if compile(p, inventory).OK {
			t.Errorf("pruned target %q passed", tag)
		}
	}
	delete(settings, "ruleset_download_detour")
	p["scenes"] = []any{api.M{"name": primary, "options": []any{"west"}}}
	opts = Compile(p, nil).downloadOptions
	if !slices.Equal(opts.Groups, []string{auto, manual, "GLOBAL", "🍃 延迟辅助"}) || opts.Nodes == nil || len(opts.Nodes) != 0 {
		t.Fatalf("unexpected empty snapshot %+v", opts)
	}
}
