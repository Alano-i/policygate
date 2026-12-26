package compiler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

const iconURL = "https://cdn.example.test/a.png?v=1"

func TestCompileGroupIcons(t *testing.T) {
	region := api.M{"name": "JP", "filter": "JP"}
	scene := api.M{"name": "Media", "options": []any{"JP"}}
	p := api.M{"version": 1, "settings": api.M{}, "regions": api.M{"list": []any{region}}, "scenes": []any{scene}, "routes": []any{}, "final": "Media"}
	original := Compile(p)
	cfg := api.M{"auto_match": false, "preset": "", "base_url": "", "system_overrides": api.M{manual: ""}}
	p["group_icons"], scene["icon"], region["icon"] = cfg, "", ""
	if next := Compile(p); !next.OK || !reflect.DeepEqual(next.Rules, original.Rules) {
		t.Fatalf("empty settings changed rules: %+v", next)
	}
	cfg["auto_match"], cfg["preset"], cfg["base_url"] = true, "qure", "https://cdn.example.test"
	cfg["system_overrides"] = api.M{manual: "NONE", auto: iconURL}
	region["icon"], scene["icon"] = iconURL, "NoNe"
	next := Compile(p)
	got := api.Obj(next.Rules["group_icons"])
	if !next.OK || got["auto_match"] != true || got["preset"] != "qure" || got["base_url"] != cfg["base_url"] ||
		!reflect.DeepEqual(got["system_overrides"], api.M{manual: "none", auto: iconURL}) ||
		next.Rules["regions"].([]api.M)[0]["icon"] != iconURL || next.Rules["groups"].([]api.M)[0]["icon"] != "none" || scene["icon"] != "NoNe" {
		t.Fatalf("unexpected compilation: %+v", next)
	}
	raw, err := marshalPolicy(p)
	if err != nil || !strings.HasPrefix(string(raw), "version: 1\nsettings: {}\ngroup_icons:\n") || bytes.Index(raw, []byte("regions:")) < bytes.Index(raw, []byte("group_icons:")) {
		t.Fatal(err, string(raw))
	}
	scene["icon"] = iconURL + ",hidden=1"
	if Compile(p).OK || ForPublish(p, nil).OK {
		t.Fatal("invalid disk draft passed preflight")
	}
}

func TestPutPolicyGroupIcons(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state := &api.State{PolicyStore: st, Settings: config.NewRuntimeSettingsStore(config.Settings{}, st)}
	mux := http.NewServeMux()
	Register(mux, state, nil, nil)
	read := func() []byte {
		t.Helper()
		b, err := st.ReadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	put := func(payload api.M, status int) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("PUT", "/api/policy", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Code != status || status == 422 && strings.Contains(res.Body.String(), "sensitive") {
			t.Fatalf("expected %d, got %d: %s", status, res.Code, res.Body.String())
		}
	}
	original := read()
	bad := []api.M{
		{"group_icons": "sensitive"},
		{"group_icons": api.M{"preset": "sensitive"}},
		{"group_icons": api.M{"auto_match": "true"}},
		{"group_icons": api.M{"base_url": iconURL}},
		{"group_icons": api.M{"system_overrides": []any{}}},
		{"group_icons": api.M{"system_overrides": api.M{"sensitive": false}}},
		{"regions": api.M{"list": []any{api.M{"icon": "sensitive"}}}},
		{"scenes": []any{api.M{"icon": 42}}},
	}
	for _, value := range []string{"javascript:sensitive", "data:text/plain,sensitive", "https://user:sensitive@cdn.example.test", iconURL + strings.Repeat("sensitive", 60)} {
		bad = append(bad, api.M{"scenes": []any{api.M{"icon": value}}})
	}
	for _, ch := range ",\r\n |" {
		bad = append(bad, api.M{"scenes": []any{api.M{"icon": iconURL + string(ch) + "sensitive"}}})
	}
	for i, p := range bad {
		if ValidateGroupIcons(p) == nil {
			t.Fatalf("accepted invalid case %d", i)
		}
		raw, err := yaml.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, payload := range []api.M{{"policy": p}, {"raw_yaml": string(raw)}} {
			put(payload, 422)
			if !bytes.Equal(original, read()) {
				t.Fatalf("case %d changed draft", i)
			}
		}
	}
	put(api.M{"raw_yaml": "scenes: [{icon: NONE}]\n---\nother: x\n"}, 400)
	if !bytes.Equal(original, read()) {
		t.Fatal("multiple documents truncated")
	}
	put(api.M{"raw_yaml": "defaults: &defaults {auto_match: true}\ngroup_icons: {<<: *defaults, auto_match: false}\n"}, 200)
	merged, _, err := state.Policy()
	if err != nil || api.Obj(merged["group_icons"])["auto_match"] != false {
		t.Fatal("cleanup exposed inherited auto_match")
	}
	put(api.M{"raw_yaml": "# keep\nregions: {list: []}\nscenes: [{name: test, options: [DIRECT], icon: NONE}]\nfinal: test\nroutes: []\ngroup_icons: {auto_match: false}\n"}, 200)
	saved := string(read())
	if !strings.Contains(saved, "# keep") || !strings.Contains(saved, "icon: none") || strings.Contains(saved, "group_icons:") {
		t.Fatal(saved)
	}
	p, _, err := state.Policy()
	if err != nil {
		t.Fatal(err)
	}
	p["group_icons"] = api.M{"system_overrides": api.M{manual: "NONE", auto: iconURL}}
	api.Obj(api.Arr(p["scenes"])[0])["icon"] = ""
	put(api.M{"policy": p}, 200)
	saved = string(read())
	if !strings.Contains(saved, iconURL) || !strings.Contains(saved, "none") || strings.Contains(saved, "icon:") {
		t.Fatal(saved)
	}

	p["regions"] = api.M{"list": []any{api.M{"name": "🇭🇰 香港", "filter": "HK", "icon": "EMOJI::🇭🇰"}}}
	p["scenes"] = []any{api.M{"name": "🍏 Apple", "options": []any{"DIRECT"}, "icon": "B1::Logos::Apple Logo"}}
	p["group_icons"] = api.M{"clash_b1_icons": true, "strip_emoji": true, "system_overrides": api.M{manual: "B1::User Interface::In Progress"}}
	p["final"] = "🍏 Apple"
	put(api.M{"policy": p}, 200)
	compiled := Compile(p)
	compiledGroupIcons := api.Obj(compiled.Rules["group_icons"])
	compiledRegions, _ := compiled.Rules["regions"].([]api.M)
	compiledGroups, _ := compiled.Rules["groups"].([]api.M)
	if !compiled.OK ||
		compiledGroupIcons["clash_b1_icons"] != true ||
		compiledGroupIcons["strip_emoji"] != true ||
		api.Obj(compiledGroupIcons["system_overrides"])[manual] != "B1::User Interface::In Progress" ||
		len(compiledRegions) == 0 || compiledRegions[0]["icon"] != "EMOJI::🇭🇰" ||
		len(compiledGroups) == 0 || compiledGroups[0]["icon"] != "B1::Logos::Apple Logo" {
		t.Fatalf("expected Surge built-in icons, clash_b1_icons and strip_emoji to survive compilation, got: %+v", compiled)
	}
	put(api.M{"policy": api.M{"group_icons": api.M{"clash_b1_icons": "yes"}}}, 422)
	put(api.M{"policy": api.M{"group_icons": api.M{"strip_emoji": "yes"}}}, 422)
	put(api.M{"raw_yaml": "version: 1\ngroup_icons:\n  strip_emoji: \"false\"\nregions: {list: []}\nscenes:\n  - name: S\n    options: [DIRECT]\nroutes: []\nfinal: S\n"}, 422)

	// Unified schema: clash-verge, surge_mode, emoji_base_url, preset:<id>, and split { surge, clash } objects.
	badUnified := []api.M{
		{"group_icons": api.M{"preset": "sensitive"}},
		{"group_icons": api.M{"surge_mode": "sensitive"}},
		{"group_icons": api.M{"surge_mode": 123}},
		{"group_icons": api.M{"emoji_base_url": iconURL}},
		{"group_icons": api.M{"emoji_base_url": 123}},
		{"scenes": []any{api.M{"icon": "preset:sensitive"}}},
		{"scenes": []any{api.M{"icon": api.M{"clash": "SF::sensitive"}}}},
		{"scenes": []any{api.M{"icon": api.M{"clash": "B1::Logos::Apple Logo"}}}},
		{"scenes": []any{api.M{"icon": api.M{"surge": "SF::globe", "sensitive": "none"}}}},
		{"scenes": []any{api.M{"icon": api.M{"surge": 42}}}},
		{"group_icons": api.M{"system_overrides": api.M{"GLOBAL": api.M{"clash": "SF::sensitive"}}}},
	}
	draftBeforeUnified := read()
	for i, bp := range badUnified {
		if ValidateGroupIcons(bp) == nil {
			t.Fatalf("accepted invalid unified case %d", i)
		}
		raw, err := yaml.Marshal(bp)
		if err != nil {
			t.Fatal(err)
		}
		for _, payload := range []api.M{{"policy": bp}, {"raw_yaml": string(raw)}} {
			put(payload, 422)
			if !bytes.Equal(draftBeforeUnified, read()) {
				t.Fatalf("unified invalid case %d mutated draft", i)
			}
		}
	}

	// Valid unified config compiles cleanly and preserves split objects + new group_icons keys.
	p["group_icons"] = api.M{
		"auto_match":     true,
		"preset":         "clash-verge",
		"surge_mode":     "native",
		"emoji_base_url": "https://tw.example.test/72x72",
		"system_overrides": api.M{
			"GLOBAL": api.M{"surge": "SF::globe", "clash": "preset:global"},
			manual:   api.M{"surge": "NoNe", "clash": ""},
		},
	}
	p["regions"] = api.M{"list": []any{api.M{"name": "日本", "filter": "JP", "icon": "preset:jp"}}}
	p["scenes"] = []any{api.M{"name": "AI", "options": []any{"DIRECT"}, "icon": api.M{"surge": "SF::sparkles", "clash": "preset:ai"}}}
	p["final"] = "AI"
	put(api.M{"policy": p}, 200)
	compiled = Compile(p)
	compiledGroupIcons = api.Obj(compiled.Rules["group_icons"])
	compiledRegions, _ = compiled.Rules["regions"].([]api.M)
	compiledGroups, _ = compiled.Rules["groups"].([]api.M)
	if !compiled.OK ||
		compiledGroupIcons["preset"] != "clash-verge" ||
		compiledGroupIcons["surge_mode"] != "native" ||
		compiledGroupIcons["emoji_base_url"] != "https://tw.example.test/72x72" ||
		!reflect.DeepEqual(api.Obj(compiledGroupIcons["system_overrides"])["GLOBAL"], api.M{"surge": "SF::globe", "clash": "preset:global"}) ||
		!reflect.DeepEqual(api.Obj(compiledGroupIcons["system_overrides"])[manual], api.M{"surge": "none"}) ||
		compiledRegions[0]["icon"] != "preset:jp" ||
		!reflect.DeepEqual(compiledGroups[0]["icon"], api.M{"surge": "SF::sparkles", "clash": "preset:ai"}) {
		t.Fatalf("unified compilation mismatch: %+v", compiled)
	}

	// YAML AST cleanup: preserve comments, anchors & !!merge on split objects; normalize NoNe and strip empty fields.
	yamlWithComments := `# 保留顶层注释
defaults: &split_base
  surge: "SF::globe"
  clash: "preset:global"
group_icons:
  auto_match: false
  preset: ""
  surge_mode: ""
  emoji_base_url: ""
  system_overrides:
    GLOBAL:
      <<: *split_base
      clash: ""
    "🐸 手动选择":
      surge: ""
      clash: ""
regions:
  list:
    - name: "日本"
      filter: "JP"
      # 保留分端注释
      icon:
        surge: "SF::sparkles" # surge inline
        clash: "NoNe"
scenes:
  - name: "AI"
    options: ["DIRECT"]
    icon:
      surge: ""
      clash: ""
routes: []
final: "AI"
`
	put(api.M{"raw_yaml": yamlWithComments}, 200)
	saved = string(read())
	if !strings.Contains(saved, "# 保留顶层注释") ||
		!strings.Contains(saved, "# 保留分端注释") ||
		!strings.Contains(saved, "# surge inline") ||
		!strings.Contains(saved, `clash: "none"`) ||
		strings.Contains(saved, "surge_mode:") ||
		strings.Contains(saved, "emoji_base_url:") ||
		strings.Contains(saved, "手动选择") {
		t.Fatalf("unexpected AST cleanup output:\n%s", saved)
	}
	afterAST, _, err := state.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if _, hasIcon := api.Obj(api.Arr(afterAST["scenes"])[0])["icon"]; hasIcon {
		t.Fatalf("empty split scene icon should have been removed: %s", saved)
	}
	// Merged GLOBAL split object must retain explicit empty clash override (not expose inherited preset:global).
	if mergedGlobal := api.Obj(api.Obj(api.Obj(afterAST["group_icons"])["system_overrides"])["GLOBAL"]); mergedGlobal["clash"] != "" {
		t.Fatalf("AST cleanup modified merged split icon: %+v", mergedGlobal)
	}

	// P0-1 regressions: flow-style split icons with trailing line comments must survive
	// store.CanonicalYAML without corrupting following routes: [], note: test, or last system_overrides item.
	flowCases := []struct {
		name        string
		yaml        string
		wantComment string
		wantAnchor  string
		forbidLine  string
	}{
		{
			name: "flow split before empty routes",
			yaml: `version: 1
regions: {list: []}
scenes:
  - name: Old
    options: [DIRECT]
    icon: {surge: 'SF::globe', clash: 'preset:ai'} # keep-all
routes: []
final: Old
`,
			wantComment: "# keep-all\n    icon:",
			forbidLine:  "routes: # keep-all",
		},
		{
			name: "flow split cleaned before empty routes",
			yaml: `version: 1
regions: {list: []}
scenes:
  - name: Old
    options: [DIRECT]
    icon: {surge: '', clash: 'NoNe'} # split
routes: []
final: Old
`,
			wantComment: "# split\n    icon:",
			forbidLine:  "routes: # split",
		},
		{
			name: "flow split before scalar note field",
			yaml: `version: 1
regions: {list: []}
scenes:
  - name: Old
    options: [DIRECT]
    icon: {surge: 'SF::globe', clash: 'preset:ai'} # keep-note
    note: test
routes: []
final: Old
`,
			wantComment: "# keep-note\n    icon:",
			forbidLine:  "note: test # keep-note",
		},
		{
			name: "flow split as last system_overrides entry",
			yaml: `version: 1
group_icons:
  system_overrides:
    GLOBAL: {surge: 'SF::globe', clash: 'preset:global'} # last-ovr
regions: {list: []}
scenes:
  - name: Old
    options: [DIRECT]
routes: []
final: Old
`,
			wantComment: "# last-ovr\n    GLOBAL:",
			forbidLine:  "routes: # last-ovr",
		},
	}
	for _, tc := range flowCases {
		put(api.M{"raw_yaml": tc.yaml}, 200)
		// Verify GET /api/policy succeeds with compile.ok == true and comments stay on the icon/override key.
		req := httptest.NewRequest("GET", "/api/policy", nil)
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		if res.Code != 200 {
			t.Fatalf("%s: GET /api/policy failed (%d): %s\nsaved:\n%s", tc.name, res.Code, res.Body.String(), string(read()))
		}
		var out api.M
		if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: decode GET response: %v", tc.name, err)
		}
		if api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("%s: compile failed: %+v", tc.name, out["compile"])
		}
		gotYAML := string(read())
		if !strings.Contains(gotYAML, tc.wantComment) {
			t.Errorf("%s: expected comment placement %q in:\n%s", tc.name, tc.wantComment, gotYAML)
		}
		if tc.forbidLine != "" && strings.Contains(gotYAML, tc.forbidLine) {
			t.Errorf("%s: comment leaked to sibling %q in:\n%s", tc.name, tc.forbidLine, gotYAML)
		}
	}
}
