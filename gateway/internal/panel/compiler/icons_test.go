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
	p["group_icons"] = api.M{"clash_b1_icons": true, "system_overrides": api.M{manual: "B1::User Interface::In Progress"}}
	p["final"] = "🍏 Apple"
	put(api.M{"policy": p}, 200)
	compiled := Compile(p)
	compiledGroupIcons := api.Obj(compiled.Rules["group_icons"])
	compiledRegions, _ := compiled.Rules["regions"].([]api.M)
	compiledGroups, _ := compiled.Rules["groups"].([]api.M)
	if !compiled.OK ||
		compiledGroupIcons["clash_b1_icons"] != true ||
		api.Obj(compiledGroupIcons["system_overrides"])[manual] != "B1::User Interface::In Progress" ||
		len(compiledRegions) == 0 || compiledRegions[0]["icon"] != "EMOJI::🇭🇰" ||
		len(compiledGroups) == 0 || compiledGroups[0]["icon"] != "B1::Logos::Apple Logo" {
		t.Fatalf("expected Surge built-in icons and clash_b1_icons to survive compilation, got: %+v", compiled)
	}
	put(api.M{"policy": api.M{"group_icons": api.M{"clash_b1_icons": "yes"}}}, 422)
}
