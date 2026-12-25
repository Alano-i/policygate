package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/internal/panel/store"
)

func TestManualNodeDetours(t *testing.T) {
	cfg := config.Settings{DataDir: t.TempDir(), SecretsDir: t.TempDir()}
	st, err := store.New(cfg.DataDir, cfg.SecretsDir)
	if err != nil {
		t.Fatal(err)
	}
	h := testPanel(t, cfg, st, config.NewRuntimeSettingsStore(cfg, st))
	write := func(path string, data any) {
		t.Helper()
		if err := store.WriteJSON(filepath.Join(cfg.SecretsDir, path), data); err != nil {
			t.Fatal(err)
		}
	}
	const path = "/api/nodes"
	call := func(method, url string, body api.M, want string) api.M {
		t.Helper()
		input, _ := json.Marshal(body)
		if body == nil {
			input = nil
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, url, bytes.NewReader(input)))
		var res api.M
		if json.Unmarshal(w.Body.Bytes(), &res) != nil || strings.Contains(w.Body.String(), "fixture-password") {
			t.Fatal("bad response or credential leak")
		}
		if want == "" && w.Code != 200 || want != "" && (w.Code != 400 || !strings.Contains(api.S(res, "detail"), want)) {
			t.Fatalf("%s %s: expected %q, got %d %v", method, url, want, w.Code, res["detail"])
		}
		return res
	}
	node := func(tag string) api.M {
		return api.M{"tag": tag, "type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "fixture-password"}
	}
	write("subscriptions.json", []api.M{{"id": "feed", "enabled": true}})
	sub := node("HK")
	sub["type"] = "tuic"
	write(nodeparser.Cache("feed"), []api.M{sub})
	relay := call("POST", path, node("HK"), "")
	relayURL := path + "/" + api.S(relay, "created_id")
	options := api.Obj(relay["detour_options"])
	if len(api.Arr(options["manual"])) != 1 || len(api.Arr(options["subscriptions"])) != 1 || len(api.Arr(options["groups"])) == 0 {
		t.Fatal("missing grouped options")
	}
	external := api.Obj(api.Arr(options["subscriptions"])[0])
	if external["tag"] != "HK #2" || external["surge"] != false {
		t.Fatal("subscription option", external)
	}
	for _, item := range api.Arr(options["groups"]) {
		switch tag := api.S(api.Obj(item), "tag"); tag {
		case "GLOBAL", "♻️ 自动选择", "🐸 手动选择", "🚀 默认代理":
			t.Fatal("reserved or cyclic option", tag)
		}
	}
	landing := node("US")
	for _, tc := range []struct {
		via  any
		want string
	}{
		{"US", "自身"}, {"DIRECT", "保留"}, {"🚫 拦截", "保留"}, {"GLOBAL", "保留"}, {nil, "有效"}, {123, "有效"},
		{"absent", "不存在"}, {"🚀 默认代理", "循环依赖"}, {"♻️ 自动选择", "循环依赖"},
	} {
		landing["detour"] = tc.via
		call("POST", path, landing, tc.want)
	}
	landing["detour"] = "HK"
	created := call("POST", path, landing, "")
	landingURL := path + "/" + api.S(created, "created_id")
	if len(api.Arr(created["nodes"])) != 2 {
		t.Fatal("invalid save changed inventory")
	}
	cycle := node("HK")
	cycle["detour"] = "US"
	call("PUT", relayURL, cycle, "循环依赖")
	call("PATCH", relayURL+"/toggle", api.M{"enabled": false}, "US")
	call("DELETE", relayURL, nil, "US")
	call("PUT", relayURL, node("JP"), "US")
	delete(landing, "password")
	delete(landing, "detour")
	res := call("PUT", landingURL, landing, "")
	if api.Obj(api.Arr(res["nodes"])[1])["detour"] != "HK" {
		t.Fatal("omitted detour did not persist")
	}
	landing["detour"] = "🇭🇰 香港"
	call("PUT", landingURL, landing, "")
	landing["detour"] = "HK #2"
	res = call("PUT", landingURL, landing, "")
	masked := api.Obj(api.Arr(res["nodes"])[1])
	if api.Obj(masked["client_compat"])["surge"] != false || api.Obj(masked["detour_status"])["valid"] != true || masked["detour"] != "HK #2" {
		t.Fatal("wrong Surge status", masked)
	}
	for _, item := range api.Arr(res["regions_preview"]) {
		if strings.Contains(strings.Join(api.Strings(api.Obj(item)["matched_surge"]), " "), "US") {
			t.Fatal("incompatible chain retained in Surge region preview")
		}
	}
	call("POST", path, node("HK #2"), "订阅节点")
	write(nodeparser.Cache("feed"), []api.M{})
	res = call("GET", path, nil, "")
	if api.Obj(api.Obj(api.Arr(res["nodes"])[1])["detour_status"])["valid"] != false {
		t.Fatal("missing subscription not surfaced")
	}
	compiled := api.Obj(call("GET", "/api/policy", nil, "")["compile"])
	if compiled["ok"] != false || !strings.Contains(strings.Join(api.Strings(compiled["errors"]), " "), "HK #2") {
		t.Fatal("missing target not blocked", compiled)
	}
	for _, action := range []string{"preview", "apply"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/api/publish/"+action+"?check_remote=false&reload_gateway=false", nil))
		if !strings.Contains(w.Body.String(), "HK #2") || !strings.Contains(w.Body.String(), `"passed":false`) || !strings.Contains(w.Body.String(), `"applied":false`) {
			t.Fatalf("%s did not stop on missing relay", action)
		}
	}
	res = call("PATCH", landingURL+"/toggle", api.M{"enabled": false}, "")
	masked = api.Obj(api.Arr(res["nodes"])[1])
	if masked["enabled"] != false || masked["detour"] != "HK #2" {
		t.Fatal("disabling a broken landing must preserve its detour", masked)
	}
	if c := api.Obj(call("GET", "/api/policy", nil, "")["compile"]); c["ok"] != true {
		t.Fatal("disabled node still blocks compilation", c["errors"])
	}
	landing["enabled"], landing["note"] = false, "待修复"
	call("PUT", landingURL, landing, "")
	call("PATCH", landingURL+"/toggle", api.M{"enabled": true}, "HK #2")
	landing["tag"] = "renamed"
	call("PUT", landingURL, landing, "HK #2")
	landing["tag"], landing["detour"] = "US", "missing"
	call("PUT", landingURL, landing, "不存在")
	landing["detour"] = "direct"
	call("PUT", landingURL, landing, "保留")
	draft := node("draft")
	draft["enabled"], draft["detour"] = false, "absent"
	call("POST", path, draft, "不存在")
	landing["enabled"], landing["detour"] = true, ""
	call("PUT", landingURL, landing, "")
	rows, err := nodeparser.ReadList(cfg.SecretsDir, "nodes.json", "nodes")
	if err != nil || len(rows) != 2 {
		t.Fatal("invalid store", err)
	}
	if _, ok := api.Obj(rows[1]["outbound"])["detour"]; ok {
		t.Fatal("clearing detour must omit field")
	}
	call("PATCH", relayURL+"/toggle", api.M{"enabled": false}, "")
	landing["detour"] = "HK"
	call("PUT", landingURL, landing, "已禁用")
	landing["enabled"] = false
	call("PUT", landingURL, landing, "已禁用")

	// 自建节点被场景组直接引用为候选出口时，必须阻止停用、改名或删除
	call("PATCH", relayURL+"/toggle", api.M{"enabled": true}, "")
	polRes := call("GET", "/api/policy", nil, "")
	pol := api.Obj(polRes["policy"])
	scenes := api.Arr(pol["scenes"])
	firstScene := api.Obj(scenes[0])
	firstScene["options"] = append([]any{"HK"}, api.Arr(firstScene["options"])...)
	call("PUT", "/api/policy", api.M{"policy": pol}, "")
	call("PATCH", relayURL+"/toggle", api.M{"enabled": false}, "场景组")
	call("PUT", relayURL, node("HK-Renamed"), "场景组")
	call("DELETE", relayURL, nil, "场景组")
}
