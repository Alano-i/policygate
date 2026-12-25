package compiler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
)

func TestRenameGroupCascadesAllReferences(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mux := http.NewServeMux()
	idx := rulesets.Register(mux, state, nil)
	Register(mux, state, idx, nil)

	const draftYAML = `# 顶层注释应保留
version: 1
settings:
  ruleset_download_detour: "🚀 默认代理"
regions:
  list:
    - name: "🇭🇰 香港"
      filter: "(?i)HK|Hong"
    - name: "🇸🇬 新加坡"
      filter: "(?i)SG|Singapore"
scenes:
  - name: "🚀 默认代理"
    options:
      - "🇭🇰 香港"
      - "🇸🇬 新加坡"
      - "🐸 手动选择"
  - name: "Google"
    icon: "B1::Logos::Google"
    options:
      - "🚀 默认代理"
      - "🇭🇰 香港"
  - name: "🐠 漏网之鱼"
    options:
      - "🚀 默认代理"
      - "DIRECT"
routes:
  - geosite: google
    to: "Google"
  - geosite: github
    to: "🚀 默认代理"
  - tag: hk-inline
    domain_suffix: [hk.example.test]
    to: "🇭🇰 香港"
client_routes:
  - tag: nas-proxy
    to: "🚀 默认代理"
    match:
      source_ip_cidr: ["198.51.100.10/32"]
final: "🐠 漏网之鱼"
dns:
  servers:
    foreign:
      type: https
      server: "1.1.1.1"
      detour: "🚀 默认代理"
  rules:
    - outbound: "🇭🇰 香港"
      server: foreign
route:
  rules:
    - domain: ["vowifi.example.test"]
      outbound: "🇭🇰 香港"
`
	if err := state.WritePolicy([]byte(draftYAML)); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(state.SecretsDir, "nodes.json"), api.M{
		"nodes": []any{
			api.M{
				"id":      "n0",
				"enabled": true,
				"outbound": api.M{
					"type":        "ss",
					"tag":         "HK-Relay",
					"server":      "192.0.2.9",
					"server_port": 443,
					"method":      "aes-128-gcm",
					"password":    "fixture",
				},
			},
			api.M{
				"id":      "n1",
				"enabled": true,
				"outbound": api.M{
					"type":        "ss",
					"tag":         "SG-Landing",
					"server":      "192.0.2.10",
					"server_port": 443,
					"method":      "aes-128-gcm",
					"password":    "fixture",
					"detour":      "🇭🇰 香港",
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveOverlay(api.M{
		"route_prepend_rules": []any{
			api.M{"inbound": "vowifi-hk", "outbound": "🇭🇰 香港"},
		},
		"route": api.M{
			"rule_set": []any{
				api.M{"tag": "custom-route", "download_detour": "🇭🇰 香港"},
			},
		},
		"dns": api.M{
			"rules": []any{
				api.M{"outbound": "🇭🇰 香港", "server": "foreign"},
			},
			"rule_set": []any{
				api.M{"tag": "custom-dns", "download_detour": "🇭🇰 香港"},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(state.SecretsDir, "client-overlay.json"), api.M{
		"groups": []any{
			api.M{"id": "Extra", "children": []any{"🚀 默认代理", "🇭🇰 香港"}},
		},
		"group_overrides": api.M{
			"surge": api.M{
				"🇭🇰 香港": api.M{"children": []any{"HK-Relay"}},
			},
		},
		"surge": api.M{
			"extra_groups": []any{
				`Home = subnet, default = 🚀 默认代理, "ROUTER:192.0.2.1" = 🇭🇰 香港, icon-url = "B1::Household::Smart Home"`,
				`Combo = select, 🚀 默认代理, 🇭🇰 香港, DIRECT`,
			},
			"extra_rules": []any{
				`AND,((DOMAIN,api.example.test),(DST-PORT,443)),🇭🇰 香港,no-resolve`,
				`FINAL,🐠 漏网之鱼,dns-failed`,
			},
			"extra_rules_prepend": []any{
				`DOMAIN-SUFFIX,prepend.example.test,🇭🇰 香港`,
			},
			"process_rules": []any{
				`PROCESS-NAME, ssh, 🇭🇰 香港`,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// 已过期的历史临时加速记录允许被同步更新
	if err := store.WriteJSON(filepath.Join(state.SecretsDir, "device_boosts.json"), []api.M{
		{
			"id":              "boost_expired",
			"source_ip":       "198.51.100.20/32",
			"target_outbound": "🇭🇰 香港",
			"expires_at":      time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatal(err)
	}

	callRename := func(payload api.M) (*httptest.ResponseRecorder, api.M) {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/policy/rename-group", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out api.M
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	// 1. 重命名主场景组并同时写入图标
	rec, out := callRename(api.M{
		"kind":     "scene",
		"old_name": "🚀 默认代理",
		"new_name": "默认代理",
		"icon":     "B1::Arrows::Chevron",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename scene failed (%d): %s", rec.Code, rec.Body.String())
	}
	if api.Obj(out["compile"])["ok"] != true {
		t.Fatalf("expected compile ok after scene rename, got: %v", out["compile"])
	}
	rawYAML := api.S(out, "raw_yaml")
	if !strings.Contains(rawYAML, "# 顶层注释应保留") || strings.Contains(rawYAML, "🚀 默认代理") {
		t.Fatalf("unexpected raw_yaml after scene rename:\n%s", rawYAML)
	}

	// 2. 重命名地区组并精确验证所有内部与外部关联字段（含 dns.rules、extra_rules_prepend、process_rules、group_overrides）
	rec, out = callRename(api.M{
		"kind":     "region",
		"old_name": "🇭🇰 香港",
		"new_name": "香港",
		"icon":     "EMOJI::🇭🇰",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename region failed (%d): %s", rec.Code, rec.Body.String())
	}
	if api.Obj(out["compile"])["ok"] != true {
		t.Fatalf("expected compile ok after region rename, got: %v", out["compile"])
	}
	if strings.Contains(api.S(out, "raw_yaml"), "🇭🇰 香港") {
		t.Fatalf("old region name leaked in raw_yaml:\n%s", api.S(out, "raw_yaml"))
	}
	refs := api.Obj(api.Obj(out["rename"])["updated_refs"])
	// advanced_policy: dns.rules(1) + route.rules(1) = 2
	// singbox_overlay: route_prepend_rules(1) + route.rule_set(1) + dns.rules(1) + dns.rule_set(1) = 4
	// client_overlay: groups.children(1) + group_overrides.surge(1) + extra_groups(2) + extra_rules(1) + extra_rules_prepend(1) + process_rules(1) = 7
	if api.Int(refs["advanced_policy"]) != 2 ||
		api.Int(refs["nodes_detour"]) != 1 ||
		api.Int(refs["singbox_overlay"]) != 4 ||
		api.Int(refs["device_boosts"]) != 1 ||
		api.Int(refs["client_overlay"]) != 7 {
		t.Fatalf("unexpected cascade counts: %v", refs)
	}

	var nodesAfter api.M
	if err := store.ReadJSON(state.SecretsDir, "nodes.json", &nodesAfter); err != nil {
		t.Fatal(err)
	}
	if got := api.S(api.Obj(api.Obj(api.Arr(nodesAfter["nodes"])[1])["outbound"]), "detour"); got != "香港" {
		t.Fatalf("nodes.json detour = %q, want 香港", got)
	}

	sbAfter, err := state.LoadOverlay()
	if err != nil {
		t.Fatal(err)
	}
	if got := api.S(api.Obj(api.Arr(sbAfter["route_prepend_rules"])[0]), "outbound"); got != "香港" {
		t.Fatalf("singbox-overlay route_prepend_rules outbound = %q, want 香港", got)
	}
	if got := api.S(api.Obj(api.Arr(api.Obj(sbAfter["dns"])["rules"])[0]), "outbound"); got != "香港" {
		t.Fatalf("singbox-overlay dns.rules outbound = %q, want 香港", got)
	}
	if got := api.S(api.Obj(api.Arr(api.Obj(sbAfter["route"])["rule_set"])[0]), "download_detour"); got != "香港" {
		t.Fatalf("singbox-overlay route.rule_set download_detour = %q, want 香港", got)
	}
	if got := api.S(api.Obj(api.Arr(api.Obj(sbAfter["dns"])["rule_set"])[0]), "download_detour"); got != "香港" {
		t.Fatalf("singbox-overlay dns.rule_set download_detour = %q, want 香港", got)
	}

	var boostsAfter []api.M
	if err := store.ReadJSON(state.SecretsDir, "device_boosts.json", &boostsAfter); err != nil {
		t.Fatal(err)
	}
	if len(boostsAfter) != 1 || api.S(boostsAfter[0], "target_outbound") != "香港" {
		t.Fatalf("device_boosts.json = %v, want target_outbound=香港", boostsAfter)
	}

	// 3. 重命名 final 兜底场景组
	rec, out = callRename(api.M{
		"kind":     "scene",
		"old_name": "🐠 漏网之鱼",
		"new_name": "漏网之鱼",
		"icon":     "B1::Animals::Clown Fish",
	})
	if rec.Code != http.StatusOK || api.S(api.Obj(out["policy"]), "final") != "漏网之鱼" || api.Obj(out["compile"])["ok"] != true {
		t.Fatalf("rename final scene failed: code=%d out=%v", rec.Code, out)
	}

	var clientAfter api.M
	if err := store.ReadJSON(state.SecretsDir, "client-overlay.json", &clientAfter); err != nil {
		t.Fatal(err)
	}
	surgeAfter := api.Obj(clientAfter["surge"])
	if got := api.Obj(api.Obj(clientAfter["group_overrides"])["surge"]); got["香港"] == nil || got["🇭🇰 香港"] != nil {
		t.Fatalf("expected group_overrides.surge.香港 migrated and old key removed, got %v", clientAfter["group_overrides"])
	}
	if extraRules := api.Strings(surgeAfter["extra_rules"]); len(extraRules) != 2 ||
		extraRules[0] != "AND,((DOMAIN,api.example.test),(DST-PORT,443)),香港,no-resolve" ||
		extraRules[1] != "FINAL,漏网之鱼,dns-failed" {
		t.Fatalf("unexpected surge.extra_rules: %v", extraRules)
	}
	if prep := api.Strings(surgeAfter["extra_rules_prepend"]); len(prep) != 1 || prep[0] != "DOMAIN-SUFFIX,prepend.example.test,香港" {
		t.Fatalf("unexpected surge.extra_rules_prepend: %v", prep)
	}
	if proc := api.Strings(surgeAfter["process_rules"]); len(proc) != 1 || proc[0] != "PROCESS-NAME, ssh, 香港" {
		t.Fatalf("unexpected surge.process_rules: %v", proc)
	}

	// 4. group_overrides 键名冲突拒绝且保持草稿原子未变
	if err := store.WriteJSON(filepath.Join(state.SecretsDir, "client-overlay.json"), api.M{
		"group_overrides": api.M{
			"surge": api.M{
				"香港":  api.M{"children": []any{"HK-Relay"}},
				"大湾区": api.M{"children": []any{"HK-Relay"}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	draftBeforeConflict, _ := state.ReadPolicy()
	rec, _ = callRename(api.M{"kind": "region", "old_name": "香港", "new_name": "大湾区"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on group_overrides key collision, got %d: %s", rec.Code, rec.Body.String())
	}
	draftAfterConflict, _ := state.ReadPolicy()
	if !bytes.Equal(draftBeforeConflict, draftAfterConflict) {
		t.Fatal("draft mutated when external group_overrides preflight failed")
	}

	// 5. 外部关联文件损坏时整笔重命名事务拒绝，不产生半成品草稿
	if err := os.WriteFile(filepath.Join(state.SecretsDir, "client-overlay.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, _ = callRename(api.M{"kind": "region", "old_name": "香港", "new_name": "香江"})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on unreadable external JSON, got %d", rec.Code)
	}
	draftAfterCorrupt, _ := state.ReadPolicy()
	if !bytes.Equal(draftBeforeConflict, draftAfterCorrupt) {
		t.Fatal("draft mutated when external JSON failed to stage")
	}
	_ = store.WriteJSON(filepath.Join(state.SecretsDir, "client-overlay.json"), api.M{})

	// 6. 非布尔 clash_b1_icons: "false" 在重命名期间不得被 normalizeDraftIcons 静默吃掉
	badDraft := strings.Replace(string(draftBeforeConflict), "version: 1\n", "version: 1\ngroup_icons:\n  clash_b1_icons: \"false\"\n", 1)
	if err := state.WritePolicy([]byte(badDraft)); err != nil {
		t.Fatal(err)
	}
	rec, _ = callRename(api.M{"kind": "region", "old_name": "香港", "new_name": "香江"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on string clash_b1_icons during rename, got %d: %s", rec.Code, rec.Body.String())
	}
	_ = state.WritePolicy(draftBeforeConflict)

	// 7. 重名、保留名、敏感输入不回显与运行态活跃临时加速保护测试
	rec, _ = callRename(api.M{"kind": "scene", "old_name": "默认代理", "new_name": "Google"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate group name, got %d", rec.Code)
	}
	rec, _ = callRename(api.M{"kind": "scene", "old_name": "默认代理", "new_name": "🐸 手动选择"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on reserved system group name, got %d", rec.Code)
	}
	rec, _ = callRename(api.M{"kind": "scene", "old_name": "默认代理", "new_name": "Bad,SensitiveTokenValue"})
	if rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "SensitiveTokenValue") {
		t.Fatalf("expected 422 without echoing rejected input, got %d: %s", rec.Code, rec.Body.String())
	}

	if err := store.WriteJSON(filepath.Join(state.SecretsDir, "device_boosts.json"), []api.M{
		{
			"id":              "boost_active",
			"source_ip":       "198.51.100.30/32",
			"target_outbound": "🇸🇬 新加坡",
			"expires_at":      time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatal(err)
	}
	rec, _ = callRename(api.M{"kind": "region", "old_name": "🇸🇬 新加坡", "new_name": "新加坡"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when active device boost references old_name, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRenameGroupWithSplitObjectIconsAndOverrides(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mux := http.NewServeMux()
	idx := rulesets.Register(mux, state, nil)
	Register(mux, state, idx, nil)

	const draftYAML = `# 顶层注释保留
version: 1
group_icons:
  auto_match: true
  preset: clash-verge
  system_overrides:
    # 自定义覆写注释
    "🧠 AI":
      surge: "SF::sparkles"
      clash: "preset:ai"
    "ConflictTarget": "preset:bot"
regions:
  list:
    - name: "🇯🇵 日本"
      filter: "JP"
      # 地区图标注释
      icon:
        surge: "EMOJI::🇯🇵"
        clash: "preset:jp"
scenes:
  - name: "🧠 AI"
    # 场景分端注释
    icon:
      surge: "SF::sparkles"
      clash: "preset:ai"
    options:
      - "🇯🇵 日本"
      - "DIRECT"
routes:
  - geosite: openai
    to: "🧠 AI"
final: "🧠 AI"
`
	if err := state.WritePolicy([]byte(draftYAML)); err != nil {
		t.Fatal(err)
	}

	callRename := func(payload api.M) (*httptest.ResponseRecorder, api.M) {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/policy/rename-group", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out api.M
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	// 1. Renaming into a name that collides in system_overrides returns 409 and leaves draft untouched.
	origBytes, _ := state.ReadPolicy()
	rec, _ := callRename(api.M{"kind": "scene", "old_name": "🧠 AI", "new_name": "ConflictTarget"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on system_overrides collision, got %d: %s", rec.Code, rec.Body.String())
	}
	if cur, _ := state.ReadPolicy(); !bytes.Equal(origBytes, cur) {
		t.Fatal("draft mutated on system_overrides collision")
	}

	// 2. Reject invalid split icon (clash SF::) with 422 without mutating draft.
	rec, _ = callRename(api.M{
		"kind":     "scene",
		"old_name": "🧠 AI",
		"new_name": "AI",
		"icon":     api.M{"surge": "SF::sparkles", "clash": "SF::sparkles"},
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid split icon, got %d: %s", rec.Code, rec.Body.String())
	}
	if cur, _ := state.ReadPolicy(); !bytes.Equal(origBytes, cur) {
		t.Fatal("draft mutated on invalid split icon")
	}

	// 3. Rename without passing icon: preserves existing split icon, comments, and migrates system_overrides key.
	rec, out := callRename(api.M{
		"kind":     "scene",
		"old_name": "🧠 AI",
		"new_name": "AI",
	})
	if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
		t.Fatalf("rename scene with split icon failed (%d): %s", rec.Code, rec.Body.String())
	}
	raw := api.S(out, "raw_yaml")
	for _, want := range []string{"# 顶层注释保留", "# 自定义覆写注释", "# 场景分端注释", "SF::sparkles", "preset:ai"} {
		if !strings.Contains(raw, want) {
			t.Errorf("missing %q after split-icon rename:\n%s", want, raw)
		}
	}
	overrides := api.Obj(api.Obj(api.Obj(out["policy"])["group_icons"])["system_overrides"])
	if overrides["🧠 AI"] != nil || api.Obj(overrides["AI"])["surge"] != "SF::sparkles" || api.Obj(overrides["AI"])["clash"] != "preset:ai" {
		t.Fatalf("system_overrides not migrated cleanly: %+v", overrides)
	}

	// 4. Rename region while explicitly supplying a new split object icon.
	rec, out = callRename(api.M{
		"kind":     "region",
		"old_name": "🇯🇵 日本",
		"new_name": "日本",
		"icon":     api.M{"surge": "EMOJI::🇯🇵", "clash": "NoNe"},
	})
	if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
		t.Fatalf("rename region with split icon failed (%d): %s", rec.Code, rec.Body.String())
	}
	regIcon := api.Obj(api.Obj(api.Arr(api.Obj(api.Obj(out["policy"])["regions"])["list"])[0])["icon"])
	if regIcon["surge"] != "EMOJI::🇯🇵" || regIcon["clash"] != "none" {
		t.Fatalf("unexpected region split icon after rename: %+v", regIcon)
	}
	if !strings.Contains(api.S(out, "raw_yaml"), "# 地区图标注释") {
		t.Fatalf("lost region icon comment:\n%s", api.S(out, "raw_yaml"))
	}

	// 5. Clearing icon via nil removes icon key cleanly.
	rec, out = callRename(api.M{
		"kind":     "region",
		"old_name": "日本",
		"new_name": "东京",
		"icon":     nil,
	})
	if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
		t.Fatalf("rename region clearing icon failed (%d): %s", rec.Code, rec.Body.String())
	}
	if _, exists := api.Obj(api.Arr(api.Obj(api.Obj(out["policy"])["regions"])["list"])[0])["icon"]; exists {
		t.Fatalf("expected icon to be removed when nil passed:\n%s", api.S(out, "raw_yaml"))
	}
}

func TestRenameGroupFlowCommentsMergeOverridesAndAnchorPreservation(t *testing.T) {
	newEnv := func(t *testing.T) (*api.State, *http.ServeMux, func(api.M) (*httptest.ResponseRecorder, api.M)) {
		t.Helper()
		st, err := store.New(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
		state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
		mux := http.NewServeMux()
		idx := rulesets.Register(mux, state, nil)
		Register(mux, state, idx, nil)
		call := func(payload api.M) (*httptest.ResponseRecorder, api.M) {
			body, _ := json.Marshal(payload)
			req := httptest.NewRequest(http.MethodPost, "/api/policy/rename-group", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var out api.M
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			return rec, out
		}
		return state, mux, call
	}

	// 1. P0-1: Raw valid draft with flow split icon + trailing line comment before routes: [] + node detour.
	t.Run("flow_split_comment_rename_and_readback", func(t *testing.T) {
		state, mux, callRename := newEnv(t)
		rawDraft := `version: 1
regions: {list: []}
scenes:
  - name: Old
    options: [DIRECT]
    icon: {surge: 'SF::globe', clash: 'preset:ai'} # keep-all
routes: []
final: Old
`
		// Write raw valid draft directly (bypassing PUT) to mirror on-disk pre-existing draft.
		if err := os.WriteFile(filepath.Join(state.DataDir, "policy.yaml"), []byte(rawDraft), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := store.WriteJSON(filepath.Join(state.SecretsDir, "nodes.json"), api.M{
			"nodes": []any{
				api.M{
					"id":      "n1",
					"enabled": true,
					"outbound": api.M{
						"type":        "ss",
						"tag":         "Relay-1",
						"server":      "192.0.2.10",
						"server_port": 443,
						"method":      "aes-128-gcm",
						"password":    "fixture",
						"detour":      "Old",
					},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}

		rec, out := callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
		if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("rename with flow comment failed (%d): %s", rec.Code, rec.Body.String())
		}
		getRec := httptest.NewRecorder()
		mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/policy", nil))
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET /api/policy after rename failed (%d): %s", getRec.Code, getRec.Body.String())
		}
		savedBytes, err := state.ReadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		saved := string(savedBytes)
		if !strings.Contains(saved, "# keep-all\n    icon:") || strings.Contains(saved, "routes: # keep-all") {
			t.Fatalf("comment misplaced after rename:\n%s", saved)
		}
		var nodesAfter api.M
		if err := store.ReadJSON(state.SecretsDir, "nodes.json", &nodesAfter); err != nil {
			t.Fatal(err)
		}
		if got := api.S(api.Obj(api.Obj(api.Arr(nodesAfter["nodes"])[0])["outbound"]), "detour"); got != "New" {
			t.Fatalf("expected nodes.json detour=New, got %q", got)
		}
	})

	// 2. P0-1 rollback: if staged write fails on a later external file, both policy.yaml and nodes.json
	// roll back byte-for-byte to their original contents.
	t.Run("rollback_draft_and_nodes_on_staged_write_error", func(t *testing.T) {
		state, _, callRename := newEnv(t)
		origPolicy := []byte(`version: 1
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`)
		if err := state.WritePolicy(origPolicy); err != nil {
			t.Fatal(err)
		}
		origPolicy, _ = state.ReadPolicy()
		nodesPath := filepath.Join(state.SecretsDir, "nodes.json")
		if err := store.WriteJSON(nodesPath, api.M{
			"nodes": []any{
				api.M{
					"id":      "n1",
					"enabled": true,
					"outbound": api.M{
						"type":        "ss",
						"tag":         "Relay-1",
						"server":      "192.0.2.10",
						"server_port": 443,
						"method":      "aes-128-gcm",
						"password":    "fixture",
						"detour":      "Old",
					},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		origNodes, _ := os.ReadFile(nodesPath)

		// 2a. DataDir 只读导致 policy.yaml 写入失败：原草稿与 nodes.json 均逐字节不变。
		if err := os.Chmod(state.DataDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(state.DataDir, 0o700)

		rec, _ := callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 when policy write fails, got %d: %s", rec.Code, rec.Body.String())
		}
		_ = os.Chmod(state.DataDir, 0o700)
		gotPolicy, _ := state.ReadPolicy()
		gotNodes, _ := os.ReadFile(nodesPath)
		if !bytes.Equal(origPolicy, gotPolicy) {
			t.Fatalf("policy.yaml changed on policy write failure:\n%s", string(gotPolicy))
		}
		if !bytes.Equal(origNodes, gotNodes) {
			t.Fatalf("nodes.json changed on policy write failure:\n%s", string(gotNodes))
		}

		// 2b. SecretsDir 只读导致外部节点文件提交失败：已写入的 policy.yaml 必须逆序回滚为原字节。
		if err := os.Chmod(state.SecretsDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(state.SecretsDir, 0o700)

		rec, _ = callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 when nodes.json staged write fails, got %d: %s", rec.Code, rec.Body.String())
		}
		_ = os.Chmod(state.SecretsDir, 0o700)
		gotPolicy, _ = state.ReadPolicy()
		gotNodes, _ = os.ReadFile(nodesPath)
		if !bytes.Equal(origPolicy, gotPolicy) {
			t.Fatalf("policy.yaml not rolled back when staged nodes write failed:\n%s", string(gotPolicy))
		}
		if !bytes.Equal(origNodes, gotNodes) {
			t.Fatalf("nodes.json changed on staged write failure:\n%s", string(gotNodes))
		}
	})

	// 3. P1-3: YAML merge <<: *ovr target conflict (409) & inherited Old migration without mutating &ovr.
	t.Run("system_overrides_yaml_merge_conflict_and_migration", func(t *testing.T) {
		state, _, callRename := newEnv(t)
		conflictYAML := `version: 1
overrideBase: &ovr
  New: none
group_icons:
  system_overrides:
    <<: *ovr
    Old:
      clash: preset:ai
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`
		if err := state.WritePolicy([]byte(conflictYAML)); err != nil {
			t.Fatal(err)
		}
		beforeConflict, _ := state.ReadPolicy()
		rec, _ := callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 when New exists via <<: *ovr, got %d: %s", rec.Code, rec.Body.String())
		}
		afterConflict, _ := state.ReadPolicy()
		if !bytes.Equal(beforeConflict, afterConflict) {
			t.Fatal("draft mutated on merged system_overrides conflict")
		}

		// Inherited Old via <<: *ovr (not a direct key): migrate to New at current layer, leave &ovr intact.
		inheritYAML := `version: 1
overrideBase: &ovr
  Old:
    clash: preset:ai
group_icons:
  system_overrides:
    <<: *ovr
    GLOBAL: none
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`
		if err := state.WritePolicy([]byte(inheritYAML)); err != nil {
			t.Fatal(err)
		}
		rec, out := callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
		if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("expected 200 migrating inherited override, got %d: %s", rec.Code, rec.Body.String())
		}
		p, raw, err := state.Policy()
		if err != nil {
			t.Fatal(err)
		}
		// Shared anchor &ovr must still contain Old untouched.
		if api.Obj(api.Obj(p["overrideBase"])["Old"])["clash"] != "preset:ai" {
			t.Fatalf("shared anchor &ovr was mutated: %+v\nraw:\n%s", p["overrideBase"], raw)
		}
		// Effective system_overrides has New with migrated value and shadows Old with empty string.
		ov := api.Obj(api.Obj(p["group_icons"])["system_overrides"])
		if api.Obj(ov["New"])["clash"] != "preset:ai" || ov["Old"] != "" || ov["GLOBAL"] != "none" {
			t.Fatalf("unexpected effective system_overrides after merge migration: %+v\nraw:\n%s", ov, raw)
		}
		compiled := Compile(p)
		compOv := api.Obj(api.Obj(compiled.Rules["group_icons"])["system_overrides"])
		if api.Obj(compOv["New"])["clash"] != "preset:ai" || compOv["Old"] != nil {
			t.Fatalf("compiled system_overrides leaked Old or lost New: %+v", compOv)
		}
	})

	// 4. P2-1: Explicit split object update preserves child comments on exact sides and protects referenced anchors.
	t.Run("explicit_split_update_preserves_child_comments_and_anchors", func(t *testing.T) {
		state, _, callRename := newEnv(t)
		commentedYAML := `version: 1
regions:
  list: []
scenes:
  - name: Old
    icon:
      # label
      surge: SF::bolt # A
      clash: preset:ai # B
    options:
      - DIRECT
  - name: AnchorOwner
    icon: &shared
      surge: SF::globe
      clash: preset:global
    options:
      - DIRECT
  - name: AnchorUser
    icon: *shared
    options:
      - DIRECT
routes: []
final: Old
`
		if err := state.WritePolicy([]byte(commentedYAML)); err != nil {
			t.Fatal(err)
		}

		// Update clash side while keeping surge side: all three comments must stay on their exact sides.
		rec, out := callRename(api.M{
			"kind":     "scene",
			"old_name": "Old",
			"new_name": "New",
			"icon":     api.M{"surge": "SF::bolt", "clash": "preset:jp"},
		})
		if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("explicit split update failed (%d): %s", rec.Code, rec.Body.String())
		}
		raw := api.S(out, "raw_yaml")
		for _, want := range []string{"# label\n      surge: SF::bolt # A", "clash: preset:jp # B"} {
			if !strings.Contains(raw, want) {
				t.Errorf("lost child comment %q in:\n%s", want, raw)
			}
		}

		// Semantically identical update on AnchorOwner preserves &shared anchor intact.
		rec, out = callRename(api.M{
			"kind":     "scene",
			"old_name": "AnchorOwner",
			"new_name": "AnchorOwner2",
			"icon":     api.M{"surge": "SF::globe", "clash": "preset:global"},
		})
		if rec.Code != http.StatusOK || !strings.Contains(api.S(out, "raw_yaml"), "&shared") {
			t.Fatalf("equal update broke &shared anchor (%d): %s", rec.Code, rec.Body.String())
		}

		// Distinct update on AnchorOwner2 promotes &shared to AnchorUser so no dangling alias occurs.
		rec, out = callRename(api.M{
			"kind":     "scene",
			"old_name": "AnchorOwner2",
			"new_name": "AnchorOwner3",
			"icon":     "preset:youtube",
		})
		if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("updating anchored owner failed (%d): %s", rec.Code, rec.Body.String())
		}
		p, _, err := state.Policy()
		if err != nil {
			t.Fatal(err)
		}
		scenes := api.Arr(p["scenes"])
		if api.Obj(scenes[1])["icon"] != "preset:youtube" {
			t.Fatalf("expected AnchorOwner3 icon=preset:youtube, got %+v", api.Obj(scenes[1])["icon"])
		}
		if api.Obj(api.Obj(scenes[2])["icon"])["surge"] != "SF::globe" || api.Obj(api.Obj(scenes[2])["icon"])["clash"] != "preset:global" {
			t.Fatalf("AnchorUser lost shared icon after owner changed: %+v", api.Obj(scenes[2])["icon"])
		}
	})

	// 5. P1-3b: Round-trip Old -> New -> Old with empty shadow "" succeeds without 409 or duplicate keys.
	t.Run("system_overrides_roundtrip_rename_with_empty_shadow", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			yaml string
		}{
			{
				name: "merge_overrides",
				yaml: `version: 1
overrideBase: &ovr
  Old: preset:ai
  GLOBAL: none
group_icons:
  system_overrides:
    <<: *ovr
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`,
			},
			{
				name: "alias_overrides",
				yaml: `version: 1
overrideBase: &ovr
  Old: preset:ai
  GLOBAL: none
group_icons:
  system_overrides: *ovr
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				state, _, callRename := newEnv(t)
				if err := state.WritePolicy([]byte(tc.yaml)); err != nil {
					t.Fatal(err)
				}
				rec, out := callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
				if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
					t.Fatalf("Old->New failed (%d): %s", rec.Code, rec.Body.String())
				}
				// Now rename back New -> Old: empty shadow "Old: \"\"" must not trigger 409 or duplicate keys.
				rec, out = callRename(api.M{"kind": "scene", "old_name": "New", "new_name": "Old"})
				if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
					t.Fatalf("New->Old round-trip failed (%d): %s", rec.Code, rec.Body.String())
				}
				p, raw, err := state.Policy()
				if err != nil {
					t.Fatal(err)
				}
				ov := api.Obj(api.Obj(p["group_icons"])["system_overrides"])
				if ov["Old"] != "preset:ai" || ov["GLOBAL"] != "none" || ov["New"] != nil {
					t.Fatalf("unexpected system_overrides after round-trip: %+v\nraw:\n%s", ov, raw)
				}
				if api.Obj(p["overrideBase"])["Old"] != "preset:ai" {
					t.Fatalf("&ovr mutated during round-trip:\n%s", raw)
				}
			})
		}
	})

	// 6. P1-3a: Parent-level group_icons: {<<: *base} (and direct group_icons: *base) inherited system_overrides.
	t.Run("group_icons_parent_merge_inherits_system_overrides", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			yaml string
		}{
			{
				name: "group_icons_merge",
				yaml: `version: 1
overrideBase: &ovr
  Old: preset:ai
  GLOBAL: none
base: &base
  auto_match: true
  system_overrides: *ovr
group_icons:
  <<: *base
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`,
			},
			{
				name: "group_icons_alias",
				yaml: `version: 1
overrideBase: &ovr
  Old: preset:ai
  GLOBAL: none
base: &base
  auto_match: true
  system_overrides: *ovr
group_icons: *base
regions:
  list: []
scenes:
  - name: Old
    options:
      - DIRECT
routes: []
final: Old
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				state, _, callRename := newEnv(t)
				if err := state.WritePolicy([]byte(tc.yaml)); err != nil {
					t.Fatal(err)
				}
				rec, out := callRename(api.M{"kind": "scene", "old_name": "Old", "new_name": "New"})
				if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
					t.Fatalf("rename with parent group_icons merge failed (%d): %s", rec.Code, rec.Body.String())
				}
				p, raw, err := state.Policy()
				if err != nil {
					t.Fatal(err)
				}
				gi := api.Obj(p["group_icons"])
				ov := api.Obj(gi["system_overrides"])
				if gi["auto_match"] != true {
					t.Fatalf("lost inherited auto_match=true:\n%s", raw)
				}
				if ov["New"] != "preset:ai" || ov["GLOBAL"] != "none" || ov["Old"] != nil {
					t.Fatalf("unexpected local system_overrides: %+v\nraw:\n%s", ov, raw)
				}
				// Shared &ovr and &base anchors must remain untouched.
				if api.Obj(p["overrideBase"])["Old"] != "preset:ai" || api.Obj(p["overrideBase"])["New"] != nil {
					t.Fatalf("&ovr mutated:\n%s", raw)
				}
				if api.Obj(api.Obj(p["base"])["system_overrides"])["Old"] != "preset:ai" {
					t.Fatalf("&base mutated:\n%s", raw)
				}
			})
		}
	})

	// 7. P2-1: Split mapping child anchor (surge: &shared SF::bolt) must not mutate Peer referencing *shared.
	t.Run("split_child_anchor_protects_peer_on_modify_and_delete", func(t *testing.T) {
		state, _, callRename := newEnv(t)
		childAnchorYAML := `version: 1
regions:
  list: []
scenes:
  - name: Old
    icon:
      surge: &shared SF::bolt
      clash: preset:ai
    options:
      - DIRECT
  - name: Peer
    icon:
      surge: *shared
      clash: preset:bot
    options:
      - DIRECT
  - name: DropOwner
    icon:
      surge: &shared2 SF::globe
      clash: preset:global
    options:
      - DIRECT
  - name: DropPeer
    icon:
      surge: *shared2
    options:
      - DIRECT
routes: []
final: Old
`
		if err := state.WritePolicy([]byte(childAnchorYAML)); err != nil {
			t.Fatal(err)
		}

		// Modify Old's surge side: Peer must keep SF::bolt.
		rec, out := callRename(api.M{
			"kind":     "scene",
			"old_name": "Old",
			"new_name": "New",
			"icon":     api.M{"surge": "SF::globe", "clash": "preset:ai"},
		})
		if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("modify child-anchored surge failed (%d): %s", rec.Code, rec.Body.String())
		}
		p, raw, err := state.Policy()
		if err != nil {
			t.Fatal(err)
		}
		scenes := api.Arr(p["scenes"])
		if api.Obj(api.Obj(scenes[0])["icon"])["surge"] != "SF::globe" {
			t.Fatalf("New.icon.surge = %v, want SF::globe\n%s", api.Obj(scenes[0])["icon"], raw)
		}
		if api.Obj(api.Obj(scenes[1])["icon"])["surge"] != "SF::bolt" {
			t.Fatalf("Peer.icon.surge was mutated to %v, want SF::bolt\n%s", api.Obj(scenes[1])["icon"], raw)
		}

		// Delete DropOwner's surge side: DropPeer must keep SF::globe without dangling alias.
		rec, out = callRename(api.M{
			"kind":     "scene",
			"old_name": "DropOwner",
			"new_name": "DropOwner2",
			"icon":     api.M{"clash": "preset:global"},
		})
		if rec.Code != http.StatusOK || api.Obj(out["compile"])["ok"] != true {
			t.Fatalf("drop child-anchored surge failed (%d): %s", rec.Code, rec.Body.String())
		}
		p, raw, err = state.Policy()
		if err != nil {
			t.Fatal(err)
		}
		scenes = api.Arr(p["scenes"])
		if api.Obj(api.Obj(scenes[2])["icon"])["surge"] != nil || api.Obj(api.Obj(scenes[2])["icon"])["clash"] != "preset:global" {
			t.Fatalf("DropOwner2 icon unexpected: %+v\n%s", api.Obj(scenes[2])["icon"], raw)
		}
		if api.Obj(api.Obj(scenes[3])["icon"])["surge"] != "SF::globe" {
			t.Fatalf("DropPeer lost SF::globe after owner dropped surge: %+v\n%s", api.Obj(scenes[3])["icon"], raw)
		}
	})
}
