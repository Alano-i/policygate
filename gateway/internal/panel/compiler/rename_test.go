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
