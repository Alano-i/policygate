package compiler

import (
	"encoding/json"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/nodeparser"
	"policygate/gateway/pkg/render"
)

func TestSceneManualNodeOptionsCompileRenderAndResolve(t *testing.T) {
	vlessHK := api.M{
		"tag":         "Ali-HK-vless",
		"type":        "vless",
		"server":      "198.51.100.10",
		"server_port": 443,
		"uuid":        "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
		"flow":        "xtls-rprx-vision",
		"tls": api.M{
			"enabled":     true,
			"server_name": "edge.example.test",
			"reality": api.M{
				"enabled":    true,
				"public_key": "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4",
				"short_id":   "01ab",
			},
		},
	}
	tuicSG := api.M{
		"tag":         "Manual-TUIC-SG",
		"type":        "tuic",
		"server":      "198.51.100.20",
		"server_port": 443,
		"uuid":        "2cae91b3-f85c-433b-88ee-a002b9ed6d62",
		"password":    "fixture",
		"tls":         api.M{"enabled": true, "server_name": "sg.example.test"},
	}
	subUS := api.M{
		"tag":         "Sub-US-01",
		"type":        "trojan",
		"server":      "198.51.100.30",
		"server_port": 443,
		"password":    "fixture",
	}

	inventory := nodeparser.Inventory{
		Nodes:      []api.M{vlessHK, tuicSG, subUS},
		Subscribed: map[string]bool{"Sub-US-01": true},
	}

	p := api.M{
		"version": 1,
		"regions": api.M{
			"list": []any{
				api.M{"name": "美国", "filter": "US"},
			},
		},
		"scenes": []any{
			api.M{"name": "默认代理", "options": []any{"Manual-TUIC-SG", "Ali-HK-vless", "美国", "DIRECT"}},
		},
		"routes": []any{
			api.M{"geosite": "google", "to": "默认代理"},
		},
		"final": "默认代理",
	}

	// 1. 允许场景组直接引用已启用自建节点，并成功渲染 sing-box / Clash / Surge 三端配置
	res := ForPublishInventory(p, inventory)
	if !res.OK {
		t.Fatalf("expected manual nodes in scene options to compile, got errors: %v", res.Errors)
	}
	for _, target := range []string{"singbox", "clash", "surge"} {
		req, err := json.Marshal(api.M{"target": target, "config": res.Rules, "proxies": inventory.Nodes})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := render.Render(req)
		if err != nil {
			t.Fatalf("render %s failed: %v", target, err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.Content, "Ali-HK-vless") {
			t.Errorf("%s output missing Ali-HK-vless:\n%s", target, out.Content)
		}
		// TUIC 在 Surge 不兼容，应被安全裁剪；在 sing-box / Clash 中保留
		if target == "surge" && strings.Contains(out.Content, "Manual-TUIC-SG") {
			t.Errorf("surge output should prune incompatible TUIC node:\n%s", out.Content)
		}
		if target != "surge" && !strings.Contains(out.Content, "Manual-TUIC-SG") {
			t.Errorf("%s output should include Manual-TUIC-SG:\n%s", target, out.Content)
		}
	}

	// 2. 路由诊断模拟器：sing-box / Clash 命中首选 TUIC 自建节点，Surge 自动跳过不兼容的 TUIC 命中 Ali-HK-vless
	if got := resolve(p, "默认代理", inventory.Nodes, "singbox"); got["status"] != "ok" || got["exit"] != "Manual-TUIC-SG" {
		t.Fatalf("singbox resolve unexpected: %v", got)
	}
	if got := resolve(p, "默认代理", inventory.Nodes, "surge"); got["status"] != "ok" || got["exit"] != "Ali-HK-vless" {
		t.Fatalf("surge resolve should fall back to compatible Ali-HK-vless, got: %v", got)
	}

	// 3. 拒绝在场景组中直接引用外部订阅节点
	pSub := api.M{
		"version": 1,
		"regions": api.M{"list": []any{}},
		"scenes":  []any{api.M{"name": "默认代理", "options": []any{"Sub-US-01"}}},
		"routes":  []any{},
		"final":   "默认代理",
	}
	if bad := ForPublishInventory(pSub, inventory); bad.OK {
		t.Fatal("expected subscribed node in scene options to be rejected")
	}

	// 4. 检测「场景组 -> 自建节点 -> detour 指回该场景组」跨层循环依赖
	cyclicNode := api.M{
		"tag":         "Ali-HK-vless",
		"type":        "trojan",
		"server":      "198.51.100.10",
		"server_port": 443,
		"password":    "fixture",
		"detour":      "默认代理",
	}
	cyclicRes := ForPublishInventory(p, nodeparser.Inventory{Nodes: []api.M{cyclicNode, subUS}, Subscribed: map[string]bool{"Sub-US-01": true}})
	if cyclicRes.OK || !strings.Contains(strings.Join(cyclicRes.Errors, " "), "循环依赖") {
		t.Fatalf("expected cyclic dependency error for scene -> manual node -> scene, got ok=%v errors=%v", cyclicRes.OK, cyclicRes.Errors)
	}

	// 5. 拒绝包含 Surge 非法分隔符或不可选系统保留名的自建节点标签
	for _, badTag := range []string{"Bad,Node", "BLOCK", "GLOBAL", "COMPATIBLE", "PASS"} {
		badTagNode := api.M{
			"tag":         badTag,
			"type":        "trojan",
			"server":      "198.51.100.40",
			"server_port": 443,
			"password":    "fixture",
		}
		pBadTag := api.M{
			"version": 1,
			"regions": api.M{"list": []any{}},
			"scenes":  []any{api.M{"name": "默认代理", "options": []any{badTag}}},
			"routes":  []any{},
			"final":   "默认代理",
		}
		if bad := ForPublishInventory(pBadTag, nodeparser.Inventory{Nodes: []api.M{badTagNode}}); bad.OK {
			t.Fatalf("expected manual node with unsafe or reserved tag %q to be rejected", badTag)
		}
	}

	// 6. 同名内置出口不会被自建节点静默遮蔽，始终解析为内置系统出口
	for _, tc := range []struct {
		tag  string
		want string
	}{
		{"DIRECT", "🎯 全球直连"},
		{"REJECT", "REJECT"},
		{"🐸 手动选择", "🐸 手动选择"},
		{"♻️ 自动选择", "♻️ 自动选择"},
	} {
		shadowNode := api.M{
			"tag":         tc.tag,
			"type":        "trojan",
			"server":      "198.51.100.41",
			"server_port": 443,
			"password":    "fixture",
		}
		pShadow := api.M{
			"version": 1,
			"regions": api.M{"list": []any{}},
			"scenes":  []any{api.M{"name": "默认代理", "options": []any{tc.tag}}},
			"routes":  []any{},
			"final":   "默认代理",
		}
		resShadow := ForPublishInventory(pShadow, nodeparser.Inventory{Nodes: []api.M{shadowNode}})
		if !resShadow.OK {
			t.Fatalf("built-in exit %q should compile cleanly, got errors=%v", tc.tag, resShadow.Errors)
		}
		groups := resShadow.Rules["groups"].([]api.M)
		children := groups[0]["children"].([]string)
		if len(children) != 1 || children[0] != tc.want {
			t.Fatalf("expected %q to resolve to built-in %q, got %v", tc.tag, tc.want, children)
		}
	}

	// 7. 新建地区组或场景组与已启用自建节点重名时必须被编译校验拦截，避免静默遮蔽
	for _, kind := range []string{"region", "scene"} {
		pDup := api.M{
			"version": 1,
			"regions": api.M{"list": []any{}},
			"scenes":  []any{api.M{"name": "默认代理", "options": []any{"DIRECT"}}},
			"routes":  []any{},
			"final":   "默认代理",
		}
		if kind == "region" {
			pDup["regions"] = api.M{"list": []any{api.M{"name": "Ali-HK-vless", "filter": "HK"}}}
		} else {
			pDup["scenes"] = []any{
				api.M{"name": "默认代理", "options": []any{"DIRECT"}},
				api.M{"name": "Ali-HK-vless", "options": []any{"DIRECT"}},
			}
		}
		dupRes := ForPublishInventory(pDup, inventory)
		if dupRes.OK || !strings.Contains(strings.Join(dupRes.Errors, " "), "与已启用自建节点重名") {
			t.Fatalf("expected %s duplicate with manual node to fail compile, got ok=%v errors=%v", kind, dupRes.OK, dupRes.Errors)
		}
	}
}
