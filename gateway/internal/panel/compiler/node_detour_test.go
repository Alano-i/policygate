package compiler

import (
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestNodeDetourGraph(t *testing.T) {
	p := api.M{
		"routes": []any{}, "final": "DIRECT",
		"regions": api.M{"list": []any{
			api.M{"name": "香港", "filter": "(?i)^hk"},
			api.M{"name": "美国", "filter": "^US"},
			api.M{"name": "空组", "filter": "^missing"},
		}},
		"scenes": []any{
			api.M{"name": "🚀 默认代理", "options": []any{"DIRECT", "香港", "子组"}},
			api.M{"name": "子组", "options": []any{"香港", auto}},
			api.M{"name": "专线", "options": []any{"香港"}},
			api.M{"name": "含落地", "options": []any{"专线", "美国"}},
		},
	}
	node := func(tag string, via any) api.M {
		return api.M{"tag": tag, "type": "trojan", "server": "192.0.2.2", "server_port": 443, "detour": via}
	}
	for _, tc := range []struct {
		via, relay any
		want       string
	}{
		{"HK", "", ""}, {"香港", "", ""}, {"专线", "", ""},
		{"US", "", "自身"}, {"HK", "US", "循环依赖"}, {"香港", "US", "循环依赖"},
		{"美国", "", "循环依赖"}, {"含落地", "", "循环依赖"}, {"🚀 默认代理", "", "循环依赖"},
		{auto, "", "循环依赖"}, {manual, "", "循环依赖"}, {"空组", "", "不存在"},
		{"missing", "", "不存在"}, {"HK", "missing", "不存在"},
		{"REJECT", "", "保留"}, {"DIRECT", "", "保留"}, {"GLOBAL", "", "保留"},
		{"🎯 全球直连", "", "保留"}, {"🚫 拦截", "", "保留"}, {"a,b", "", "有效"}, {42, "", "有效"},
	} {
		nodes := []api.M{node("US", tc.via), node("HK", tc.relay), node("HK2", "")}
		c := ForPublish(p, nodes)
		if tc.want == "" {
			if !c.OK || strings.Contains(strings.Join(c.Warnings, " "), "Surge") {
				t.Errorf("valid %v: %v %v", tc.via, c.Errors, c.Warnings)
			}
		} else if c.OK || len(c.Errors) == 0 || !strings.Contains(c.Errors[0], "US") || !strings.Contains(c.Errors[0], tc.want) {
			t.Errorf("US -> %v, HK -> %v: %v", tc.via, tc.relay, c.Errors)
		}
	}
	relay := node("HK", "")
	report := NodeDetours(p, []api.M{relay})
	for _, tag := range []string{auto, manual, "子组", "🚀 默认代理"} {
		if !report.AllNodeGroups[tag] {
			t.Errorf("missing transitive all-node group %q", tag)
		}
	}
	if report.AllNodeGroups["专线"] || report.AllNodeGroups["香港"] {
		t.Fatal("directed group hidden just because it currently matches every node")
	}
	if c := Compile(p, []api.M{node("US", "香港"), node("香港", ""), relay}); c.OK || !strings.Contains(strings.Join(c.Errors, " "), "重名") {
		t.Fatalf("ambiguous relay accepted: %v", c.Errors)
	}
	relay["type"] = "vless"
	for _, via := range []string{"HK", "香港", "专线"} {
		nodes := []api.M{node("US", via), relay, node("tail", "US")}
		c := Compile(p, nodes)
		warnings := strings.Join(c.Warnings, " ")
		if !c.OK || !strings.Contains(warnings, "US") || !strings.Contains(warnings, "tail") || strings.Count(warnings, "已在 Surge 配置中跳过") != 2 {
			t.Errorf("missing transitive Surge warning for %s: %v %v", via, c.Errors, c.Warnings)
		}
	}
}
