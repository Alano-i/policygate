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

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func TestQuickAddAndCompileCustomRulesetSecurityAndCoverage(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	initialYAML := `regions:
  list: []
scenes:
  - name: 苹果AI
    options: [DIRECT]
  - name: 国内服务
    options: [DIRECT]
  - name: 漏网之鱼
    options: [DIRECT]
routes:
  - tag: user-inline
    domain_suffix: [example.com]
    to: 苹果AI
  - geosite: cn
    to: 国内服务
final: 漏网之鱼
`
	if err := os.MkdirAll(filepath.Join(st.DataDir, "live"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.DataDir, "policy.yaml"), []byte(initialYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.DataDir, "live", "policy.yaml"), []byte(initialYAML), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	mux := http.NewServeMux()
	idx := rulesets.Register(mux, state, nil)
	Register(mux, state, idx, nil)

	callJSON := func(method, target string, payload api.M) (int, api.M) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(method, target, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		var out api.M
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// 1) 拒绝伪协议、无主机名端口 URL、含逗号（防 Surge 配置注入）、含内嵌凭据、非字符串字段、非法 format/behavior 与保留标签 geoip-cn
	badPayloads := []api.M{
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "javascript:alert(1)"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://:443/r.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org:65536/r.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org:0/r.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org:/r.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org/a.srs", "surge": "https://example.org/a,DIRECT/b.list"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://user:pass@example.org/a.srs"}}},
		{"mode": "new_custom", "tag": 123, "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org/a.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org/a.srs", "clash": 123}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"format": true, "urls": api.M{"singbox": "https://example.org/a.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"behavior": []any{"domain"}, "urls": api.M{"singbox": "https://example.org/a.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"format": "exe", "urls": api.M{"singbox": "https://example.org/a.srs"}}},
		{"mode": "new_custom", "to": "苹果AI", "custom": api.M{"behavior": "bad", "urls": api.M{"singbox": "https://example.org/a.srs"}}},
		{"mode": "new_custom", "tag": "geoip-cn", "to": "苹果AI", "custom": api.M{"urls": api.M{"singbox": "https://example.org/a.srs"}}},
	}
	for i, bp := range badPayloads {
		if code, _ := callJSON(http.MethodPost, "/api/policy/quick-add", bp); code != http.StatusBadRequest {
			t.Fatalf("badPayloads[%d] expected 400, got %d", i, code)
		}
	}

	// 2) 正常新增（留空 tag 自动从文件名推导，.mrs 自动补 format: mrs，且插入在 geosite: cn 之前）
	code, res := callJSON(http.MethodPost, "/api/policy/quick-add", api.M{
		"mode": "new_custom",
		"to":   "苹果AI",
		"why":  "Apple Intelligence 外部规则集",
		"custom": api.M{
			"urls": api.M{
				"singbox": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/apple-intelligence.srs",
				"clash":   "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/apple-intelligence.mrs",
			},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("quick-add new_custom failed (%d): %+v", code, res)
	}
	comp := api.Obj(res["compile"])
	if comp["ok"] != true {
		t.Fatalf("expected compile.ok=true, got %+v", comp)
	}
	qa := api.Obj(res["quick_add"])
	if api.S(qa, "tag") != "apple-intelligence" || api.Int(qa["rule_index"]) != 1 {
		t.Fatalf("expected auto tag apple-intelligence inserted before geosite:cn at index 1, got %+v", qa)
	}
	routes := api.Arr(api.Obj(res["policy"])["routes"])
	inserted := api.Obj(routes[1])
	if api.S(api.Obj(inserted["custom"]), "format") != "mrs" {
		t.Fatalf("expected automatic format=mrs for .mrs clash URL, got %+v", inserted)
	}

	// 3) 当 Clash 为 .mrs 二进制且未填 surge URL 时，route_meta 应如实标记 surge_ok=false，且 Surge 渲染不得将二进制 .mrs 写入 RULE-SET
	meta := api.Arr(res["route_meta"])
	if api.Obj(meta[1])["surge_ok"] != false {
		t.Fatalf("expected surge_ok=false for mrs-only custom rule without surge URL, got %+v", meta[1])
	}
	compiled := Compile(api.Obj(res["policy"]))
	if !compiled.OK {
		t.Fatalf("Compile failed: %+v", compiled.Errors)
	}
	jobBytes, _ := json.Marshal(api.M{
		"target":  "surge",
		"config":  compiled.Rules,
		"proxies": []api.M{{"tag": "n1", "type": "socks", "server": "198.51.100.10", "server_port": 1080}},
	})
	respBytes, err := render.Render(jobBytes)
	if err != nil {
		t.Fatalf("Surge render failed: %v", err)
	}
	var renderOut api.M
	if err := json.Unmarshal(respBytes, &renderOut); err != nil {
		t.Fatalf("decode render response: %v", err)
	}
	if strings.Contains(api.S(renderOut, "content"), "apple-intelligence.mrs") {
		t.Fatalf("binary .mrs URL must not leak into Surge RULE-SET:\n%s", api.S(renderOut, "content"))
	}

	// 4) 显式传入重名 tag 必须被拦截
	if dupCode, _ := callJSON(http.MethodPost, "/api/policy/quick-add", api.M{
		"mode": "new_custom",
		"tag":  "apple-intelligence",
		"to":   "苹果AI",
		"custom": api.M{
			"urls": api.M{"singbox": "https://example.org/other.srs"},
		},
	}); dupCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate tag, got %d", dupCode)
	}

	// 5) 真实 PUT /api/policy (raw_yaml) 接口端到端校验拦截含逗号 URL、无主机名 URL 及非字符串可选字段
	badYAML := strings.Replace(initialYAML, "  - geosite: cn\n", `  - tag: bad-custom
    to: 苹果AI
    custom:
      format: 123
      urls:
        singbox: https://:443/bad.srs
        surge: https://example.org/inject,DIRECT.list
  - geosite: cn
`, 1)
	putCode, putOut := callJSON(http.MethodPut, "/api/policy", api.M{"raw_yaml": badYAML})
	if putCode != http.StatusOK {
		t.Fatalf("PUT /api/policy raw_yaml returned HTTP %d: %+v", putCode, putOut)
	}
	putComp := api.Obj(putOut["compile"])
	putErrs := strings.Join(api.Strings(putComp["errors"]), " | ")
	if putComp["ok"] != false || !strings.Contains(putErrs, "custom.urls.singbox") || !strings.Contains(putErrs, "custom.urls.surge") || !strings.Contains(putErrs, "custom.format 必须是字符串") {
		t.Fatalf("expected PUT /api/policy compile errors for invalid custom fields, got: %+v", putComp)
	}
}
