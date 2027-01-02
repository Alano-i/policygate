package render

import (
	"encoding/json"
	"strings"
	"testing"
)

func renderSingboxDoc(t *testing.T, request string) (map[string]any, map[string]any) {
	t.Helper()
	raw, err := Render([]byte(request))
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	var env struct {
		Content string         `json:"content"`
		Meta    map[string]any `json:"meta"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(env.Content), &doc); err != nil {
		t.Fatalf("unmarshal sing-box content: %v", err)
	}
	return doc, env.Meta
}

func TestEvaluateCNFallbackEmitsFallbackWhenOmittedFinalDerivesToLocal(t *testing.T) {
	// P1-17 regression: when dns.final is omitted and "public" uses a proxy detour,
	// resolveDNS derives dns.final = "local". appendEvaluation must see real dnsFinal
	// ("local") instead of hardcoded "public" so it emits the explicit fallback rule.
	const req = `{
		"target": "singbox",
		"compat": "1.14.0",
		"config": {
			"dns": {
				"servers": {
					"local": {"type": "udp", "server": "192.0.2.53"},
					"public": {"type": "https", "server": "1.1.1.1", "detour": "🐸 手动选择"}
				},
				"evaluate_cn_fallback": {
					"enabled": true,
					"server": "local",
					"fallback_server": "public"
				}
			}
		},
		"proxies": [
			{"type": "trojan", "tag": "edge", "server": "198.51.100.10", "server_port": 443, "password": "demo"}
		]
	}`

	doc, _ := renderSingboxDoc(t, req)
	dnsDoc, _ := doc["dns"].(map[string]any)
	if dnsDoc["final"] != "local" {
		t.Fatalf("dns.final = %v, want local", dnsDoc["final"])
	}
	rules, _ := dnsDoc["rules"].([]any)
	foundFallback := false
	for _, item := range rules {
		r, _ := item.(map[string]any)
		if r["match_response"] == "pg_cn_resp" && r["server"] == "public" {
			foundFallback = true
			break
		}
	}
	if !foundFallback {
		t.Fatalf("expected explicit match_response fallback rule to public when dns.final derived to local; rules=%v", rules)
	}
}

func TestEvaluateCNFallbackPreviewPathDerivesConsistentFinal(t *testing.T) {
	// P1-17 regression on origins != nil preview path: resolver is nil, so dns.final
	// falls back to servers.keys[0] ("local"). appendEvaluation must receive "local"
	// and emit the explicit fallback rule to "public" instead of assuming "public".
	cfg := newObj(
		"dns", newObj(
			"servers", newObj(
				"local", newObj("type", "udp", "server", "192.0.2.53"),
				"public", newObj("type", "https", "server", "1.1.1.1"),
			),
			"evaluate_cn_fallback", newObj(
				"enabled", true,
				"server", "local",
				"fallback_server", "public",
			),
		),
	)
	j := job{target: "singbox", cfg: cfg, overlay: newObj(), meta: newObj()}
	doc := j.buildSingbox("1.14.0", nil, nil, routeOrigins{})
	dnsDoc := doc.sub("dns")
	if got := dnsDoc.s("final"); got != "local" {
		t.Fatalf("preview dns.final = %q, want local", got)
	}
	foundFallback := false
	for _, r := range dnsDoc.objects("rules") {
		if r.s("match_response") == "pg_cn_resp" && r.s("server") == "public" {
			foundFallback = true
			break
		}
	}
	if !foundFallback {
		t.Fatalf("preview path omitted fallback rule to public when dns.final=%q; rules=%v", dnsDoc.s("final"), dnsDoc.objects("rules"))
	}
}

func TestMatchResponseStrictStringValidationAndLogicalInheritance(t *testing.T) {
	// P1-18: reject boolean, numeric, empty, whitespace, and null match_response
	// regardless of whether evaluate_cn_fallback is enabled or disabled.
	for _, evalEnabled := range []string{"true", "false"} {
		for _, badVal := range []string{`true`, `false`, `1`, `""`, `"   "`, `null`} {
			req := `{
				"target": "singbox",
				"compat": "1.14.0",
				"config": {
					"dns": {
						"servers": {
							"local": {"type": "udp", "server": "192.0.2.53"},
							"public": {"type": "https", "server": "1.1.1.1"}
						},
						"final": "public",
						"evaluate_cn_fallback": {"enabled": ` + evalEnabled + `, "server": "local"},
						"rules": [
							{"match_response": ` + badVal + `, "ip_cidr": ["192.0.2.0/24"], "action": "respond"}
						]
					}
				}
			}`
			if _, err := Render([]byte(req)); err == nil {
				t.Errorf("expected error for evalEnabled=%s match_response=%s", evalEnabled, badVal)
			}
		}
	}

	// P1-18: valid outer string match_response propagates into nested logical rules
	// so inner ip_cidr / geoip / ip_is_private / ip_accept_any do not false-conflict.
	const validLogicalReq = `{
		"target": "singbox",
		"compat": "1.14.0",
		"config": {
			"dns": {
				"servers": {
					"local": {"type": "udp", "server": "192.0.2.53"},
					"public": {"type": "https", "server": "1.1.1.1"}
				},
				"final": "public",
				"evaluate_cn_fallback": {"enabled": true, "server": "local"},
				"rules": [
					{"action": "evaluate", "server": "local", "tag": "custom_eval"},
					{
						"type": "logical",
						"mode": "and",
						"match_response": "custom_eval",
						"rules": [
							{"ip_cidr": ["192.0.2.0/24"]},
							{
								"type": "logical",
								"mode": "or",
								"rules": [
									{"geoip": ["cn"]},
									{"ip_is_private": true}
								]
							}
						],
						"action": "respond"
					}
				]
			}
		}
	}`
	doc, _ := renderSingboxDoc(t, validLogicalReq)
	dnsDoc, _ := doc["dns"].(map[string]any)
	rules, _ := dnsDoc["rules"].([]any)
	if len(rules) < 4 {
		t.Fatalf("expected user evaluate + logical match_response + appended pg_cn_resp rules, got %d", len(rules))
	}

	// Nested strategy inside logical match_response must still conflict with evaluate_cn_fallback.
	const nestedStrategyReq = `{
		"target": "singbox",
		"compat": "1.14.0",
		"config": {
			"dns": {
				"servers": {
					"local": {"type": "udp", "server": "192.0.2.53"},
					"public": {"type": "https", "server": "1.1.1.1"}
				},
				"final": "public",
				"evaluate_cn_fallback": {"enabled": true, "server": "local"},
				"rules": [
					{"action": "evaluate", "server": "local", "tag": "custom_eval"},
					{
						"type": "logical",
						"mode": "and",
						"match_response": "custom_eval",
						"rules": [{"strategy": "ipv4_only"}],
						"action": "respond"
					}
				]
			}
		}
	}`
	if _, err := Render([]byte(nestedStrategyReq)); err == nil {
		t.Fatalf("expected nested strategy conflict with evaluate_cn_fallback")
	}

	// Nested ip_cidr WITHOUT outer match_response must still conflict.
	const nestedNoMRReq = `{
		"target": "singbox",
		"compat": "1.14.0",
		"config": {
			"dns": {
				"servers": {
					"local": {"type": "udp", "server": "192.0.2.53"},
					"public": {"type": "https", "server": "1.1.1.1"}
				},
				"final": "public",
				"evaluate_cn_fallback": {"enabled": true, "server": "local"},
				"rules": [
					{
						"type": "logical",
						"mode": "and",
						"rules": [{"ip_cidr": ["192.0.2.0/24"]}],
						"server": "public"
					}
				]
			}
		}
	}`
	if _, err := Render([]byte(nestedNoMRReq)); err == nil {
		t.Fatalf("expected nested ip_cidr without match_response to conflict with evaluate_cn_fallback")
	}
}

func TestLegacySpeculativeFieldEmitsDeprecatedNoticeWithoutBreakingRender(t *testing.T) {
	const req = `{
		"target": "singbox",
		"compat": "1.14.0",
		"config": {
			"dns": {
				"servers": {
					"local": {"type": "udp", "server": "192.0.2.53"},
					"public": {"type": "https", "server": "1.1.1.1"}
				},
				"final": "public",
				"evaluate_cn_fallback": {"enabled": true, "server": "local", "speculative": true},
				"rules": [
					{"domain": ["example.test"], "server": "public", "speculative": true}
				]
			}
		}
	}`
	doc, meta := renderSingboxDoc(t, req)
	dnsDoc, _ := doc["dns"].(map[string]any)
	rules, _ := dnsDoc["rules"].([]any)
	first, _ := rules[0].(map[string]any)
	if _, exists := first["speculative"]; exists {
		t.Fatalf("expected deprecated dns.rules[].speculative to be stripped on 1.14 render: %v", first)
	}
	rawMeta, _ := json.Marshal(meta)
	metaStr := string(rawMeta)
	if !strings.Contains(metaStr, "dns.evaluate_cn_fallback.speculative") || !strings.Contains(metaStr, "dns.rules[].speculative") {
		t.Fatalf("expected gentle deprecated notices for speculative fields, got meta=%s", metaStr)
	}
}

func TestMatchResponseTrimsWhitespaceInRenderedRulesAndNestedLogical(t *testing.T) {
	for _, evalEnabled := range []string{"true", "false"} {
		req := `{
			"target": "singbox",
			"compat": "1.14.0",
			"config": {
				"dns": {
					"servers": {
						"local": {"type": "udp", "server": "192.0.2.53"},
						"public": {"type": "https", "server": "1.1.1.1"}
					},
					"final": "public",
					"evaluate_cn_fallback": {"enabled": ` + evalEnabled + `, "server": "local"},
					"rules": [
						{"action": "evaluate", "server": "local", "tag": "custom_eval"},
						{"match_response": "  custom_eval  ", "ip_cidr": ["192.0.2.0/24"], "action": "respond"},
						{
							"type": "logical",
							"mode": "and",
							"match_response": "\tcustom_eval \n",
							"rules": [
								{
									"type": "logical",
									"mode": "or",
									"match_response": "  custom_eval ",
									"rules": [{"geoip": ["cn"]}]
								}
							],
							"action": "respond"
						}
					]
				}
			}
		}`
		doc, _ := renderSingboxDoc(t, req)
		dnsDoc, _ := doc["dns"].(map[string]any)
		rules, _ := dnsDoc["rules"].([]any)
		if len(rules) < 3 {
			t.Fatalf("evalEnabled=%s expected at least 3 dns rules, got %d", evalEnabled, len(rules))
		}
		topRule, _ := rules[1].(map[string]any)
		if got := topRule["match_response"]; got != "custom_eval" {
			t.Fatalf("evalEnabled=%s top-level match_response = %q, want %q", evalEnabled, got, "custom_eval")
		}
		outerLogical, _ := rules[2].(map[string]any)
		if got := outerLogical["match_response"]; got != "custom_eval" {
			t.Fatalf("evalEnabled=%s outer logical match_response = %q, want %q", evalEnabled, got, "custom_eval")
		}
		nestedRules, _ := outerLogical["rules"].([]any)
		if len(nestedRules) != 1 {
			t.Fatalf("evalEnabled=%s expected 1 nested logical rule, got %d", evalEnabled, len(nestedRules))
		}
		innerLogical, _ := nestedRules[0].(map[string]any)
		if got := innerLogical["match_response"]; got != "custom_eval" {
			t.Fatalf("evalEnabled=%s inner logical match_response = %q, want %q", evalEnabled, got, "custom_eval")
		}
	}
}

func TestEvaluateCNFallbackCustomDirectTagDerivesFinalConsistentWithCompiler(t *testing.T) {
	const req = `{
		"target": "singbox",
		"compat": "1.14.0",
		"config": {
			"dns": {
				"servers": {
					"cn_isp": {"type": "udp", "server": "192.0.2.53"},
					"foreign": {"type": "tls", "server": "8.8.8.8", "detour": "🐸 手动选择"}
				},
				"evaluate_cn_fallback": {
					"enabled": true,
					"server": "cn_isp",
					"fallback_server": "foreign"
				}
			}
		},
		"proxies": [
			{"type": "trojan", "tag": "edge", "server": "198.51.100.10", "server_port": 443, "password": "demo"}
		]
	}`

	doc, _ := renderSingboxDoc(t, req)
	dnsDoc, _ := doc["dns"].(map[string]any)
	if dnsDoc["final"] != "cn_isp" {
		t.Fatalf("dns.final = %v, want cn_isp", dnsDoc["final"])
	}
	rules, _ := dnsDoc["rules"].([]any)
	foundFallback := false
	for _, item := range rules {
		r, _ := item.(map[string]any)
		if r["match_response"] == "pg_cn_resp" && r["server"] == "foreign" {
			foundFallback = true
			break
		}
	}
	if !foundFallback {
		t.Fatalf("expected explicit match_response fallback rule to foreign when dns.final derived to cn_isp; rules=%v", rules)
	}
}
