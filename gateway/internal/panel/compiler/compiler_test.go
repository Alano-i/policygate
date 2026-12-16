package compiler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/rulesets"
)

func TestValidation(t *testing.T) {
	const base = "regions: {list: []}\nscenes: []\nroutes: []\nfinal: DIRECT\n"
	for _, extra := range []string{
		"devices: {a: {}, A: {}}", "devices: {../bad: {}}", "dns: {timeout: 0s}", "dns: {optimistic: {enabled: bad}}", "dns: {rules: [{rule_set: [missing]}]}", "dns: {evaluate_cn_fallback: {enabled: true}}", "route: {dhcp_lease_files: [/etc/../host]}", "route: {default_domain_resolver: missing}", "client_routes: [{tag: test, to: DIRECT, match: {source_ip_cidr: [bad]}}]",
	} {
		var p api.M
		if e := yaml.Unmarshal([]byte(base+extra), &p); e != nil {
			t.Fatal(e)
		}
		if Compile(p).OK {
			t.Errorf("accepted %s", extra)
		}
	}
	var p api.M
	yaml.Unmarshal([]byte(base), &p)
	p["scenes"] = []any{api.M{"name": "a", "options": []any{"b"}}, api.M{"name": "b", "options": []any{"a"}}}
	if Compile(p).OK {
		t.Fatal("cyclic dependency")
	}
	p["scenes"] = []any{}
	p["routes"] = []any{
		api.M{"tag": "x", "domain_suffix": []any{"Example.ORG."}, "to": "DIRECT"},
		api.M{"tag": "x", "domain": []any{"API.eXample.Org"}, "to": "DIRECT"},
	}
	_, issues := analyze(p)
	if len(issues) != 2 || issues[1]["code"] != "shadowed_inline" {
		t.Fatal("missing conflict")
	}
}

func TestCanonicalPolicy(t *testing.T) {
	if matches("domain_keyword", "", "api.test") || matches("domain_keyword", "x", "") || matches("domain_suffix", ".", "api.test") || !matches("domain", ".Test.", "TEST.") {
		t.Fatal("domain normalization")
	}
	keys := strings.Fields("version settings regions scenes routes final dns devices client_routes extra")
	p := api.M{}
	for _, key := range keys {
		p[key] = api.M{"name": key}
	}
	raw, err := marshalPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	fields := root.Content[0].Content
	if len(fields) != len(keys)*2 {
		t.Fatal("lost fields")
	}
	for i, k := range keys {
		if fields[i*2].Value != k || fields[i*2+1].Content[1].Value != k {
			t.Errorf("misplaced %s", k)
		}
	}
}

type successfulHEAD struct{}

func (successfulHEAD) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
}
func TestEmptyListSuggestion(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = successfulHEAD{}
	defer func() { http.DefaultTransport = orig }()
	for _, arg := range []any{"", []any{}, nil} {
		res, err := probe(httptest.NewRequest("POST", "/", nil), api.M{"category": "example", "surge_list": arg}, rulesets.Fetcher{})
		if err != nil || res["suggested_surge_list"] != "Example" {
			t.Errorf("missing suggestion for %v", arg)
		}
	}
}
