package rulesets

import (
	"net/http/httptest"
	"net/url"
	"policygate/gateway/internal/panel/api"
	"strings"
	"testing"
	"time"
)

func TestWire(t *testing.T) {
	for _, b := range []string{"", "\x0a\x7f", "\x0a\x01\x80", "\x0a\x02\x10\xff", "\x0a\x04\x12\x02\x08\xff"} {
		if _, e := decode([]byte(b)); e == nil {
			t.Fatal("malformed data accepted")
		}
	}
	field := func(tag byte, s string) string { return string([]byte{tag, byte(len(s))}) + s }
	d := "\x08\x02" + field(18, "example.org") + field(26, field(10, "cn"))
	i, e := decode([]byte(field(10, field(10, "SAMPLE")+field(18, d))))
	if e != nil {
		t.Fatal(e)
	}
	match := i.Matcher("a.example.org")
	if ok, d := match("sample@cn"); !ok || d == "" {
		t.Fatal("missing attribute")
	}
	if _, d := match("sample@!cn"); d != "" {
		t.Fatal("negated attribute")
	}
}

func TestRegexCaseAndEmptyKeyword(t *testing.T) {
	field := func(tag byte, s string) string { return string([]byte{tag, byte(len(s))}) + s }
	d := "\x08\x01" + field(18, `^API\.EXAMPLE$`)
	i, err := decode([]byte(field(10, field(10, "REGEX")+field(18, d))))
	if err != nil {
		t.Fatal(err)
	}
	if ok, desc := i.Matcher("api.example")("regex"); !ok || desc == "" {
		t.Fatal("case-sensitive regex")
	}
	s := &Service{lists: map[string]cached{"Sample": {body: "DOMAIN-KEYWORD,\n", until: time.Now().Add(time.Minute)}}}
	m, fail := s.verify(httptest.NewRequest("POST", "/", nil), api.M{"domain": "api.example", "surge_list": "Sample"})
	if fail != nil || m["domain_matched"] != false {
		t.Fatal("empty keyword matched")
	}
}

func TestGitHubRedirectAndCatalog(t *testing.T) {
	for target, want := range map[string]bool{
		"https://PROXY.example/file": true, "https://proxy.example.other/file": false, "http://proxy.example/file": false, "https://raw.githubusercontent.com/a": true,
	} {
		u, err := url.Parse(target)
		if err != nil || redirectAllowed(u, "https://proxy.example/gh/") != want {
			t.Error(target)
		}
	}
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	responses := map[string]string{
		repoAPI + "/contents/rule/Surge": "[" + strings.Repeat(`{"type":"dir","name":"partial"},`, 999) + "{}]",
		repoAPI + "/git/trees/master":    `{"tree":[{"path":"rule","type":"tree","sha":"` + a + `"}]}`,
		repoAPI + "/git/trees/" + a:      `{"tree":[{"path":"Surge","type":"tree","sha":"` + b + `"}]}`,
		repoAPI + "/git/trees/" + b:      `{"tree":[{"type":"tree","path":"Full"},{"type":"blob","path":"ignored"}]}`,
	}
	names := surgeCatalog(func(u string) []byte { return []byte(responses[u]) })
	if len(names) != 1 || names[0] != "Full" {
		t.Fatal("tree fallback failed")
	}
}

func TestDefaultSurgeLists(t *testing.T) {
	const group = "category-ai-!cn"
	index := &Index{}
	for _, tc := range []struct {
		category string
		count    int
	}{{"github", 1}, {group, 4}} {
		info := index.info(tc.category, nil, nil)
		names := strings.Split(api.S(info, "surge_list"), ", ")
		if info["surge_builtin"] != true || len(names) != tc.count {
			t.Fatalf("unexpected defaults for %s", tc.category)
		}
		for _, name := range names {
			if !Safe.MatchString(name) {
				t.Fatal("expected list name, got URL or empty name")
			}
		}
	}
}
