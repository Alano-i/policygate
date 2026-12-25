package render

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type ruleSetDoc struct {
	Clients []struct {
		Tag, Detour string
		Headers     map[string]string
	} `json:"http_clients"`
	Route struct {
		Default string `json:"default_http_client"`
		Sets    []struct {
			Type   string
			Client string `json:"http_client"`
		} `json:"rule_set"`
	}
}

func checkSharedClient(t *testing.T, content, detour string, count int) {
	t.Helper()
	var doc ruleSetDoc
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(content, `"download_detour"`) || len(doc.Clients) != 1 || doc.Clients[0].Tag == "" || doc.Clients[0].Detour != detour {
		t.Fatalf("expected one shared client via %q, got %v", detour, doc.Clients)
	}
	n := 0
	for _, rs := range doc.Route.Sets {
		if rs.Type == "remote" {
			n++
			if rs.Client != doc.Clients[0].Tag {
				t.Errorf("wrong rule-set client %q", rs.Client)
			}
		}
	}
	if n != count {
		t.Errorf("expected %d remote rule sets, got %d", count, n)
	}
}

func TestDownloadDetourGolden(t *testing.T) {
	input, err := os.ReadFile("testdata/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/policy.golden")
	if err != nil {
		t.Fatal(err)
	}
	with := func(tag string) []byte {
		t.Helper()
		b := bytes.ReplaceAll(input, []byte(`"gh_proxy":`), []byte(`"ruleset_download_detour":"`+tag+`","gh_proxy":`))
		got, err := Render(b)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, tag := range []string{"", "DIRECT", direct} {
		if !bytes.Equal(with(tag), want) {
			t.Fatalf("direct alias %q changed golden output", tag)
		}
	}
	type batch struct{ Results map[string]string }
	var before, after batch
	if json.Unmarshal(want, &before) != nil || json.Unmarshal(with(primary), &after) != nil {
		t.Fatal("bad batch")
	}
	for id, doc := range after.Results {
		if id == "surge" {
			if doc != before.Results[id] || !strings.Contains(doc, "https://mirror.example.test/") {
				t.Error("Surge prefix changed")
			}
			continue
		}
		if strings.Contains(doc, "mirror.example.test") || !strings.Contains(doc, "https://raw.githubusercontent.com/") {
			t.Errorf("%s: wrong upstream", id)
		}
		if id == "clash" {
			if strings.Count(doc, "proxy: '"+primary+"'") != 4 {
				t.Error("expected all four providers to use group")
			}
			continue
		}
		if id == "v114" {
			checkSharedClient(t, doc, primary, 4)
		} else if strings.Count(doc, `"type": "remote"`) < 4 || strings.Count(doc, `"download_detour": "`+primary+`"`) != strings.Count(doc, `"type": "remote"`) {
			t.Errorf("%s: missing detours", id)
		}
	}
	for _, tag := range []string{"missing", "REJECT", "REJECT-DROP", "PASS"} {
		if json.Unmarshal(with(tag), &after) != nil || after.Results["clash"] != before.Results["clash"] || !strings.Contains(after.Results["clash"], "https://mirror.example.test/https://") {
			t.Errorf("Clash must preserve mirrored URLs and omit the provider proxy for %q", tag)
		}
	}
}

func TestDownloadDetourExplicitAndGeneratedDNS(t *testing.T) {
	raw, err := Render([]byte(`{"compat":"1.14.0","config":{
 "settings":{"gh_proxy":"https://mirror.example","ruleset_download_detour":"♻️ 自动选择"},
 "route":{"rule_set":[{"tag":"custom","type":"remote","url":"https://example.org/a.srs","download_detour":"old"},{"tag":"missing-url","type":"remote"}]},
 "dns":{"servers":{"local":{"type":"udp","server":"1.1.1.1"}},"evaluate_cn_fallback":{"enabled":true},
 "rule_set":[{"tag":"geosite-cn","type":"remote","url":"https://mirror.example/https://github.com/example/data.srs"}]}
 }}`))
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Content string }
	if json.Unmarshal(raw, &out) != nil || strings.Contains(out.Content, `"url": ""`) || strings.Contains(out.Content, "mirror.example") || !strings.Contains(out.Content, "https://example.org/a.srs") || !strings.Contains(out.Content, "geoip-cn") {
		t.Fatal(out.Content)
	}
	checkSharedClient(t, out.Content, auto, 4)
}

func TestRuleSetClientVersionGate(t *testing.T) {
	renderVersion := func(version string) []byte {
		t.Helper()
		input := `{"config":{"rules":[{"type":"geosite","category":"cn"}]}`
		if version != "" {
			input += `,"compat":"` + version + `"`
		}
		raw, err := Render([]byte(input + "}"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	baseline := renderVersion("")
	if !bytes.Contains(baseline, []byte("download_detour")) || bytes.Contains(baseline, []byte("http_client")) {
		t.Fatal("unexpected baseline")
	}
	for _, v := range []string{"1.12.25", "1.13.0", "1.13.99"} {
		if !bytes.Equal(baseline, renderVersion(v)) {
			t.Errorf("legacy output changed for %s", v)
		}
	}
	for _, v := range []string{"1.14.0", "1.14.9", "1.16.0"} {
		got := renderVersion(v)
		var out struct{ Content string }
		if json.Unmarshal(got, &out) != nil || strings.Contains(out.Content, `"detour"`) {
			t.Fatalf("expected a direct client without a detour for %s", v)
		}
		checkSharedClient(t, out.Content, "", 1)
	}
}

func TestRuleSetClientsPreserveOverlay(t *testing.T) {
	raw, err := Render([]byte(`{"compat":{"major":1,"minor":14},
 "overlay":{"http_clients":[{"tag":"pg-ruleset-http","detour":"GLOBAL","headers":{"X-Test":"yes"}}],
 "route":{"default_http_client":"pg-ruleset-http"}},
 "config":{"route":{"rule_set":[
 {"type":"remote","tag":"a","download_detour":"GLOBAL"},
 {"type":"remote","tag":"b","download_detour":"🎯 全球直连"},
 {"type":"remote","tag":"c","download_detour":"GLOBAL"},
 {"type":"remote","tag":"d","http_client":"pg-ruleset-http"},
 {"type":"remote","tag":"e"},
 {"type":"local","tag":"f"}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Content string }
	if json.Unmarshal(raw, &out) != nil || strings.Contains(out.Content, "download_detour") {
		t.Fatal(string(raw))
	}
	var doc ruleSetDoc
	if json.Unmarshal([]byte(out.Content), &doc) != nil || len(doc.Clients) != 3 || len(doc.Route.Sets) != 6 {
		t.Fatal(out.Content)
	}
	user, proxy, plain := doc.Clients[0], doc.Clients[1], doc.Clients[2]
	if user.Tag != "pg-ruleset-http" || user.Headers["X-Test"] != "yes" || doc.Route.Default != user.Tag ||
		proxy.Detour != "GLOBAL" || plain.Detour != "" || proxy.Tag == plain.Tag || proxy.Tag == user.Tag || plain.Tag == user.Tag {
		t.Fatal(out.Content)
	}
	for i, want := range []string{proxy.Tag, plain.Tag, proxy.Tag, user.Tag, "", ""} {
		if doc.Route.Sets[i].Client != want {
			t.Errorf("set %d: want client %q, got %q", i, want, doc.Route.Sets[i].Client)
		}
	}
}

func TestClashPrunedDownloadDetour(t *testing.T) {
	for _, target := range []string{"edge", "west", "media"} {
		raw, err := Render([]byte(`{"target":"clash","proxies":[{"tag":"edge","type":"http","server":"edge.example","server_port":8080}],
 "config":{"settings":{"gh_proxy":"https://mirror.example/","ruleset_download_detour":"` + target + `"},
 "regions":[{"id":"west","filter":"^edge"}],"groups":[{"id":"media","children":["west"]}],
 "rules":[{"type":"geosite","category":"cn","outbound":"DIRECT"}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		var out struct{ Content string }
		if json.Unmarshal(raw, &out) != nil || strings.Contains(out.Content, "proxy: '"+target+"'") || !strings.Contains(out.Content, "https://mirror.example/https://raw.githubusercontent.com/") {
			t.Errorf("Clash failed to restore the mirror after pruning %q", target)
		}
	}
}
