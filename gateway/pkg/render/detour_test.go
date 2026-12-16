package render

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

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
		if strings.Count(doc, `"type": "remote"`) < 4 || strings.Count(doc, `"download_detour": "`+primary+`"`) != strings.Count(doc, `"type": "remote"`) {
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
	if json.Unmarshal(raw, &out) != nil || strings.Count(out.Content, `"download_detour": "♻️ 自动选择"`) != 4 || strings.Contains(out.Content, `"url": ""`) || strings.Contains(out.Content, "mirror.example") || !strings.Contains(out.Content, "https://example.org/a.srs") || !strings.Contains(out.Content, "geoip-cn") {
		t.Fatal(out.Content)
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
