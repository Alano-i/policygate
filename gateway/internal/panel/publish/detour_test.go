package publish

import (
	"fmt"
	"testing"
)

func TestDownloadReferences(t *testing.T) {
	const clashDoc = "proxies: []\nproxy-groups: [{name: group, type: select, proxies: [DIRECT]}]\nrule-providers: {test: {type: http, proxy: %s}}\nrules: ['RULE-SET,test,group','MATCH,group']"
	const singDoc = `{"outbounds":[{"tag":"d","type":"direct"},{"tag":"group","type":"selector","outbounds":["d"]}],"route":{"rule_set":[{"type":"remote","tag":"test","download_detour":%s}]}}`
	for _, target := range []string{`"group"`, `"unknown"`, `"REJECT"`, `""`, "null", "123"} {
		want := target == `"group"`
		if clash(fmt.Sprintf(clashDoc, target), "") != want || (singbox(fmt.Sprintf(singDoc, target), nil) != nil) != want {
			t.Errorf("bad validation for %s", target)
		}
	}
}

func TestRuleSetClientReferences(t *testing.T) {
	const doc = `{"outbounds":[{"tag":"d","type":"direct"},{"tag":"group","type":"selector","outbounds":["d"]}],
 "http_clients":%s,"route":{%s"rule_set":[{"type":"remote","tag":"test"%s}]}}`
	const clients = `[{"tag":"via","detour":"group"},{"tag":"plain"}]`
	const via = `,"http_client":"via"`
	for _, tc := range []struct {
		clients, defaults, fields string
		valid                     bool
	}{
		{clients, "", via, true},
		{clients, "", `,"http_client":"plain"`, true},
		{clients, `"default_http_client":"via",`, "", true},
		{clients, `"default_http_client":"missing",`, via, false},
		{clients, "", `,"http_client":"group"`, false},
		{clients, "", `,"http_client":""`, false},
		{clients, "", `,"http_client":null`, false},
		{clients, "", `,"http_client":123`, false},
		{clients, "", via + `,"download_detour":"d"`, false},
		{`[]`, "", via, false},
		{`{}`, "", "", false},
		{`[{"detour":"d"}]`, "", "", false},
		{`[{"tag":"via"},{"tag":"via"}]`, "", via, false},
		{`[{"tag":"via","detour":"missing"}]`, "", via, false},
		{`[{"tag":"via","detour":null}]`, "", via, false},
	} {
		raw := fmt.Sprintf(doc, tc.clients, tc.defaults, tc.fields)
		if (singbox(raw, nil) != nil) != tc.valid {
			t.Errorf("expected valid=%t for %s", tc.valid, raw)
		}
	}
}
