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
