package vps

import (
	"fmt"
	"strings"
	"testing"
)

func TestProviderRedactionAndXML(t *testing.T) {
	m := M{"api_key": "key/fixture", "api_hash": "hash-fixture"}
	for _, raw := range []string{
		"<status>success</status><bw>200,50,150</bw><hostname>key%2Ffixture</hostname>",
		`<v:ctrl xmlns:v="urn:test"><v:status>success</v:status><bw><![CDATA[200,50,150,25]]></bw><hostname>hash-fixture</hostname></v:ctrl>`,
	} {
		u, e := solus([]byte(raw), m)
		if e != nil || u["used_pct"] != 25.0 || strings.Contains(fmt.Sprint(u), "fixture") {
			t.Fatal("solus response")
		}
	}
	for _, raw := range []string{"", "<status>failed</status><statusmsg>hash-fixture</statusmsg>", "<html><status>success</status><bw>1,2,3</bw></html>", "<status>success</status><bw>1,2,NaN</bw>", "<!DOCTYPE foo><status>success</status><bw>1,2,3</bw>", "<root><status>success</status><bw>1,2,3</bw>"} {
		if _, e := solus([]byte(raw), m); e == nil || strings.Contains(e.Error(), "fixture") {
			t.Fatal("invalid XML or leak")
		}
	}
	if _, e := kiwi([]byte(`{"error":1,"message":"key/fixture"}`), m); e == nil || strings.Contains(e.Error(), "fixture") {
		t.Fatal("kiwi leak")
	}
}
