package gateway

import (
	"bytes"
	"os"
	"testing"
)

func TestBulkRewriteAtomicDigest(t *testing.T) {
	s, _ := startTestDNS(t)
	call := dnsControl(t, s)
	raw := `{"items":[{"domain":"Unit.Example.","answer":"192.0.2.3"}]}`
	a := call("PUT", "rewrites/sync", raw, 200)
	b := call("PUT", "rewrites/sync", raw, 200)
	status := call("GET", "status", "", 200)
	if a["sha256"] != b["sha256"] || status["rewrites_sha256"] != a["sha256"] || a["count"] != float64(1) || status["upstreams_sha256"] == nil {
		t.Fatal(status)
	}
	before, _ := os.ReadFile(s.dns.rules.path)
	call("PUT", "rewrites/sync", `{"items":[{"domain":"unit.example","answer":"invalid value"}]}`, 400)
	call("PUT", "rewrites/sync", `{"items":null}`, 400)
	after, _ := os.ReadFile(s.dns.rules.path)
	if !bytes.Equal(before, after) || len(s.dns.rules.current.Load().byDomain["unit.example"]) != 1 {
		t.Fatal("lost last good rewrite")
	}
	if call("PUT", "rewrites/sync", `{"items":[]}`, 200)["count"] != float64(0) {
		t.Fatal("clear")
	}
}
