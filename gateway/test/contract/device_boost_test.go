package contract

import (
	"strings"
	"testing"
)

func TestDeviceBoostPrivateGeneration(t *testing.T) {
	f := mockRemote(t)
	r := launchRemote(t, seed(t), f)
	r.activate()
	hash := func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.hash
	}
	base := hash()
	const ip = "192.168.1.50"
	check(t, r.api("GET", "devices/overview", nil), "boost_supported", true)
	created := r.api("POST", "devices/boosts", object{"source_ip": ip, "target_outbound": "🎯 全球直连", "duration_minutes": 60, "close_connections": false})
	endpoint := "devices/boosts/" + created["boost"].(object)["id"].(string)
	boosted := hash()
	if boosted == base || r.delivery() != r.variant {
		t.Fatal("private boost did not preserve client delivery")
	}
	check(t, r.api("GET", "status", nil), "dirty", false)
	check(t, r.api("GET", "status", nil), "gateway_synced", true)
	check(t, r.api("GET", "publish/diff", nil)["diff"].(object), "has_changes", false)
	check(t, r.api("POST", "publish/reapply?sha="+r.sha, object{}), "ok", true)
	if hash() != boosted {
		t.Fatal("private reapply lost boost")
	}
	policy := r.api("GET", "policy", nil)["policy"].(object)
	policy["settings"].(object)["bittorrent_direct"] = true
	r.api("PUT", "policy", object{"policy": policy})
	r.publish()
	if hash() == r.read("active")["active_sha256"] || strings.Contains(r.delivery(), ip) {
		t.Fatal("runtime and artifact digests were not isolated")
	}
	r.api("DELETE", endpoint+"?close_connections=0", nil)
	if hash() != r.read("active")["active_sha256"] {
		t.Fatal("private revert did not restore artifact")
	}
	r.scan(ip)
}
