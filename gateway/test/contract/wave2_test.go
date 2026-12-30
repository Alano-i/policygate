package contract

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type object = map[string]any

func body(v any) string { b, _ := json.Marshal(v); return string(b) }
func check(t *testing.T, m object, k string, want any) {
	t.Helper()
	if fmt.Sprint(m[k]) != fmt.Sprint(want) {
		t.Fatalf("%s = %v, want %v", k, m[k], want)
	}
}
func call(t *testing.T, s *instance, method, path string, v any) object {
	t.Helper()
	raw := ""
	if v != nil {
		raw = body(v)
	}
	return s.expect(t, 200, method, "/api/"+path, raw).json(t)
}
func wire(tag byte, s string) string { return string([]byte{tag, byte(len(s))}) + s }
func TestCT03PolicyNodesRulesets(t *testing.T) {
	v := seed(t)
	write(t, filepath.Join(v.data, "cache/geosite.dat"), wire(10, wire(10, "GITHUB")+wire(18, "\x08\x02"+wire(18, "fixture.example"))))
	write(t, filepath.Join(v.data, "cache/surge_catalog.json"), `{"names":["GitHub"]}`)
	s := start(t, v)
	api := func(method, path string, b any) object { t.Helper(); return call(t, s, method, path, b) }
	m := api("GET", "policy", nil)
	check(t, m["compile"].(object), "ok", true)
	p := m["policy"].(object)
	p["routes"] = []any{object{"geosite": "github", "to": "DIRECT"}, object{"geosite": "cn", "to": "DIRECT"}}
	p["dns"] = object{}
	m = api("PUT", "policy", object{"policy": p})
	check(t, m["compile"].(object), "ok", true)
	check(t, m["compile"].(object)["stats"].(object), "rules", 2)
	check(t, m["route_meta"].([]any)[0].(object), "surge_ok", true)
	s.expect(t, 400, "PUT", "/api/policy", `{"raw_yaml":"["}`)
	s.expect(t, 400, "POST", "/api/policy/reset-draft", "{}")
	check(t, api("GET", "rulesets/status", nil), "geosite_categories", 1)
	check(t, api("GET", "rulesets/geosite/github", nil), "domain_count", 1)
	check(t, api("GET", "rulesets/search?q=www.fixture.example", nil)["by_content"].(object)["specific"].([]any)[0].(object), "category", "github")
	sim := api("POST", "policy/test-domain", object{"query": "https://www.fixture.example/path"})
	check(t, sim, "match_confidence", "geosite_exact")
	check(t, sim, "decision", "matched")
	check(t, sim, "index_backed", true)
	check(t, sim["matched_rule"].(object), "source", "panel")
	check(t, sim["matched_rule"].(object), "index", 0)
	check(t, sim, "target", "DIRECT")
	if len(sim["per_client"].(object)) != 3 {
		t.Fatal("client chains")
	}
	for _, req := range []object{{"mode": "new_inline", "tag": "local", "to": "DIRECT", "domain": "a.example"}, {"mode": "merge_group", "group_tag": "local", "domains": []string{"a.example", "b.example"}}, {"mode": "new_geosite", "geosite": "youtube", "to": "DIRECT"}} {
		out := api("POST", "policy/quick-add", req)
		check(t, out["quick_add"].(object), "action", req["mode"])
		check(t, out["compile"].(object), "ok", true)
	}
	check(t, api("POST", "policy/test-domain", object{"query": "b.example"}), "match_confidence", "exact")
	secret := "fixture-hidden-secret"
	enc := base64.StdEncoding.EncodeToString
	uris := []string{"trojan://" + secret + "@a.example:443#HK", "vless://" + secret + "@b.example:443?security=reality&pbk=key-fixture-hidden#JP", "ss://" + enc([]byte("aes-256-gcm:"+secret)) + "@c.example:443#ss", "vmess://" + enc([]byte(body(object{"ps": "vm", "add": "d.example", "port": "443", "id": secret, "net": "ws"}))), "hy2://" + secret + "@e.example:443#hy", "tuic://" + secret + ":pass@f.example:443#tu", "anytls://" + secret + "@g.example:443#any"}
	imported := api("POST", "nodes/import-uri", object{"uris": enc([]byte(strings.Join(uris, "\n")))})
	if len(imported["imported_ids"].([]any)) != 7 {
		t.Fatal("protocol count")
	}
	n := object{"type": "trojan", "tag": "HK extra", "server": "host.example", "server_port": 443, "password": secret}
	id := api("POST", "nodes", n)["created_id"].(string)
	n["password"] = ""
	n["note"] = "changed"
	api("PUT", "nodes/"+id, n)
	stored, e := os.ReadFile(filepath.Join(v.secrets, "nodes.json"))
	must(t, e)
	var doc object
	must(t, json.Unmarshal(stored, &doc))
	check(t, doc["nodes"].([]any)[7].(object)["outbound"].(object), "password", secret)
	api("PATCH", "nodes/"+id+"/toggle", object{"enabled": false})
	api("POST", "nodes/reorder", object{"ids": []string{id}})
	nodes := api("GET", "nodes", nil)
	first := nodes["nodes"].([]any)[0].(object)
	check(t, first, "id", id)
	check(t, first, "enabled", false)
	for _, bad := range []string{secret, "key-fixture-hidden", `"password":`, `"uuid":`, `"pbk":`, `"short_id":`} {
		if strings.Contains(body(nodes), bad) {
			t.Fatal("unmasked node")
		}
	}
	if len(nodes["regions_preview"].([]any)) == 0 {
		t.Fatal("missing regions")
	}
	api("DELETE", "nodes/"+id, nil)
	s.expect(t, 404, "DELETE", "/api/nodes/"+id, "")
	for _, reveal := range []bool{false, true} {
		links := api("GET", fmt.Sprintf("nodes/subscription-links?reveal=%t", reveal), nil)
		check(t, links, "revealed", reveal)
		u := links["links"].([]any)[0].(object)["url"].(string)
		if strings.Contains(u, "<TOKEN>") == reveal {
			t.Fatal("token reveal")
		}
	}
}

func TestDomainDraftContract(t *testing.T) {
	v := seed(t)
	write(t, filepath.Join(v.data, "cache/geosite.dat"), wire(10, wire(10, "SAMPLE")+wire(18, "\x08\x02"+wire(18, "fixture.example"))))
	s := start(t, v)
	p := object{"regions": object{"list": []any{}}, "scenes": []any{object{"name": "proxy", "options": []string{"DIRECT"}}},
		"routes": []any{}, "final": "proxy"}
	test := func(host string) object {
		t.Helper()
		call(t, s, "PUT", "policy", object{"policy": p})
		return call(t, s, "POST", "policy/test-domain", object{"query": host})
	}
	route := object{"rules": []any{object{"domain_suffix": "fixture.example", "outbound": "🎯 全球直连"}}, "final": "🎯 全球直连"}
	p["route"] = route
	got := test("www.fixture.example")
	check(t, got, "decision", "matched")
	check(t, got, "host", "www.fixture.example")
	check(t, got, "target", "🎯 全球直连")
	r := got["matched_rule"].(object)
	check(t, r, "source", "native")
	check(t, r, "index", -1)
	check(t, r, "source_index", 0)
	for _, key := range []string{"per_client", "clients"} {
		clients := got[key].(object)
		check(t, clients["singbox"].(object), "target", "🎯 全球直连")
		check(t, clients["clash"].(object), "target", "proxy")
		check(t, clients["surge"].(object), "target", "proxy")
	}
	route["rules"] = []any{object{"rule_set": "geosite-sample", "action": "reject"}}
	p["routes"] = []any{object{"geosite": "sample", "to": "DIRECT"}}
	got = test("www.fixture.example")
	check(t, got, "target", "REJECT")
	check(t, got, "match_confidence", "geosite_exact")
	check(t, got["matched_rule"].(object), "source", "native")
	got = test("other.example")
	check(t, got, "decision", "final")
	check(t, got, "target", "proxy")
	check(t, got, "is_final_fallback", true)

	// The tag alone must never grant an unrelated remote definition an index hit.
	p["routes"] = []any{}
	route["rule_set"] = []any{object{"tag": "geosite-sample", "type": "remote", "url": "https://example.org/sample.srs"}}
	got = test("www.fixture.example")
	check(t, got, "decision", "uncertain")
	check(t, got, "is_final_fallback", false)
	check(t, got, "index_backed", false)
	check(t, got, "possible_final", "proxy")
	check(t, got, "target", "")
	check(t, got["preceding_conditions"].(object), "first_source", "native")
	if got["matched_rule"] != nil || len(got["chain"].([]any)) != 0 || len(got["possible_final_chain"].([]any)) == 0 || got["clients"].(object)["singbox"].(object)["warn"] == "" {
		t.Fatal(got)
	}
}
func TestCT03Subscriptions(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=12; download=34; total=100")
		fmt.Fprint(w, "proxies:\n  - {name: HK, type: trojan, server: a.example, port: 443, password: fixture-secret}\n  - {name: JP, type: trojan, server: b.example, port: 443, password: fixture-secret}\n")
	}))
	defer src.Close()
	v := seed(t)
	env := []string{"SUBSCRIPTION_ALLOW_PRIVATE_CIDRS=127.0.0.1/32", "MIHOMO_BIN=missing-mihomo", "SINGBOX_BIN=missing-singbox"}

	s := start(t, v, env...)
	api := func(method, path string, b any) object {
		t.Helper()
		o := call(t, s, method, "subscriptions"+path, b)
		if strings.Contains(body(o), "fixture-secret") {
			t.Fatal("secret disclosed")
		}
		return o
	}
	created := api("POST", "", object{"name": "test", "url": src.URL + "/fixture-secret", "include_regex": "hk", "name_prefix": "X-"})["subscription"].(object)
	if !strings.HasPrefix(created["url_masked"].(string), src.URL+"/**") {
		t.Fatal("mask")
	}
	id := "/" + created["id"].(string)
	api("PUT", id, object{"name": "renamed", "auto_publish": true})
	m := api("POST", id+"/sync", nil)
	check(t, m, "ok", true)
	check(t, m, "auto_published", true)
	meta, e := os.ReadFile(filepath.Join(v.data, "cache/subscriptions_meta.json"))
	must(t, e)
	if strings.Contains(string(meta), "fixture-secret") {
		t.Fatal("secret in metadata")
	}
	check(t, m["subscription"].(object)["userinfo"].(object), "total", 100)
	preview := api("GET", id+"/nodes", nil)
	check(t, preview, "total", 1)
	check(t, preview["nodes"].([]any)[0].(object), "tag", "X-HK")
	for _, path := range []string{"subscriptions.json", "subscriptions_cache" + id + ".json"} {
		st, e := os.Stat(filepath.Join(v.secrets, path))
		must(t, e)
		if st.Mode().Perm() != 0600 {
			t.Fatal("permissions")
		}
	}
	check(t, api("POST", "/sync-all", nil)["results"].([]any)[0].(object), "changed", false)
	api("DELETE", id, nil)
	if len(api("GET", "", nil)["subscriptions"].([]any)) != 0 {
		t.Fatal("delete")
	}
	bad := api("POST", "", object{"name": "local", "url": "http://192.0.2.1/fixture-secret", "sync_now": true})
	check(t, bad["sync_result"].(object), "ok", false)
}

func stream(t *testing.T, s *instance, op string) object {
	t.Helper()
	r := s.expect(t, 200, "POST", "/api/publish/"+op, `{"check_remote":false,"check_router":false,"reload_momo":false,"message":"contract"}`)
	for k, v := range map[string]string{"Content-Type": "text/event-stream", "Cache-Control": "no-cache", "X-Accel-Buffering": "no"} {
		if !strings.HasPrefix(r.header.Get(k), v) {
			t.Fatalf("SSE header %s", k)
		}
	}
	last, logs := 0, 0
	var sequence []int
	var result object
	for _, event := range strings.Split(strings.TrimSpace(r.body), "\n\n") {
		lines := strings.Split(event, "\n")
		if len(lines) != 2 || result != nil {
			t.Fatal("event framing")
		}
		var v object
		must(t, json.Unmarshal([]byte(strings.TrimPrefix(lines[1], "data: ")), &v))
		switch lines[0] {
		case "event: step":
			n := int(v["step"].(float64))
			if n < last || n > last+1 {
				t.Fatal("step order")
			}
			last = n
			sequence = append(sequence, n)
		case "event: log":
			logs++
		case "event: result":
			result = v
		default:
			t.Fatal("unknown event")
		}
	}
	if last != 5 || logs == 0 || result["passed"] != true || len(result["steps"].([]any)) != 5 {
		t.Fatalf("%s step=%d errors=%v", op, last, result["errors"])
	}
	expected := "[1 1 2 2 3 3 4 4 5]"
	if result["applied"] == true {
		expected = "[1 1 2 2 3 3 4 4 5 5]"
	}
	if fmt.Sprint(sequence) != expected {
		t.Fatalf("SSE step sequence %v", sequence)
	}
	return result
}
func TestCT04PublishHistoryDelivery(t *testing.T) {
	v := seed(t)
	env := []string{"LEGACY_SUB_PREFIX=old/path", "MIHOMO_BIN=missing-mihomo", "SINGBOX_BIN=missing-singbox"}

	write(t, filepath.Join(v.secrets, "tokens.json"), `{"tokens":[{"id":"fixture","token":"contract-sub","enabled":true}]}`)
	s := start(t, v, env...)
	api := func(method, path string, b any) object { t.Helper(); return call(t, s, method, path, b) }
	cap := api("GET", "status", nil)["capabilities"].(object)
	check(t, cap, "render", true)
	check(t, cap, "node", false)
	check(t, cap, "mihomo", false)
	api("GET", "features", nil)
	check(t, api("GET", "gateway/capabilities", nil), "effective_profile", "v1.12")
	p := api("GET", "policy", nil)["policy"].(object)
	p["devices"] = object{"phone": object{"clients": []string{"clash", "surge"}}}
	api("PUT", "policy", object{"policy": p})
	check(t, api("GET", "publish/diff", nil), "compile_ok", true)
	preview := stream(t, s, "preview")
	check(t, preview, "applied", false)
	validation := preview["steps"].([]any)[2].(object)
	check(t, validation, "status", "ok")
	check(t, validation, "detail", "静态校验全部通过（未启用可选 sing-box、mihomo 内核复验）")
	s.expect(t, 503, "GET", "/sub?token=contract-sub", "")
	first := stream(t, s, "apply")
	check(t, first, "applied", true)
	check(t, first, "gateway_reloaded", false)
	check(t, first, "momo_reloaded", false)
	count := func() int { return len(api("GET", "history", nil)["commits"].([]any)) }
	before := count()
	check(t, stream(t, s, "apply"), "no_changes", true)
	if count() != before {
		t.Fatal("no-op history")
	}
	sub := "/sub?token=contract-sub"
	s.expect(t, 401, "GET", "/sub", "")
	s.expect(t, 403, "GET", "/sub?token=bad", "")
	s.expect(t, 400, "GET", sub+"&target=other", "")
	s.expect(t, 404, "GET", sub+"&device=unknown", "")
	for ua, tgt := range map[string]string{"Clash": "clash", "Mihomo": "clash", "Surge": "surge", "sing-box": "singbox"} {
		r := s.expect(t, 200, "GET", "/sub", "", "Authorization", "Bearer contract-sub", "User-Agent", ua)
		q := s.expect(t, 200, "GET", sub+"&extra=omit&target="+tgt, "")
		if r.header.Get("X-Policy-Target") != tgt || r.header.Get("X-Policy-Commit") != first["short_sha"] || r.header.Get("Cache-Control") != "no-store" || r.body == "" {
			t.Fatal("delivery mismatch")
		}
		if tgt == "surge" {
			wantQuery := "#!MANAGED-CONFIG " + s.url + "/sub?target=surge&token=contract-sub interval=86400 strict=false\n"
			qb, ok := strings.CutPrefix(q.body, wantQuery)
			if !ok || strings.HasPrefix(r.body, "#!MANAGED-CONFIG") || r.body != qb {
				t.Fatal("surge managed config mismatch")
			}
		} else if r.body != q.body {
			t.Fatal("delivery mismatch")
		}
	}
	for _, part := range []string{"share", "api"} {
		s.expect(t, 200, "GET", "/old/path/"+part+"/file/proxy-config?target=surge", "")
	}
	s.expect(t, 403, "GET", "/wrong/share/file/proxy-config", "")
	s.expect(t, 200, "GET", sub+"&target=clash&device=phone", "")
	old := s.expect(t, 200, "GET", sub, "").body
	edit := func() {
		api("POST", "policy/quick-add", object{"mode": "new_inline", "to": "DIRECT", "domain": "draft-only.example"})
	}
	edit()
	if s.expect(t, 200, "GET", sub, "").body != old {
		t.Fatal("draft leaked")
	}
	check(t, api("POST", "policy/reset-draft", nil), "dirty", false)
	edit()
	check(t, stream(t, s, "apply"), "applied", true)
	sha := first["commit_sha"].(string)
	detail := api("GET", "history/"+sha, nil)
	check(t, detail["diff_vs_live"].(object), "has_changes", true)
	for _, auto := range []bool{false, true} {
		check(t, api("POST", "history/"+sha+"/rollback", object{"auto_publish": auto}), "published", auto)
	}
	if s.expect(t, 200, "GET", sub, "").body != old {
		t.Fatal("rollback mismatch")
	}
	write(t, filepath.Join(v.data, "live/rendered/clash.yaml"), "tampered")
	s.expect(t, 503, "GET", sub+"&target=clash", "")
}
