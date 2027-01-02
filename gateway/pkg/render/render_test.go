package render

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestDisabledProtocolSettings(t *testing.T) {
	for _, target := range []string{"singbox", "clash", "surge"} {
		input := func(settings string) []byte {
			request := `{"target":"` + target + `","config":{"settings":` + settings + `,"rules":[{"type":"inline","tag":"docs","domain":["example.test"],"outbound":"REJECT"}]}}`
			content, err := Render([]byte(request))
			if err != nil {
				t.Fatal(err)
			}
			return content
		}
		if !bytes.Equal(input("{}"), input(`{"block_quic":false,"bittorrent_direct":false}`)) {
			t.Errorf("%s changed with disabled settings", target)
		}
	}
}

func TestGolden(t *testing.T) {
	fixtures, err := filepath.Glob("testdata/*.json")
	if err != nil || len(fixtures) == 0 {
		t.Fatal("missing fixtures", err)
	}
	for _, file := range fixtures {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			input, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(strings.TrimSuffix(file, ".json") + ".golden")
			if err != nil {
				t.Fatal(err)
			}
			got, err := Render(input)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				i := 0
				for i < len(got) && i < len(want) && got[i] == want[i] {
					i++
				}
				t.Fatalf("first difference at byte %d\ngot  %s\nwant %s", i, got[max(0, i-40):min(i+90, len(got))], want[max(0, i-40):min(i+90, len(want))])
			}
		})
	}
}

func TestRenderConcurrent(t *testing.T) {
	input, err := os.ReadFile("testdata/device.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/device.golden")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		t.Run("shared-input", func(t *testing.T) {
			t.Parallel()
			got, err := Render(input)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("inconsistent render: %v", err)
			}
		})
	}
}

func TestInvalidRequestsAreAtomicAndRedacted(t *testing.T) {
	for _, request := range []string{
		`{"password":"not-for-logs"`,
		`{} {"password":"not-for-logs"}`,
		`{"batch":[{"id":"ok"},{"id":"not-for-logs","config":{"rules":[{"type":"custom"}]}}]}`,
		`{"config":{"rules":[{"type":"inline","tag":"not-for-logs","domain":["one"]},{"type":"inline","tag":"not-for-logs","domain":["two"]}]}}`,
		`{"config":{"dns":{"rules":[{"rules":[{"rule_set":"not-for-logs"}]}]}}}`,
		`{"config":{"dns":{"servers":{"a":{"domain_resolver":"a"}},"default_domain_resolver":"a"}}}`,
		`{"config":{"route":{"dhcp_lease_files":["/../not-for-logs"]}}}`,
		`{"target":"surge","options":{"delayTestUrl":"https://not-for-logs@example.test/"}}`,
		`{"target":"clash","device":"phone","remote_access":{"fqdn":"example.test","endpoints":[{"protocol":"vmess","port":443,"secret":"not-for-logs"}]}}`,
		`{"target":"surge","device":"phone","remote_access":{"fqdn":"example.test","endpoints":[{"protocol":"trojan","port":443,"secret":"not-for-logs,unsafe"}]}}`,
		`{"remote_access":{"legacy_strip_tags":["not-for-logs"]}}`,
		`{"remote_access":{"legacy_strip_targets":[{"tag":"vmess-in","type":"vmess","source_fingerprint":"not-for-logs"}]},"overlay":{"inbounds":[{"type":"vmess","tag":"vmess-in"}]}}`,
		`{"remote_access":{"enabled":true,"endpoints":[{"protocol":"trojan","tag":"ra-test","bind_address":"::","secret":"not-for-logs"}]}}`,
	} {
		response, err := Render([]byte(request))
		if response != nil || err == nil || strings.Contains(err.Error(), "not-for-logs") {
			t.Fatal("invalid request did not fail safely")
		}
	}
}

func TestExitExcludesProtectedPrefixes(t *testing.T) {
	exclusions := append([]string{"8.8.8.8/32", "1.2.3.0/24"}, nonPublic...)
	allowed := publicIPv4(exclusions)
	var total uint64
	for _, raw := range allowed {
		prefix := netip.MustParsePrefix(raw)
		total += 1 << (32 - prefix.Bits())
		for _, block := range exclusions {
			if prefix.Overlaps(netip.MustParsePrefix(block)) {
				t.Fatalf("exit %v overlaps %v", prefix, block)
			}
		}
	}
	for _, block := range exclusions {
		total += 1 << (32 - netip.MustParsePrefix(block).Bits())
	}
	if total != 1<<32 {
		t.Fatal("incomplete public IPv4 complement")
	}
}

func TestDeviceIsolationAndDisabledParity(t *testing.T) {
	for _, target := range []string{"clash", "surge", "singbox"} {
		base := `{"target":"` + target + `"`
		want, err := Render([]byte(base + "}"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Render([]byte(base + `,"remote_access":{"enabled":false,"fqdn":"home.example.test","endpoints":[{"secret":"fixture"}]}}`))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s base job consumed remote material", target)
		}
	}
}

func TestCanonicalFingerprintCharacters(t *testing.T) {
	got := encode(newObj("z", "\\u2028", "a", "<>&\u2028\u2029"), true)
	want := "{\"a\":\"<>&\u2028\u2029\",\"z\":\"\\\\u2028\"}"
	if string(got) != want {
		t.Fatalf("unexpected canonical encoding %q", got)
	}
}

func TestRegionSelectorOmitsProbeFields(t *testing.T) {
	const cfg = `"config":{"regions":[{"id":"jp-manual","type":"selector","filter":"^JP","url":"http://cp.cloudflare.com/generate_204","interval":"60s"}],"groups":[],"rules":[],"final":"DIRECT"},"proxies":[{"tag":"JP-A","type":"trojan","server":"198.51.100.11","server_port":443,"password":"p"},{"tag":"JP-B","type":"trojan","server":"198.51.100.12","server_port":443,"password":"p"}]`
	renderContent := func(target string) string {
		t.Helper()
		raw, err := Render([]byte(`{"target":"` + target + `",` + cfg + `}`))
		if err != nil {
			t.Fatalf("%s render failed: %v", target, err)
		}
		var out struct {
			Content string `json:"content"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Content
	}

	// sing-box
	var singBoxConfig struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(renderContent("singbox")), &singBoxConfig); err != nil {
		t.Fatal(err)
	}
	var sbGroup map[string]any
	for _, ob := range singBoxConfig.Outbounds {
		if ob["tag"] == "jp-manual" {
			sbGroup = ob
			break
		}
	}
	if sbGroup == nil || sbGroup["type"] != "selector" {
		t.Fatalf("sing-box selector region missing or wrong type: %v", sbGroup)
	}
	for _, k := range []string{"url", "interval", "default"} {
		if _, ok := sbGroup[k]; ok {
			t.Errorf("sing-box selector region should omit %q: %v", k, sbGroup)
		}
	}

	// Clash
	clash := renderContent("clash")
	const wantClash = "- name: 'jp-manual'\n    type: 'select'\n    proxies:\n      - 'JP-A'\n      - 'JP-B'\n"
	if !strings.Contains(clash, wantClash) {
		t.Fatalf("clash selector region mismatch:\n%s", clash)
	}
	// Ensure no url/interval immediately follows jp-manual before next group.
	after := clash[strings.Index(clash, wantClash)+len(wantClash):]
	if next := strings.Index(after, "\n  - name:"); next >= 0 {
		after = after[:next]
	}
	if strings.Contains(after, "url:") || strings.Contains(after, "interval:") {
		t.Fatalf("clash selector region should omit probe fields: %q", after)
	}

	// Surge
	surge := renderContent("surge")
	if !strings.Contains(surge, "\njp-manual = select, JP-A, JP-B\n") {
		t.Fatalf("surge selector region mismatch:\n%s", surge)
	}
}

func TestProtocolSettingsPreserveFullSniff(t *testing.T) {
	for _, version := range []string{"1.12.25", "1.13.6", "1.14.9"} {
		for _, key := range []string{"block_quic", "bittorrent_direct"} {
			t.Run(version+"/"+key, func(t *testing.T) {
				request := `{"compat":"` + version + `","overlay":{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":7890,"sniff":true}]},"config":{"settings":{"` + key + `":true}}}`
				raw, err := Render([]byte(request))
				if err != nil {
					t.Fatal(err)
				}
				var out struct{ Content string }
				if err = json.Unmarshal(raw, &out); err != nil {
					t.Fatal(err)
				}
				value, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
				if err != nil {
					t.Fatal(err)
				}
				rules := asObj(value).sub("route").objects("rules")
				if len(rules) < 1 || rules[0].s("action") != "sniff" || len(rules[0].keys) != 1 || find(rules[1:], "action", "sniff") != nil {
					t.Fatal(out.Content)
				}
			})
		}
	}
}

func TestSingboxBlockQUICRulesAndOrder(t *testing.T) {
	renderRules := func(t *testing.T, version string, blockQUIC bool) []obj {
		t.Helper()
		flag := "false"
		if blockQUIC {
			flag = "true"
		}
		request := `{
			"compat":"` + version + `",
			"proxies":[{"type":"socks","tag":"test-proxy","server":"192.0.2.1","server_port":443}],
			"overlay":{
				"route_prepend_rules":[
					{"action":"sniff","sniffer":["http","tls","quic"],"timeout":"300ms"},
					{"protocol":"dns","action":"hijack-dns"},
					{"ip_cidr":["198.51.100.10/32"],"outbound":"🎯 全球直连"}
				]
			},
			"config":{
				"settings":{"block_quic":` + flag + `,"bittorrent_direct":true},
				"route":{"rules":[{"domain":"override.example.test","outbound":"🎯 全球直连"}]},
				"client_routes":[{"match":{"source_ip_cidr":["192.0.2.0/24"]},"to":"test-proxy"}],
				"rules":[{"type":"inline","tag":"ai","domain_suffix":["app.example.test"],"outbound":"test-proxy"}]
			}
		}`
		raw, err := Render([]byte(request))
		if err != nil {
			t.Fatal(err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		value, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
		if err != nil {
			t.Fatal(err)
		}
		return asObj(value).sub("route").objects("rules")
	}

	for _, version := range []string{"1.12.25", "1.13.6", "1.14.9"} {
		t.Run(version+"/enabled", func(t *testing.T) {
			rules := renderRules(t, version, true)
			if len(rules) != 12 {
				t.Fatalf("unexpected rule count %d: %s", len(rules), pretty(newObj("rules", rules)))
			}
			// 0: sniff, 1: hijack-dns, 2: ip_is_private, 3: clash_mode direct, 4: clash_mode global,
			// 5: bittorrent_direct, 6: overlay prepend direct IP, 7: config route.rules override,
			// 8: protocol quic reject, 9: network udp port 443 reject,
			// 10: client_routes, 11: domain rule_set
			if rules[0].s("action") != "sniff" ||
				rules[1].s("protocol") != "dns" || rules[1].s("action") != "hijack-dns" ||
				!rules[2].yes("ip_is_private") || rules[2].s("outbound") != direct ||
				rules[3].s("clash_mode") != "direct" || rules[3].s("outbound") != direct ||
				rules[4].s("clash_mode") != "global" || rules[4].s("outbound") != "GLOBAL" ||
				rules[5].s("protocol") != "bittorrent" || rules[5].s("outbound") != direct ||
				!slices.Equal(rules[6].list("ip_cidr"), []string{"198.51.100.10/32"}) || rules[6].s("outbound") != direct ||
				rules[7].s("domain") != "override.example.test" || rules[7].s("outbound") != direct ||
				rules[8].s("protocol") != "quic" || rules[8].s("action") != "reject" || len(rules[8].keys) != 2 ||
				rules[9].s("network") != "udp" || rules[9].get("port") != float64(443) || rules[9].s("action") != "reject" || len(rules[9].keys) != 3 ||
				!rules[10].has("source_ip_cidr") ||
				rules[11].s("rule_set") != "ai" {
				t.Fatalf("unexpected rule order:\n%s", pretty(newObj("rules", rules)))
			}
		})

		t.Run(version+"/disabled", func(t *testing.T) {
			rules := renderRules(t, version, false)
			if len(rules) != 10 {
				t.Fatalf("unexpected rule count %d: %s", len(rules), pretty(newObj("rules", rules)))
			}
			for _, r := range rules {
				if r.s("action") == "reject" && (r.s("protocol") == "quic" || (r.s("network") == "udp" && r.get("port") == float64(443))) {
					t.Fatalf("unexpected QUIC block rule when disabled: %s", pretty(r))
				}
			}
		})
	}
}

func TestRuntimeModeRouting(t *testing.T) {
	for _, version := range []string{"1.12", "1.13", "1.14"} {
		t.Run(version, func(t *testing.T) {
			raw, err := Render([]byte(`{
				"compat":"` + version + `",
				"proxies":[{"type":"socks","tag":"test-proxy","server":"192.0.2.1","server_port":443}],
				"overlay":{"experimental":{"clash_api":{"external_controller":"example.test:9090"}},"route_prepend_rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"}]},
				"config":{
					"route":{"rules":[{"domain":"example.test","outbound":"test-proxy"}]},
					"client_routes":[{"match":{"source_ip_cidr":["192.0.2.0/24"]},"to":"direct"}],
					"rules":[{"type":"inline","tag":"test","domain":["example.test"],"outbound":"test-proxy"}]
				}
			}`))
			if err != nil {
				t.Fatal(err)
			}
			var out struct{ Content string }
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			value, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
			if err != nil {
				t.Fatal(err)
			}
			doc := asObj(value)
			ctl := doc.sub("experimental").sub("clash_api")
			if ctl.s("default_mode") != "rule" || !ctl.truth("external_controller") {
				t.Fatal("controller defaults")
			}
			rules := doc.sub("route").objects("rules")
			if len(rules) != 8 || rules[0].s("action") != "sniff" || rules[1].s("action") != "hijack-dns" ||
				!rules[2].yes("ip_is_private") || rules[2].s("outbound") != direct ||
				rules[3].s("clash_mode") != "direct" || rules[3].s("outbound") != direct ||
				rules[4].s("clash_mode") != "global" || rules[4].s("outbound") != "GLOBAL" ||
				!rules[5].has("domain") || !rules[6].has("source_ip_cidr") || !rules[7].has("rule_set") {
				t.Fatalf("unexpected route order %s", pretty(doc.sub("route")))
			}
			selector := find(doc.objects("outbounds"), "tag", "GLOBAL")
			if selector.s("type") != "selector" || !slices.Equal(selector.list("outbounds"), []string{auto, "test-proxy"}) {
				t.Fatal("invalid global selector")
			}
		})
	}
}

func TestGlobalSelectorCandidates(t *testing.T) {
	for _, tc := range []struct {
		name        string
		children    []any
		nodes, want []string
	}{
		{"empty", []any{auto}, nil, []string{"COMPATIBLE"}},
		{"no primary", nil, []string{"one"}, []string{auto, "one"}},
		{"primary", []any{"two", direct}, []string{"one", "two"}, []string{primary, auto, "one", "two"}},
		{"direct first", []any{direct, auto}, []string{"one"}, []string{auto, "one"}},
		{"deduplicate", []any{auto}, []string{"one", "two", "one"}, []string{primary, auto, "one", "two"}},
		{"cycle", []any{"GLOBAL", "two"}, []string{"one", "two"}, []string{primary, auto, "one", "two"}},
		{"only cycle", []any{"GLOBAL"}, []string{"one"}, []string{auto, "one"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := job{target: "singbox", cfg: newObj("groups", []obj{newObj("id", primary, "children", tc.children)})}
			for _, tag := range tc.nodes {
				j.nodes = append(j.nodes, newObj("type", "socks", "tag", tag))
			}
			out := j.outbounds()
			got := find(out, "tag", "GLOBAL").oneOrMany("outbounds")
			if !slices.Equal(got, tc.want) {
				t.Fatalf("GLOBAL = %v, want %v", got, tc.want)
			}
			if slices.Contains(find(out, "tag", primary).oneOrMany("outbounds"), "GLOBAL") {
				t.Fatal("retained GLOBAL cycle")
			}
		})
	}
}

func TestSurgeVLESSRenderingAndCompatibility(t *testing.T) {
	request := `{
		"target": "surge",
		"proxies": [
			{
				"tag": "Ali-HK-vless",
				"type": "vless",
				"server": "198.51.100.10",
				"server_port": 6487,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"flow": "xtls-rprx-vision",
				"tls": {
					"enabled": true,
					"server_name": "www.microsoft.com",
					"insecure": true,
					"utls": {"enabled": true, "fingerprint": "chrome"},
					"reality": {
						"enabled": true,
						"public_key": "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4",
						"short_id": "0123456789abcdef"
					}
				}
			},
			{
				"tag": "Reality-NoSID",
				"type": "vless",
				"server": "198.51.100.11",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {
					"enabled": true,
					"server_name": "www.apple.com",
					"reality": {
						"enabled": true,
						"public_key": "pbk-only"
					}
				}
			},
			{
				"tag": "VLESS-TLS-Vision",
				"type": "vless",
				"server": "tls.example.test",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"flow": "xtls-rprx-vision-udp443",
				"tls": {
					"enabled": true,
					"server_name": "tls.example.test",
					"insecure": true
				}
			},
			{
				"tag": "VLESS-WS-TLS",
				"type": "vless",
				"server": "cdn.example.test",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {
					"enabled": true,
					"server_name": "cdn.example.test"
				},
				"transport": {
					"type": "ws",
					"path": "/vless",
					"headers": {"Host": "ws.example.test"}
				},
				"detour": "Ali-HK-vless"
			},
			{
				"tag": "VLESS-WS-Plain",
				"type": "vless",
				"server": "198.51.100.12",
				"server_port": 80,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"transport": {
					"type": "ws",
					"path": "/plain"
				}
			},
			{
				"tag": "VLESS-gRPC-TLS",
				"type": "vless",
				"server": "grpc.example.test",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {
					"enabled": true,
					"server_name": "grpc.example.test"
				},
				"transport": {
					"type": "grpc",
					"service_name": "mygrpc"
				}
			},
			{
				"tag": "Bad-WS-Reality",
				"type": "vless",
				"server": "198.51.100.20",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {
					"enabled": true,
					"server_name": "www.microsoft.com",
					"reality": {"enabled": true, "public_key": "pbk"}
				},
				"transport": {"type": "ws", "path": "/ws"}
			},
			{
				"tag": "Bad-gRPC-Plain",
				"type": "vless",
				"server": "198.51.100.21",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"transport": {"type": "grpc", "service_name": "rpc"}
			},
			{
				"tag": "Bad-Flow-WS",
				"type": "vless",
				"server": "198.51.100.22",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"flow": "xtls-rprx-vision",
				"tls": {"enabled": true},
				"transport": {"type": "ws"}
			},
			{
				"tag": "Bad-Flow-Plain",
				"type": "vless",
				"server": "198.51.100.23",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"flow": "xtls-rprx-vision"
			},
			{
				"tag": "Bad-Flow-Legacy",
				"type": "vless",
				"server": "198.51.100.24",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"flow": "xtls-rprx-direct",
				"tls": {"enabled": true}
			},
			{
				"tag": "Bad-Reality-NoKey",
				"type": "vless",
				"server": "198.51.100.25",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {
					"enabled": true,
					"reality": {"enabled": true}
				}
			},
			{
				"tag": "Bad-Transport-HTTP",
				"type": "vless",
				"server": "198.51.100.26",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {"enabled": true},
				"transport": {"type": "http"}
			},
			{
				"tag": "Bad-Comma-Injection",
				"type": "vless",
				"server": "198.51.100.27",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"tls": {"enabled": true, "server_name": "ok.example.test, tfo=true"}
			},
			{
				"tag": "Bad-Pipe-Header",
				"type": "vless",
				"server": "198.51.100.28",
				"server_port": 443,
				"uuid": "2cae91b3-f85c-433b-88ee-a002b9ed6d61",
				"transport": {"type": "ws", "path": "/ws", "headers": {"Host": "ws.example.test|X-Injected:1"}}
			}
		],
		"config": {"groups": [], "rules": [], "final": "DIRECT"}
	}`

	raw, err := Render([]byte(request))
	if err != nil {
		t.Fatalf("render surge vless failed: %v", err)
	}
	var out struct {
		Content string `json:"content"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}

	wantLines := []string{
		"Ali-HK-vless = vless, 198.51.100.10, 6487, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, flow=xtls-rprx-vision, sni=www.microsoft.com, reality-public-key=dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4, reality-short-id=0123456789abcdef",
		"Reality-NoSID = vless, 198.51.100.11, 443, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, sni=www.apple.com, reality-public-key=pbk-only",
		"VLESS-TLS-Vision = vless, tls.example.test, 443, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, flow=xtls-rprx-vision-udp443, tls=true, sni=tls.example.test, skip-cert-verify=true",
		"VLESS-WS-TLS = vless, cdn.example.test, 443, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, tls=true, sni=cdn.example.test, ws=true, ws-path=/vless, ws-headers=Host:ws.example.test, underlying-proxy=Ali-HK-vless",
		"VLESS-WS-Plain = vless, 198.51.100.12, 80, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, ws=true, ws-path=/plain",
		"VLESS-gRPC-TLS = vless, grpc.example.test, 443, username=2cae91b3-f85c-433b-88ee-a002b9ed6d61, tls=true, sni=grpc.example.test, grpc=true, grpc-service-name=mygrpc",
	}
	for _, want := range wantLines {
		if !strings.Contains(out.Content, "\n"+want+"\n") {
			t.Errorf("missing expected Surge VLESS line:\nwant: %s\ngot:\n%s", want, out.Content)
		}
	}

	for _, rejected := range []string{
		"Bad-WS-Reality",
		"Bad-gRPC-Plain",
		"Bad-Flow-WS",
		"Bad-Flow-Plain",
		"Bad-Flow-Legacy",
		"Bad-Reality-NoKey",
		"Bad-Transport-HTTP",
		"Bad-Comma-Injection",
		"Bad-Pipe-Header",
		"client-fingerprint=chrome",
	} {
		if strings.Contains(out.Content, rejected) {
			t.Errorf("unexpected %q present in Surge output:\n%s", rejected, out.Content)
		}
	}
}

func TestPreSniffDedicatedInboundBypass(t *testing.T) {
	for _, version := range []string{"1.12.25", "1.13.6", "1.14.9"} {
		t.Run(version, func(t *testing.T) {
			request := `{
				"target": "singbox",
				"compat": "` + version + `",
				"proxies": [
					{"type": "socks", "tag": "uk-node", "server": "198.51.100.10", "server_port": 443},
					{"type": "socks", "tag": "sg-node", "server": "198.51.100.11", "server_port": 443}
				],
				"overlay": {
					"inbounds": [
						{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
						{"type": "socks", "tag": "vowifi-uk", "listen": "0.0.0.0", "listen_port": 10805},
						{"type": "socks", "tag": "vowifi-sg", "listen": "0.0.0.0", "listen_port": 10802},
						{"type": "socks", "tag": "legacy-sniff-socks", "listen": "127.0.0.1", "listen_port": 10806, "sniff": true}
					],
					"route_prepend_rules": [
						{"action": "hijack-dns", "inbound": "dns-in"},
						{"inbound": "vowifi-uk", "outbound": "英国"},
						{"inbound": "vowifi-sg", "action": "route", "outbound": "新加坡"},
						{"inbound": "vowifi-missing", "outbound": "不存在组"},
						{"inbound": "", "outbound": "英国"},
						{"inbound": "legacy-sniff-socks", "outbound": "英国"},
						{"inbound": "tproxy-in", "outbound": "英国"},
						{"inbound": "tproxy-in", "domain": ["cond.example.test"], "outbound": "英国"},
						{"action": "hijack-dns", "protocol": "dns"},
						{"action": "sniff", "inbound": ["tproxy-in", "mixed-in"], "sniffer": ["http", "tls", "quic"], "timeout": "300ms"},
						{"inbound": "post-sniff-socks", "outbound": "英国"}
					]
				},
				"config": {
					"settings": {"bittorrent_direct": true},
					"regions": [
						{"id": "英国", "filter": "uk"},
						{"id": "新加坡", "filter": "sg"}
					],
					"groups": [],
					"rules": []
				}
			}`
			raw, err := Render([]byte(request))
			if err != nil {
				t.Fatalf("render failed: %v", err)
			}
			var out struct{ Content string }
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			val, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
			if err != nil {
				t.Fatal(err)
			}
			rules := asObj(val).sub("route").objects("rules")
			// 期望顺序：
			// 0: hijack-dns (dns-in)
			// 1: vowifi-uk -> 英国（早于 protocol=dns / sniff / bittorrent_direct）
			// 2: vowifi-sg -> 新加坡（action=route 显式形式同样早于 sniff / bittorrent_direct）
			// 3: hijack-dns (protocol=dns)
			// 4: sniff（保留 inbound 白名单并追加 bittorrent）
			// 5: ip_is_private -> 🎯 全球直连
			// 6: clash_mode direct
			// 7: clash_mode global
			// 8: protocol=bittorrent -> 🎯 全球直连
			// 9: 空 inbound 规则（不得提前跳过 sniff）
			// 10: 显式配置 sniff:true 的 legacy-sniff-socks（不得跳过 sniff）
			// 11: 透明代理入站 tproxy-in（不得跳过 sniff，仍留在 bittorrent_direct 之后）
			// 12: 带条件 domain 的 tproxy-in 规则（仍留在 sniff 与 bittorrent_direct 之后）
			// 13: 写在 sniff 之后的 post-sniff-socks（仍留在 bittorrent_direct 之后）
			if len(rules) != 14 {
				t.Fatalf("unexpected rule count %d:\n%s", len(rules), pretty(newObj("rules", rules)))
			}
			if rules[0].s("action") != "hijack-dns" || rules[0].s("inbound") != "dns-in" ||
				rules[1].s("inbound") != "vowifi-uk" || rules[1].s("outbound") != "英国" ||
				rules[2].s("inbound") != "vowifi-sg" || rules[2].s("outbound") != "新加坡" ||
				rules[3].s("action") != "hijack-dns" || rules[3].s("protocol") != "dns" ||
				rules[4].s("action") != "sniff" ||
				!slices.Equal(rules[4].list("inbound"), []string{"tproxy-in", "mixed-in"}) ||
				!slices.Equal(rules[4].list("sniffer"), []string{"http", "tls", "quic", "bittorrent"}) ||
				rules[8].s("protocol") != "bittorrent" || rules[8].s("outbound") != direct ||
				rules[9].s("inbound") != "" || rules[9].s("outbound") != "英国" ||
				rules[10].s("inbound") != "legacy-sniff-socks" || rules[10].s("outbound") != "英国" ||
				rules[11].s("inbound") != "tproxy-in" || rules[11].s("outbound") != "英国" ||
				rules[12].s("inbound") != "tproxy-in" || !slices.Equal(rules[12].list("domain"), []string{"cond.example.test"}) ||
				rules[13].s("inbound") != "post-sniff-socks" || rules[13].s("outbound") != "英国" {
				t.Fatalf("unexpected rule ordering:\n%s", pretty(newObj("rules", rules)))
			}
		})
	}

	// 验证全局 sniff（未限定 sniff.inbound）+ 合成 tun-in 模式下：专口 vowifi-uk 提前，合成 tun-in 不跳过 sniff。
	t.Run("global-sniff-and-synthetic-tun", func(t *testing.T) {
		raw, err := Render([]byte(`{
			"target": "singbox",
			"compat": "1.14.9",
			"proxies": [{"type": "socks", "tag": "uk-node", "server": "198.51.100.10", "server_port": 443}],
			"overlay": {
				"proxy_engine": "tun",
				"inbounds": [{"type": "socks", "tag": "vowifi-uk", "listen": "0.0.0.0", "listen_port": 10805}],
				"route_prepend_rules": [
					{"inbound": "vowifi-uk", "outbound": "英国"},
					{"inbound": "tun-in", "outbound": "英国"},
					{"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"}
				]
			},
			"config": {
				"settings": {"bittorrent_direct": true},
				"regions": [{"id": "英国", "filter": "uk"}],
				"groups": [],
				"rules": []
			}
		}`))
		if err != nil {
			t.Fatalf("render failed: %v", err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		val, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
		if err != nil {
			t.Fatal(err)
		}
		rules := asObj(val).sub("route").objects("rules")
		if len(rules) != 7 ||
			rules[0].s("inbound") != "vowifi-uk" || rules[0].s("outbound") != "英国" ||
			rules[1].s("action") != "sniff" ||
			rules[5].s("protocol") != "bittorrent" ||
			rules[6].s("inbound") != "tun-in" || rules[6].s("outbound") != "英国" {
			t.Fatalf("unexpected synthetic-tun rule ordering:\n%s", pretty(newObj("rules", rules)))
		}
	})
}

func TestSingboxRoutePreviewMatchesRender(t *testing.T) {
	type dict = map[string]any
	input := dict{
		"compat": "1.14",
		"overlay": dict{
			"inbounds": []dict{{"type": "mixed", "tag": "entry", "sniff": true}},
			"route_prepend_rules": []dict{
				{"domain": "example.org", "outbound": "absent"},
				{"domain": "example.org", "outbound": direct},
				{"action": "hijack-dns", "protocol": "dns"},
			},
		},
		"config": dict{
			"settings": dict{"bittorrent_direct": true, "block_quic": true},
			"route": dict{"final": direct, "rules": []dict{
				{"outbound": "absent", "domain": "example.org"},
				{"domain": "example.org", "action": "reject"},
				{"ip_is_private": true, "outbound": direct},
			}},
			"client_routes": []dict{{"match": dict{"source_hostname": []string{"fixture"}}, "to": "REJECT"}},
			"rules": []dict{
				{"type": "geosite", "category": "sample", "outbound": "absent"},
				{"type": "inline", "tag": "docs", "domain": []string{"example.org"}, "outbound": "REJECT"},
			},
			"final": "GLOBAL",
		},
		"remote_access": dict{"enabled": true, "cert_chain_path": "fixture", "cert_key_path": "fixture", "endpoints": []dict{
			{"protocol": "trojan", "tag": "ra-fixture", "bind_address": "192.0.2.1", "listen_port": 443, "users": []dict{{"name": "fixture", "secret": "fixture"}}},
		}},
	}
	check := func() SingboxRoutePreview {
		t.Helper()
		raw, _ := json.Marshal(input)
		got, err := BuildSingboxRoutePreview(input)
		if err != nil {
			t.Fatal(err)
		}
		if after, _ := json.Marshal(input); !bytes.Equal(raw, after) {
			t.Fatal("preview mutated input")
		}
		published, err := Render(raw)
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ Content string }
		var doc struct {
			Route struct {
				Rules []dict
				Sets  []dict `json:"rule_set"`
				Final string
			}
		}
		if json.Unmarshal(published, &result) != nil || json.Unmarshal([]byte(result.Content), &doc) != nil {
			t.Fatal("invalid render")
		}
		if got.Final != "GLOBAL" || got.Final != doc.Route.Final || len(got.Rules) != len(doc.Route.Rules) || len(got.RuleSets) != len(doc.Route.Sets) || got.Geosite["geosite-sample"] != "sample" {
			t.Fatal(got)
		}
		for i, rule := range doc.Route.Rules {
			if !reflect.DeepEqual(rule, got.Rules[i].Rule) {
				t.Fatalf("rule %d differs", i)
			}
		}
		for _, def := range doc.Route.Sets {
			if !reflect.DeepEqual(def, got.RuleSets[def["tag"].(string)]) {
				t.Fatal("definition differs")
			}
		}
		return got
	}
	got := check()
	kinds := strings.Fields("remote_access_acl remote_access_acl remote_access_acl overlay_prepend native_route builtin_sniff builtin_private builtin_clash_mode builtin_clash_mode builtin_bt overlay_prepend native_route builtin_quic builtin_quic client_route panel_route")
	if len(got.Rules) != len(kinds) {
		t.Fatal(got.Rules)
	}
	for i, r := range got.Rules {
		source, index := "builtin", -1
		switch i {
		case 3:
			source, index = "overlay", 2
		case 4:
			source, index = "native", 2
		case 10:
			source, index = "overlay", 1
		case 11:
			source, index = "native", 1
		case 15:
			source, index = "panel", 1
		}
		if r.Kind != kinds[i] || r.Source != source || r.SourceIndex != index {
			t.Fatal(i, r)
		}
	}
	if got.Rules[15].Rule["action"] != "reject" {
		t.Fatal("missing panel reject normalization")
	}
	delete(input, "remote_access")
	delete(input["config"].(dict), "settings")
	// Legacy inbound adaptation inserts sniff after the DNS guard.
	if got := check(); got.Rules[1].Kind != "builtin_sniff" {
		t.Fatal(got.Rules)
	}
	input["compat"] = "1.12"
	for _, r := range check().Rules {
		if r.Kind == "client_route" || r.Kind == "builtin_sniff" {
			t.Fatal("unexpected legacy rule", r)
		}
	}
}

func TestSOCKS5MultiTargetExportAndSafety(t *testing.T) {
	type fields = map[string]any
	proxies := []fields{
		{"tag": "resi-open", "type": "socks", "server": "192.0.2.10", "server_port": 1080},
		{"tag": "resi-auth", "type": "socks", "server": "192.0.2.11", "server_port": 1081, "version": "5", "username": "alice", "password": "b64=secret=", "detour": "resi-open"},
		{"tag": "resi-tcp", "type": "socks", "server": "192.0.2.12", "server_port": 1082, "network": "tcp", "username": "bob", "password": "pw"},
		{"tag": "resi-tls", "type": "socks", "server": "192.0.2.13", "server_port": 443, "username": "carol", "password": "pw2", "tls": fields{"enabled": true, "server_name": "socks.example.test", "insecure": true, "alpn": []string{"h2"}, "utls": fields{"fingerprint": "chrome"}}},
		// 以下不安全或不兼容变体必须从 Clash / Surge 中自动剔除：
		{"tag": "bad-v4", "type": "socks", "server": "192.0.2.20", "server_port": 1080, "version": "4"},
		{"tag": "bad-v4a", "type": "socks", "server": "192.0.2.21", "server_port": 1080, "version": "4a"},
		{"tag": "bad-uot", "type": "socks", "server": "192.0.2.22", "server_port": 1080, "uot": true},
		{"tag": "bad-udponly", "type": "socks", "server": "192.0.2.23", "server_port": 1080, "network": "udp"},
		{"tag": "bad-halfauth1", "type": "socks", "server": "192.0.2.24", "server_port": 1080, "username": "onlyuser"},
		{"tag": "bad-halfauth2", "type": "socks", "server": "192.0.2.25", "server_port": 1080, "password": "onlypass"},
		{"tag": "bad-inject", "type": "socks", "server": "192.0.2.26", "server_port": 1080, "username": "u,tfo=true", "password": "p"},
		{"tag": "bad-objserver", "type": "socks", "server": fields{"host": "192.0.2.27"}, "server_port": 1080},
	}
	cfg := fields{
		"regions": []fields{{"id": "家宽专线", "filter": "^(resi-|bad-)", "type": "selector"}},
		"groups":  []fields{{"id": "主出口", "children": []string{"家宽专线"}}},
		"rules":   []fields{{"type": "inline", "tag": "r1", "domain_suffix": []string{"example.test"}, "outbound": "家宽专线"}},
		"final":   "主出口",
	}

	renderTarget := func(target string) (string, obj) {
		t.Helper()
		req, err := json.Marshal(fields{"target": target, "config": cfg, "proxies": proxies})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Render(req)
		if err != nil {
			t.Fatalf("%s render failed: %v", target, err)
		}
		val, err := decode(json.NewDecoder(bytes.NewReader(raw)), 0)
		if err != nil {
			t.Fatal(err)
		}
		root := asObj(val)
		return root.s("content"), root.sub("meta")
	}

	surgeOut, _ := renderTarget("surge")
	for _, want := range []string{
		"resi-open = socks5, 192.0.2.10, 1080, udp-relay=true\n",
		"resi-auth = socks5, 192.0.2.11, 1081, username=alice, password=b64=secret=, udp-relay=true, underlying-proxy=resi-open\n",
		"resi-tcp = socks5, 192.0.2.12, 1082, username=bob, password=pw\n",
		"resi-tls = socks5-tls, 192.0.2.13, 443, username=carol, password=pw2, udp-relay=true, sni=socks.example.test, skip-cert-verify=true\n",
		"家宽专线 = select, resi-open, resi-auth, resi-tcp, resi-tls\n",
		"DOMAIN-SUFFIX,example.test,家宽专线\n",
	} {
		if !strings.Contains(surgeOut, want) {
			t.Errorf("surge output missing %q:\n%s", want, surgeOut)
		}
	}
	for _, forbidden := range []string{"bad-v4", "bad-v4a", "bad-uot", "bad-udponly", "bad-halfauth1", "bad-halfauth2", "bad-inject", "bad-objserver", "[skipped:"} {
		if strings.Contains(surgeOut, forbidden) {
			t.Errorf("surge output unexpectedly contained %q:\n%s", forbidden, surgeOut)
		}
	}

	clashOut, _ := renderTarget("clash")
	for _, want := range []string{
		"- name: 'resi-open'\n    server: '192.0.2.10'\n    port: 1080\n    type: 'socks5'\n    udp: true\n",
		"- name: 'resi-auth'\n    server: '192.0.2.11'\n    port: 1081\n    type: 'socks5'\n    udp: true\n    username: 'alice'\n    password: 'b64=secret='\n    dialer-proxy: 'resi-open'\n",
		"- name: 'resi-tcp'\n    server: '192.0.2.12'\n    port: 1082\n    type: 'socks5'\n    udp: false\n    username: 'bob'\n    password: 'pw'\n",
		"- name: 'resi-tls'\n    server: '192.0.2.13'\n    port: 443\n    type: 'socks5'\n    udp: true\n    username: 'carol'\n    password: 'pw2'\n    tls: true\n    skip-cert-verify: true\n",
		"- name: '家宽专线'\n    type: 'select'\n    proxies:\n      - 'resi-open'\n      - 'resi-auth'\n      - 'resi-tcp'\n      - 'resi-tls'\n",
		"- 'DOMAIN-SUFFIX,example.test,家宽专线'\n",
	} {
		if !strings.Contains(clashOut, want) {
			t.Errorf("clash output missing %q:\n%s", want, clashOut)
		}
	}
	for _, forbidden := range []string{"bad-v4", "bad-v4a", "bad-uot", "bad-udponly", "bad-halfauth1", "bad-halfauth2", "bad-objserver", "[object Object]", "socks.example.test", "client-fingerprint", "alpn"} {
		if strings.Contains(clashOut, forbidden) {
			t.Errorf("clash output unexpectedly contained %q:\n%s", forbidden, clashOut)
		}
	}

	sbOut, sbMeta := renderTarget("singbox")
	if strings.Contains(sbOut, `"resi-tls"`) {
		t.Fatalf("sing-box must omit socks5-tls outbound:\n%s", sbOut)
	}
	for _, want := range []string{
		`"tag": "家宽专线"`,
		`"resi-open"`,
		`"resi-auth"`,
		`"resi-tcp"`,
		`"domain_suffix": [`,
		`"example.test"`,
		`"outbound": "家宽专线"`,
	} {
		if !strings.Contains(sbOut, want) {
			t.Errorf("sing-box output missing %q:\n%s", want, sbOut)
		}
	}
	if len(sbMeta.objects("degradations")) == 0 || sbMeta.objects("degradations")[0].s("capability_id") != "socks_tls" {
		t.Fatalf("expected socks_tls degradation in sing-box meta, got: %s", pretty(sbMeta))
	}
}

func TestSurgeURLRewriteAndSSIDSettingSections(t *testing.T) {
	type fields = map[string]any
	renderSurgeWithOverlay := func(surgeExtra fields) (string, error) {
		req, err := json.Marshal(fields{
			"target":  "surge",
			"proxies": []fields{{"tag": "n1", "type": "socks", "server": "192.0.2.1", "server_port": 1080}},
			"config":  fields{"regions": []fields{}, "groups": []fields{}, "rules": []fields{}},
			"overlay": fields{"surge": surgeExtra},
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Render(req)
		if err != nil {
			return "", err
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Content, nil
	}

	// 1. 空数组不输出空段落头。
	emptyOut, err := renderSurgeWithOverlay(fields{"url_rewrite": []string{}, "ssid_setting": []string{"   "}})
	if err != nil {
		t.Fatalf("unexpected error on empty sections: %v", err)
	}
	if strings.Contains(emptyOut, "[URL Rewrite]") || strings.Contains(emptyOut, "[SSID Setting]") {
		t.Fatalf("empty arrays must not emit section headers:\n%s", emptyOut)
	}

	// 2. 正常输出且位于 [Host] 之后、[MITM] 之前，不被 cleanSurge 误注释。
	validOut, err := renderSurgeWithOverlay(fields{
		"host": fields{"router.example.test": "192.0.2.254"},
		"url_rewrite": []string{
			`^https?://(www\.)?g\.cn https://www.google.com 302`,
			`^https?://(www\.)?google\.cn https://www.google.com 302`,
		},
		"ssid_setting": []string{
			`SSID:CAR-HOT cellular-fallback=wifi-assist`,
		},
		"mitm": fields{"hostname": "%APPEND% www.google.cn, www.g.cn"},
	})
	if err != nil {
		t.Fatalf("unexpected error on valid sections: %v", err)
	}
	idxHost := strings.Index(validOut, "[Host]")
	idxRewrite := strings.Index(validOut, "[URL Rewrite]\n^https?://(www\\.)?g\\.cn https://www.google.com 302\n^https?://(www\\.)?google\\.cn https://www.google.com 302\n")
	idxSSID := strings.Index(validOut, "[SSID Setting]\nSSID:CAR-HOT cellular-fallback=wifi-assist\n")
	idxMITM := strings.Index(validOut, "[MITM]")
	if idxHost < 0 || idxRewrite <= idxHost || idxSSID <= idxRewrite || idxMITM <= idxSSID || strings.Contains(validOut, "[skipped:") {
		t.Fatalf("unexpected section ordering or skipped lines:\n%s", validOut)
	}

	// 3. 防换行注入、伪造段落头与非字符串类型拦截，且错误信息不回显私密原文。
	for _, bad := range []fields{
		{"url_rewrite": "not-an-array"},
		{"url_rewrite": []any{123}},
		{"url_rewrite": []string{"^http://a https://b 302\n[MITM]\nhostname = *"}},
		{"ssid_setting": []string{"[MITM]"}},
		{"ssid_setting": []string{"SSID:BAD\x00value"}},
		{"url_rewrite": []string{"^http://a https://b 302\u0085[MITM]"}},
	} {
		if _, err := renderSurgeWithOverlay(bad); err == nil {
			t.Fatalf("expected error for invalid surge extra section: %+v", bad)
		} else if strings.Contains(err.Error(), "MITM") || strings.Contains(err.Error(), "BAD") {
			t.Fatalf("error leaked raw input: %v", err)
		}
	}
}

func TestSurgeWireGuardMultilineSections(t *testing.T) {
	renderSurge := func(t *testing.T, request map[string]any) string {
		t.Helper()
		req, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Render(req)
		if err != nil {
			t.Fatalf("render surge failed: %v", err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Content
	}

	t.Run("home_wg device section", func(t *testing.T) {
		out := renderSurge(t, map[string]any{
			"target": "surge",
			"device": "tablet",
			"home_wg": map[string]any{
				"endpoint":   "wg.example.test",
				"port":       51820,
				"public_key": "fixture-public",
				"devices": map[string]any{
					"tablet": map[string]any{
						"ip":          "192.0.2.42",
						"private_key": "fixture-private",
						"dns":         "192.0.2.53",
						"test_url":    "https://example.test/",
					},
				},
			},
			"proxies": []map[string]any{
				{"tag": "n1", "type": "trojan", "server": "198.51.100.10", "server_port": 443, "password": "fixture"},
			},
			"config": map[string]any{"groups": []any{}, "rules": []any{}, "final": "DIRECT"},
		})

		want := "\n[Rule]\nGEOIP,CN,DIRECT\nFINAL,DIRECT\n\n[WireGuard HomeWG]\nprivate-key = fixture-private\nself-ip = 192.0.2.42\ndns-server = 192.0.2.53\nmtu = 1280\npeer = (public-key = fixture-public, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = wg.example.test:51820, keepalive = 25)\n"
		if !strings.Contains(out, want) {
			t.Fatalf("missing clean WireGuard section:\nwant:\n%s\ngot:\n%s", want, out)
		}
		if strings.Contains(out, "[skipped:") {
			t.Fatalf("unexpected skipped line in Surge output:\n%s", out)
		}
	})

	t.Run("overlay multiline wireguard_sections with CRLF and blanks", func(t *testing.T) {
		out := renderSurge(t, map[string]any{
			"target": "surge",
			"overlay": map[string]any{
				"surge": map[string]any{
					"wireguard_sections": []string{
						"   \r\n  ",
						"\r\n[WireGuard CustomWG]\r\nprivate-key = fixture-custom\r\nself-ip = 198.51.100.42\r\npeer = (public-key = fixture-pub, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = custom.example.test:51820)\r\n",
					},
				},
			},
			"proxies": []map[string]any{
				{"tag": "n1", "type": "trojan", "server": "198.51.100.10", "server_port": 443, "password": "fixture"},
			},
			"config": map[string]any{"groups": []any{}, "rules": []any{}, "final": "DIRECT"},
		})

		want := "\n[Rule]\nGEOIP,CN,DIRECT\nFINAL,DIRECT\n\n[WireGuard CustomWG]\nprivate-key = fixture-custom\nself-ip = 198.51.100.42\npeer = (public-key = fixture-pub, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = custom.example.test:51820)\n"
		if !strings.Contains(out, want) {
			t.Fatalf("missing normalized WireGuard section:\nwant:\n%s\ngot:\n%s", want, out)
		}
		if strings.Contains(out, "[skipped:") || strings.Contains(out, "\r") {
			t.Fatalf("unexpected skipped line or CR in Surge output:\n%q", out)
		}
	})
}

func TestRemoteAccessAnyTLS(t *testing.T) {
	t.Run("server inbound on sing-box 1.12+", func(t *testing.T) {
		req := `{
			"compat": {"semver": "1.12.25", "tags_known": true, "tags": []},
			"overlay": {
				"inbounds": [{"type": "tproxy", "tag": "tp", "listen": "::", "listen_port": 7893}]
			},
			"remote_access": {
				"enabled": true,
				"mode": "external",
				"cert_chain_path": "/certs/external/cert.pem",
				"cert_key_path": "/certs/external/key.pem",
				"endpoints": [{
					"tag": "ra-anytls",
					"protocol": "anytls",
					"listen_port": 4446,
					"bind_address": "198.51.100.4",
					"users": [{"name": "ra-u-tablet", "secret": "anytls-secret-0123456789"}],
					"scope": "lan_only",
					"allowed_ports": [443],
					"lan_cidrs": ["192.0.2.0/24"]
				}]
			}
		}`
		raw, err := Render([]byte(req))
		if err != nil {
			t.Fatalf("render failed: %v", err)
		}
		var out struct {
			Content string `json:"content"`
			Meta    struct {
				Degradations []map[string]any `json:"degradations"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Meta.Degradations) != 0 {
			t.Fatalf("unexpected degradations on sing-box 1.12+: %v", out.Meta.Degradations)
		}
		var doc struct {
			Inbounds []map[string]any `json:"inbounds"`
			Route    struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal([]byte(out.Content), &doc); err != nil {
			t.Fatal(err)
		}
		var ib map[string]any
		for _, item := range doc.Inbounds {
			if item["tag"] == "ra-anytls" {
				ib = item
				break
			}
		}
		if ib == nil || ib["type"] != "anytls" || ib["listen"] != "198.51.100.4" || ib["listen_port"] != float64(4446) {
			t.Fatalf("unexpected anytls inbound: %v", ib)
		}
		users, _ := ib["users"].([]any)
		if len(users) != 1 {
			t.Fatalf("expected 1 user, got %v", users)
		}
		u0, _ := users[0].(map[string]any)
		if u0["name"] != "ra-u-tablet" || u0["password"] != "anytls-secret-0123456789" {
			t.Fatalf("unexpected anytls user: %v", u0)
		}
		tlsObj, _ := ib["tls"].(map[string]any)
		if tlsObj["enabled"] != true || tlsObj["certificate_path"] != "/certs/external/cert.pem" || tlsObj["key_path"] != "/certs/external/key.pem" {
			t.Fatalf("unexpected anytls tls block: %v", tlsObj)
		}
		foundRule := false
		for _, r := range doc.Route.Rules {
			if inbs, ok := r["inbound"].([]any); ok {
				for _, tag := range inbs {
					if tag == "ra-anytls" {
						foundRule = true
						break
					}
				}
			}
		}
		if !foundRule {
			t.Fatalf("expected route ACL rules to reference ra-anytls")
		}
	})

	t.Run("server inbound blocks with warning below sing-box 1.12.0-alpha.10", func(t *testing.T) {
		for _, compatVal := range []string{
			`{"semver": "1.11.15", "tags_known": true, "tags": []}`,
			`{"semver": "1.12.0-alpha.9", "tags_known": true, "tags": []}`,
			`"1.12.0-alpha.1"`,
		} {
			req := `{
				"compat": ` + compatVal + `,
				"overlay": {
					"inbounds": [{"type": "tproxy", "tag": "tp", "listen": "::", "listen_port": 7893}]
				},
				"remote_access": {
					"enabled": true,
					"mode": "external",
					"cert_chain_path": "/certs/external/cert.pem",
					"cert_key_path": "/certs/external/key.pem",
					"endpoints": [{
						"tag": "ra-anytls",
						"protocol": "anytls",
						"listen_port": 4446,
						"bind_address": "198.51.100.4",
						"users": [{"name": "ra-u-tablet", "secret": "anytls-secret-0123456789"}],
						"scope": "lan_only",
						"lan_cidrs": ["192.0.2.0/24"]
					}]
				}
			}`
			raw, err := Render([]byte(req))
			if err != nil {
				t.Fatalf("render failed for compat %s: %v", compatVal, err)
			}
			var out struct {
				Meta struct {
					Degradations []struct {
						CapabilityID string `json:"capability_id"`
						Action       string `json:"action"`
						Target       string `json:"target"`
					} `json:"degradations"`
				} `json:"meta"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			matched := false
			for _, d := range out.Meta.Degradations {
				if d.CapabilityID == "remote_access_anytls_version" && d.Action == "block_with_warning" && d.Target == "ra-anytls" {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("compat %s: expected remote_access_anytls_version block_with_warning, got %+v", compatVal, out.Meta.Degradations)
			}
		}

		reqAlpha10 := `{
			"compat": {"semver": "1.12.0-alpha.10", "tags_known": true, "tags": []},
			"overlay": {
				"inbounds": [{"type": "tproxy", "tag": "tp", "listen": "::", "listen_port": 7893}]
			},
			"remote_access": {
				"enabled": true,
				"mode": "external",
				"cert_chain_path": "/certs/external/cert.pem",
				"cert_key_path": "/certs/external/key.pem",
				"endpoints": [{
					"tag": "ra-anytls",
					"protocol": "anytls",
					"listen_port": 4446,
					"bind_address": "198.51.100.4",
					"users": [{"name": "ra-u-tablet", "secret": "anytls-secret-0123456789"}],
					"scope": "lan_only",
					"lan_cidrs": ["192.0.2.0/24"]
				}]
			}
		}`
		raw, err := Render([]byte(reqAlpha10))
		if err != nil {
			t.Fatalf("render failed for 1.12.0-alpha.10: %v", err)
		}
		var out struct {
			Meta struct {
				Degradations []map[string]any `json:"degradations"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Meta.Degradations) != 0 {
			t.Fatalf("expected no degradations on 1.12.0-alpha.10, got %+v", out.Meta.Degradations)
		}
	})

	t.Run("clash and surge client rendering", func(t *testing.T) {
		ra := `{
			"device": "tablet",
			"fqdn": "home.example.test",
			"endpoints": [{
				"id": "home-anytls",
				"protocol": "anytls",
				"secret": "anytls-secret-0123456789",
				"port": 4446,
				"lan_cidrs": ["192.0.2.0/24"]
			}]
		}`
		clashRaw, err := Render([]byte(`{"target":"clash","device":"tablet","remote_access":` + ra + `,"overlay":{"groups":[]}}`))
		if err != nil {
			t.Fatalf("clash render failed: %v", err)
		}
		var clashOut struct{ Content string }
		if err := json.Unmarshal(clashRaw, &clashOut); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"name: 'Home-home-anytls'",
			"type: 'anytls'",
			"server: 'home.example.test'",
			"port: 4446",
			"password: 'anytls-secret-0123456789'",
			"sni: 'home.example.test'",
			"skip-cert-verify: false",
			"udp: true",
		} {
			if !strings.Contains(clashOut.Content, want) {
				t.Fatalf("clash output missing %q:\n%s", want, clashOut.Content)
			}
		}

		surgeRaw, err := Render([]byte(`{"target":"surge","device":"tablet","remote_access":` + ra + `,"overlay":{"groups":[]}}`))
		if err != nil {
			t.Fatalf("surge render failed: %v", err)
		}
		var surgeOut struct{ Content string }
		if err := json.Unmarshal(surgeRaw, &surgeOut); err != nil {
			t.Fatal(err)
		}
		wantLine := "Home-home-anytls = anytls, home.example.test, 4446, password=anytls-secret-0123456789, sni=home.example.test, skip-cert-verify=false"
		if !strings.Contains(surgeOut.Content, wantLine) {
			t.Fatalf("surge output missing %q:\n%s", wantLine, surgeOut.Content)
		}
	})
}

func TestStripLegacyMultiProtocol(t *testing.T) {
	fingerprint := func(rawInbound string) string {
		t.Helper()
		var ib any
		if err := json.Unmarshal([]byte(rawInbound), &ib); err != nil {
			t.Fatal(err)
		}
		d := decodeObj(t, rawInbound)
		return fmt.Sprintf("%x", sha256.Sum256(encode(d, true)))
	}

	for _, tc := range []struct {
		name     string
		proto    string
		tag      string
		specType string // empty string omits "type" key from target spec
		wantErr  bool
	}{
		{name: "strip anytls exact", proto: "anytls", tag: "anytls-in", specType: "anytls"},
		{name: "strip trojan exact", proto: "trojan", tag: "trojan-in", specType: "trojan"},
		{name: "strip hysteria2 exact", proto: "hysteria2", tag: "hy2-in", specType: "hysteria2"},
		{name: "strip vmess with omitted type (v1 compat)", proto: "vmess", tag: "vmess-in", specType: ""},
		{name: "reject anytls with omitted type (defaults vmess)", proto: "anytls", tag: "anytls-in", specType: "", wantErr: true},
		{name: "reject mismatched type", proto: "anytls", tag: "anytls-in", specType: "trojan", wantErr: true},
		{name: "reject non-managed type tproxy", proto: "tproxy", tag: "tp-legacy", specType: "tproxy", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacyRaw := fmt.Sprintf(`{"type":%q,"tag":%q,"listen":"127.0.0.1","listen_port":14443}`, tc.proto, tc.tag)
			fp := fingerprint(legacyRaw)
			target := map[string]any{"tag": tc.tag, "source_fingerprint": fp}
			if tc.specType != "" {
				target["type"] = tc.specType
			}
			targetJSON, _ := json.Marshal([]any{target})
			req := fmt.Sprintf(`{
				"compat": {"semver": "1.12.25", "tags_known": true, "tags": ["with_quic"]},
				"overlay": {
					"inbounds": [
						{"type": "tproxy", "tag": "tp", "listen": "::", "listen_port": 7893},
						%s
					],
					"route": {
						"rules": [
							{"inbound": [%q], "outbound": "direct"}
						]
					}
				},
				"remote_access": {
					"enabled": true,
					"mode": "external",
					"cert_chain_path": "/certs/external/cert.pem",
					"cert_key_path": "/certs/external/key.pem",
					"legacy_strip_targets": %s,
					"endpoints": [{
						"tag": "ra-main",
						"protocol": "anytls",
						"listen_port": 14443,
						"bind_address": "198.51.100.4",
						"users": [{"name": "ra-u-phone", "secret": "anytls-secret-0123456789"}],
						"scope": "lan_only",
						"lan_cidrs": ["192.0.2.0/24"]
					}]
				}
			}`, legacyRaw, tc.tag, string(targetJSON))
			raw, err := Render([]byte(req))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got success", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected render error: %v", err)
			}
			var out struct{ Content string }
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Inbounds []map[string]any `json:"inbounds"`
				Route    struct {
					Rules []map[string]any `json:"rules"`
				} `json:"route"`
			}
			if err := json.Unmarshal([]byte(out.Content), &doc); err != nil {
				t.Fatal(err)
			}
			for _, ib := range doc.Inbounds {
				if ib["tag"] == tc.tag {
					t.Fatalf("legacy inbound %s was not stripped", tc.tag)
				}
			}
			for _, r := range doc.Route.Rules {
				if inbs, ok := r["inbound"].([]any); ok {
					for _, v := range inbs {
						if v == tc.tag {
							t.Fatalf("stale route rule referencing stripped inbound %s remained", tc.tag)
						}
					}
				}
			}
		})
	}
}

func decodeObj(t *testing.T, raw string) obj {
	t.Helper()
	v, err := decode(json.NewDecoder(strings.NewReader(raw)), 0)
	if err != nil {
		t.Fatal(err)
	}
	return asObj(v)
}

func TestRemoteAccessAllowedGatewayPorts(t *testing.T) {
	baseReq := func(ra map[string]any, overlay map[string]any) []byte {
		if overlay == nil {
			overlay = map[string]any{
				"inbounds": []map[string]any{
					{"type": "tproxy", "tag": "tp", "listen": "::", "listen_port": 7893},
				},
				"experimental": map[string]any{
					"clash_api": map[string]any{"external_controller": "127.0.0.1:9999"},
				},
			}
		}
		b, err := json.Marshal(map[string]any{
			"compat":        map[string]any{"semver": "1.14.9", "tags_known": true, "tags": []string{"with_quic"}},
			"overlay":       overlay,
			"remote_access": ra,
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("default off preserves exact original ACL order", func(t *testing.T) {
		raw, err := Render(baseReq(map[string]any{
			"enabled":            true,
			"cert_chain_path":    "/certs/chain.pem",
			"cert_key_path":      "/certs/key.pem",
			"gateway_host_cidrs": []string{"192.0.2.2/32"},
			"endpoints": []map[string]any{{
				"tag":          "ra-home",
				"protocol":     "anytls",
				"listen_port":  4446,
				"bind_address": "198.51.100.4",
				"users":        []map[string]any{{"name": "ra-u-admin", "secret": "anytls-secret-0123456789"}},
				"scope":        "lan_only",
				"lan_cidrs":    []string{"192.0.2.0/24"},
			}},
		}, nil))
		if err != nil {
			t.Fatalf("render failed: %v", err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal([]byte(out.Content), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Route.Rules[0]["ip_cidr"] == nil || doc.Route.Rules[0]["action"] != "reject" {
			t.Fatalf("expected rules[0] protected reject when default off, got %+v", doc.Route.Rules[0])
		}
		if doc.Route.Rules[1]["domain_regex"] == nil || doc.Route.Rules[1]["action"] != "reject" {
			t.Fatalf("expected rules[1] domain_regex reject when default off, got %+v", doc.Route.Rules[1])
		}
		for _, r := range doc.Route.Rules {
			if r["network"] == "tcp" && r["outbound"] == "ra-lan" {
				t.Fatalf("unexpected host mgmt TCP rule when allowed_gateway_ports is empty: %+v", r)
			}
		}
	})

	t.Run("opt-in TCP host allowlist IPv4 and IPv6 with per-endpoint isolation", func(t *testing.T) {
		raw, err := Render(baseReq(map[string]any{
			"enabled":                 true,
			"cert_chain_path":         "/certs/chain.pem",
			"cert_key_path":           "/certs/key.pem",
			"gateway_host_cidrs":      []string{"192.0.2.2/32", "2001:db8::2/128"},
			"forbidden_gateway_ports": []int{9199},
			"endpoints": []map[string]any{
				{
					"tag":                   "ra-home-v4",
					"protocol":              "anytls",
					"listen_port":           4446,
					"bind_address":          "198.51.100.4",
					"users":                 []map[string]any{{"name": "ra-u-admin", "secret": "anytls-secret-0123456789"}},
					"scope":                 "lan_direct_exit",
					"lan_cidrs":             []string{"192.0.2.0/24"},
					"allowed_gateway_ports": []int{8080, 22, 8080},
				},
				{
					"tag":                   "ra-home-v6",
					"protocol":              "trojan",
					"listen_port":           4447,
					"bind_address":          "2001:db8::4",
					"users":                 []map[string]any{{"name": "ra-u-guest", "secret": "trojan-secret-0123456789"}},
					"scope":                 "lan_only",
					"lan_cidrs":             []string{"2001:db8::/64"},
					"allowed_gateway_ports": []int{},
				},
			},
		}, nil))
		if err != nil {
			t.Fatalf("render failed: %v", err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal([]byte(out.Content), &doc); err != nil {
			t.Fatal(err)
		}
		rules := doc.Route.Rules
		if rules[0]["action"] != "reject" || rules[0]["domain_regex"] == nil {
			t.Fatalf("expected rules[0] domain_regex reject before host allowlist, got %+v", rules[0])
		}
		if rules[1]["network"] != "tcp" || rules[1]["outbound"] != "ra-lan" || rules[1]["ip_version"] != float64(4) {
			t.Fatalf("expected rules[1] IPv4 TCP host allowlist, got %+v", rules[1])
		}
		if gotPorts, _ := json.Marshal(rules[1]["port"]); string(gotPorts) != "[22,8080]" {
			t.Fatalf("expected sorted/deduped ports [22,8080], got %s", gotPorts)
		}
		if gotCIDRs, _ := json.Marshal(rules[1]["ip_cidr"]); string(gotCIDRs) != `["192.0.2.2/32","198.51.100.4/32"]` {
			t.Fatalf("unexpected IPv4 host CIDRs: %s", gotCIDRs)
		}
		if rules[2]["network"] != "tcp" || rules[2]["outbound"] != "ra-lan" || rules[2]["ip_version"] != float64(6) {
			t.Fatalf("expected rules[2] IPv6 TCP host allowlist, got %+v", rules[2])
		}
		if gotCIDRs, _ := json.Marshal(rules[2]["ip_cidr"]); string(gotCIDRs) != `["2001:db8::2/128"]` {
			t.Fatalf("unexpected IPv6 host CIDRs: %s", gotCIDRs)
		}
		if rules[3]["action"] != "reject" || rules[3]["ip_cidr"] == nil {
			t.Fatalf("expected rules[3] protected reject after mgmt rules, got %+v", rules[3])
		}
		protJSON, _ := json.Marshal(rules[3]["ip_cidr"])
		for _, want := range []string{"192.0.2.2/32", "198.51.100.4/32", "2001:db8::2/128", "2001:db8::4/128", "127.0.0.0/8", "169.254.169.254/32"} {
			if !strings.Contains(string(protJSON), want) {
				t.Fatalf("protected reject missing %s: %s", want, protJSON)
			}
		}
	})

	t.Run("render-side dual blacklist rejects all forbidden ports", func(t *testing.T) {
		for _, badPort := range []any{53, 1053, 7890, 7895, 9095, 9999, 7893, 4446, 4447, 9199, 0, 65536, "8080"} {
			_, err := Render(baseReq(map[string]any{
				"enabled":                 true,
				"cert_chain_path":         "/certs/chain.pem",
				"cert_key_path":           "/certs/key.pem",
				"gateway_host_cidrs":      []string{"192.0.2.2/32"},
				"forbidden_gateway_ports": []int{9199},
				"endpoints": []map[string]any{
					{
						"tag":                   "ra-home",
						"protocol":              "anytls",
						"listen_port":           4446,
						"bind_address":          "198.51.100.4",
						"users":                 []map[string]any{{"name": "ra-u-admin", "secret": "anytls-secret-0123456789"}},
						"scope":                 "lan_only",
						"lan_cidrs":             []string{"192.0.2.0/24"},
						"allowed_gateway_ports": []any{badPort},
					},
					{
						"tag":          "ra-peer",
						"protocol":     "trojan",
						"listen_port":  4447,
						"bind_address": "198.51.100.5",
						"users":        []map[string]any{{"name": "ra-u-peer", "secret": "trojan-secret-0123456789"}},
						"scope":        "lan_only",
						"lan_cidrs":    []string{"192.0.2.0/24"},
					},
				},
			}, nil))
			if err == nil {
				t.Fatalf("expected forbidden/invalid gateway port %v to fail render", badPort)
			}
		}
	})

	t.Run("invalid gateway_host_cidrs fail closed", func(t *testing.T) {
		for _, badHost := range []string{
			"127.0.0.1/32", "::1/128", "169.254.169.254/32", "fe80::1/128",
			"ff02::1/128", "::ffff:192.0.2.2/128", "198.18.0.1/32",
			"192.0.2.0/24", "0.0.0.0/32", "fd00:ec2::254/128",
		} {
			_, err := Render(baseReq(map[string]any{
				"enabled":            true,
				"cert_chain_path":    "/certs/chain.pem",
				"cert_key_path":      "/certs/key.pem",
				"gateway_host_cidrs": []string{badHost},
				"endpoints": []map[string]any{{
					"tag":                   "ra-home",
					"protocol":              "anytls",
					"listen_port":           4446,
					"bind_address":          "198.51.100.4",
					"users":                 []map[string]any{{"name": "ra-u-admin", "secret": "anytls-secret-0123456789"}},
					"scope":                 "lan_only",
					"lan_cidrs":             []string{"192.0.2.0/24"},
					"allowed_gateway_ports": []int{8080},
				}},
			}, nil))
			if err == nil {
				t.Fatalf("expected invalid gateway_host_cidrs %q to fail render", badHost)
			}
		}
	})

	t.Run("checkManagedACL tamper matrix rejects every invariant violation", func(t *testing.T) {
		raw, err := Render(baseReq(map[string]any{
			"enabled":                 true,
			"cert_chain_path":         "/certs/chain.pem",
			"cert_key_path":           "/certs/key.pem",
			"gateway_host_cidrs":      []string{"192.0.2.2/32"},
			"forbidden_gateway_ports": []int{9199},
			"endpoints": []map[string]any{{
				"tag":                   "ra-home",
				"protocol":              "anytls",
				"listen_port":           4446,
				"bind_address":          "198.51.100.4",
				"users":                 []map[string]any{{"name": "ra-u-admin", "secret": "anytls-secret-0123456789"}},
				"scope":                 "lan_only",
				"lan_cidrs":             []string{"192.0.2.0/24"},
				"allowed_gateway_ports": []int{22, 8080},
			}},
		}, nil))
		if err != nil {
			t.Fatalf("baseline render failed: %v", err)
		}
		var out struct{ Content string }
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		parseDoc := func() obj {
			v, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
			if err != nil {
				t.Fatal(err)
			}
			return asObj(v)
		}
		runCheck := func(doc obj) (panicked bool) {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			checkManagedACL(doc, []string{"ra-home"}, false, 5, []string{"192.0.2.2/32"}, map[int]bool{9199: true}, []endpoint{{tag: "ra-home"}}, "")
			return false
		}
		if runCheck(parseDoc()) {
			t.Fatal("expected clean rendered doc to pass checkManagedACL")
		}
		cases := []struct {
			name   string
			tamper func(doc obj)
		}{
			{"udp network", func(doc obj) { doc.sub("route").objects("rules")[1].set("network", "udp") }},
			{"missing network", func(doc obj) { doc.sub("route").objects("rules")[1].del("network") }},
			{"missing auth_user", func(doc obj) { doc.sub("route").objects("rules")[1].del("auth_user") }},
			{"unknown auth_user", func(doc obj) { doc.sub("route").objects("rules")[1].set("auth_user", []any{"ra-u-other"}) }},
			{"host removed from protected", func(doc obj) {
				r := doc.sub("route").objects("rules")[2]
				var kept []any
				for _, c := range r.arr("ip_cidr") {
					if str(c) != "192.0.2.2/32" {
						kept = append(kept, c)
					}
				}
				r.set("ip_cidr", kept)
			}},
			{"uncontrolled host IP", func(doc obj) { doc.sub("route").objects("rules")[1].set("ip_cidr", []any{"192.0.2.99/32"}) }},
			{"loopback host IP", func(doc obj) { doc.sub("route").objects("rules")[1].set("ip_cidr", []any{"127.0.0.1/32"}) }},
			{"subnet instead of host /32", func(doc obj) { doc.sub("route").objects("rules")[1].set("ip_cidr", []any{"192.0.2.0/24"}) }},
			{"blacklisted port 7895", func(doc obj) { doc.sub("route").objects("rules")[1].set("port", []any{float64(7895)}) }},
			{"blacklisted inbound port 4446", func(doc obj) { doc.sub("route").objects("rules")[1].set("port", []any{float64(4446)}) }},
			{"blacklisted extra port 9199", func(doc obj) { doc.sub("route").objects("rules")[1].set("port", []any{float64(9199)}) }},
			{"wrong outbound ra-exit", func(doc obj) { doc.sub("route").objects("rules")[1].set("outbound", "ra-exit") }},
			{"domain_regex moved after mgmt rule", func(doc obj) {
				rs := doc.sub("route").objects("rules")
				rs[0], rs[1] = rs[1], rs[0]
				doc.sub("route").set("rules", rs)
			}},
			{"injected domain_suffix matcher", func(doc obj) { doc.sub("route").objects("rules")[1].set("domain_suffix", []any{"example.test"}) }},
		}
		for _, tc := range cases {
			doc := parseDoc()
			tc.tamper(doc)
			if !runCheck(doc) {
				t.Fatalf("tamper case %q escaped checkManagedACL", tc.name)
			}
		}
	})
}

func TestRemoteAccessAllowDomainTargets(t *testing.T) {
	makeReq := func(compat map[string]any, dnsServers map[string]any, ra map[string]any) []byte {
		if compat == nil {
			compat = map[string]any{
				"semver":           "1.14.9",
				"source":           "detected",
				"detected_version": "1.14.9",
				"tags_known":       true,
				"tags":             []string{"with_quic"},
			}
		}
		if dnsServers == nil {
			dnsServers = map[string]any{
				"public": map[string]any{"type": "udp", "server": "1.1.1.1"},
			}
		}
		b, err := json.Marshal(map[string]any{
			"compat": compat,
			"config": map[string]any{
				"dns": map[string]any{
					"servers": dnsServers,
					"final":   "public",
				},
			},
			"overlay": map[string]any{
				"inbounds": []map[string]any{
					{"type": "tproxy", "tag": "tp", "listen": "::", "listen_port": 7893},
				},
			},
			"remote_access": ra,
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("default off produces identical ACL with zero resolve rules", func(t *testing.T) {
		raOmitted := map[string]any{
			"enabled":         true,
			"cert_chain_path": "/certs/chain.pem",
			"cert_key_path":   "/certs/key.pem",
			"endpoints": []map[string]any{{
				"tag":          "ra-home",
				"protocol":     "trojan",
				"listen_port":  4446,
				"bind_address": "198.51.100.4",
				"users":        []map[string]any{{"name": "ra-u-admin", "secret": "trojan-secret-0123456789"}},
				"scope":        "lan_direct_exit",
				"lan_cidrs":    []string{"192.0.2.0/24"},
			}},
		}
		raFalse := map[string]any{
			"enabled":         true,
			"cert_chain_path": "/certs/chain.pem",
			"cert_key_path":   "/certs/key.pem",
			"endpoints": []map[string]any{{
				"tag":                  "ra-home",
				"protocol":             "trojan",
				"listen_port":          4446,
				"bind_address":         "198.51.100.4",
				"users":                []map[string]any{{"name": "ra-u-admin", "secret": "trojan-secret-0123456789"}},
				"scope":                "lan_direct_exit",
				"lan_cidrs":            []string{"192.0.2.0/24"},
				"allow_domain_targets": false,
			}},
		}
		r1, err := Render(makeReq(nil, nil, raOmitted))
		if err != nil {
			t.Fatal(err)
		}
		r2, err := Render(makeReq(nil, nil, raFalse))
		if err != nil {
			t.Fatal(err)
		}
		if string(r1) != string(r2) {
			t.Fatalf("omitted vs false allow_domain_targets output diverged:\n%s\nvs\n%s", r1, r2)
		}
		if strings.Contains(string(r1), `"action": "resolve"`) || strings.Contains(string(r1), `"action":"resolve"`) {
			t.Fatalf("unexpected resolve action when default off: %s", r1)
		}
	})

	t.Run("rejects lan_only and non-bool allow_domain_targets", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			scope string
			val   any
		}{
			{"lan_only true", "lan_only", true},
			{"string true", "lan_direct_exit", "true"},
			{"number 1", "lan_direct_exit", 1},
		} {
			_, err := Render(makeReq(nil, nil, map[string]any{
				"enabled":         true,
				"cert_chain_path": "/certs/chain.pem",
				"cert_key_path":   "/certs/key.pem",
				"endpoints": []map[string]any{{
					"tag":                  "ra-home",
					"protocol":             "trojan",
					"listen_port":          4446,
					"bind_address":         "198.51.100.4",
					"users":                []map[string]any{{"name": "ra-u-admin", "secret": "trojan-secret-0123456789"}},
					"scope":                tc.scope,
					"lan_cidrs":            []string{"192.0.2.0/24"},
					"allow_domain_targets": tc.val,
				}},
			}))
			if err == nil {
				t.Fatalf("case %q expected render error, got nil", tc.name)
			}
		}
	})

	t.Run("version Fail-Closed matrix blocks unknown, fallback, safe_baseline_112, unprobed manual_override, and <1.12.0", func(t *testing.T) {
		badCompats := []struct {
			name string
			c    map[string]any
		}{
			{"empty", map[string]any{}},
			{"unknown", map[string]any{"semver": "unknown", "source": "unknown"}},
			{"1.11.15", map[string]any{"semver": "1.11.15", "source": "detected", "detected_version": "1.11.15"}},
			{"safe_baseline_112", map[string]any{"semver": "1.12.0", "source": "safe_baseline_112"}},
			{"fallback", map[string]any{"semver": "1.12.0", "source": "fallback"}},
			{"unprobed manual_override", map[string]any{"semver": "1.14.9", "source": "manual_override", "detected_version": ""}},
		}
		ra := map[string]any{
			"enabled":         true,
			"cert_chain_path": "/certs/chain.pem",
			"cert_key_path":   "/certs/key.pem",
			"endpoints": []map[string]any{{
				"tag":                  "ra-exit-dom",
				"protocol":             "trojan",
				"listen_port":          4446,
				"bind_address":         "198.51.100.4",
				"users":                []map[string]any{{"name": "ra-u-admin", "secret": "trojan-secret-0123456789"}},
				"scope":                "lan_direct_exit",
				"lan_cidrs":            []string{"192.0.2.0/24"},
				"allow_domain_targets": true,
			}},
		}
		for _, tc := range badCompats {
			raw, err := Render(makeReq(tc.c, nil, ra))
			if err != nil {
				t.Fatalf("%s: unexpected hard error: %v", tc.name, err)
			}
			var out struct {
				Content string `json:"content"`
				Meta    struct {
					Degradations []struct {
						CapabilityID string `json:"capability_id"`
						Action       string `json:"action"`
					} `json:"degradations"`
				} `json:"meta"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, d := range out.Meta.Degradations {
				if d.CapabilityID == "remote_access_exit_domain_version" && d.Action == "block_with_warning" {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: expected block_with_warning remote_access_exit_domain_version, got %+v", tc.name, out.Meta.Degradations)
			}
			if strings.Contains(out.Content, `"resolve"`) {
				t.Fatalf("%s: Fail-Closed violation: emitted resolve rule despite version block", tc.name)
			}
		}
	})

	t.Run("DNS Fail-Closed matrix rejects fakeip, local, proxy detour, loopback, fakeip IP, gateway IP, and broken resolver chain", func(t *testing.T) {
		ra := map[string]any{
			"enabled":            true,
			"cert_chain_path":    "/certs/chain.pem",
			"cert_key_path":      "/certs/key.pem",
			"gateway_host_cidrs": []string{"192.0.2.10/32"},
			"endpoints": []map[string]any{{
				"tag":                  "ra-exit-dom",
				"protocol":             "trojan",
				"listen_port":          4446,
				"bind_address":         "198.51.100.4",
				"users":                []map[string]any{{"name": "ra-u-admin", "secret": "trojan-secret-0123456789"}},
				"scope":                "lan_direct_exit",
				"lan_cidrs":            []string{"192.0.2.0/24"},
				"allow_domain_targets": true,
			}},
		}
		badDNS := []struct {
			name string
			srvs map[string]any
		}{
			{"only fakeip", map[string]any{"fake": map[string]any{"type": "fakeip", "inet4_range": "198.18.0.0/15"}}},
			{"only local", map[string]any{"sys": map[string]any{"type": "local"}}},
			{"proxy detoured", map[string]any{"remote": map[string]any{"type": "udp", "server": "1.1.1.1", "detour": "GLOBAL"}}},
			{"loopback IP", map[string]any{"loop": map[string]any{"type": "udp", "server": "127.0.0.1"}}},
			{"fakeip IP", map[string]any{"fip": map[string]any{"type": "udp", "server": "198.18.0.1"}}},
			{"gateway host IP", map[string]any{"gw": map[string]any{"type": "udp", "server": "192.0.2.10"}}},
			{"domain without domain_resolver", map[string]any{"doh": map[string]any{"type": "https", "server": "dns.alidns.com"}}},
		}
		for _, tc := range badDNS {
			raw, err := Render(makeReq(nil, tc.srvs, ra))
			if err != nil {
				t.Fatalf("%s: unexpected hard error: %v", tc.name, err)
			}
			var out struct {
				Content string `json:"content"`
				Meta    struct {
					Degradations []struct {
						CapabilityID string `json:"capability_id"`
						Action       string `json:"action"`
					} `json:"degradations"`
				} `json:"meta"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, d := range out.Meta.Degradations {
				if d.CapabilityID == "remote_access_exit_domain_dns_unavailable" && d.Action == "block_with_warning" {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: expected block_with_warning remote_access_exit_domain_dns_unavailable, got %+v", tc.name, out.Meta.Degradations)
			}
			if strings.Contains(out.Content, `"resolve"`) {
				t.Fatalf("%s: Fail-Closed violation: emitted resolve rule without valid DNS", tc.name)
			}
		}

		// Valid domain-based DoH backed by IP domain_resolver succeeds!
		goodDNS := map[string]any{
			"boot":   map[string]any{"type": "udp", "server": "223.5.5.5"},
			"public": map[string]any{"type": "https", "server": "dns.alidns.com", "domain_resolver": "boot"},
		}
		raw, err := Render(makeReq(nil, goodDNS, ra))
		if err != nil {
			t.Fatalf("good DoH chain failed: %v", err)
		}
		var out struct {
			Meta struct {
				Degradations []any `json:"degradations"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Meta.Degradations) != 0 {
			t.Fatalf("good DoH chain produced unexpected degradations: %+v", out.Meta.Degradations)
		}
		if !HasStrictDirectExitDNS(map[string]any{"dns": map[string]any{"servers": goodDNS}}, []string{"192.0.2.10/32"}) {
			t.Fatal("HasStrictDirectExitDNS expected true for valid DoH chain")
		}
		if HasStrictDirectExitDNS(map[string]any{"dns": map[string]any{"servers": badDNS[0].srvs}}, []string{"192.0.2.10/32"}) {
			t.Fatal("HasStrictDirectExitDNS expected false for fakeip-only DNS")
		}
	})

	t.Run("multi-endpoint coexistence ordering and checkManagedACL tamper matrix", func(t *testing.T) {
		raw, err := Render(makeReq(nil, nil, map[string]any{
			"enabled":            true,
			"cert_chain_path":    "/certs/chain.pem",
			"cert_key_path":      "/certs/key.pem",
			"gateway_host_cidrs": []string{"192.0.2.10/32"},
			"endpoints": []map[string]any{
				{
					"tag":          "ra-lan-only",
					"protocol":     "trojan",
					"listen_port":  4446,
					"bind_address": "198.51.100.4",
					"users":        []map[string]any{{"name": "ra-u-a", "secret": "trojan-secret-0123456789"}},
					"scope":        "lan_only",
					"lan_cidrs":    []string{"192.168.1.0/24"},
				},
				{
					"tag":                   "ra-exit-dom",
					"protocol":              "anytls",
					"listen_port":           4447,
					"bind_address":          "198.51.100.5",
					"users":                 []map[string]any{{"name": "ra-u-b", "secret": "anytls-secret-0123456789"}},
					"scope":                 "lan_direct_exit",
					"lan_cidrs":             []string{"172.28.10.0/24"},
					"allowed_gateway_ports": []int{8080},
					"allow_domain_targets":  true,
				},
				{
					"tag":                  "ra-exit-nodom",
					"protocol":             "trojan",
					"listen_port":          4448,
					"bind_address":         "198.51.100.6",
					"users":                []map[string]any{{"name": "ra-u-c", "secret": "trojan-secret-9876543210"}},
					"scope":                "lan_direct_exit",
					"lan_cidrs":            []string{"172.28.90.0/24"},
					"allow_domain_targets": false,
				},
			},
		}))
		if err != nil {
			t.Fatalf("multi-endpoint render failed: %v", err)
		}
		var out struct {
			Content string `json:"content"`
			Meta    struct {
				Degradations []any `json:"degradations"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Meta.Degradations) != 0 {
			t.Fatalf("unexpected degradations: %+v", out.Meta.Degradations)
		}
		parseDoc := func() obj {
			v, err := decode(json.NewDecoder(strings.NewReader(out.Content)), 0)
			if err != nil {
				t.Fatal(err)
			}
			return asObj(v)
		}
		doc0 := parseDoc()
		rules := doc0.sub("route").objects("rules")
		// Expected managed prefix order (14 rules):
		// [0] strictNoDomainTags ([ra-lan-only, ra-exit-nodom]) domain_regex reject
		// [1] exitDomainTags ([ra-exit-dom]) udp domain_regex reject
		// [2] ra-exit-dom mgmt TCP allowlist (192.0.2.10/32, 198.51.100.5/32 :8080 -> ra-lan)
		// [3] managed protected reject
		// [4] ra-lan-only ra-lan
		// [5] ra-exit-dom ra-lan
		// [6] ra-exit-nodom ra-lan
		// [7] ra-exit-dom TCP resolve (server=public, strategy=ipv4_only, disable_cache=true)
		// [8] ra-exit-dom exitDeny reject
		// [9] ra-exit-dom ip_is_private reject
		// [10] ra-exit-dom ip_version=4 ra-exit
		// [11] ra-exit-dom network=tcp ra-exit
		// [12] ra-exit-nodom ip_is_private reject
		// [13] ra-exit-nodom ip_version=4 ra-exit
		// [14] managed catch-all reject
		managedCount := 15
		if rules[0].s("action") != "reject" || rules[1].s("network") != "udp" || rules[2].s("network") != "tcp" || rules[7].s("action") != "resolve" || rules[14].s("action") != "reject" {
			t.Fatalf("unexpected multi-endpoint ACL layout: rules[0]=%v rules[1]=%v rules[2]=%v rules[7]=%v rules[14]=%v", rules[0], rules[1], rules[2], rules[7], rules[14])
		}
		active := []endpoint{
			{tag: "ra-lan-only", lanCIDRs: []string{"192.168.1.0/24"}},
			{tag: "ra-exit-dom", exit: true, exitDomain: true, lanCIDRs: []string{"172.28.10.0/24"}},
			{tag: "ra-exit-nodom", exit: true, exitDomain: false, lanCIDRs: []string{"172.28.90.0/24"}},
		}
		runCheck := func(doc obj) (panicked bool) {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			checkManagedACL(doc, []string{"ra-lan-only", "ra-exit-dom", "ra-exit-nodom"}, true, managedCount, []string{"192.0.2.10/32"}, nil, active, "public")
			return false
		}
		if runCheck(parseDoc()) {
			t.Fatal("clean multi-endpoint doc failed checkManagedACL")
		}

		tampers := []struct {
			name   string
			mutate func(doc obj)
		}{
			{"missing disable_cache", func(doc obj) { doc.sub("route").objects("rules")[7].del("disable_cache") }},
			{"wrong resolve strategy", func(doc obj) { doc.sub("route").objects("rules")[7].set("strategy", "prefer_ipv4") }},
			{"fakeip resolve server", func(doc obj) {
				doc.sub("dns").objects("servers")[0].set("type", "fakeip")
			}},
			{"ra-lan moved after resolve", func(doc obj) {
				rs := doc.sub("route").objects("rules")
				rs[5], rs[7] = rs[7], rs[5]
				doc.sub("route").set("rules", rs)
			}},
			{"missing exitDeny ::/0", func(doc obj) {
				r := doc.sub("route").objects("rules")[8]
				var kept []any
				for _, c := range r.arr("ip_cidr") {
					if str(c) != "::/0" {
						kept = append(kept, c)
					}
				}
				r.set("ip_cidr", kept)
			}},
			{"missing exit ip_is_private", func(doc obj) { doc.sub("route").objects("rules")[9].del("ip_is_private") }},
			{"ra-exit overlaps lan_cidrs", func(doc obj) { doc.sub("route").objects("rules")[10].set("ip_cidr", []any{"172.28.10.0/24"}) }},
			{"ra-exit contains 0.0.0.0/0", func(doc obj) { doc.sub("route").objects("rules")[11].set("ip_cidr", []any{"0.0.0.0/0"}) }},
			{"ra-exit contains domain_regex", func(doc obj) { doc.sub("route").objects("rules")[11].set("domain_regex", []any{".+"}) }},
			{"missing udp domain reject", func(doc obj) { doc.sub("route").objects("rules")[1].set("network", "tcp") }},
		}
		for _, tc := range tampers {
			doc := parseDoc()
			tc.mutate(doc)
			if !runCheck(doc) {
				t.Fatalf("tamper case %q escaped checkManagedACL", tc.name)
			}
		}
	})
}
