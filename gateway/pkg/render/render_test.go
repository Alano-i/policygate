package render

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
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
