package render

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const clientRouteJob = `{
	"compat":"VERSION",
	"proxies":[{"type":"socks","tag":"us","server":"192.0.2.1","server_port":443}],
	"config":{
		"settings":{"block_quic":true},
		"client_routes":[
			{"scope":"non_direct","match":{"source_ip_cidr":["192.168.1.50/32"]},"outbound":"us"},
			{"match":{"source_ip_cidr":["192.168.1.51/32"]},"to":"us"},
			{"scope":"non_direct","match":{"source_ip_cidr":["192.168.1.52/32"]},"to":"DIRECT"},
			{"scope":"all","match":{"source_ip_cidr":["192.168.1.53/32"]},"to":"REJECT"},
			{"scope":"non_direct","match":{"source_ip_cidr":["192.168.1.54/32"]},"to":"REJECT"},
			{"scope":"non_direct","match":{"source_ip_cidr":["192.168.1.50/32"],"source_mac_address":["AA:BB:CC:DD:EE:FF"],"source_hostname":["tv"],"geosite":["netflix","cn"],"rule_set":["geosite-netflix","user-direct"]},"to":"us"},
			{"match":{"source_ip_cidr":["192.168.1.51/32"],"domain":["a.test"],"domain_suffix":["b.test"],"ip_cidr":["203.0.113.0/24"],"port":[443],"port_range":["8000:8080"],"network":"tcp"},"to":"REJECT"},
			{"enabled":false,"match":{"source_ip_cidr":["192.168.1.52/32"],"geosite":["unused"]},"to":"us"}
		],
		"rules":[
			{"type":"inline","tag":"user-direct","domain_suffix":["a.example"],"outbound":"🎯 全球直连"},
			{"type":"geosite","category":"youtube","outbound":"us"},
			{"type":"geoip","category":"cn","outbound":"🎯 全球直连"},
			{"type":"geosite","category":"cn","outbound":"🎯 全球直连"},
			{"type":"geosite","category":"cn","outbound":"🎯 全球直连"},
			{"type":"custom","tag":"local-ips","behavior":"ipcidr","urls":{"singbox":"https://example.org/ip.srs"},"outbound":"🎯 全球直连"},
			{"type":"custom","tag":"local-domains","behavior":"domain","urls":{"singbox":"https://example.org/domain.srs"},"outbound":"🎯 全球直连"},
			{"type":"geoip-lite","category":"cn","outbound":"🎯 全球直连"},
			{"type":"advanced","network":"udp","port":[123],"outbound":"🎯 全球直连"},
			{"type":"geosite","category":"apple","port":[443],"outbound":"🎯 全球直连"}
		],
		"final":"us"
	}
}`

func TestClientRoutePriorityAndGuards(t *testing.T) {
	type rule = map[string]any
	for _, version := range []string{"1.12.25", "1.14.9"} {
		t.Run(version, func(t *testing.T) {
			doc, _ := renderSingboxDoc(t, strings.Replace(clientRouteJob, "VERSION", version, 1))
			route := doc["route"].(rule)
			modern := version == "1.14.9"
			if (route["find_neighbor"] == true) != modern || route["final"] != "us" {
				t.Fatal(route)
			}
			sets := []string{}
			for _, raw := range route["rule_set"].([]any) {
				sets = append(sets, raw.(rule)["tag"].(string))
			}
			if !slices.Equal(sets, strings.Fields("user-direct geosite-youtube geoip-cn geosite-cn local-ips local-domains geoip-lite-cn geosite-apple geosite-netflix")) {
				t.Fatal(sets)
			}
			rules := route["rules"].([]any)
			var clients, global []rule
			for i, raw := range rules {
				r := raw.(rule)
				if r["source_ip_cidr"] != nil {
					if len(global) != 0 || len(clients) == 0 && rules[i-1].(rule)["action"] != "reject" {
						t.Fatal("client rules must follow QUIC and precede global routes", rules)
					}
					clients = append(clients, r)
				} else if len(clients) > 0 {
					global = append(global, r)
				}
			}
			if len(clients) != 15 || len(global) != 10 || global[0]["rule_set"] != "user-direct" || global[1]["rule_set"] != "geosite-youtube" || global[9]["rule_set"] != "geosite-apple" {
				t.Fatal(rules)
			}
			check := func(i int, ip, jsonRule string) {
				t.Helper()
				var want rule
				if err := json.Unmarshal([]byte(jsonRule), &want); err != nil {
					t.Fatal(err)
				}
				want["source_ip_cidr"] = []any{ip + "/32"}
				if !reflect.DeepEqual(clients[i], want) {
					t.Fatalf("client rule %d: got %v, want %v", i, clients[i], want)
				}
			}
			neighbor := ""
			if modern {
				neighbor = `"source_mac_address":["aa:bb:cc:dd:ee:ff"],"source_hostname":["tv"],`
			}
			check(0, "192.168.1.50", `{`+neighbor+`"rule_set":["geosite-netflix","geosite-cn","user-direct"],"outbound":"us"}`)
			check(1, "192.168.1.51", `{"domain":["a.test"],"domain_suffix":["b.test"],"ip_cidr":["203.0.113.0/24"],"port":[443],"port_range":["8000:8080"],"network":"tcp","action":"reject"}`)
			check(2, "192.168.1.51", `{"outbound":"us"}`)
			check(3, "192.168.1.53", `{"action":"reject"}`)
			for start, ip := range map[int]string{4: "192.168.1.50", 10: "192.168.1.54"} {
				check(start, ip, `{"rule_set":["user-direct","geosite-cn","local-domains"],"outbound":"🎯 全球直连"}`)
				check(start+1, ip, `{"rule_set":["geoip-cn","local-ips","geoip-lite-cn"],"outbound":"🎯 全球直连"}`)
				check(start+2, ip, `{"network":"udp","port":[123],"outbound":"🎯 全球直连"}`)
				check(start+3, ip, `{"rule_set":"geosite-apple","port":[443],"outbound":"🎯 全球直连"}`)
			}
			check(8, "192.168.1.50", `{"outbound":"us"}`)
			check(9, "192.168.1.52", `{"outbound":"🎯 全球直连"}`)
			check(14, "192.168.1.54", `{"action":"reject"}`)
		})
	}
}

func TestClientRouteCompatibility(t *testing.T) {
	render := func(target, clients string) []byte {
		t.Helper()
		out, err := Render([]byte(`{"target":"` + target + `","config":{"client_routes":[` + clients + `]}}`))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const legacy = `{"match":{"source_ip_cidr":["192.0.2.0/24"]},"to":"DIRECT"}`
	if !bytes.Equal(render("singbox", legacy), render("singbox", `{"scope":"all",`+legacy[1:])) {
		t.Error("scope all changed legacy output")
	}
	for _, target := range []string{"clash", "surge"} {
		if !bytes.Equal(render(target, ""), render(target, `{"scope":"non_direct",`+legacy[1:]+`,{"match":{"source_hostname":["tv"],"geosite":["netflix"]},"to":"REJECT"}`)) {
			t.Errorf("%s affected by client_routes", target)
		}
	}
}
