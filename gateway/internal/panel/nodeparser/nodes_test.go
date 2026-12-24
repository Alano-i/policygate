package nodeparser

import (
	"path/filepath"
	"slices"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func TestRecordsKeepHistoricalNamesAndMatchPublishedTags(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &api.State{PolicyStore: st}
	write := func(file, data string) {
		t.Helper()
		if e := store.AtomicWrite(filepath.Join(st.SecretsDir, file), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	write("nodes.json", `{"nodes":[
		{"outbound":{"tag":"edge"}},
		{"enabled":false,"outbound":{"tag":"edge #2"},"tags":["historical"]},
		{"outbound":{"tag":"edge"},"tier":"premium"}
	]}`)
	write("subscriptions.json", `{"subscriptions":[{"id":"feed","name":"Demo Feed","tier":"invalid","tags":["extra","extra"]}]}`)
	write(Cache("feed"), `[{"tag":"edge"},{"tag":"via","detour":"edge"}]`)
	records := Records(s)
	if len(records) != 5 || records[1]["enabled"] != false || !slices.Equal(api.Strings(records[1]["tags"]), []string{"historical"}) {
		t.Fatal("missing disabled record")
	}
	for i, tag := range []string{"edge", "edge #2", "edge #2", "edge #3", "via"} {
		if api.Obj(records[i]["outbound"])["tag"] != tag {
			t.Fatalf("record %d expected %q", i, tag)
		}
	}
	if records[3]["tier"] != "bulk" || !slices.Equal(api.Strings(records[3]["tags"]), []string{"sub:demo-feed", "extra"}) {
		t.Fatal("unexpected subscription metadata")
	}
	out, err := Snapshot(s)
	if err != nil || len(out) != 4 || out[3]["detour"] != "edge #3" {
		t.Fatal("published detour mismatch", err)
	}
	for i, tag := range []string{"edge", "edge #2", "edge #3", "via"} {
		if out[i]["tag"] != tag {
			t.Fatalf("published outbound %d expected %q", i, tag)
		}
	}
	write(Cache("feed"), "{")
	if len(Records(s)) != 3 {
		t.Fatal("damaged cache discarded manual labels")
	}
	if out, err := Snapshot(s); err == nil || out != nil {
		t.Fatal("damaged cache allowed partial publish")
	}
}

func TestVLESSClientCompatMatchesSurgeRules(t *testing.T) {
	realityURI := "vless://2cae91b3-f85c-433b-88ee-a002b9ed6d61@198.51.100.10:6487?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4&sid=01ab&type=tcp#Ali-HK-vless"
	parsed := Parse(realityURI)
	if parsed == nil {
		t.Fatal("failed to parse vless reality URI")
	}
	masked := Mask(parsed, []string{"香港"})
	compat := api.Obj(masked["client_compat"])
	if compat["singbox"] != true || compat["clash"] != true || compat["surge"] != true {
		t.Fatalf("expected vless-reality to be compatible with all clients, got %v", compat)
	}

	cases := []struct {
		name string
		node api.M
		want bool
	}{
		{
			name: "ws-tls",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls":       api.M{"enabled": true, "server_name": "a.example"},
				"transport": api.M{"type": "ws", "path": "/ws"},
			},
			want: true,
		},
		{
			name: "grpc-tls",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls":       api.M{"enabled": true, "server_name": "a.example"},
				"transport": api.M{"type": "grpc", "service_name": "rpc"},
			},
			want: true,
		},
		{
			name: "grpc-without-tls",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u",
				"transport": api.M{"type": "grpc", "service_name": "rpc"},
			},
			want: false,
		},
		{
			name: "ws-with-reality",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls":       api.M{"enabled": true, "reality": api.M{"enabled": true, "public_key": "pbk"}},
				"transport": api.M{"type": "ws"},
			},
			want: false,
		},
		{
			name: "vision-over-ws",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u", "flow": "xtls-rprx-vision",
				"tls":       api.M{"enabled": true},
				"transport": api.M{"type": "ws"},
			},
			want: false,
		},
		{
			name: "reality-missing-pbk",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls": api.M{"enabled": true, "reality": api.M{"enabled": true}},
			},
			want: false,
		},
		{
			name: "uppercase-type-and-transport",
			node: api.M{
				"type": "VLESS", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls":       api.M{"enabled": true},
				"transport": api.M{"type": "GRPC", "service_name": "rpc"},
			},
			want: true,
		},
		{
			name: "comma-injection-rejected",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 443, "uuid": "u",
				"tls": api.M{"enabled": true, "server_name": "a.example, tfo=true"},
			},
			want: false,
		},
		{
			name: "missing-server-rejected",
			node: api.M{
				"type": "vless", "server": "   ", "server_port": 443, "uuid": "u",
			},
			want: false,
		},
		{
			name: "invalid-port-rejected",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": 70000, "uuid": "u",
			},
			want: false,
		},
		{
			name: "non-numeric-port-rejected",
			node: api.M{
				"type": "vless", "server": "a.example", "server_port": "443bad", "uuid": "u",
			},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Compat(tc.node)["surge"] == true
			if got != tc.want {
				t.Fatalf("Compat(%s)[surge] = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
