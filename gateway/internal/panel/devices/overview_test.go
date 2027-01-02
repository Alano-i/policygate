package devices

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestPermanentRuleOverview(t *testing.T) {
	clash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"connections":[]}`)
	}))
	defer clash.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayAPIURL: clash.URL}}
	reg := New(&api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)})
	reg.clients = map[string]M{
		"192.168.1.50": {"hostname": "tv", "mac": "aa:bb:cc:dd:ee:ff"},
		"192.168.1.51": {"hostname": "tv", "mac": "11:22:33:44:55:66"},
		"192.168.1.52": {"hostname": "laptop"},
		"192.168.1.53": {"hostname": "phone"},
	}
	rule := func(ip, scope, outbound string) M {
		return M{"scope": scope, "outbound": outbound, "match": M{"source_ip_cidr": []string{ip}}}
	}
	rules := []M{
		{"match": M{"source_ip_cidr": []string{"192.168.1.50/31"}, "source_hostname": []string{"TV"}, "domain": []string{"tv.example"}}, "outbound": "TW"},
		{"match": M{"source_ip_cidr": []string{"192.168.1.50/31"}, "source_mac_address": []string{"AA:BB:CC:DD:EE:FF"}, "source_hostname": []string{"unused", "TV"}}, "scope": "non_direct", "outbound": "US"},
		rule("192.168.1.50/32", "non_direct", "JP"),
		{"match": M{"source_ip_cidr": []string{}, "source_hostname": []string{"tv"}, "port": []int{443}}, "outbound": "REJECT"},
		{"enabled": false, "match": M{"source_ip_cidr": []string{"192.168.1.0/24"}}, "outbound": "disabled"},
		rule("192.168.1.52", "non_direct", "JP"),
		rule("192.168.1.52", "", "DIRECT"),
		rule("192.168.1.52", "all", "US"),
		{"match": M{"source_ip_cidr": []string{"192.168.1.53"}, "source_hostname": []string{"laptop"}}, "outbound": "wrong-host"},
		{"match": M{"source_ip_cidr": []string{"192.168.1.51"}, "source_mac_address": []string{"aa:bb:cc:dd:ee:ff"}}, "outbound": "wrong-ip"},
		{"match": M{"source_ip_cidr": []string{}}, "outbound": "no-source"},
	}
	if err := store.WriteJSON(filepath.Join(st.DataDir, "live/rules.json"), M{"client_routes": rules}); err != nil {
		t.Fatal(err)
	}
	center := &Center{DeviceRegistry: reg, Gateway: func() Gateway { return Gateway{} }}
	mux := http.NewServeMux()
	center.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/devices/overview", nil))
	var out M
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || api.Int(api.Obj(out["summary"])["permanent_ruled"]) != 3 {
		t.Fatal(w.Code, w.Body.String())
	}
	rows := map[string]M{}
	for _, item := range api.Arr(out["devices"]) {
		d := api.Obj(item)
		rows[api.S(d, "ip")] = d
	}
	for _, tc := range []struct {
		ip, scope, outbound string
		count               int
	}{
		{"192.168.1.50", "non_direct", "US", 4},
		{"192.168.1.51", "conditional", "", 2},
		{"192.168.1.52", "all", "🎯 全球直连", 3},
		{"192.168.1.53", "", "", 0},
	} {
		d := rows[tc.ip]
		_, hasOutbound := d["permanent_outbound"]
		if d["permanent_scope"] != tc.scope || d["permanent_rule_count"] != float64(tc.count) ||
			hasOutbound != (tc.outbound != "") || api.S(d, "permanent_outbound") != tc.outbound {
			t.Errorf("want %+v, got %v", tc, d)
		}
	}
}
