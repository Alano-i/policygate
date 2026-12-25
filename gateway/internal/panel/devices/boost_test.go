package devices

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestBoostInput(t *testing.T) {
	now := time.Now()
	options := []string{"group"}
	create := httptest.NewRequest("POST", "/", nil)
	body := func() M {
		return M{"source_ip": "192.168.1.4", "target_outbound": "group", "duration_minutes": float64(5)}
	}
	for key, bad := range map[string][]any{
		"source_ip":        {"", "0.0.0.0/0", "::/0", "192.168.1.5/0", "::ffff:192.168.1.4/96", "192.168.1.300", "10.0.0.1/33", "fe80::1%eth0"},
		"target_outbound":  {"", "missing", "dns-out", "REJECT", "block"},
		"duration_minutes": {float64(4), float64(1441), 5.5, "60"},
		"note":             {strings.Repeat("字", 65)},
		"device_name":      {strings.Repeat("字", 81)},
	} {
		for _, v := range bad {
			m := body()
			m[key] = v
			if _, _, _, f := edit(create, m, nil, options, now); f == nil {
				t.Fatalf("accepted %v", v)
			}
		}
	}
	for input, want := range map[string]string{"192.168.1.4": "192.168.1.4/32", "192.168.1.4/24": "192.168.1.0/24", "::ffff:192.168.1.4": "192.168.1.4/32", "2001:db8::1": "2001:db8::1/128", "2001:db8::2/64": "2001:db8::/64"} {
		m := body()
		m["source_ip"] = input
		l, b, _, f := edit(create, m, nil, options, now)
		if f != nil || b.SourceIP != want {
			t.Fatal(input, b, f)
		}
		m["source_ip"] = want
		l, b, _, f = edit(create, m, l, options, now)
		if f != nil || len(l) != 1 {
			t.Fatal("duplicate source")
		}
		patch := httptest.NewRequest("PATCH", "/", nil)
		patch.SetPathValue("id", b.ID)
		_, b, reload, f := edit(patch, M{"extend_minutes": float64(1440)}, l, options, now)
		if f != nil || reload || b.Expires.Sub(now) != 24*time.Hour {
			t.Fatal("extension cap")
		}
	}
	// Legacy Emoji-prefixed target updates that canonicalize to the same active target must not trigger reload.
	sysOptions := []string{"手动选择", "自动选择"}
	sysList, sysBoost, _, sysFail := edit(create, M{
		"source_ip":        "192.0.2.55",
		"target_outbound":  "🐸 手动选择",
		"duration_minutes": float64(15),
	}, nil, sysOptions, now)
	if sysFail != nil || sysBoost.Target != "手动选择" {
		t.Fatalf("expected canonicalized POST target, got %+v %v", sysBoost, sysFail)
	}
	sysPatch := httptest.NewRequest("PATCH", "/", nil)
	sysPatch.SetPathValue("id", sysBoost.ID)
	if _, patched, reload, f := edit(sysPatch, M{"target_outbound": "🐸 手动选择"}, sysList, sysOptions, now); f != nil || reload || patched.Target != "手动选择" {
		t.Fatalf("expected no reload when legacy alias canonicalizes to same target, got reload=%v target=%s fail=%v", reload, patched.Target, f)
	}
	if _, _, _, f := edit(create, body(), make([]DeviceBoost, 64), options, now); f == nil {
		t.Fatal("limit")
	}
}

func TestScopedDisconnect(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sample" {
			t.Error("missing auth")
		}
		if r.Method == "GET" && r.URL.Path == "/connections" {
			fmt.Fprint(w, `{"connections":[{"id":"a","metadata":{"sourceIP":"192.168.1.50"}},{"id":"b","metadata":{"sourceIP":"192.168.1.51"}},{"id":"c","metadata":{"sourceIP":"10.0.0.1","destinationIP":"192.168.1.50"}},{"id":"..","metadata":{"sourceIP":"192.168.1.50"}},{"id":"","metadata":{"sourceIP":"192.168.1.50"}}]}`)
			return
		}
		if r.Method != "DELETE" {
			t.Error(r.Method)
		}
		mu.Lock()
		deleted = append(deleted, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(204)
	}))
	defer srv.Close()
	rt := config.Runtime{GatewayAPIURL: srv.URL, GatewayAPISecret: "sample"}
	c := &Center{}
	for ip, n := range map[string]int{"192.168.1.50/32": 1, "192.168.1.0/24": 2} {
		if got := c.disconnect(context.Background(), rt, []DeviceBoost{{SourceIP: ip}}); got != n {
			t.Fatal(got)
		}
		mu.Lock()
		if !slices.Equal(deleted, []string{"/connections/a", "/connections/b"}[:n]) {
			t.Error(deleted)
		}
		deleted = nil
		mu.Unlock()
	}
}

func TestDeviceOverview(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{Runtime: config.Runtime{DNSProvider: "auto", ConnAgents: []config.Agent{{Name: "10.0.0.1"}}}}
	registry := New(&api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)})
	registry.clients = map[string]M{
		"192.168.1.50": {"name": "TV", "mac": "aa:bb:cc:dd:ee:ff", "online": true, "vendor": "Sample"},
		"192.168.1.51": {"name": "old", "mac": "aa:bb:cc:dd:ee:ff"},
	}
	registry.aliases["192.168.1.50"] = M{"alias": "客厅"}
	c := Center{DeviceRegistry: registry}
	item := func(ip, id string) M {
		return M{"id": id, "metadata": M{"sourceIP": ip}, "upload": 12, "download": 34, "chains": []string{"node", "group"}}
	}
	now := time.Now()
	policy := M{"client_routes": []any{M{"match": M{"source_mac_address": []string{"AA:BB:CC:DD:EE:FF"}}, "to": "test"}, M{"match": M{"source_ip_cidr": []string{"10.0.0.0/24"}}, "to": "DIRECT"}}}
	list := []DeviceBoost{{ID: "boost_1", SourceIP: "192.168.1.0/24", Expires: now.Add(time.Hour)}}
	rows := c.rows([]any{item("192.168.1.50", "one"), item("192.168.1.50", "two"), item("10.0.0.1", "three")}, M{"three": M{"container_name": "media", "container_host": "host"}}, policy, list, now)
	if len(rows) != 3 {
		t.Fatal(len(rows))
	}
	for _, d := range rows {
		switch d.Name {
		case "客厅":
			if d.Kind != "device" || d.Connections != 2 || d.Upload != 24 || d.Download != 68 || d.Outbound != "group" || d.Permanent != "test" || d.Boost == nil || d.Boost.Remaining != 3600 || d.Vendor != "Sample" {
				t.Fatal(d)
			}
		case "media":
			if d.Kind != "container" || !d.Shared || d.Permanent != "全球直连" || d.Connections != 1 {
				t.Fatal(d)
			}
		case "10.0.0.1":
			if !d.Online {
				t.Fatal(d)
			}
		default:
			t.Fatal(d)
		}
	}
}
