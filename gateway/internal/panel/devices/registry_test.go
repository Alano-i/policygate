package devices

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestSyncAndWAN(t *testing.T) {
	var calls atomic.Int32
	const key = "unifi/fixture"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-API-Key") != key {
			t.Error("missing key")
		}
		switch filepath.Base(r.URL.Path) {
		case "sites":
			fmt.Fprint(w, `{"data":[{"id":"alpha"}]}`)
		case "clients":
			fmt.Fprint(w, `{"data":[{"name":"integration","ipAddress":"192.0.2.5"}]}`)
		case "sta":
			fmt.Fprint(w, `{"data":[{"name":"classic","hostname":"unifi/fixture","fixed_ip":"192.0.2.5"}]}`)
		case "user":
			fmt.Fprint(w, `{"data":[{"mac":"AA","name":"known","last_ip":"192.0.2.5"}]}`)
		case "device":
			io.WriteString(w, `{"data":[{"type":"uxg","name":"unifi%2Ffixture",
				" WAN2 ":{"ip":"100.64.0.8"},"WAN1":{"ip":"100.64.0.9"},
				"wan1":{"ip":"192.0.2.1","ipv6":["2001:db8::1","2606:4700:4700::1111"],"up":"yes"}}]}`)
		case "health":
			fmt.Fprint(w, `{"data":[{"subsystem":"wan","isp_name":"sample","wan_ip":"100.64.0.8"}]}`)
		}
	}))
	defer srv.Close()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("UNIFI_HOST", srv.URL)
	t.Setenv("UNIFI_API_KEY", key)
	path := filepath.Join(st.SecretsDir, "unifi.env")
	s := &api.State{PolicyStore: st, Config: config.Settings{UnifiEnvPath: path}}
	d := New(s)
	if d.Sync(context.Background(), true)["ok"] != true {
		t.Fatal("sync")
	}
	d = New(s)
	if d.Sync(context.Background(), false)["cached"] != true || calls.Load() != 4 {
		t.Fatal("disk TTL")
	}
	row := d.List(nil, "")["devices"].([]M)[0]
	if row["unifi_name"] != "integration" || row["mac"] != "aa" || row["unifi_hostname"] != "***" {
		t.Fatal("priority or redaction")
	}
	result, e := Load(path).WANInterfaces(context.Background())
	if e != nil || strings.Contains(fmt.Sprint(result), "fixture") {
		t.Fatal("WAN redaction")
	}
	wans := result["wans"].([]M)
	if len(wans) != 2 || wans[0]["ipv4_category"] != "reserved" || len(wans[0]["ipv6"].([]string)) != 1 || wans[1]["isp_name"] != "sample" || wans[1]["ipv4_category"] != "cgnat" {
		t.Fatal("WAN selection")
	}
	if config.WriteEnv(path, "UNIFI_HOST=https://other.example") != nil || Load(path).Configured() {
		t.Fatal("inherited key reused")
	}
}
