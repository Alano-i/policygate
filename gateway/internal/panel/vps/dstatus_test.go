package vps

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

const dstatusRows = `{"success":true,"timestamp":4072604400,"order":["node-jp","node-hk"],"data":{
 "node-jp":{"name":"Tokyo-01","status":1,"data":{"location":{"code":"JP"}},"traffic_stats":{"limit":1099511627776,"used":109951162778,"remaining":989560464998,"ratio":10,"unlimited":false,"next_reset":4072608000,"status":"normal","readState":"ok"}},
 "node-hk":{"name":"HK-Edge","status":1,"data":{"location":{"code":"UNKNOWN"}},"traffic_stats":{"limit":2000,"used":500,"remaining":1500,"ratio":25,"unlimited":false,"next_reset":null,"status":"normal","readState":"ok"}}}}`

func TestDStatusParsesUsageAndReset(t *testing.T) {
	// 4072608000 is 2099-01-20T16:00:00Z; evaluate one hour before reset.
	now := time.Unix(4072608000-3600, 0).UTC()
	u, e := dstatusAt([]byte(dstatusRows), M{"veid": "node-jp"}, now)
	if e != nil || u["plan_bytes"] != int64(1099511627776) || u["used_bytes"] != int64(109951162778) || u["used_pct"] != 10.0 || u["hostname"] != "Tokyo-01" || u["location"] != "JP" {
		t.Fatal("usage", u, e)
	}
	if u["next_reset_ts"] != int64(4072608000) || u["next_reset_iso"] != "2099-01-20T16:00:00+00:00" || u["days_until_reset"] != 1 {
		t.Fatal("reset", u)
	}
}

func TestDStatusWithoutResetAndUnknownLocation(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	u, e := dstatusAt([]byte(dstatusRows), M{"veid": "node-hk"}, now)
	if e != nil || u["plan_bytes"] != int64(2000) || u["used_bytes"] != int64(500) || u["used_pct"] != 25.0 || u["hostname"] != "HK-Edge" || u["location"] != "" {
		t.Fatal("usage", u, e)
	}
	if u["next_reset_ts"] != 0 || u["next_reset_iso"] != nil || u["days_until_reset"] != nil {
		t.Fatal("reset should remain empty for one-time plans", u)
	}
	// Exact integer parsing preserves counters above 2^53 without float64 rounding.
	big := `{"success":true,"data":{"node-big":{"name":"Big","traffic_stats":{"limit":9007199254740995,"used":9007199254740993,"unlimited":false,"readState":"ok"}}}}`
	u, e = dstatusAt([]byte(big), M{"veid": "node-big"}, now)
	if e != nil || u["plan_bytes"] != int64(9007199254740995) || u["used_bytes"] != int64(9007199254740993) {
		t.Fatal("exact int64", u, e)
	}
}

func TestDStatusInvalidResponses(t *testing.T) {
	now := time.Unix(4072608000, 0).UTC()
	node := func(ts string) string {
		return `{"success":true,"data":{"node-jp":{"name":"JP","traffic_stats":` + ts + `}}}`
	}
	for _, raw := range []string{
		"", "[]", "null", "{}", `{"success":true}`, `{"success":false,"data":{}}`, `{"success":true,"data":{}}`,
		`{"success":true,"data":{"node-jp":{"name":"JP"}}}`,
		node(`{"limit":1000,"used":100,"unlimited":true,"readState":"ok"}`),
		node(`{"limit":1000,"used":100,"unlimited":false}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":null}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":1}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":""}`),
		node(`{"limit":1000,"used":100,"readState":"ok"}`),
		node(`{"limit":1000,"used":100,"unlimited":null,"readState":"ok"}`),
		node(`{"limit":1000,"used":100,"unlimited":"false","readState":"ok"}`),
		node(`{"limit":1000,"used":100,"unlimited":0,"readState":"ok"}`),
		node(`{"limit":0,"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":-1,"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000.5,"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1e6,"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1e30,"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":9223372036854775808,"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"used":100,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000,"used":-1,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000,"used":100.5,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000,"used":1e30,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000,"used":9223372036854775808,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000,"unlimited":false,"readState":"ok"}`),
		node(`{"limit":1000,"used":0,"unlimited":false,"readState":"no_data"}`),
		node(`{"limit":1000,"used":0,"unlimited":false,"readState":"error"}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":4072608000}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":4072607999}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":0}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":-1}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":"2099-01-20"}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":4072608001.5}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":true}`),
		node(`{"limit":1000,"used":100,"unlimited":false,"readState":"ok","next_reset":9223372036854775808}`),
	} {
		if u, e := dstatusAt([]byte(raw), M{"veid": "node-jp"}, now); e == nil {
			t.Fatal("accepted invalid payload", raw, u)
		}
	}
}

func TestDStatusMonitorLifecycle(t *testing.T) {
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	status, reply, wantURL := 200, dstatusRows, "https://ds.example/api/allnode_status"
	providerClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != wantURL || r.Header.Get("Accept") != "application/json" || r.Header.Get("Authorization") != "" {
			t.Error("bad request", r.Method, r.URL, r.Header)
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{State: &api.State{PolicyStore: st}}
	call := func(method, path, id string, b M) (M, *api.Failure) {
		r, _ := http.NewRequest(method, path, nil)
		r.SetPathValue("monitor_id", id)
		return s.handle(r, b)
	}
	// Public DStatus dashboards need no token.
	out, f := call("POST", "/api/vps/monitors", "", M{"name": "jp", "provider": "dstatus", "api_host": "https://ds.example/", "veid": "node-jp"})
	if f != nil {
		t.Fatal(f)
	}
	mon := api.Obj(out["monitor"])
	if mon["status"] != "ok" || mon["has_api_key"] != false || api.Obj(mon["usage"])["hostname"] != "Tokyo-01" {
		t.Fatal("create", out)
	}
	for _, bad := range []M{{"veid": ""}, {"veid": "bad/id"}, {"veid": "has space"}, {"veid": "-leading"}, {"api_host": ""}, {"api_host": "a@b"}} {
		if _, f = call("PUT", "/api/vps/monitors/jp", "jp", bad); f == nil {
			t.Fatal("accepted", bad)
		}
	}
	// Changing node ID must drop the old cache and fetch the new node.
	out, f = call("PUT", "/api/vps/monitors/jp", "jp", M{"veid": "node-hk"})
	if f != nil || api.Obj(api.Obj(out["monitor"])["usage"])["hostname"] != "HK-Edge" {
		t.Fatal("node change", out, f)
	}
	// Switching hosts works on test and update.
	wantURL = "https://other.example/api/allnode_status"
	if out, _ = call("POST", "/api/vps/test", "", M{"id": "jp", "provider": "dstatus", "api_host": "other.example"}); out["ok"] != true {
		t.Fatal("test", out)
	}
	out, f = call("PUT", "/api/vps/monitors/jp", "jp", M{"api_host": "other.example"})
	if f != nil || api.Obj(out["monitor"])["status"] != "ok" {
		t.Fatal("host change", out, f)
	}
	// Passcode / private mode errors preserve the last good reading.
	status, reply = 401, `{"error":"unauthorized"}`
	out, _ = call("POST", "/api/vps/refresh", "", M{"monitor_id": "jp"})
	if row := out["monitors"].([]M)[0]; !strings.Contains(fmt.Sprint(row["last_error"]), "口令") || row["usage"] == nil {
		t.Fatal("401 should explain passcode mode and keep cache", row)
	}
	status, reply = 403, `{"error":"forbidden"}`
	out, _ = call("POST", "/api/vps/refresh", "", M{"monitor_id": "jp"})
	if row := out["monitors"].([]M)[0]; !strings.Contains(fmt.Sprint(row["last_error"]), "私有") || row["usage"] == nil {
		t.Fatal("403 should explain private mode and keep cache", row)
	}
	// Switching from a keyed provider to DStatus scrubs stored credentials.
	status, reply = 200, nezhaRows
	wantURL = "https://nz.example/api/v1/service"
	providerClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != wantURL {
			t.Error("unexpected url", r.URL)
		}
		if strings.HasSuffix(r.URL.Path, "/allnode_status") && r.Header.Get("Authorization") != "" {
			t.Error("leaked token to dstatus", r.Header)
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	if _, f = call("POST", "/api/vps/monitors", "", M{"name": "nz", "provider": "nezha", "api_host": "nz.example", "veid": "44", "api_key": "token-fixture"}); f != nil {
		t.Fatal(f)
	}
	wantURL, reply = "https://ds.example/api/allnode_status", dstatusRows
	out, f = call("PUT", "/api/vps/monitors/nz", "nz", M{"provider": "dstatus", "api_host": "ds.example", "veid": "node-jp"})
	if f != nil || api.Obj(out["monitor"])["has_api_key"] != false || strings.Contains(fmt.Sprint(out), "token-fixture") {
		t.Fatal("provider switch did not scrub token", out, f)
	}
	// Switching away from DStatus to KiwiVM still requires an API key.
	if _, f = call("PUT", "/api/vps/monitors/jp", "jp", M{"provider": "kiwivm", "veid": "123"}); f == nil {
		t.Fatal("kiwivm accepted without a key")
	}
}
