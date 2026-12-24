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

const nezhaRows = `{"success":true,"data":{"cycle_transfer_stats":{
 "9":{"from":"2026-12-21T00:00:00+08:00","to":"2099-01-21T00:00:00+08:00","max":1610612736000,"server_name":{"44":"JP"},"transfer":{"44":161061273600}},
 "16":{"from":"2026-12-21T00:00:00+08:00","to":"2099-01-21T00:00:00+08:00","max":1288490188800,"server_name":{"44":"JP"},"transfer":{"44":161061273601}},
 "15":{"from":"2026-12-01T00:00:00+08:00","to":"2099-01-01T00:00:00+08:00","max":2000,"server_name":{"9":"HK","7":"NEW"},"transfer":{"9":500}}}}}`

func TestNezhaPicksAllowanceAndCycle(t *testing.T) {
	now := time.Date(2099, 1, 20, 15, 0, 0, 0, time.UTC) // one hour before the reset
	u, e := nezhaAt([]byte(nezhaRows), M{"veid": "44"}, now)
	if e != nil || u["plan_bytes"] != int64(1610612736000) || u["used_bytes"] != int64(161061273600) || u["used_pct"] != 10.0 || u["hostname"] != "JP" {
		t.Fatal("allowance", u, e)
	}
	if u["next_reset_iso"] != "2099-01-20T16:00:00+00:00" || u["days_until_reset"] != 1 {
		t.Fatal("cycle", u)
	}
}

// A lower early-warning rule must not stand in for an allowance rule that has
// no counter: it would overstate usage and could trigger automatic offload.
func TestNezhaDoesNotFallBackToWarningRule(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	raw := `{"success":true,"data":{"cycle_transfer_stats":{
 "1":{"to":"2099-01-01T00:00:00Z","max":1000,"server_name":{"44":"x"},"transfer":{}},
 "2":{"to":"2099-01-01T00:00:00Z","max":800,"server_name":{"44":"x"},"transfer":{"44":750}}}}}`
	if u, e := nezhaAt([]byte(raw), M{"veid": "44"}, now); e == nil {
		t.Fatal("used the warning rule as the allowance", u)
	}
}

func TestNezhaInvalidResponses(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	row := func(s string) string { return `{"success":true,"data":{"cycle_transfer_stats":{"1":` + s + `}}}` }
	for _, raw := range []string{
		"", "[]", "null", "{}", `{"success":true}`, `{"success":true,"data":{}}`,
		`{"error":"ApiErrorUnauthorized"}`, `{"error":"token-fixture"}`,
		row(`{"to":"2099-01-01T00:00:00Z","max":10,"server_name":{"44":"x"},"transfer":{}}`),
		row(`{"to":"2099-01-01T00:00:00Z","max":10,"transfer":{"44":-1}}`),
		row(`{"to":"2099-01-01T00:00:00Z","max":0,"transfer":{"44":1}}`),
		row(`{"to":"2099-01-01T00:00:00Z","max":1e30,"transfer":{"44":1}}`),
		row(`{"to":"2020-01-01T00:00:00Z","max":10,"transfer":{"44":1}}`),
		row(`{"max":10,"transfer":{"44":1}}`),
		row(`{"to":"2099-01-01T00:00:00Z","max":10,"transfer":{"4":1}}`),
	} {
		if u, e := nezhaAt([]byte(raw), M{"veid": "44", "api_key": "token-fixture"}, now); e == nil || strings.Contains(e.Error(), "fixture") {
			t.Fatal("accepted or leaked", raw, u, e)
		}
	}
}

func TestNezhaMonitorLifecycle(t *testing.T) {
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	reply, wantURL, wantAuth := nezhaRows, "https://nz.example/api/v1/service", ""
	providerClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != wantURL || r.Header.Get("Authorization") != wantAuth {
			t.Error("bad request", r.Method, r.URL, r.Header)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(reply))}, nil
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
	// Public dashboards need no token.
	out, f := call("POST", "/api/vps/monitors", "", M{"name": "jp", "provider": "nezha", "api_host": "https://nz.example/", "veid": "44"})
	if f != nil {
		t.Fatal(f)
	}
	if mon := api.Obj(out["monitor"]); mon["status"] != "ok" || mon["has_api_key"] != false {
		t.Fatal("create", out)
	}
	for _, bad := range []M{{"veid": ""}, {"veid": "4x"}, {"veid": "0"}, {"api_host": ""}, {"api_host": "a@b"}} {
		if _, f = call("PUT", "/api/vps/monitors/jp", "jp", bad); f == nil {
			t.Fatal("accepted", bad)
		}
	}
	wantAuth = "Bearer token-fixture"
	out, f = call("PUT", "/api/vps/monitors/jp", "jp", M{"api_key": "token-fixture"})
	if f != nil || strings.Contains(fmt.Sprint(out), "token-fixture") {
		t.Fatal("token", out, f)
	}
	// Another server ID must not keep showing the previous server's usage.
	out, f = call("PUT", "/api/vps/monitors/jp", "jp", M{"veid": "9"})
	if f != nil || api.Obj(api.Obj(out["monitor"])["usage"])["hostname"] != "HK" {
		t.Fatal("server change", out, f)
	}
	// A saved token never follows the monitor to another dashboard.
	wantURL, wantAuth = "https://other.example/api/v1/service", ""
	if out, _ = call("POST", "/api/vps/test", "", M{"id": "jp", "provider": "nezha", "api_host": "other.example"}); out["ok"] != true {
		t.Fatal("test", out)
	}
	out, f = call("PUT", "/api/vps/monitors/jp", "jp", M{"api_host": "other.example"})
	if f != nil || api.Obj(out["monitor"])["has_api_key"] != false {
		t.Fatal("host change", out, f)
	}
	// Failures keep the last good reading.
	reply = `{"success":true,"data":{}}`
	out, _ = call("POST", "/api/vps/refresh", "", M{"monitor_id": "jp"})
	if row := out["monitors"].([]M)[0]; row["last_error"] == nil || row["usage"] == nil {
		t.Fatal("failure keeps cache", row)
	}
	// Other providers still require their key.
	if _, f = call("POST", "/api/vps/monitors", "", M{"name": "k", "provider": "kiwivm", "veid": "1"}); f == nil {
		t.Fatal("kiwivm accepted without a key")
	}
}
