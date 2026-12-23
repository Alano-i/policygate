package vps

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

const cdtRows = `{"TrafficDetails":[
 {"Traffic":600000000,"ISPType":"bgp","BusinessRegionId":"cn-hongkong"},
 {"Traffic":1000,"ISPType":"bgp","BusinessRegionId":"ap-southeast-1"},
 {"Traffic":4080218931,"ISPType":"bgp","BusinessRegionId":"cn-chengdu"}]}`

func TestCDTPoolsAndCycle(t *testing.T) {
	// 23:30 on the 31st in China is still 15:30 UTC; the cycle ends in 30 minutes.
	now := time.Date(2026, 12, 31, 15, 30, 0, 0, time.UTC)
	u, e := cdtAt([]byte(cdtRows), M{"cdt_scope": "overseas"}, now)
	if e != nil || u["used_bytes"] != int64(600001000) || u["plan_bytes"] != int64(200<<30) || u["used_pct"] != 0.3 {
		t.Fatal("overseas pool", u, e)
	}
	if u["next_reset_iso"] != "2026-12-31T16:00:00+00:00" || u["days_until_reset"] != 1 || u["location"] != "ap-southeast-1, cn-hongkong" {
		t.Fatal("cycle", u)
	}
	// Half an hour past midnight in China belongs to the new month.
	u, _ = cdtAt([]byte(cdtRows), M{"cdt_scope": "mainland"}, now.Add(time.Hour))
	if u["used_bytes"] != int64(4080218931) || u["plan_bytes"] != int64(20<<30) || u["used_pct"] != 19.0 || u["days_until_reset"] != 31 {
		t.Fatal("mainland pool", u)
	}
	u, e = cdtAt([]byte(`{"TrafficDetails":[]}`), M{"quota_gb": 50.0}, now)
	if e != nil || u["used_bytes"] != int64(0) || u["plan_bytes"] != int64(50<<30) {
		t.Fatal("fresh month", u, e)
	}
}

func TestCDTInvalidResponses(t *testing.T) {
	m := M{"api_key": "id-fixture", "api_hash": "secret-fixture"}
	for _, raw := range []string{
		"", "[]", "{}", `{"TrafficDetails":null}`, `{"TrafficDetails":[{}]}`,
		`{"TrafficDetails":[{"BusinessRegionId":"cn-hongkong"}]}`,
		`{"TrafficDetails":[{"BusinessRegionId":"cn-hongkong","Traffic":-1}]}`,
		`{"Code":"SignatureDoesNotMatch","Message":"AccessKeyId=id-fixture"}`,
		`{"Code":"Weird id-fixture","Message":"secret-fixture"}`,
	} {
		if _, e := cdt([]byte(raw), m); e == nil || strings.Contains(e.Error(), "fixture") {
			t.Fatal("accepted or leaked", raw, e)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCDTMonitorLifecycle(t *testing.T) {
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	secret, status, reply := "sec ret/+*~", 200, cdtRows
	providerClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		q, _ := url.ParseQuery(string(raw))
		sig := q.Get("Signature")
		q.Del("Signature")
		// Rebuild the string to sign independently of the implementation.
		enc := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
		parts := []string{}
		for _, k := range []string{"AccessKeyId", "Action", "Format", "SignatureMethod", "SignatureNonce", "SignatureVersion", "Timestamp", "Version"} {
			parts = append(parts, enc(k)+"="+enc(q.Get(k)))
		}
		h := hmac.New(sha1.New, []byte(secret+"&"))
		fmt.Fprint(h, "POST&%2F&"+enc(strings.Join(parts, "&")))
		if r.Method != "POST" || r.URL.String() != cdtURL || len(q) != 8 || sig != base64.StdEncoding.EncodeToString(h.Sum(nil)) {
			t.Error("bad request signature")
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
	out, f := call("POST", "/api/vps/monitors", "", M{"name": "hk", "provider": "aliyun_cdt", "api_key": "ak-fixture-id", "api_hash": secret})
	if f != nil {
		t.Fatal(f)
	}
	mon := api.Obj(out["monitor"])
	if mon["status"] != "ok" || mon["cdt_scope"] != "overseas" || mon["quota_gb"] != 200.0 || strings.Contains(fmt.Sprint(out), "ak-fixture-id") || strings.Contains(fmt.Sprint(out), secret) {
		t.Fatal("create", out)
	}
	// Changing the pool keeps the credentials and refetches at once.
	out, f = call("PUT", "/api/vps/monitors/hk", "hk", M{"cdt_scope": "mainland", "quota_gb": 4.0})
	if f != nil {
		t.Fatal(f)
	}
	mon = api.Obj(out["monitor"])
	if mon["status"] != "warn" && mon["status"] != "critical" || api.Obj(mon["usage"])["datacenter"] != "中国内地" {
		t.Fatal("update", mon)
	}
	// Unsaved form values drive the test, saved credentials are reused.
	out, _ = call("POST", "/api/vps/test", "", M{"id": "hk", "provider": "aliyun_cdt", "cdt_scope": "overseas", "quota_gb": 100.0})
	if out["ok"] != true || api.Obj(out["usage"])["plan_bytes"] != int64(100<<30) {
		t.Fatal("test", out)
	}
	for _, bad := range []M{{"cdt_scope": "moon"}, {"quota_gb": 0.0}, {"quota_gb": "x"}, {"quota_gb": 1e12}} {
		if _, f = call("PUT", "/api/vps/monitors/hk", "hk", bad); f == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, f = call("PUT", "/api/vps/monitors/hk", "hk", M{"provider": "solusvm", "api_host": "quota.example"}); f == nil {
		t.Fatal("credentials reused for another provider")
	}
	status, reply = 403, `{"Code":"NoPermission","Message":"ak-fixture-id"}`
	out, _ = call("POST", "/api/vps/refresh", "", M{"monitor_id": "hk"})
	row := out["monitors"].([]M)[0]
	if row["last_error"] != "阿里云 CDT：该 AccessKey 没有查询 CDT 流量的权限" || row["usage"] == nil {
		t.Fatal("failure keeps cache", row)
	}
}
