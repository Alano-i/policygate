package vps

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

// fakeCloud keeps one security group and the CDT counter.
type fakeCloud struct {
	used     float64
	rules    []M
	next     int
	writes   int
	requests int
	deny     string // action answered with a permission fault
	ignore   bool   // accept writes without applying them
}

func (f *fakeCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	f.requests++
	raw, _ := io.ReadAll(r.Body)
	q, _ := url.ParseQuery(string(raw))
	action, status := q.Get("Action"), 200
	var out any = M{"RequestId": "x"}
	if r.URL.Host != "cdt.aliyuncs.com" && (r.URL.Host != "ecs.cn-hongkong.aliyuncs.com" || q.Get("RegionId") != "cn-hongkong") {
		return nil, fmt.Errorf("unexpected host %s", r.URL.Host)
	}
	switch {
	case action == f.deny:
		status, out = 403, M{"Code": "Forbidden.RAM", "Message": "ak-fixture-id"}
	case action == "ListCdtInternetTraffic":
		out = M{"TrafficDetails": []M{{"BusinessRegionId": "cn-hongkong", "Traffic": f.used * (1 << 30)}}}
	case action == "DescribeInstanceAttribute":
		out = M{"SecurityGroupIds": M{"SecurityGroupId": []string{"sg-one"}}}
	case action == "DescribeSecurityGroupAttribute":
		// Two pages, so a reader that ignores NextToken misses the newest rules.
		if q.Get("NextToken") == "" {
			out = M{"Permissions": M{"Permission": f.rules[:1]}, "NextToken": "p2"}
		} else {
			out = M{"Permissions": M{"Permission": f.rules[1:]}}
		}
	case action == "AuthorizeSecurityGroup":
		f.writes++
		for i := 1; !f.ignore && q.Has(fmt.Sprintf("Permissions.%d.Policy", i)); i++ {
			row := M{}
			for _, k := range []string{"Policy", "Priority", "IpProtocol", "PortRange", "SourceCidrIp", "Description"} {
				row[k] = q.Get(fmt.Sprintf("Permissions.%d.%s", i, k))
			}
			f.next++
			row["Policy"], row["SecurityGroupRuleId"] = "Drop", fmt.Sprintf("sgr-%d", f.next)
			f.rules = append(f.rules, row)
		}
	case action == "RevokeSecurityGroup":
		f.writes++
		for i := 1; q.Has(fmt.Sprintf("SecurityGroupRuleId.%d", i)); i++ {
			keep := []M{}
			for _, v := range f.rules {
				if v["SecurityGroupRuleId"] != q.Get(fmt.Sprintf("SecurityGroupRuleId.%d", i)) {
					keep = append(keep, v)
				}
			}
			f.rules = keep
		}
	default:
		return nil, fmt.Errorf("unexpected action %s", action)
	}
	data, _ := json.Marshal(out)
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
}

func TestCDTFuse(t *testing.T) {
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	// Mid-month, so the suite does not depend on the day it runs.
	oldNow := fuseNow
	t.Cleanup(func() { fuseNow = oldNow })
	real := time.Now().In(cdtZone)
	fuseNow = func() time.Time { return time.Date(real.Year(), real.Month(), 15, 0, 0, 0, 0, cdtZone) }
	user := []M{
		{"Policy": "Accept", "IpProtocol": "TCP", "PortRange": "22/22", "SourceCidrIp": "0.0.0.0/0", "SecurityGroupRuleId": "sgr-a"},
		{"Policy": "Accept", "IpProtocol": "ALL", "PortRange": "-1/-1", "SourceCidrIp": "0.0.0.0/0", "SecurityGroupRuleId": "sgr-b"},
		{"Policy": "Drop", "IpProtocol": "TCP", "PortRange": "25/25", "SourceCidrIp": "0.0.0.0/0", "Description": "mine", "SecurityGroupRuleId": "sgr-c"},
	}
	cloud := &fakeCloud{used: 10, rules: append([]M{}, user...)}
	providerClient.Transport = cloud
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{State: &api.State{PolicyStore: st}}
	call := func(method, path string, b M) (M, *api.Failure) {
		r, _ := http.NewRequest(method, "/api/vps/monitors"+path, nil)
		r.SetPathValue("monitor_id", "hk")
		return s.handle(r, b)
	}
	fuse := func() M { return api.Obj(s.List()[0]["fuse"]) }
	check := func(used float64) {
		t.Helper()
		cloud.used = used
		if e := s.Refresh(context.Background(), "hk", true); e != nil {
			t.Fatal(e)
		}
		s.checkFuse(context.Background(), "hk")
	}
	expect := func(tripped bool, rules int, errPart string) {
		t.Helper()
		f := fuse()
		if f["tripped"] != tripped || len(cloud.rules) != rules || (errPart == "") != (f["error"] == "") || !strings.Contains(api.S(f, "error"), errPart) || strings.Contains(fmt.Sprint(f), "ak-fixture") {
			t.Fatalf("fuse %v, %d rules", f, len(cloud.rules))
		}
		for i, r := range user {
			if fmt.Sprint(cloud.rules[i]) != fmt.Sprint(r) {
				t.Fatal("touched a user rule")
			}
		}
	}
	on := M{"fuse_enabled": true, "fuse_region": "cn-hongkong", "fuse_instance_id": "i-abcdefgh12345678"}
	if _, f := call("POST", "", M{"name": "hk", "provider": "aliyun_cdt", "api_key": "ak-fixture-id", "api_hash": "ak-fixture-secret"}); f != nil {
		t.Fatal(f)
	}
	// Off by default: no reading may cause a write.
	check(500)
	if cloud.writes != 0 {
		t.Fatal("wrote while disabled")
	}
	for _, bad := range []M{
		{"fuse_enabled": true}, {"fuse_enabled": "yes"}, {"fuse_threshold_pct": 0.0}, {"fuse_threshold_pct": 101.0},
		{"fuse_enabled": true, "fuse_region": "evil.example/x", "fuse_instance_id": "i-abcdefgh12345678"},
		{"fuse_enabled": true, "fuse_region": "cn-chengdu", "fuse_instance_id": "i-abcdefgh12345678"},
	} {
		if _, f := call("PUT", "/hk", bad); f == nil {
			t.Fatal("accepted", bad)
		}
	}
	cloud.used = 10
	if _, f := call("PUT", "/hk", on); f != nil {
		t.Fatal(f)
	}
	if out, _ := call("POST", "/hk/fuse-drill", nil); out["ok"] != true || cloud.writes != 2 {
		t.Fatal("drill", out, cloud.writes)
	}
	check(189)
	expect(false, 3, "")
	check(190)
	expect(true, 7, "")
	for _, r := range cloud.rules[3:] {
		if r["Priority"] != "1" || r["PortRange"] == "22/22" || r["IpProtocol"] == "ALL" {
			t.Fatal("rule", r)
		}
	}
	writes := cloud.writes
	check(191)
	if cloud.writes != writes {
		t.Fatal("rewrote an intact fuse")
	}
	// Someone removes one of the rules: put only that one back.
	cloud.rules = cloud.rules[:6]
	check(192)
	expect(true, 7, "")
	// A failed or implausible reading holds the fuse.
	cloud.deny = "ListCdtInternetTraffic"
	check(0)
	expect(true, 7, "")
	cloud.deny = ""
	check(0)
	expect(true, 7, "异常变小")
	// After the reset the same reading releases it.
	states, _ := s.fuseLoad()
	v := states["hk"]
	v.Reset = float64(fuseNow().Unix() - 1)
	if s.fuseSave("hk", &v) != nil {
		t.Fatal("save")
	}
	// Last month's total may linger after the reset; it must still release.
	check(193)
	expect(true, 7, "")
	check(0)
	expect(false, 3, "")
	// Raising the allowance releases it before the reset.
	check(195)
	expect(true, 7, "")
	if _, f := call("PUT", "/hk", M{"quota_gb": 400.0}); f != nil {
		t.Fatal(f)
	}
	check(195)
	expect(false, 3, "")
	// Failures are visible and retried.
	call("PUT", "/hk", M{"quota_gb": 200.0})
	cloud.deny = "AuthorizeSecurityGroup"
	check(195)
	if _, ok := s.PauseFuses(); ok {
		t.Fatal("restore allowed while tripped")
	}
	expect(true, 3, "ecs:AuthorizeSecurityGroup")
	cloud.deny, cloud.ignore = "", true
	check(195)
	expect(true, 3, "未生效")
	cloud.ignore = false
	check(195)
	expect(true, 7, "")
	// Turning it off or deleting must reopen first, or change nothing.
	cloud.deny = "RevokeSecurityGroup"
	if _, f := call("PUT", "/hk", M{"fuse_enabled": false}); f == nil {
		t.Fatal("orphaned the rules")
	}
	if _, f := call("DELETE", "/hk", nil); f == nil || len(s.List()) != 1 {
		t.Fatal("orphaned the rules on delete")
	}
	expect(true, 7, "")
	cloud.deny = ""
	if _, f := call("PUT", "/hk", M{"fuse_enabled": false}); f != nil {
		t.Fatal(f)
	}
	expect(false, 3, "")
	call("PUT", "/hk", on)
	check(195)
	expect(true, 7, "")
	if _, f := call("DELETE", "/hk", nil); f != nil || len(cloud.rules) != 3 {
		t.Fatal("delete", f)
	}
}

func TestFuseClear(t *testing.T) {
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	cloud := &fakeCloud{used: 195, rules: []M{{"Policy": "Accept"}}}
	providerClient.Transport = cloud
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{State: &api.State{PolicyStore: st}}
	s.Config.AdminToken = "fixture"
	mux := http.NewServeMux()
	s.Register(mux)
	request := func(method, path, body string, status int) M {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/api/vps/monitors"+path, strings.NewReader(body)))
		var out M
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return out
	}
	request("POST", "/hk/fuse-clear", "", 404)
	request("POST", "", `{"name":"hk","provider":"aliyun_cdt","api_key":"ak-fixture-id","api_hash":"ak-fixture-secret","fuse_enabled":true,"fuse_region":"cn-hongkong","fuse_instance_id":"i-abcdefgh12345678"}`, 200)
	s.CheckFuses(context.Background())
	cloud.deny = "RevokeSecurityGroup"
	request("DELETE", "/hk", "", 400)
	states, err := s.fuseLoad()
	if err != nil || !states["hk"].Tripped {
		t.Fatal("expected tripped fuse", states, err)
	}
	tripped := states["hk"]
	tripped.Error = "permission denied"
	if err := s.fuseSave("hk", &tripped); err != nil {
		t.Fatal(err)
	}
	before := cloud.requests
	out := request("POST", "/hk/fuse-clear", "", 200)
	fuse := api.Obj(api.Obj(api.Arr(out["monitors"])[0])["fuse"])
	if out["ok"] != true || fuse["enabled"] != false || fuse["tripped"] != false || fuse["error"] != "" {
		t.Fatal(out)
	}
	s.CheckFuses(context.Background())
	states, err = s.fuseLoad()
	if err != nil || len(states) != 0 || cloud.requests != before {
		t.Fatal("unexpected fuse state or cloud request", states, err, cloud.requests-before)
	}
	resume, ok := s.PauseFuses()
	if !ok {
		t.Fatal("restore blocked after clear")
	}
	resume()
	request("POST", "/hk/fuse-clear", "", 200)
	request("DELETE", "/hk", "", 200)
	request("POST", "", `{"name":"hk","provider":"kiwivm","veid":"123","api_key":"fixture","enabled":false}`, 200)
	request("POST", "/hk/fuse-clear", "", 400)
}

func TestFuseReset(t *testing.T) {
	first := time.Date(2026, 12, 1, 0, 5, 0, 0, cdtZone)
	mid := first.AddDate(0, 0, 14)
	next := float64(time.Date(2027, 1, 1, 0, 0, 0, 0, cdtZone).Unix())
	expired := float64(first.Unix() - 300)
	for name, c := range map[string]struct {
		st   fuseState
		used float64
		now  time.Time
		want float64
	}{
		"new trip":               {fuseState{}, 100, mid, next},
		"new trip on the 1st":    {fuseState{}, 100, first, float64(first.Unix())},
		"last month lingers":     {fuseState{Tripped: true, Used: 100, Reset: expired}, 100, first, expired},
		"over again after reset": {fuseState{Tripped: true, Used: 100, Reset: expired}, 97, mid, next},
		"same month":             {fuseState{Tripped: true, Used: 100, Reset: next}, 101, mid, next},
	} {
		if got := fuseReset(c.st, M{"used_bytes": c.used, "next_reset_ts": next}, c.now); got != c.want {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}

// Two monitors may guard instances in one group; releasing the first must
// leave the rules to the second.
func TestFuseSharedGroup(t *testing.T) {
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	cloud := &fakeCloud{rules: []M{{"Policy": "Accept", "SecurityGroupRuleId": "sgr-a"}}}
	providerClient.Transport = cloud
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{State: &api.State{PolicyStore: st}}
	monitor := func(id string) M {
		return M{"id": id, "name": id, "fuse_region": "cn-hongkong", "fuse_instance_id": "i-abcdefgh12345678"}
	}
	for i, id := range []string{"a", "b"} {
		if err = s.fuseTrip(context.Background(), monitor(id), M{"used_bytes": 1.0}, fuseState{}); err != nil || len(cloud.rules) != 5 {
			t.Fatal("trip", i, err, len(cloud.rules))
		}
	}
	for i, id := range []string{"a", "b"} {
		states, _ := s.fuseLoad()
		if err = s.fuseRelease(context.Background(), monitor(id), states[id]); err != nil || len(cloud.rules) != []int{5, 1}[i] {
			t.Fatal("release", id, err, len(cloud.rules))
		}
	}
	resume, ok := s.PauseFuses()
	if !ok {
		t.Fatal("restore refused with no fuse tripped")
	}
	resume()
}
