package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
)

func TestRecentRoute(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	now := time.Now()
	item := M{"id": "probe", "start": now.Format(time.RFC3339Nano), "metadata": M{"host": "Example.TEST.", "destinationPort": 443}, "rule": "domain", "rulePayload": "example.test", "chains": []any{"edge"}}
	c.process(context.Background(), []any{item}, now)
	for _, closed := range []bool{false, true} {
		if closed {
			c.process(context.Background(), nil, now.Add(time.Second))
		}
		if rule, chain := c.RecentRoute("example.test", "443", now.Add(2*time.Second)); rule != "domain:example.test" || len(chain) != 1 {
			t.Fatal(rule, chain)
		}
		if rule, _ := c.RecentRoute("example.test", "80", now.Add(2*time.Second)); rule != "" {
			t.Fatal("wrong port")
		}
		if rule, _ := c.RecentRoute("example.test", "443", now.Add(6*time.Second)); rule != "" {
			t.Fatal("old record")
		}
	}
}

func TestClosedConnections(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	const ip = "192.0.2.10"
	if err := c.devices.Set(ip, "test-device", "", false); err != nil {
		t.Fatal(err)
	}
	c.direct = map[string]container{ip: {"host", "worker", "bridge"}}
	mux := http.NewServeMux()
	c.Register(mux)
	request := func(method, suffix string) M {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/api/runtime/connections/closed"+suffix, nil))
		var data M
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil {
			t.Fatal(w.Body.String())
		}
		return data
	}
	now := time.Now()
	process := func(sec int, items ...any) {
		c.process(context.Background(), items, now.Add(time.Duration(sec)*time.Second))
	}
	conn := M{
		"id": "sample", "start": now.Format(time.RFC3339Nano),
		"metadata": M{
			"type": "mixed/test", "sourceIP": ip, "destinationPort": 443,
			"dnsMode": "normal", "host": "example.test",
		},
		"download": 12, "upload": 7, "chains": []any{"direct"},
	}
	process(0, conn)
	conn["download"] = 36
	process(1, conn)
	process(2)
	h := request("GET", "")
	rows := api.Arr(h["connections"])
	if len(rows) != 1 {
		t.Fatal(h)
	}
	got := api.Obj(rows[0])
	for key, want := range (M{
		"id": "sample", "download": 36.0, "upload": 7.0,
		"closed_at": now.Add(2 * time.Second).UTC().Format(time.RFC3339Nano), "duration_sec": 2.0,
		"device_name": "test-device", "device_source": "manual",
		"container_name": "worker", "container_host": "host", "display_label": "host · worker",
		"inbound_type": "mixed", "inbound_name": "test", "destination_port": "443",
	}) {
		if got[key] != want {
			t.Fatalf("%s: got %v want %v", key, got[key], want)
		}
	}
	process(3, M{"id": "one"}, M{"id": "two"})
	c.ConnectionsClosed("one")
	if api.Int(request("GET", "")["total"]) != 2 {
		t.Fatal("single disconnect")
	}
	c.ConnectionsClosed("")
	process(4)
	if api.Int(request("GET", "")["total"]) != 3 {
		t.Fatal("duplicate disconnect")
	}
	for i := 0; i <= historyCapacity; i++ {
		process(5+i, M{"id": strconv.Itoa(i)})
	}
	process(6 + historyCapacity)
	h = request("GET", "?limit=900")
	rows = api.Arr(h["connections"])
	if len(rows) != historyCapacity || api.Int(h["total"]) != historyCapacity || api.Int(h["capacity"]) != historyCapacity ||
		api.Obj(rows[0])["id"] != "500" || api.Obj(rows[historyCapacity-1])["id"] != "1" {
		t.Fatal("ring order or capacity")
	}
	if len(api.Arr(request("GET", "")["connections"])) != 200 || len(api.Arr(request("GET", "?limit=2")["connections"])) != 2 {
		t.Fatal("limit")
	}
	if request("DELETE", "")["ok"] != true || len(api.Arr(request("GET", "")["connections"])) != 0 || c.history.count != 0 {
		t.Fatal("clear")
	}
}

func TestHistorySnapshotOnDemand(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	calls := 0
	c.deviceSnapshot = func() devices.Snapshot {
		calls++
		return devices.Snapshot{}
	}
	process := func(items ...any) { c.process(context.Background(), items, time.Now()) }
	first, second := M{"id": "first"}, M{"id": "second"}
	process()
	process(first)
	process(first, second)
	process(first, second)
	if calls != 0 {
		t.Fatalf("read directory %d times without a disconnect", calls)
	}
	process()
	if calls != 1 || c.history.count != 2 {
		t.Fatalf("got %d reads for %d closures", calls, c.history.count)
	}
	process(first)
	c.ConnectionsClosed("first")
	process()
	if calls != 2 || c.history.count != 3 {
		t.Fatal("already closed connection triggered an extra read")
	}
}

func TestHistoryClearWinsDuringSnapshot(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	c.process(context.Background(), []any{M{"id": "first"}}, time.Now())
	started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.deviceSnapshot = func() devices.Snapshot {
		close(started)
		<-resume
		return devices.Snapshot{}
	}
	go func() {
		defer close(done)
		c.process(context.Background(), nil, time.Now())
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(resume)
		t.Fatal("directory read did not start")
	}
	if !c.mu.TryLock() {
		close(resume)
		<-done
		t.Fatal("directory read held the collector lock")
	}
	c.mu.Unlock()
	clearRequest := httptest.NewRequest(http.MethodDelete, "/api/runtime/connections/closed", nil)
	c.closedConnections(clearRequest, nil)
	close(resume)
	<-done
	if c.history.count != 0 {
		t.Fatal("stale snapshot restored cleared history")
	}
}
