package traffic

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"policygate/gateway/internal/panel/gwdriver"
)

func TestIndependentPoolConnections(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	serve := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ws, e := websocket.Accept(w, r, nil)
			if e != nil {
				return
			}
			defer ws.CloseNow()
			_ = ws.Write(r.Context(), websocket.MessageText, []byte(`{"connections":[{"id":"same","upload":50,"metadata":{"sourceIP":"192.0.2.1"}}]}`))
			_, _, _ = ws.Read(r.Context())
		}))
	}
	a, b := serve(), serve()
	defer a.Close()
	defer b.Close()
	if err := c.Settings.SavePanelData(M{"gateway_driver": "native_agent", "gateway_api_url": a.URL}); err != nil {
		t.Fatal(err)
	}
	m := gwdriver.Manager{State: c.State, Changed: c.Reconnect}
	mux := http.NewServeMux()
	m.Register(mux)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.Run(ctx) }()
	defer func() { cancel(); <-done }()
	wait := func(n int) {
		t.Helper()
		until := time.Now().Add(5 * time.Second)
		for time.Now().Before(until) {
			c.mu.Lock()
			count := len(c.active)
			c.mu.Unlock()
			if count == n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("active connections", n)
	}
	wait(1)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/gateways", strings.NewReader(`{"ctl_url":"`+b.URL+`","ctl_token":"ctl-key","api_url":"`+b.URL+`"}`)))
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	wait(2)
	g := m.Pool()[1]
	c.mu.Lock()
	aUp, bUp := c.active["gw-primary:same"].up, c.active[g.ID+":same"].up
	c.mu.Unlock()
	if aUp != 50 || bUp != 50 {
		t.Fatal("connection namespaces")
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("DELETE", "/api/gateways/"+g.ID, nil))
	wait(1)
}

func TestEnrichGatewayKeys(t *testing.T) {
	c := fixture(t)
	defer c.Close()
	const ip = "192.0.2.3"
	for _, prefix := range []string{"", "gw-primary:", "gw-standby-1:"} {
		c.active = map[string]tracked{prefix + "cached": {ip: ip, container: container{name: "cached"}}, prefix + "new": {ip: ip}}
		c.direct = map[string]container{ip: {name: "fresh"}}
		out := c.Enrich(context.Background(), map[string]M{"cached": {"sourceIP": ip}, "new": {"sourceIP": ip}})
		if out["results"].(M)["cached"].(M)["container_name"] != "cached" || c.active[prefix+"new"].name != "fresh" {
			t.Fatal(prefix, out)
		}
	}
}
