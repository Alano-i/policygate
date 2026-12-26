package vps

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/store"
)

func cachedMonitor(t *testing.T, minutes, status int) (*Service, *int) {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := M{"id": "demo", "enabled": true, "provider": "nezha", "api_host": "https://nz.example", "veid": "44"}
	if err := store.WriteJSON(filepath.Join(st.SecretsDir, monitorsFile), []M{m}); err != nil {
		t.Fatal(err)
	}
	var fetched int64
	if minutes > 0 {
		fetched = time.Now().Add(-time.Duration(minutes) * time.Minute).Unix()
	}
	c := M{"fetched_at_ts": fetched, "usage": M{"used_pct": 95, "plan_bytes": 100}}
	if err := store.WriteJSON(filepath.Join(st.DataDir, cacheFile), M{"demo": c}); err != nil {
		t.Fatal(err)
	}
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	calls := 0
	providerClient.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(nezhaRows))}, nil
	})
	return &Service{State: &api.State{PolicyStore: st}}, &calls
}

func TestRefreshCooldownAndStaleness(t *testing.T) {
	for _, id := range []string{"", "demo"} {
		for _, tc := range []struct {
			minutes int
			stale   bool
			calls   int
		}{
			{5, false, 0}, {20, false, 1}, {45, false, 1}, {75, true, 1}, {0, true, 1},
		} {
			t.Run(fmt.Sprintf("id=%s/age=%dm", id, tc.minutes), func(t *testing.T) {
				s, calls := cachedMonitor(t, tc.minutes, http.StatusOK)
				if got := s.List()[0]["stale"]; got != tc.stale {
					t.Fatalf("stale = %v", got)
				}
				for i := 0; i < 2; i++ {
					if err := s.Refresh(context.Background(), id, false); err != nil {
						t.Fatal(err)
					}
				}
				m := s.List()[0]
				wantPct := 95.0
				if tc.calls > 0 {
					wantPct = 10
				}
				if *calls != tc.calls || m["stale"] != false || api.Obj(m["usage"])["used_pct"] != wantPct {
					t.Fatal(*calls, m)
				}
			})
		}
	}
}

func TestGuardRefreshesBeforeOffload(t *testing.T) {
	for _, tc := range []struct {
		minutes, status int
		ok              bool
	}{
		{20, http.StatusOK, true}, {75, http.StatusServiceUnavailable, false},
	} {
		t.Run(fmt.Sprintf("age=%dm", tc.minutes), func(t *testing.T) {
			s, calls := cachedMonitor(t, tc.minutes, tc.status)
			rule := QuotaGuardRule{ID: "guard", Name: "guard", Enabled: true, VPSID: "demo", Warn: 80, Offload: 90, Restore: 70, Actions: []QuotaGuardAction{{Group: "downloads", OffloadTo: "fallback"}}}
			if err := store.WriteJSON(filepath.Join(s.DataDir, guardFile), []QuotaGuardRule{rule}); err != nil {
				t.Fatal(err)
			}
			out, f := NewGuard(s, notify.New(s.State)).evaluate(context.Background(), rule.ID, false, false)
			m := s.List()[0]
			if f != nil || *calls != 1 || out["ok"] != tc.ok || out["state"] != "normal" || len(api.Arr(out["steps"])) != 0 || m["stale"] != !tc.ok {
				t.Fatal(f, *calls, out, m)
			}
			if tc.ok && out["used_pct"] != 10.0 || !tc.ok && (m["last_error"] == nil || out["used_pct"] != nil) {
				t.Fatal(out, m)
			}
		})
	}
}
