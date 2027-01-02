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

func TestProviderSwitchScrubsStaleCredentials(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	initial := []M{
		{
			"id":                 "solus-1",
			"name":               "Solus Box",
			"provider":           "solusvm",
			"api_host":           "solus.example.test",
			"api_key":            "solus-secret-key",
			"api_hash":           "solus-secret-hash",
			"warn_threshold_pct": 80.0,
			"enabled":            true,
		},
		{
			"id":                 "kiwi-1",
			"name":               "Kiwi Box",
			"provider":           "kiwivm",
			"veid":               "123456",
			"api_key":            "kiwi-secret-key",
			"api_hash":           "legacy-orphan-hash",
			"warn_threshold_pct": 80.0,
			"enabled":            true,
		},
		{
			"id":                 "cdt-1",
			"name":               "CDT Box",
			"provider":           "aliyun_cdt",
			"api_key":            "cdt-ak-id",
			"api_hash":           "cdt-ak-secret",
			"cdt_scope":          "overseas",
			"quota_gb":           200.0,
			"fuse_enabled":       true,
			"fuse_region":        "cn-hongkong",
			"fuse_instance_id":   "i-demo12345678",
			"fuse_threshold_pct": 95.0,
			"warn_threshold_pct": 80.0,
			"enabled":            true,
		},
	}
	if err := store.WriteJSON(filepath.Join(st.SecretsDir, monitorsFile), M{"monitors": initial}); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	old := providerClient.Transport
	t.Cleanup(func() { providerClient.Transport = old })
	providerClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		gotAuth = r.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(nezhaRows))}, nil
	})

	svc := &Service{State: &api.State{PolicyStore: st}}

	// 1. Testing a switch from solusvm -> nezha without a new api_key must NOT send the old SolusVM key as Nezha Bearer,
	//    and must scrub any stray api_hash.
	rec, failure := svc.edit(context.Background(), "solus-1", M{
		"provider": "nezha",
		"api_host": "nz.example.test",
		"veid":     "44",
		"api_hash": "stale-hash-from-client",
	}, false, true, false)
	if failure != nil {
		t.Fatalf("unexpected test switch failure: %+v", failure)
	}
	if api.S(rec, "api_key") != "" || api.S(rec, "api_hash") != "" {
		t.Fatalf("stale credentials leaked on test switch solusvm->nezha: key=%q hash=%q", api.S(rec, "api_key"), api.S(rec, "api_hash"))
	}
	if _, err := fetch(context.Background(), rec); err != nil {
		t.Fatalf("nezha fetch failed: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected empty Authorization header on Nezha fetch, got %q", gotAuth)
	}

	// 2. Testing a switch from kiwivm -> nezha must also drop the old KiwiVM key.
	gotAuth = ""
	rec, failure = svc.edit(context.Background(), "kiwi-1", M{
		"provider": "nezha",
		"api_host": "nz.example.test",
		"veid":     "44",
	}, false, true, false)
	if failure != nil {
		t.Fatalf("unexpected test switch failure: %+v", failure)
	}
	if api.S(rec, "api_key") != "" || api.S(rec, "api_hash") != "" {
		t.Fatalf("stale credentials leaked on test switch kiwivm->nezha: %+v", rec)
	}
	if _, err := fetch(context.Background(), rec); err != nil {
		t.Fatalf("nezha fetch failed: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected empty Authorization header after kiwivm->nezha switch, got %q", gotAuth)
	}

	// 3. Saving a switch from solusvm -> nezha with a stray api_hash clears both old api_key and api_hash on disk.
	saved, failure := svc.edit(context.Background(), "solus-1", M{
		"provider": "nezha",
		"api_host": "nz.example.test",
		"veid":     "44",
		"api_hash": "orphan-hash",
	}, false, false, false)
	if failure != nil {
		t.Fatalf("save switch solusvm->nezha failed: %+v", failure)
	}
	if api.S(saved, "api_key") != "" || api.S(saved, "api_hash") != "" {
		t.Fatalf("saved nezha monitor retained stale secrets: %+v", saved)
	}

	// 4. Saving a switch from nezha -> kiwivm with a new key and stray api_hash clears api_hash & api_host.
	saved, failure = svc.edit(context.Background(), "solus-1", M{
		"provider": "kiwivm",
		"veid":     "777",
		"api_key":  "new-kiwi-key",
		"api_hash": "orphan-hash",
	}, false, false, false)
	if failure != nil {
		t.Fatalf("save switch nezha->kiwivm failed: %+v", failure)
	}
	if api.S(saved, "api_key") != "new-kiwi-key" || api.S(saved, "api_hash") != "" || api.S(saved, "api_host") != "" {
		t.Fatalf("saved kiwivm monitor retained unused fields: %+v", saved)
	}

	// 5. Creating a kiwivm / nezha / dstatus monitor strips non-applicable credentials.
	created, failure := svc.edit(context.Background(), "", M{
		"name":     "New Nezha",
		"provider": "nezha",
		"api_host": "nz2.example.test",
		"veid":     "99",
		"api_key":  "nz-token",
		"api_hash": "should-be-stripped",
	}, true, false, false)
	if failure != nil {
		t.Fatalf("create nezha failed: %+v", failure)
	}
	if api.S(created, "api_key") != "nz-token" || api.S(created, "api_hash") != "" {
		t.Fatalf("created nezha retained api_hash: %+v", created)
	}

	createdDS, failure := svc.edit(context.Background(), "", M{
		"name":     "New DStatus",
		"provider": "dstatus",
		"api_host": "ds.example.test",
		"veid":     "node-a",
		"api_key":  "should-be-stripped",
		"api_hash": "should-be-stripped",
	}, true, false, false)
	if failure != nil {
		t.Fatalf("create dstatus failed: %+v", failure)
	}
	if api.S(createdDS, "api_key") != "" || api.S(createdDS, "api_hash") != "" {
		t.Fatalf("created dstatus retained credentials: %+v", createdDS)
	}

	// 6. Updating existing kiwivm monitor scrubs legacy orphan api_hash from disk.
	updatedKiwi, failure := svc.edit(context.Background(), "kiwi-1", M{
		"name": "Kiwi Box Renamed",
	}, false, false, false)
	if failure != nil {
		t.Fatalf("update kiwivm failed: %+v", failure)
	}
	if api.S(updatedKiwi, "api_key") != "kiwi-secret-key" || api.S(updatedKiwi, "api_hash") != "" {
		t.Fatalf("updated kiwivm retained orphan api_hash or lost key: %+v", updatedKiwi)
	}

	// 7. Switching from aliyun_cdt to another provider strips all CDT-only fields in memory and on disk.
	switchedCDT, failure := svc.edit(context.Background(), "cdt-1", M{
		"provider": "kiwivm",
		"veid":     "888999",
		"api_key":  "new-kiwi-from-cdt",
	}, false, false, false)
	if failure != nil {
		t.Fatalf("switch aliyun_cdt->kiwivm failed: %+v", failure)
	}
	persistedRows, _, err := svc.load()
	if err != nil {
		t.Fatalf("reload monitors after cdt switch: %v", err)
	}
	persistedCDT := find(persistedRows, "cdt-1")
	if persistedCDT == nil {
		t.Fatal("cdt-1 missing after switch")
	}
	for _, field := range cdtOnlyFields {
		if _, exists := switchedCDT[field]; exists {
			t.Errorf("returned monitor retained CDT-only field %q: %+v", field, switchedCDT)
		}
		if _, exists := persistedCDT[field]; exists {
			t.Errorf("persisted monitor retained CDT-only field %q on disk: %+v", field, persistedCDT)
		}
	}

	// 8. Testing a cross-host provider switch without supplying a new api_host or veid
	// clears the stale host/veid instead of probing the old provider's host.
	probedHost := ""
	providerClient.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		probedHost = r.URL.Host
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(nezhaRows))}, nil
	})
	if err := store.WriteJSON(filepath.Join(st.SecretsDir, monitorsFile), M{"monitors": []M{
		{
			"id":                 "solus-2",
			"name":               "Solus Box 2",
			"provider":           "solusvm",
			"api_host":           "solus.example.test",
			"api_key":            "solus-key-2",
			"api_hash":           "solus-hash-2",
			"warn_threshold_pct": 80.0,
			"enabled":            true,
		},
		{
			"id":                 "kiwi-2",
			"name":               "Kiwi Box 2",
			"provider":           "kiwivm",
			"veid":               "654321",
			"api_key":            "kiwi-key-2",
			"warn_threshold_pct": 80.0,
			"enabled":            true,
		},
	}}); err != nil {
		t.Fatal(err)
	}
	recNoHost, failure := svc.edit(context.Background(), "solus-2", M{
		"provider": "nezha",
		"veid":     "44",
	}, false, true, false)
	if failure != nil {
		t.Fatalf("test switch solusvm->nezha without api_host returned unexpected edit failure: %+v", failure)
	}
	if api.S(recNoHost, "api_host") != "" {
		t.Fatalf("stale solusvm api_host leaked into nezha test: %q", api.S(recNoHost, "api_host"))
	}
	if _, err := fetch(context.Background(), recNoHost); err == nil {
		t.Fatal("expected nezha fetch without api_host to fail")
	}
	if probedHost != "" {
		t.Fatalf("fetch must not probe stale solusvm host, probed %q", probedHost)
	}

	recNoVEID, failure := svc.edit(context.Background(), "kiwi-2", M{
		"provider": "nezha",
		"api_host": "nz.example.test",
	}, false, true, false)
	if failure != nil {
		t.Fatalf("test switch kiwivm->nezha without veid returned unexpected edit failure: %+v", failure)
	}
	if api.S(recNoVEID, "veid") != "" {
		t.Fatalf("stale kiwivm veid leaked into nezha test: %q", api.S(recNoVEID, "veid"))
	}
}
