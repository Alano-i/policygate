package kernelcaps

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestProbeCache(t *testing.T) {
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	bin := filepath.Join(t.TempDir(), "version")
	if e = os.WriteFile(bin, []byte("#!/bin/sh\necho 'sing-box version 1.14.0-beta.1'\necho 'Tags: with_quic,with_utls'\n"), 0700); e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock", DeploymentMode: "pbr_router"}, SecretsDir: st.SecretsDir, DataDir: st.DataDir, SingBoxBin: bin}
	k := Resolver{State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}}
	m := k.Resolve(true, true)
	if m["effective_version"] != "1.12.0" || m["source"] != "safe_baseline_112" || m["local_panel_version"] != "1.14.0-beta.1" || m["version_mismatch_with_local"] != true || m["tags_known"] != false || m["network_mode"] != "pbr_return" || len(m["capabilities"].([]api.M)) != 22 {
		t.Fatal("local version promoted to gateway")
	}
	cache := filepath.Join(st.DataDir, "cache/gateway_kernel.json")
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("local probe persisted in gateway cache")
	}
	probe := api.M{"cache_key": "native_agent::/run/fixture.sock", "source": "local_panel", "detected_version": "1.14.2", "tags_known": true, "tags": []string{"with_quic", "with_utls"}}
	write := func() {
		t.Helper()
		if err := store.WriteJSON(cache, probe); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if k.Resolve(false, false)["effective_version"] != "1.12.0" {
		t.Fatal("accepted stale local probe")
	}
	probe["source"] = "native_agent_live"
	write()
	if m = k.Resolve(false, false); m["effective_version"] != "1.14.2" || m["version_mismatch_with_local"] != false || m["tags_known"] != true {
		t.Fatalf("gateway version or patch mismatch %v", m["effective_version"])
	}
	probe["cache_key"] = "native_agent::/run/other.sock"
	write()
	if k.Resolve(false, false)["effective_version"] != "1.12.0" {
		t.Fatal("accepted unrelated gateway")
	}
	if e := k.Settings.SavePanelData(api.M{"target_singbox_version": "1.13"}); e != nil {
		t.Fatal(e)
	}
	if k.Resolve(false, false)["effective_version"] != "1.13.0" {
		t.Fatal("manual override")
	}
}

func TestTopology(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := Resolver{State: &api.State{PolicyStore: st}}
	for _, tc := range []struct {
		deployment     string
		overlay, probe api.M
		mode, engine   string
	}{
		{"client_only", api.M{}, nil, "none", "none"},
		{"pbr_router", api.M{}, nil, "pbr_return", "tproxy"},
		{"side_router", api.M{"inbounds": []any{api.M{"type": "TUN"}}}, nil, "side_router", "tun"},
		{"pbr_router", api.M{"proxy_engine": "TUN"}, api.M{"proxy_engine": "TPROXY", "network_mode": "SIDE_ROUTER"}, "side_router", "tproxy"},
	} {
		if err := st.SaveOverlay(tc.overlay); err != nil {
			t.Fatal(err)
		}
		if mode, engine := k.topology(tc.deployment, tc.probe); mode != tc.mode || engine != tc.engine {
			t.Errorf("got %s %s", mode, engine)
		}
	}
}

func TestCachedCompatDoesNotProbe(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "version")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch \"$0.called\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, SingBoxBin: bin, Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock"}}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	if got := CachedCompat(s); got["semver"] != "1.12.0" {
		t.Fatal(got)
	}
	k := Resolver{State: s, Drivers: &gwdriver.Manager{State: s}}
	cache := filepath.Join(st.DataDir, file)
	if err := store.WriteJSON(cache, api.M{"cache_key": k.key(s.Runtime()), "source": "native_agent_live", "detected_version": "1.14.1", "tags_known": true}); err != nil {
		t.Fatal(err)
	}
	if got := CachedCompat(s); got["semver"] != "1.14.1" || got["tags_known"] != true {
		t.Fatal(got)
	}
	if err := s.Settings.SavePanelData(api.M{"target_singbox_version": "1.13"}); err != nil {
		t.Fatal(err)
	}
	if got := CachedCompat(s); got["semver"] != "1.13.0" || got["source"] != "manual_override" {
		t.Fatal(got)
	}
	if _, err := os.Stat(bin + ".called"); !os.IsNotExist(err) {
		t.Fatal("unexpected local probe")
	}
}

func TestMaintenanceStandbyDoesNotCapPrimary(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{Runtime: config.Runtime{DNSProvider: "auto", GatewayDriver: "native_agent", GatewayCtlSocket: "/run/fixture.sock", TargetSingBoxVersion: "1.14.3"}, SecretsDir: st.SecretsDir, DataDir: st.DataDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	k := Resolver{State: state, Drivers: &gwdriver.Manager{State: state}}
	mux := http.NewServeMux()
	k.Drivers.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/gateways", strings.NewReader(`{"ctl_url":"http://10.0.0.2:9096","ctl_token":"standby-token","maintenance":true}`)))
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	targets := k.Drivers.Targets(false)
	k.RecordMember(targets[0], api.M{"singbox": api.M{"version": "1.14.1"}})
	for i := 0; i < 2; i++ {
		if got := k.Resolve(false, false)["effective_version"]; got != "1.14.3" {
			t.Fatal(got)
		}
		k.RecordMember(targets[1], api.M{"singbox": api.M{"version": "1.12.0"}})
	}
}
