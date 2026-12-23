package kernelcaps

import (
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestGatewayOnlyFeatures(t *testing.T) {
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayDriver: "native_agent", DNSProvider: "auto", TargetSingBoxVersion: "1.14"}}
	k := Resolver{State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}}
	for _, tc := range []struct {
		ver                          string
		tag, seed, endpoint, initial bool
	}{
		{"", false, false, false, false}, {"1.11.9", true, true, false, false}, {"1.12.25", true, true, true, false},
		{"1.13.6", false, true, false, false}, {"1.14.9", true, false, true, false}, {"1.14.9", true, true, true, true},
	} {
		tags := []string{}
		hints := api.M{}
		if tc.tag {
			tags = append(tags, "with_tailscale")
		}
		if tc.seed {
			hints["ruleset_seeds"] = api.M{"demo": "/tmp/demo.srs"}
		}
		k.RecordInfo(0, api.M{"singbox": api.M{"version": tc.ver, "tags": tags, "runtime": hints}}, "native_agent")
		f := api.Obj(k.Resolve(false, false)["effective_map"])
		if f["tailscale_endpoint"] != tc.endpoint || f["ruleset_initial_path"] != tc.initial {
			t.Fatal(tc, f)
		}
	}
}

func TestRemoteNextTraceCache(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	newResolver := func(driver, url string) *Resolver {
		cfg := config.Settings{SecretsDir: st.SecretsDir, Runtime: config.Runtime{GatewayDriver: driver, GatewayCtlURL: url}}
		return &Resolver{State: &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}}
	}
	const endpoint = "http://gateway.example.org"
	k := newResolver("native_agent", endpoint)
	k.RecordInfo(k.Settings.Generation(), api.M{"singbox": api.M{"version": "1.14.9"}, "nexttrace": api.M{"available": true}}, "native_agent")
	if !k.NextTraceAvailable() {
		t.Fatal("missing live feature")
	}
	k.networkUntil = time.Now().Add(-time.Second)
	if k.Network() != nil || !k.NextTraceAvailable() {
		t.Fatal("expired snapshot lost feature")
	}
	if !newResolver("native_agent", endpoint).NextTraceAvailable() {
		t.Fatal("restart lost feature")
	}
	if newResolver("native_agent", "http://other.example.org").NextTraceAvailable() || newResolver("legacy_ssh", endpoint).NextTraceAvailable() {
		t.Fatal("feature leaked across gateways")
	}
}
