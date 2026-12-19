package kernelcaps

import (
	"testing"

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
