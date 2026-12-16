package diagnostics

import (
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
)

func TestNativePBR(t *testing.T) {
	for _, tc := range []struct {
		mode, pbr, dp              string
		explicit, sysctl, disabled any
		want                       string
	}{
		{"none", "error", "error", nil, nil, nil, "skipped"},
		{"side_router", "warn", "ok", nil, 0, true, "skipped"},
		{"side_router", "skipped", "ok", nil, 1, false, "warn"},
		{"side_router", "skipped", "ok", false, 0, false, "warn"},
		{"side_router", "skipped", "warn", true, 1, true, "warn"},
		{"side_router", "skipped", "error", false, nil, false, "error"},
		{"pbr_return", "ok", "ok", nil, nil, nil, "ok"},
		{"pbr_return", "warn", "ok", nil, nil, nil, "warn"},
		{"pbr_return", "error", "ok", nil, nil, nil, "error"},
		{"pbr_return", "ok", "warn", nil, nil, nil, "warn"},
		{"pbr_return", "warn", "error", nil, nil, nil, "error"},
		{"pbr_return", "error", "warn", nil, nil, nil, "error"},
	} {
		data := api.M{
			"network_mode": tc.mode,
			"dataplane":    api.M{"status": tc.dp, "summary": "dataplane detail", "send_redirects_disabled": tc.explicit},
			"pbr_return":   api.M{"status": tc.pbr, "summary": "routing detail"},
			"sysctls":      api.M{"send_redirects_lan": tc.sysctl},
		}
		status, msg, details := nativePBR(data, api.M{})
		if status != tc.want || details["send_redirects_disabled"] != tc.disabled || details["pbr_return_status"] != tc.pbr {
			t.Errorf("%+v got %s, redirects disabled %v", tc, status, details["send_redirects_disabled"])
		}
		if tc.mode == "pbr_return" && (!strings.Contains(msg, "dataplane detail") || !strings.Contains(msg, "routing detail")) {
			t.Errorf("missing combined summary %s", msg)
		}
	}
}
