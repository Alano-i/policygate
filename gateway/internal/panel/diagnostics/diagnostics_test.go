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
		if tc.mode == "pbr_return" {
			if !strings.Contains(msg, "PBR 对称回程") || !strings.Contains(msg, "数据面") {
				t.Errorf("expected localized combined summary, got %q", msg)
			}
			if strings.Contains(msg, "dataplane detail") || strings.Contains(msg, "routing detail") {
				t.Errorf("raw English placeholder leaked into summary: %q", msg)
			}
		}
	}
}

func TestNativePBRTranslatesGatewayCtlEnglishSummaries(t *testing.T) {
	forbiddenFragments := []string{
		"detected ",
		" active",
		"not found",
		"not detected",
		"not up",
		"is missing",
		"incomplete",
		"unavailable",
		"skips dataplane",
		"not installed",
		"missing PBR",
		"missing local",
		"missing default",
	}

	cases := []struct {
		name       string
		data       api.M
		wantStatus string
		wantMsg    string
	}{
		{
			name: "pbr_return tproxy healthy",
			data: api.M{
				"network_mode": "pbr_return",
				"proxy_engine": "tproxy",
				"pbr_return": api.M{
					"status":        "ok",
					"table_present": true,
					"rule_present":  true,
					"summary":       "detected nftables policygate_pbr table and symmetric PBR routing rule (table 90)",
				},
				"dataplane": api.M{
					"status":  "ok",
					"summary": "TProxy table (policygate_tproxy) and ip rule (table 100) active",
				},
			},
			wantStatus: "ok",
			wantMsg:    "PBR 对称回程已就绪（policygate_pbr / 路由表 90），TProxy 数据面已激活（policygate_tproxy / 路由表 100）",
		},
		{
			name: "pbr_return tun healthy",
			data: api.M{
				"network_mode": "pbr_return",
				"proxy_engine": "tun",
				"pbr_return": api.M{
					"status":        "ok",
					"table_present": true,
					"rule_present":  true,
					"summary":       "detected nftables pbr_return table and symmetric PBR routing rule (table 90)",
				},
				"dataplane": api.M{
					"status":  "ok",
					"summary": "TUN dataplane (singtun0) and policy routing rule (table 101) active",
				},
			},
			wantStatus: "ok",
			wantMsg:    "PBR 对称回程已就绪（pbr_return / 路由表 90），TUN 数据面已激活（singtun0 / 路由表 101）",
		},
		{
			name: "pbr_return missing rule and incomplete tproxy",
			data: api.M{
				"network_mode": "pbr_return",
				"proxy_engine": "tproxy",
				"pbr_return": api.M{
					"status":        "warn",
					"table_present": true,
					"rule_present":  false,
					"summary":       "detected nftables policygate_pbr table, but symmetric PBR ip rule (0x1000 / table 90) not found",
				},
				"dataplane": api.M{
					"status":  "warn",
					"summary": "TProxy dataplane incomplete (table_present=true, rule_present=false)",
				},
			},
			wantStatus: "warn",
			wantMsg:    "PBR 对称回程已检测到 policygate_pbr 表，但缺少对称回程路由规则（0x1000 / 路由表 90），TProxy 数据面未完整启用（缺少策略路由规则）",
		},
		{
			name: "pbr_return missing route and tun interface down",
			data: api.M{
				"network_mode": "pbr_return",
				"proxy_engine": "tun",
				"pbr_return": api.M{
					"status":  "warn",
					"summary": "missing PBR default route in table 90",
				},
				"dataplane": api.M{
					"status":  "warn",
					"summary": "TUN interface (singtun0) is not up",
				},
			},
			wantStatus: "warn",
			wantMsg:    "PBR 对称回程缺少默认回程路由（路由表 90），TUN 网卡（singtun0）未启动",
		},
		{
			name: "side_router tproxy active with send_redirects=0",
			data: api.M{
				"network_mode": "side_router",
				"proxy_engine": "tproxy",
				"pbr_return": api.M{
					"status":  "skipped",
					"summary": "side_router mode does not use symmetric pbr_return (table 90); transparent proxy runs directly on LAN interface",
				},
				"dataplane": api.M{
					"status":                  "ok",
					"send_redirects_disabled": true,
					"summary":                 "TProxy table (policygate_tproxy), ip rule (table 100), and send_redirects=0 active",
				},
			},
			wantStatus: "skipped",
			wantMsg:    "旁路由模式（side_router）已跳过 PBR 对称回程，TProxy 数据面已激活（policygate_tproxy / 路由表 100，send_redirects 已关闭）",
		},
		{
			name: "side_router send_redirects not disabled avoids duplicate notice",
			data: api.M{
				"network_mode": "side_router",
				"proxy_engine": "tproxy",
				"pbr_return":   api.M{"status": "skipped", "summary": "side_router mode does not use symmetric pbr_return (table 90); transparent proxy runs directly on LAN interface"},
				"dataplane": api.M{
					"status":                  "warn",
					"send_redirects_disabled": false,
					"summary":                 "TProxy table/rule active, but send_redirects is not 0 in side_router mode",
				},
			},
			wantStatus: "warn",
			wantMsg:    "旁路由模式（side_router）已跳过 PBR 对称回程，TProxy 数据面已激活，但旁路由模式下 send_redirects 未关闭",
		},
		{
			name: "non-linux platform deduplicates message",
			data: api.M{
				"network_mode": "pbr_return",
				"proxy_engine": "tproxy",
				"pbr_return":   api.M{"status": "skipped", "summary": "read-only Linux nftables/ip-rule probe unavailable on darwin/arm64"},
				"dataplane":    api.M{"status": "skipped", "summary": "read-only Linux nftables/ip-rule probe unavailable on darwin/arm64"},
			},
			wantStatus: "skipped",
			wantMsg:    "当前平台（darwin/arm64）不支持 Linux nftables / ip rule 只读探测",
		},
		{
			name: "hook script not installed and pbr missing both",
			data: api.M{
				"network_mode": "pbr_return",
				"proxy_engine": "tproxy",
				"pbr_return":   api.M{"status": "warn", "summary": "policygate_pbr table and symmetric PBR routing rules (table 90) not detected"},
				"dataplane":    api.M{"status": "skipped", "summary": "dataplane hook script not installed"},
			},
			wantStatus: "warn",
			wantMsg:    "PBR 对称回程未检测到 policygate_pbr 表与对称回程路由规则（路由表 90），TProxy 数据面未安装 hook 脚本",
		},
		{
			name: "none mode",
			data: api.M{
				"network_mode": "none",
				"proxy_engine": "tproxy",
				"pbr_return":   api.M{"status": "skipped", "summary": "network_mode=none skips pbr_return probe"},
				"dataplane":    api.M{"status": "skipped", "summary": "network_mode=none skips dataplane rules"},
			},
			wantStatus: "skipped",
			wantMsg:    "原生网关处于仅代理模式（none），已跳过 PBR 对称回程与透明代理数据面检查",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, msg, details := nativePBR(tc.data, api.M{})
			if status != tc.wantStatus {
				t.Fatalf("status=%q, want %q", status, tc.wantStatus)
			}
			if msg != tc.wantMsg {
				t.Fatalf("summary=%q, want %q", msg, tc.wantMsg)
			}
			for _, bad := range forbiddenFragments {
				if strings.Contains(strings.ToLower(msg), strings.ToLower(bad)) {
					t.Errorf("summary %q still contains raw English fragment %q", msg, bad)
				}
			}
			// Raw gateway-ctl technical fields remain preserved in details for troubleshooting.
			if details["dataplane"] == nil || details["pbr_return"] == nil {
				t.Errorf("expected raw dataplane and pbr_return preserved in details")
			}
		})
	}
}
