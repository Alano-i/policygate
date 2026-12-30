package store

import (
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/pkg/render"
)

func TestStarterRegionFiltersMatchAccuratelyWithoutCrossRegionFalsePositives(t *testing.T) {
	var doc struct {
		Regions struct {
			List []struct {
				Name   string `yaml:"name"`
				Filter string `yaml:"filter"`
			} `yaml:"list"`
		} `yaml:"regions"`
	}
	if err := yaml.Unmarshal(starter, &doc); err != nil {
		t.Fatalf("unmarshal starter.yaml: %v", err)
	}
	filters := map[string]func(string) bool{}
	for _, r := range doc.Regions.List {
		fn, ok := render.Filter(r.Filter)
		if !ok {
			t.Fatalf("region %s filter %q failed to compile", r.Name, r.Filter)
		}
		filters[r.Name] = fn
	}

	mustMatch := map[string][]string{
		"🇭🇰 香港":  {"🇭🇰 IEPL-01", "香港BGP", "深港专线", "HK01", "Node_HK_02", "Hong Kong 1", "HKT-01", "HGC-Pro"},
		"🇯🇵 日本":  {"🇯🇵 IPLC-01", "日本东京", "大阪01", "JP01", "Node_JP_1", "Tokyo-BGP", "TYO-02", "NRT-1"},
		"🇺🇲 美国":  {"🇺🇸 GIA-01", "🇺🇲 US-West", "美国洛杉矶", "圣何塞01", "US01", "Node_USA_2", "LAX-CN2", "United States"},
		"🇸🇬 新加坡": {"🇸🇬 BGP-01", "新加坡01", "狮城专线", "SG01", "Node_SG_1", "SIN-02", "Singapore"},
		"🇹🇼 台湾":  {"🇹🇼 HiNet-01", "台湾台北", "新北-HiNet", "彰化01", "TW01", "Node_TW_1", "TPE-01", "Taiwan"},
	}
	for region, samples := range mustMatch {
		fn := filters[region]
		if fn == nil {
			t.Fatalf("missing starter region %s", region)
		}
		for _, sample := range samples {
			if !fn(sample) {
				t.Errorf("expected region %s to match %q", region, sample)
			}
		}
	}

	mustReject := map[string][]string{
		"🇺🇲 美国":  {"🇭🇰 HK-IEPL-Plus", "🇷🇺 Russia-01", "🇦🇺 Australia-Sydney", "🇦🇹 Austria-Vienna", "Custom-Line", "Focus-01", "Status-Check", "🇧🇷 南美-圣保罗"},
		"🇸🇬 新加坡": {"🇳🇿 新西兰-奥克兰", "🇹🇼 新北-HiNet", "新专线-01"},
		"🇹🇼 台湾":  {"🇯🇵 JP-BGP-Network", "Between-Relay"},
		"🇯🇵 日本":  {"日常备用节点"},
	}
	for region, samples := range mustReject {
		fn := filters[region]
		for _, sample := range samples {
			if fn(sample) {
				t.Errorf("expected region %s NOT to false-match %q", region, sample)
			}
		}
	}

	// 验证锚定负向前瞻排除前缀不会吞掉首字符（如排除 "家宽" 前缀的同时正常匹配 "英国..." 无国旗节点）。
	ukFilter, ok := render.Filter(`(?i)^(?!家宽).*(?:🇬🇧|英国|英|(?:^|[^A-Za-z])(?:UK|GB)(?:[^A-Za-z]|$)|London|伦敦)`)
	if !ok {
		t.Fatal("expected anchored negative-lookahead UK filter to compile")
	}
	if !ukFilter("英国EUGamehost") || !ukFilter("🇬🇧 UK-01") || !ukFilter("London-Relay") {
		t.Fatal("expected non-residential UK nodes (including leading Chinese character) to match")
	}
	if ukFilter("家宽-英国") || ukFilter("家宽Pro-英国") {
		t.Fatal("expected residential prefix nodes to be excluded by negative lookahead")
	}
}
