package store

import (
	"os"
	"path/filepath"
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
		"🇺🇲 美国":  {"🇺🇸 GIA-01", "🇺🇲 US-West", "美国洛杉矶", "美西-01", "美东-BGP", "圣何塞01", "US01", "Node_USA_2", "LAX-CN2", "United States"},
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
		"🇺🇲 美国":  {"🇭🇰 HK-IEPL-Plus", "🇷🇺 Russia-01", "🇦🇺 Australia-Sydney", "🇦🇹 Austria-Vienna", "Custom-Line", "Focus-01", "Status-Check", "🇧🇷 南美-圣保罗", "欧美-中转"},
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

	// 验证锚定负向前瞻支持排除任意位置关键词 ^(?!.*(?:家宽|专线)).* 与开头前缀 ^(?!家宽).*，且不会吞掉首字符。
	ukFilter, ok := render.Filter(`(?i)^(?!.*(?:家宽|专线)).*(?:🇬🇧|英国|英|(?:^|[^A-Za-z])(?:UK|GB)(?:[^A-Za-z]|$)|London|伦敦)`)
	if !ok {
		t.Fatal("expected anchored negative-lookahead UK filter to compile")
	}
	if !ukFilter("英国EUGamehost") || !ukFilter("🇬🇧 UK-01") || !ukFilter("London-Relay") {
		t.Fatal("expected non-residential UK nodes (including leading Chinese character) to match")
	}
	if ukFilter("家宽-英国") || ukFilter("家宽Pro-英国") || ukFilter("英国-家宽") || ukFilter("🇬🇧 英国-专线") {
		t.Fatal("expected residential/dedicated nodes at any position to be excluded by negative lookahead")
	}

	// 验证 examples/policy.example.yaml 与内置 starter.yaml 默认地区正则保持 1:1 同步。
	exampleRaw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "examples", "policy.example.yaml"))
	if err != nil {
		t.Fatalf("read examples/policy.example.yaml: %v", err)
	}
	var exampleDoc struct {
		Regions struct {
			List []struct {
				Name   string `yaml:"name"`
				Filter string `yaml:"filter"`
			} `yaml:"list"`
		} `yaml:"regions"`
	}
	if err := yaml.Unmarshal(exampleRaw, &exampleDoc); err != nil {
		t.Fatalf("unmarshal examples/policy.example.yaml: %v", err)
	}
	if len(exampleDoc.Regions.List) != len(doc.Regions.List) {
		t.Fatalf("example region count %d != starter region count %d", len(exampleDoc.Regions.List), len(doc.Regions.List))
	}
	for i, r := range doc.Regions.List {
		ex := exampleDoc.Regions.List[i]
		if ex.Name != r.Name || ex.Filter != r.Filter {
			t.Errorf("example region[%d] (%s: %q) != starter (%s: %q)", i, ex.Name, ex.Filter, r.Name, r.Filter)
		}
	}
}
