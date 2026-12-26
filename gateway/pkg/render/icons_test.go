package render

import (
	"encoding/json"
	"strings"
	"testing"
)

const testIconBase = "https://cdn.example.test/icons"

func TestGroupIconURL(t *testing.T) {
	length := func(n int) string { return testIconBase + "/" + strings.Repeat("a", n-len(testIconBase)-1) }
	for _, raw := range []string{testIconBase + "/图标.png?v=1&x=%20", "http://localhost:1/a", "https://192.0.2.1:65535/a", "https://[2001:db8::1]/", length(512)} {
		if !ValidateGroupIconURL(raw) || !ValidateGroupIconValue(raw) {
			t.Errorf("rejected %q", raw)
		}
	}
	bad := []string{"", "none", "https://", "HTTP://example.test", "javascript:alert(1)", "data:text/plain,x", "file:///example", "ftp://example.test",
		"https://user:pass@example.test/a", "https://@example.test", "https://-a.test", "https://a-.test", "https://a..test",
		"https://例.test", "https://a.123", "http://192.0.2.256", "http://[192.0.2.1]", "http://2001:db8::1", "https://[fe80::1%25en1]/",
		"https://a_b.test", "https://" + strings.Repeat("a", 64) + ".test", "http://x:", "http://x:65536", "http://x:0", "http://x:+1",
		testIconBase + "/%xy", testIconBase + "/?v=%", testIconBase + ",hidden=1", length(513), testIconBase + strings.Repeat("中", 170)}
	for _, ch := range ",|\"'\x60\\<>{}^# \r\n\t\x00\x7f\u200b\u2028\u2029\u00a0" {
		bad = append(bad, testIconBase+"/"+string(ch))
	}
	for _, raw := range bad {
		if ValidateGroupIconURL(raw) || ValidateGroupIconBaseURL(raw) || (raw != "" && raw != "none" && ValidateGroupIconValue(raw)) {
			t.Errorf("accepted %q", raw)
		}
	}
	if !ValidateGroupIconValue("") || !ValidateGroupIconValue("NoNe") || !ValidateGroupIconBaseURL(length(440)) ||
		ValidateGroupIconBaseURL(length(441)) || ValidateGroupIconBaseURL(testIconBase+"?v=1") || ValidateGroupIconBaseURL(testIconBase+"?") {
		t.Fatal("sentinel or prefix validation")
	}
}

func TestQureGroups(t *testing.T) {
	cfg := newObj("auto_match", true, "base_url", testIconBase+"///")
	for _, tc := range []struct{ name, kind, file string }{
		{"🚀 默认代理", "service", "Proxy.png"},
		{"🐸 手动选择", "service", "Static.png"},
		{"♻️ 自动选择", "service", "Auto.png"},
		{"🍃 延迟辅助", "service", "Speedtest.png"},
		{"GLOBAL", "service", "Global.png"},
		{"🎯 全球直连", "service", "Direct.png"},
		{"🐠 漏网之鱼", "service", "Final.png"},
		{"🏠 Home", "service", "WiFi.png"},
		{"youtube", "service", "YouTube.png"},
		{"netflix", "service", "Netflix.png"},
		{"disney", "service", "Disney.png"},
		{"tiktok", "service", "TikTok.png"},
		{"spotify", "service", "Spotify.png"},
		{"bilibili", "service", "bilibili.png"},
		{"emby", "service", "Emby.png"},
		{"bahamut", "service", "Bahamut.png"},
		{"港台媒体", "service", "HKMTMedia.png"},
		{"国内媒体", "service", "DomesticMedia.png"},
		{"流媒体", "service", "Streaming.png"},
		{"ai", "service", "AI.png"},
		{"onedrive", "service", "OneDrive.png"},
		{"下载", "service", "Download.png"},
		{"icloud", "service", "iCloud.png"},
		{"apple", "service", "Apple.png"},
		{"漏网之鱼", "service", "Final.png"},
		{"广告", "service", "Advertising.png"},
		{"拦截", "service", "Reject.png"},
		{"telegram", "service", "Telegram.png"},
		{"google", "service", "Google.png"},
		{"github", "service", "GitHub.png"},
		{"microsoft", "service", "Microsoft.png"},
		{"steam", "service", "Steam.png"},
		{"nintendo", "service", "Nintendo.png"},
		{"playstation", "service", "PlayStation.png"},
		{"xbox", "service", "Xbox.png"},
		{"游戏", "service", "Game.png"},
		{"twitter", "service", "Twitter.png"},
		{"discord", "service", "Discord.png"},
		{"instagram", "service", "Instagram.png"},
		{"facebook", "service", "Facebook.png"},
		{"paypal", "service", "PayPal.png"},
		{"scholar", "service", "Scholar.png"},
		{"延迟辅助", "service", "Speedtest.png"},
		{"全球直连", "service", "Direct.png"},
		{"自动选择", "service", "Auto.png"},
		{"手动选择", "service", "Static.png"},
		{"全局", "service", "Global.png"},
		{"默认代理", "service", "Proxy.png"},
		{"回家", "service", "WiFi.png"},
		{"香港", "region", "Hong_Kong.png"},
		{"台湾", "region", "Taiwan.png"},
		{"日本", "region", "Japan.png"},
		{"新加坡", "region", "Singapore.png"},
		{"美国", "region", "United_States.png"},
		{"韩国", "region", "Korea.png"},
		{"英国", "region", "United_Kingdom.png"},
		{"德国", "region", "Germany.png"},
		{"法国", "region", "France.png"},
		{"加拿大", "region", "Canada.png"},
		{"澳大利亚", "region", "Australia.png"},
		{"俄罗斯", "region", "Russia.png"},
		{"印度", "region", "India.png"},
		{"土耳其", "region", "Turkey.png"},
		{"马来西亚", "region", "Malaysia.png"},
		{"泰国", "region", "Thailand.png"},
		{"菲律宾", "region", "Philippines.png"},
		{"巴西", "region", "Brazil.png"},
		{"阿根廷", "region", "Argentina.png"},
		{"芬兰", "region", "Finland.png"},
		{"乌克兰", "region", "Ukraine.png"},
		{"澳门", "region", "Macao.png"},
		{"中国", "region", "China.png"},
		{"欧洲", "region", "Europe_Map.png"},
		{"亚洲", "region", "Asia_Map.png"},
		{"美洲", "region", "America_Map.png"},
		{"大洋洲", "region", "Oceania_Map.png"},
		{"非洲", "region", "Africa_Map.png"},
		{"其他地区", "region", "World_Map.png"},
		{"📺 流媒体", "service", "Streaming.png"},
		{"🧠 AI", "service", "AI.png"},
		{"⬇️ 下载", "service", "Download.png"},
		{"🍏 Apple", "service", "Apple.png"},
		{"🇺🇲 美国", "region", "United_States.png"},
		{"🇺🇸", "region", "United_States.png"},
		{"🇺🇲", "region", "United_States.png"},
		{"🇭🇰 香港", "region", "Hong_Kong.png"},
		{"🇯🇵 日本", "region", "Japan.png"},
		{"🇸🇬 新加坡", "region", "Singapore.png"},
		{"🇹🇼 台湾", "region", "Taiwan.png"},
		{"🏠 Home (Remote)", "overlay", "WiFi.png"},
		{"🏠 Home (US)", "overlay", "WiFi.png"},
		{"hk 日本 netflix", "service", "Netflix.png"},
		{"HK netflix", "region", "Hong_Kong.png"},
		{"disney+", "service", "Disney.png"},
		{"my in mail australia12", "service", ""},
		{"AU", "service", "Australia.png"},
		{"DE FR", "service", "Germany.png"},
		{"🌐", "service", ""},
		{"Streaming", "service", "Streaming.png"},
		{"Final", "service", "Final.png"},
		{"自动测速", "service", "Auto.png"},
	} {
		want := tc.file
		if want != "" {
			want = testIconBase + "/" + want
		}
		if got := resolveGroupIcon(tc.name, tc.kind, "", cfg); got != want {
			t.Errorf("%s %s: got %q, want %q", tc.kind, tc.name, got, want)
		}
	}
}

func TestGroupIconPrecedence(t *testing.T) {
	override := testIconBase + "/override.png"
	custom := testIconBase + "/custom.png?v=1"
	cfg := newObj("auto_match", true)
	check := func(explicit any, want string) {
		t.Helper()
		if got := resolveGroupIcon(primary, "service", explicit, cfg); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	check("", DefaultQureBaseURL+"/Proxy.png")
	cfg.set("system_overrides", newObj(primary, override))
	check("", override)
	check("NONE", "")
	check(custom, custom)
	check(custom+",hidden=1", "")
	cfg.sub("system_overrides").set(primary, "none")
	check("", "")
	check(custom, custom)
	cfg.del("system_overrides")
	cfg.set("base_url", testIconBase+"?q=1")
	check("", "")
	cfg.set("base_url", "", "preset", "other")
	check("", "")
	cfg.set("auto_match", false)
	check(custom, custom)
}

func TestClientGroupIcons(t *testing.T) {
	type fields = map[string]any
	scene := fields{"id": primary, "children": []string{manual}}
	region := fields{"id": "🇺🇲 美国", "filter": ".*", "type": "fallback"}
	overlay := fields{"id": "🏠 Home (Remote)", "children": []string{"DIRECT"}}
	cfg := fields{"regions": []fields{region}, "groups": []fields{scene}, "settings": fields{"gh_proxy": "https://mirror.example.test/"}}
	extras := []string{"Netflix = smart, DIRECT", "YouTube = load-balance, DIRECT", "Home = subnet, default=DIRECT", "Game = smart, DIRECT, IcOn-UrL = https://cdn.example.test/keep"}
	render := func(target string) string {
		t.Helper()
		request, err := json.Marshal(fields{"target": target, "config": cfg, "overlay": fields{"groups": []fields{overlay}, "surge": fields{"extra_groups": extras}},
			"proxies": []fields{{"tag": "one", "type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "example"}}})
		if err != nil {
			t.Fatal(err)
		}
		response, err := Render(request)
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ Content string }
		if err := json.Unmarshal(response, &result); err != nil {
			t.Fatal(err)
		}
		return result.Content
	}
	singboxOut, clashOut, surgeOut := render("singbox"), render("clash"), render("surge")
	cfg["group_icons"] = fields{"auto_match": false}
	if render("clash") != clashOut || render("surge") != surgeOut {
		t.Fatal("disabled configuration changed output")
	}
	scene["icon"], region["icon"], overlay["icon"] = testIconBase+",hidden=1", testIconBase+"\nnew=1", []string{testIconBase}
	cfg["group_icons"] = fields{"system_overrides": fields{auto: testIconBase + "|bad"}}
	if render("clash") != clashOut || render("surge") != surgeOut {
		t.Fatal("unsafe input changed output")
	}
	scene["icon"], region["icon"], overlay["icon"] = testIconBase+"/scene?v=1", testIconBase+"/region", testIconBase+"/overlay"
	cfg["group_icons"] = fields{"system_overrides": fields{auto: testIconBase + "/custom"}}
	check := func(files ...string) {
		t.Helper()
		c, s := render("clash"), render("surge")
		if render("singbox") != singboxOut {
			t.Fatal("sing-box changed")
		}
		for _, f := range files {
			if !strings.Contains(c, "icon: '"+testIconBase+"/"+f+"'") || !strings.Contains(s, ", icon-url="+testIconBase+"/"+f+"\n") {
				t.Fatalf("missing %s\n%s\n%s", f, c, s)
			}
		}
	}
	check("scene?v=1", "region", "overlay", "custom")
	delete(region, "icon")
	delete(overlay, "icon")
	cfg["group_icons"] = fields{"auto_match": true, "base_url": testIconBase, "system_overrides": fields{auto: "none"}}
	check("scene?v=1", "United_States.png", "WiFi.png", "Speedtest.png", "Global.png", "Direct.png", "Static.png")
	s := render("surge")
	for _, v := range []string{"smart, DIRECT, icon-url=" + testIconBase + "/Netflix.png", "load-balance, DIRECT, icon-url=" + testIconBase + "/YouTube.png", "subnet, default=DIRECT, icon-url=" + testIconBase + "/WiFi.png", extras[3] + "\n"} {
		if !strings.Contains(s, v) {
			t.Errorf("missing %q", v)
		}
	}
	for _, v := range []string{"/Auto.png", "/Proxy.png", "/Game.png", "mirror.example.test/https://cdn.example.test"} {
		if strings.Contains(s+render("clash"), v) {
			t.Errorf("unexpected %q", v)
		}
	}
	lines := []string{"[Proxy Group]", "test = select, bad, DIRECT, icon-url=" + testIconBase + "?v=1"}
	cleanSurge(lines)
	if lines[1] != "test = select, DIRECT, icon-url="+testIconBase+"?v=1" {
		t.Fatal(lines[1])
	}
}

func TestSurgeBuiltinGroupIcons(t *testing.T) {
	valid := []string{
		"B1::Arrows::Chevron",
		"B1::User Interface::In Progress",
		"B1::Security::Smart Home Checked",
		"B1::Folders::Movies Folder(2)",
		"B1::Logos::Windows 10",
		"B1::Logos::Apple Logo",
		"EMOJI::🇭🇰",
		"EMOJI::🇨🇳",
		"EMOJI::🚀",
		"EMOJI::1️⃣",
		"EMOJI::🀄",
		"EMOJI::🃏",
		"EMOJI::🆘",
		"EMOJI::🏴󠁧󠁢󠁥󠁮󠁧󠁿",
		"SF::globe",
		"SF::paperplane.fill",
	}
	for _, raw := range valid {
		if !ValidateSurgeGroupIcon(raw) || !ValidateGroupIconValue(raw) || ValidateGroupIconURL(raw) {
			t.Errorf("valid Surge built-in icon rejected: %q", raw)
		}
	}

	invalid := []string{
		"b1::Arrows::Chevron",
		"B1::",
		"B1::Arrows::",
		"B1::::Chevron",
		"B1::Arrows::Extra::Part",
		"B1::Arrows:: LeadingSpace",
		"B1::Arrows::Double  Space",
		"B1::Arrows::Comma,Inject",
		`B1::Arrows::Quote"Inject`,
		"B1::Arrows::Pipe|Inject",
		"B1::Arrows::Equal=Inject",
		"EMOJI::",
		"EMOJI::plain-ascii",
		"EMOJI::123",
		"EMOJI::中文",
		"EMOJI::\u202e",
		"EMOJI::\u20e31",
		"EMOJI::\u200d🚀",
		"EMOJI::🚀\u200d",
		"EMOJI::🇭",
		"EMOJI::🇭🇰,hidden=1",
		"EMOJI::🇭🇰 ",
		"SF::",
		"SF::.bad",
		"SF::bad.",
		"SF::bad space",
		"SF::bad,inject",
	}
	for _, raw := range invalid {
		if ValidateSurgeGroupIcon(raw) || ValidateGroupIconValue(raw) {
			t.Errorf("invalid Surge built-in icon accepted: %q", raw)
		}
	}

	type fields = map[string]any
	cfg := fields{
		"regions": []fields{{"id": "🇭🇰 香港", "filter": ".*", "type": "fallback", "icon": "EMOJI::🇭🇰"}},
		"groups": []fields{
			{"id": primary, "children": []string{"🇭🇰 香港"}, "icon": "B1::Arrows::Chevron"},
			{"id": "🍏 Apple", "children": []string{"DIRECT"}, "icon": "B1::Logos::Apple Logo"},
			{"id": "SFCustom", "children": []string{"DIRECT"}, "icon": "SF::globe"},
		},
		"group_icons": fields{
			"auto_match": false,
			"system_overrides": fields{
				manual: "B1::User Interface::In Progress",
				auto:   "B1::Arrows::Circular Arrows",
			},
		},
	}
	renderTarget := func(target string) string {
		t.Helper()
		req, err := json.Marshal(fields{
			"target":  target,
			"config":  cfg,
			"proxies": []fields{{"tag": "hk-1", "type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Render(req)
		if err != nil {
			t.Fatal(err)
		}
		var res struct{ Content string }
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		return res.Content
	}

	// 未开启 auto_match 时：Surge 输出显式指定的原生 B1:: / EMOJI:: / SF::（未覆写的系统组保持 0 外链不强加图标），Clash 自动跳过不裂图。
	surgeOut := renderTarget("surge")
	for _, want := range []string{
		"🚀 默认代理 = select, 🇭🇰 香港, icon-url=B1::Arrows::Chevron\n",
		"🍏 Apple = select, DIRECT, icon-url=B1::Logos::Apple Logo\n",
		"SFCustom = select, DIRECT, icon-url=SF::globe\n",
		"icon-url=EMOJI::🇭🇰\n",
		"🐸 手动选择 = select, hk-1, icon-url=B1::User Interface::In Progress\n",
		"♻️ 自动选择 = url-test, hk-1, url = http://cp.cloudflare.com/generate_204, interval = 600, tolerance = 100, icon-url=B1::Arrows::Circular Arrows\n",
	} {
		if !strings.Contains(surgeOut, want) {
			t.Errorf("surge missing %q:\n%s", want, surgeOut)
		}
	}
	for _, forbidden := range []string{"icon-url=EMOJI::🍃", "icon-url=EMOJI::🌍", "icon-url=EMOJI::🎯"} {
		if strings.Contains(surgeOut, forbidden) {
			t.Errorf("unoverridden system groups should not inject extra default emoji when auto_match=false, found %q:\n%s", forbidden, surgeOut)
		}
	}
	clashOut := renderTarget("clash")
	wantHKTwemoji := "icon: '" + DefaultTwemojiBaseURL + "/1f1ed-1f1f0.png'"
	if !strings.Contains(clashOut, wantHKTwemoji) {
		t.Errorf("clash should deterministically bridge EMOJI::🇭🇰 to Twemoji PNG %q:\n%s", wantHKTwemoji, clashOut)
	}
	if strings.Count(clashOut, "icon:") != 1 {
		t.Errorf("clash should emit icon only for bridged EMOJI:: group when auto_match=false, got %d:\n%s", strings.Count(clashOut, "icon:"), clashOut)
	}
	for _, forbidden := range []string{"B1::", "EMOJI::", "SF::"} {
		if strings.Contains(clashOut, forbidden) {
			t.Errorf("clash should never leak Surge-only syntax %q:\n%s", forbidden, clashOut)
		}
	}

	// 开启 auto_match 时：Surge 优先保留显式 B1:: / EMOJI::，Clash 自动回退到 Qure URL。
	cfg["group_icons"].(fields)["auto_match"] = true
	cfg["group_icons"].(fields)["base_url"] = testIconBase
	surgeAuto := renderTarget("surge")
	if !strings.Contains(surgeAuto, "🍏 Apple = select, DIRECT, icon-url=B1::Logos::Apple Logo\n") ||
		!strings.Contains(surgeAuto, "SFCustom = select, DIRECT, icon-url=SF::globe\n") {
		t.Fatalf("surge did not keep explicit B1/SF icon over auto_match:\n%s", surgeAuto)
	}
	clashAuto := renderTarget("clash")
	if strings.Contains(clashAuto, "SF::") {
		t.Fatalf("clash should never emit Surge SF:: syntax:\n%s", clashAuto)
	}
	for _, want := range []string{
		"icon: '" + testIconBase + "/Proxy.png'",
		"icon: '" + testIconBase + "/Apple.png'",
		"icon: '" + testIconBase + "/Hong_Kong.png'",
	} {
		if !strings.Contains(clashAuto, want) {
			t.Errorf("clash did not fall back to Qure URL %q when group uses Surge B1/EMOJI:\n%s", want, clashAuto)
		}
	}
	if strings.Contains(clashAuto, "B1::") || strings.Contains(clashAuto, "EMOJI::") {
		t.Errorf("clash leaked Surge built-in icon:\n%s", clashAuto)
	}

	// 开启 clash_b1_icons 时：自定义组（不在 Qure 词表中）也能在 Clash 订阅中自动输出同款 Icons8 Fluency 地址；
	// 且去掉前缀 Emoji 的纯文字地区组（如 "香港" / "HK_Zone"）通过 EMOJI::🇭🇰 也能命中 Qure 旗帜。
	cfg["regions"] = []fields{{"id": "HKZone", "filter": ".*", "type": "fallback", "icon": "EMOJI::🇭🇰"}}
	cfg["groups"] = []fields{
		{"id": "CustomGroup", "children": []string{"DIRECT"}, "icon": "B1::Baby::Fairytale"},
		{"id": "Apple", "children": []string{"DIRECT"}, "icon": "B1::Logos::Apple Logo"},
		{"id": "TMDB", "children": []string{"DIRECT"}, "icon": "B1::Folders::Movies Folder(2)"},
	}
	cfg["group_icons"] = fields{
		"auto_match":     true,
		"clash_b1_icons": true,
		"base_url":       testIconBase,
	}
	surgeB1Out := renderTarget("surge")
	for _, want := range []string{
		"CustomGroup = select, DIRECT, icon-url=B1::Baby::Fairytale\n",
		"Apple = select, DIRECT, icon-url=B1::Logos::Apple Logo\n",
		"TMDB = select, DIRECT, icon-url=B1::Folders::Movies Folder(2)\n",
		"icon-url=EMOJI::🇭🇰\n",
	} {
		if !strings.Contains(surgeB1Out, want) {
			t.Errorf("surge missing %q:\n%s", want, surgeB1Out)
		}
	}
	clashB1Out := renderTarget("clash")
	for _, want := range []string{
		"icon: 'https://img.icons8.com/fluency/96/fairytale.png'",
		"icon: 'https://img.icons8.com/fluency/96/mac-os.png'",
		"icon: 'https://img.icons8.com/fluency/96/movies-folder--v2.png'",
		"icon: '" + testIconBase + "/Hong_Kong.png'",
	} {
		if !strings.Contains(clashB1Out, want) {
			t.Errorf("clash with clash_b1_icons missing %q:\n%s", want, clashB1Out)
		}
	}
}

func TestPresetIconCatalogIntegrity(t *testing.T) {
	if len(presetIconCatalog) != 106 {
		t.Fatalf("expected 106 built-in presets, got %d", len(presetIconCatalog))
	}
	seen := map[string]bool{}
	clashVergeCount := 0
	for _, item := range presetIconCatalog {
		if item.ID == "" || seen[item.ID] {
			t.Fatalf("duplicate or empty preset id: %q", item.ID)
		}
		seen[item.ID] = true
		for _, r := range item.ID {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				t.Errorf("preset id %q contains invalid character %q", item.ID, r)
			}
		}
		if !ValidatePresetGroupIcon(GroupIconPresetPrefix + item.ID) {
			t.Errorf("ValidatePresetGroupIcon rejected %q", item.ID)
		}
		if !strings.HasSuffix(item.Qure, ".png") {
			t.Errorf("preset %q invalid qure filename: %q", item.ID, item.Qure)
		}
		if item.ClashVerge != "" {
			clashVergeCount++
			if !strings.HasSuffix(item.ClashVerge, ".svg") {
				t.Errorf("preset %q invalid clashVerge filename: %q", item.ID, item.ClashVerge)
			}
		}
		if !ValidateSurgeGroupIcon(item.SurgeNative) {
			t.Errorf("preset %q invalid surgeNative: %q", item.ID, item.SurgeNative)
		}
		if !ValidateSurgeGroupIcon("EMOJI::" + item.Emoji) {
			t.Errorf("preset %q invalid emoji: %q", item.ID, item.Emoji)
		}
		if u := TwemojiURL(item.Emoji, ""); u == "" {
			t.Errorf("preset %q failed TwemojiURL for %q", item.ID, item.Emoji)
		}
	}
	if clashVergeCount != 61 {
		t.Errorf("expected 61 Clash Verge SVG mappings, got %d", clashVergeCount)
	}
	for _, bad := range []string{"", "preset:", "preset:YouTube", "preset:unknown", "youtube"} {
		if ValidatePresetGroupIcon(bad) {
			t.Errorf("ValidatePresetGroupIcon accepted %q", bad)
		}
	}
}

func TestTwemojiURL(t *testing.T) {
	cases := []struct {
		emoji string
		file  string
	}{
		{"🇯🇵", "1f1ef-1f1f5.png"},
		{"🇭🇰", "1f1ed-1f1f0.png"},
		{"🇺🇸", "1f1fa-1f1f8.png"},
		{"🇺🇲", "1f1fa-1f1f2.png"},
		{"🇪🇺", "1f1ea-1f1fa.png"},
		{"♻️", "267b.png"},
		{"🛡️", "1f6e1.png"},
		{"⬇️", "2b07.png"},
		{"❤️", "2764.png"},
		{"🎯", "1f3af.png"},
		{"🚀", "1f680.png"},
		{"⚡", "26a1.png"},
		{"🀄", "1f004.png"},
		{"🆘", "1f198.png"},
		{"©️", "a9.png"},
		{"1️⃣", "31-20e3.png"},
		{"#️⃣", "23-20e3.png"},
		{"👨‍💻", "1f468-200d-1f4bb.png"},
		{"👨‍👩‍👧‍👦", "1f468-200d-1f469-200d-1f467-200d-1f466.png"},
		{"🏳️‍🌈", "1f3f3-fe0f-200d-1f308.png"},
		{"❤️‍🔥", "2764-fe0f-200d-1f525.png"},
		{"🕵️‍♀️", "1f575-fe0f-200d-2640-fe0f.png"},
		{"🏴‍☠️", "1f3f4-200d-2620-fe0f.png"},
		{"👍🏽", "1f44d-1f3fd.png"},
		{"🏴󠁧󠁢󠁥󠁮󠁧󠁿", "1f3f4-e0067-e0062-e0065-e006e-e0067-e007f.png"},
		{"🏴󠁧󠁢󠁳󠁣󠁴󠁿", "1f3f4-e0067-e0062-e0073-e0063-e0074-e007f.png"},
		{"❤\ufe0e", "2764.png"},
	}
	for _, tc := range cases {
		want := DefaultTwemojiBaseURL + "/" + tc.file
		if got := TwemojiURL(tc.emoji, ""); got != want {
			t.Errorf("TwemojiURL(%q): got %q, want %q", tc.emoji, got, want)
		}
	}
	if got := TwemojiURL("🇯🇵", "https://tw.example.test/assets///"); got != "https://tw.example.test/assets/1f1ef-1f1f5.png" {
		t.Errorf("custom base TwemojiURL: got %q", got)
	}
	for _, bad := range []string{"", "plain", "中文", "🇭"} {
		if got := TwemojiURL(bad, ""); got != "" {
			t.Errorf("TwemojiURL(%q) should fail, got %q", bad, got)
		}
	}
	if got := TwemojiURL("🇯🇵", "https://tw.example.test?v=1"); got != "" {
		t.Errorf("TwemojiURL with query base should fail, got %q", got)
	}
}

func TestUnifiedGroupIconTruthTable(t *testing.T) {
	// Validate preset / surge_mode / split validators.
	for _, ok := range []string{"", "qure", "clash-verge"} {
		if !ValidateGroupIconPreset(ok) {
			t.Errorf("ValidateGroupIconPreset(%q) rejected", ok)
		}
	}
	if ValidateGroupIconPreset("other") {
		t.Error("ValidateGroupIconPreset accepted invalid value")
	}
	for _, ok := range []string{"", "image", "native"} {
		if !ValidateGroupIconSurgeMode(ok) {
			t.Errorf("ValidateGroupIconSurgeMode(%q) rejected", ok)
		}
	}
	if ValidateGroupIconSurgeMode("svg") {
		t.Error("ValidateGroupIconSurgeMode accepted invalid value")
	}
	if !ValidateGroupIconValueFor("surge", "SF::sparkles") || !ValidateGroupIconValueFor("surge", "B1::Arrows::Chevron") ||
		!ValidateGroupIconValueFor("clash", "EMOJI::🇯🇵") || !ValidateGroupIconValueFor("clash", "preset:ai") ||
		ValidateGroupIconValueFor("clash", "SF::sparkles") || ValidateGroupIconValueFor("clash", "B1::Arrows::Chevron") {
		t.Fatal("ValidateGroupIconValueFor mismatch")
	}
	if !ValidateGroupIconSpec(map[string]any{"surge": "SF::sparkles", "clash": "preset:ai"}) ||
		!ValidateGroupIconSpec(newObj("surge", "SF::sparkles", "clash", "EMOJI::🇯🇵")) ||
		!ValidateGroupIconSpec(map[string]any{}) ||
		ValidateGroupIconSpec(nil) ||
		ValidateGroupIconSpec(map[string]any{"clash": "SF::sparkles"}) ||
		ValidateGroupIconSpec(map[string]any{"clash": "B1::Arrows::Chevron"}) ||
		ValidateGroupIconSpec(map[string]any{"surge": "SF::sparkles", "extra": "none"}) ||
		ValidateGroupIconSpec(map[string]any{"surge": 123}) {
		t.Fatal("ValidateGroupIconSpec mismatch")
	}

	// All 18 rows of Blueprint Section 4.2 Truth Table.
	rows := []struct {
		id        int
		name      string
		kind      string
		explicit  any
		cfg       obj
		wantSurge string
		wantClash string
	}{
		{1, "YouTube", "service", "", newObj(), "", ""},
		{2, "YouTube", "service", "none", newObj("auto_match", true), "", ""},
		{3, "YouTube", "service", "", newObj("auto_match", true), DefaultQureBaseURL + "/YouTube.png", DefaultQureBaseURL + "/YouTube.png"},
		{4, "Custom", "service", "preset:youtube", newObj(), "B1::Logos::YouTube", DefaultQureBaseURL + "/YouTube.png"},
		{5, "Custom", "service", "preset:youtube", newObj("surge_mode", "native", "preset", "clash-verge"), "B1::Logos::YouTube", DefaultClashVergeBaseURL + "/youtube.svg"},
		{6, "Custom", "service", "preset:youtube", newObj("surge_mode", "image", "preset", "qure", "base_url", "https://m.test"), "https://m.test/YouTube.png", "https://m.test/YouTube.png"},
		{7, "Custom", "service", "preset:emby", newObj("preset", "clash-verge", "surge_mode", "image", "base_url", "https://cv.test"), DefaultQureFallbackBaseURL + "/Emby.png", DefaultQureFallbackBaseURL + "/Emby.png"},
		{8, "日本", "region", "EMOJI::🇯🇵", newObj("auto_match", false), "EMOJI::🇯🇵", DefaultTwemojiBaseURL + "/1f1ef-1f1f5.png"},
		{9, "日本", "region", "EMOJI::🇯🇵", newObj("auto_match", true, "preset", "qure", "base_url", "https://q.test"), "EMOJI::🇯🇵", "https://q.test/Japan.png"},
		{10, "日本", "region", "EMOJI::🇯🇵", newObj("auto_match", true, "preset", "clash-verge"), "EMOJI::🇯🇵", DefaultClashVergeBaseURL + "/flags/jp.svg"},
		{11, "其他地区", "region", "EMOJI::🦄", newObj("auto_match", true, "preset", "qure"), "EMOJI::🦄", DefaultTwemojiBaseURL + "/1f984.png"},
		{12, "日本", "region", "EMOJI::🇯🇵", newObj("auto_match", true, "emoji_base_url", "https://tw.test"), "EMOJI::🇯🇵", "https://tw.test/1f1ef-1f1f5.png"},
		{13, "Custom", "service", "SF::sparkles", newObj("auto_match", false), "SF::sparkles", ""},
		{14, "AI", "service", "SF::sparkles", newObj("auto_match", true), "SF::sparkles", DefaultQureBaseURL + "/AI.png"},
		{15, "AI", "service", newObj("surge", "SF::sparkles"), newObj("auto_match", true), "SF::sparkles", DefaultQureBaseURL + "/AI.png"},
		{16, "AI", "service", newObj("surge", "SF::sparkles", "clash", "none"), newObj("auto_match", true), "SF::sparkles", ""},
		{17, "Custom", "service", newObj("clash", "EMOJI::🇯🇵"), newObj("auto_match", false), "", DefaultTwemojiBaseURL + "/1f1ef-1f1f5.png"},
		{18, "YouTube", "service", "preset:unknown", newObj("auto_match", true), "", ""},
	}
	for _, tc := range rows {
		gotS := resolveGroupIconFor("surge", tc.name, tc.kind, tc.explicit, tc.cfg)
		gotC := resolveGroupIconFor("clash", tc.name, tc.kind, tc.explicit, tc.cfg)
		if gotS != tc.wantSurge || gotC != tc.wantClash {
			t.Errorf("truth row #%d (%s): surge=%q (want %q), clash=%q (want %q)", tc.id, tc.name, gotS, tc.wantSurge, gotC, tc.wantClash)
		}
	}

	// Extra edge: clash-verge + surge_mode: "image" + custom base_url on an SVG-covered preset (youtube)
	// must protect Surge iOS with Qure PNG fallback while Clash uses custom base_url SVG.
	cfgCVImg := newObj("preset", "clash-verge", "surge_mode", "image", "base_url", "https://cv.test")
	if got := resolveGroupIconFor("surge", "YouTube", "service", "preset:youtube", cfgCVImg); got != DefaultQureFallbackBaseURL+"/YouTube.png" {
		t.Errorf("clash-verge + surge_mode=image surge fallback = %q", got)
	}
	if got := resolveGroupIconFor("clash", "YouTube", "service", "preset:youtube", cfgCVImg); got != "https://cv.test/youtube.svg" {
		t.Errorf("clash-verge + surge_mode=image clash svg = %q", got)
	}

	// Extra edge: clash-verge + omitted surge_mode + auto_match=true gives Surge native and Clash Verge SVG.
	cfgCVAuto := newObj("auto_match", true, "preset", "clash-verge")
	if got := resolveGroupIconFor("surge", "YouTube", "service", "", cfgCVAuto); got != "B1::Logos::YouTube" {
		t.Errorf("clash-verge auto_match surge = %q, want B1::Logos::YouTube", got)
	}
	if got := resolveGroupIconFor("clash", "YouTube", "service", "", cfgCVAuto); got != DefaultClashVergeBaseURL+"/youtube.svg" {
		t.Errorf("clash-verge auto_match clash = %q", got)
	}

	// Extra edge: invalid URL fails closed even when auto_match=true.
	if got := resolveGroupIconFor("surge", "YouTube", "service", "https://a,b=1", newObj("auto_match", true)); got != "" {
		t.Errorf("invalid URL should fail closed, got %q", got)
	}
	if got := resolveGroupIconFor("clash", "YouTube", "service", newObj("surge", "SF::globe", "clash", "SF::globe"), newObj("auto_match", true)); got != "" {
		t.Errorf("clash SF:: in split object should fail closed, got %q", got)
	}

	// End-to-end Render with split icons, presets, clash-verge, and sing-box invariance check.
	type fields = map[string]any
	baseCfg := fields{
		"regions": []fields{{"id": "🇯🇵 日本", "filter": ".*", "type": "fallback"}},
		"groups": []fields{
			{"id": "AI", "children": []string{"🇯🇵 日本"}},
			{"id": "YouTube", "children": []string{"🇯🇵 日本"}},
		},
	}
	renderJSON := func(target string, cfg fields) string {
		t.Helper()
		req, err := json.Marshal(fields{
			"target":  target,
			"config":  cfg,
			"proxies": []fields{{"tag": "jp-1", "type": "trojan", "server": "192.0.2.1", "server_port": 443, "password": "p"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Render(req)
		if err != nil {
			t.Fatal(err)
		}
		var res struct{ Content string }
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		return res.Content
	}
	singboxBaseline := renderJSON("singbox", baseCfg)

	unifiedCfg := fields{
		"regions": []fields{{"id": "🇯🇵 日本", "filter": ".*", "type": "fallback", "icon": "preset:jp"}},
		"groups": []fields{
			{"id": "AI", "children": []string{"🇯🇵 日本"}, "icon": fields{"surge": "SF::sparkles", "clash": "preset:ai"}},
			{"id": "YouTube", "children": []string{"🇯🇵 日本"}, "icon": "preset:youtube"},
		},
		"group_icons": fields{
			"auto_match": true,
			"preset":     "clash-verge",
			"system_overrides": fields{
				"GLOBAL": fields{"surge": "SF::globe", "clash": "preset:global"},
			},
		},
	}
	if renderJSON("singbox", unifiedCfg) != singboxBaseline {
		t.Fatal("sing-box output changed when unified group icons were configured")
	}
	surgeUnified := renderJSON("surge", unifiedCfg)
	for _, want := range []string{
		"AI = select, 🇯🇵 日本, icon-url=SF::sparkles\n",
		"YouTube = select, 🇯🇵 日本, icon-url=B1::Logos::YouTube\n",
		"icon-url=EMOJI::🇯🇵\n",
		"GLOBAL = select, jp-1, icon-url=SF::globe\n",
	} {
		if !strings.Contains(surgeUnified, want) {
			t.Errorf("surge unified output missing %q:\n%s", want, surgeUnified)
		}
	}
	clashUnified := renderJSON("clash", unifiedCfg)
	for _, want := range []string{
		"icon: '" + DefaultQureFallbackBaseURL + "/AI.png'",
		"icon: '" + DefaultClashVergeBaseURL + "/youtube.svg'",
		"icon: '" + DefaultClashVergeBaseURL + "/flags/jp.svg'",
		"icon: '" + DefaultClashVergeBaseURL + "/flags/un.svg'",
	} {
		if !strings.Contains(clashUnified, want) {
			t.Errorf("clash unified output missing %q:\n%s", want, clashUnified)
		}
	}
}

func TestStripLeadingGroupEmoji(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"🐸 手动选择", "手动选择"},
		{"♻️ 自动选择", "自动选择"},
		{"🍃 延迟辅助", "延迟辅助"},
		{"🎯 全球直连", "全球直连"},
		{"GLOBAL", "GLOBAL"},
		{"🚀 默认代理", "默认代理"},
		{"🇭🇰 香港", "香港"},
		{"🇭🇰香港", "香港"},
		{"🇭🇰🔥 热门香港", "热门香港"},
		{"👨‍💻 开发者", "开发者"},
		{"1️⃣ 专线", "专线"},
		{"🏴󠁧󠁢󠁥󠁮󠁧󠁿 英格兰", "英格兰"},
		{"©️ 版权专线", "版权专线"},
		{"© 文本版权", "© 文本版权"},
		{"⌀ Servers", "⌀ Servers"},
		{"⌘ Mac", "⌘ Mac"},
		{"★ VIP", "★ VIP"},
		{"\U0001F6D8 Unassigned", "\U0001F6D8 Unassigned"},
		{"🐸\uFEFF手动选择", "\uFEFF手动选择"},
		{"5G 专线", "5G 专线"},
		{"123 节点", "123 节点"},
		{"🇭🇰", "🇭🇰"},
		{"♻️   ", "♻️   "},
		{"", ""},
	}
	for _, tc := range cases {
		if got := StripLeadingGroupEmoji(tc.in); got != tc.want {
			t.Errorf("StripLeadingGroupEmoji(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestRenderStripEmojiPerTargetAndCollisionSafety(t *testing.T) {
	type fields map[string]any
	nodes := []fields{{"tag": "hk-1", "type": "anytls", "server": "192.0.2.1", "server_port": 443, "password": "p"}}
	renderWith := func(target string, cfg, overlay fields) string {
		t.Helper()
		req, err := json.Marshal(fields{"target": target, "config": cfg, "overlay": overlay, "proxies": nodes})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Render(req)
		if err != nil {
			t.Fatal(err)
		}
		var res struct{ Content string }
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		return res.Content
	}

	// 1. 分端独立判定：仅配了 Surge B1:: 且未开启 auto_match / clash_b1_icons 时：
	//    - sing-box 完全不变；
	//    - Surge 有图标 -> 剥离前缀 Emoji 并级联重写 groups、rules、AND、FINAL、extra_groups(subnet/include-other-group)；
	//    - Clash 无图标 -> 保留原名 Emoji，不产生无图标裸文字。
	splitTargetCfg := fields{
		"regions": []fields{{"id": "🇭🇰 香港", "filter": ".*", "type": "fallback", "icon": "B1::Maps::Asia"}},
		"groups": []fields{
			{"id": "🚀 默认代理", "children": []string{"🇭🇰 香港", manual, direct}, "icon": "B1::Arrows::Chevron"},
		},
		"rules": []fields{
			{"type": "inline", "tag": "r1", "domain_suffix": []string{"example.com"}, "outbound": "🇭🇰 香港"},
			{"type": "advanced", "network": "tcp", "port": []any{5223}, "outbound": "🚀 默认代理"},
		},
		"final": "🚀 默认代理",
		"group_icons": fields{
			"strip_emoji": true,
			"system_overrides": fields{
				manual: "B1::User Interface::In Progress",
				direct: "B1::Business::Accuracy",
			},
		},
	}
	noStripCfg := fields{
		"regions": splitTargetCfg["regions"],
		"groups":  splitTargetCfg["groups"],
		"rules":   splitTargetCfg["rules"],
		"final":   splitTargetCfg["final"],
	}
	if renderWith("singbox", splitTargetCfg, fields{}) != renderWith("singbox", noStripCfg, fields{}) {
		t.Fatal("sing-box output changed when strip_emoji was enabled")
	}

	overlay := fields{
		"surge": fields{
			"extra_groups": []string{
				`🏠 在家直连 = subnet, default = "🚀 默认代理", "ROUTER:192.0.2.1" = "🎯 全球直连", icon-url = "B1::Security::Smart Home Checked"`,
				`精选汇总 = select, include-other-group="🇭🇰 香港, 🐸 手动选择", icon-url=B1::User Interface::Star`,
			},
			"extra_rules_prepend": []string{
				`IP-CIDR,198.51.100.0/24,"🏠 在家直连",no-resolve // 回家子网`,
				`USER-AGENT,*What'sApp*,🚀 默认代理`,
			},
		},
	}
	surgeOut := renderWith("surge", splitTargetCfg, overlay)
	for _, want := range []string{
		"默认代理 = select, 香港, 手动选择, 全球直连, icon-url=B1::Arrows::Chevron\n",
		"香港 = fallback, hk-1, url = http://cp.cloudflare.com/generate_204, interval = 60, timeout = 5, icon-url=B1::Maps::Asia\n",
		"手动选择 = select, hk-1, icon-url=B1::User Interface::In Progress\n",
		"♻️ 自动选择 = url-test, hk-1,", // 未配图标的系统组自动保留前缀 Emoji！
		"🍃 延迟辅助 = url-test, 默认代理, DIRECT,",
		"全球直连 = select, DIRECT, icon-url=B1::Business::Accuracy\n",
		`在家直连 = subnet, default = 默认代理, "ROUTER:192.0.2.1" = 全球直连, icon-url = "B1::Security::Smart Home Checked"`,
		`精选汇总 = select, include-other-group="香港, 手动选择", icon-url=B1::User Interface::Star`,
		"IP-CIDR,198.51.100.0/24,在家直连,no-resolve // 回家子网\n",
		"USER-AGENT,*What'sApp*,默认代理\n",
		"DOMAIN-SUFFIX,example.com,香港\n",
		"AND,((PROTOCOL,TCP),(DEST-PORT,5223)),默认代理\n",
		"FINAL,默认代理\n",
	} {
		if !strings.Contains(surgeOut, want) {
			t.Errorf("surge strip_emoji output missing %q:\n%s", want, surgeOut)
		}
	}
	for _, forbidden := range []string{
		"🚀 默认代理",
		"🇭🇰 香港",
		"🐸 手动选择",
		"🎯 全球直连",
		"🏠 在家直连",
	} {
		if strings.Contains(surgeOut, forbidden) {
			t.Errorf("surge strip_emoji output unexpectedly retained stale emoji identifier %q:\n%s", forbidden, surgeOut)
		}
	}
	if strings.Contains(surgeOut, "[skipped:") {
		t.Fatalf("surge strip_emoji produced skipped lines:\n%s", surgeOut)
	}

	// Clash 侧未开 clash_b1_icons 与 auto_match，所有 B1:: 均不产出 Clash icon，必须 100% 保留原名 Emoji！
	clashNoIconOut := renderWith("clash", splitTargetCfg, fields{})
	for _, want := range []string{
		"- name: '🚀 默认代理'",
		"- name: '🇭🇰 香港'",
		"- name: '🐸 手动选择'",
		"- 'DOMAIN-SUFFIX,example.com,🇭🇰 香港'",
		"- 'MATCH,🚀 默认代理'",
	} {
		if !strings.Contains(clashNoIconOut, want) {
			t.Errorf("clash without icon must retain original Emoji name %q:\n%s", want, clashNoIconOut)
		}
	}

	// 2. 开启 auto_match + strip_emoji 时，Clash 产出图片图标，且 rule-providers.*.proxy (ruleset_download_detour) 同步重写。
	clashAutoCfg := fields{
		"settings": fields{"ruleset_download_detour": auto},
		"regions":  []fields{{"id": "🇭🇰 香港", "filter": ".*", "type": "fallback"}},
		"groups":   []fields{{"id": "🚀 默认代理", "children": []string{"🇭🇰 香港", auto}}},
		"rules":    []fields{{"type": "geosite", "category": "github", "outbound": "🚀 默认代理"}},
		"final":    "🚀 默认代理",
		"group_icons": fields{
			"auto_match":  true,
			"strip_emoji": true,
		},
	}
	clashAutoOut := renderWith("clash", clashAutoCfg, fields{})
	for _, want := range []string{
		"- name: '默认代理'",
		"- name: '香港'",
		"- name: '手动选择'",
		"- name: '自动选择'",
		"proxy: '自动选择'",
		"- 'RULE-SET,geosite-github,默认代理'",
		"- 'MATCH,默认代理'",
	} {
		if !strings.Contains(clashAutoOut, want) {
			t.Errorf("clash auto_match + strip_emoji missing %q:\n%s", want, clashAutoOut)
		}
	}
	for _, forbidden := range []string{"🚀 默认代理", "🇭🇰 香港", "🐸 手动选择", "♻️ 自动选择"} {
		if strings.Contains(clashAutoOut, forbidden) {
			t.Errorf("clash auto_match + strip_emoji unexpectedly retained %q:\n%s", forbidden, clashAutoOut)
		}
	}

	// 3. 重名碰撞、大小写不敏感保留字、非 Emoji 技术符号、无效 raw icon-url 与非法 Surge CSV 标识符保护：
	collisionCfg := fields{
		"regions": []fields{
			{"id": "🇭🇰 香港", "filter": ".*", "type": "fallback", "icon": "EMOJI::🇭🇰"},
			{"id": "香港", "filter": ".*", "type": "fallback", "icon": "EMOJI::🇭🇰"},
		},
		"groups": []fields{
			{"id": "🐸 #1 专线", "children": []string{"香港"}, "icon": "preset:vip"},
			{"id": "🐸 ;1 专线", "children": []string{"香港"}, "icon": "preset:vip"},
			{"id": "🐸 A, B", "children": []string{"香港"}, "icon": "preset:vip"},
			{"id": "🐸 A=B", "children": []string{"香港"}, "icon": "preset:vip"},
			{"id": "🐸 direct", "children": []string{"香港"}, "icon": "preset:direct"},
			{"id": "⌀ Servers", "children": []string{"香港"}, "icon": "preset:server"},
			{"id": "主出口", "children": []string{"🇭🇰 香港", "香港", "🐸 #1 专线", "🐸 ;1 专线", "🐸 A, B", "🐸 A=B", "🐸 direct", "⌀ Servers"}, "icon": "preset:proxy"},
		},
		"final": "主出口",
		"group_icons": fields{
			"strip_emoji": true,
		},
	}
	collisionOverlay := fields{
		"surge": fields{
			"extra_groups": []string{
				`🐸 坏图标组 = select, 香港, icon-url=bad|url`,
			},
			"extra_proxies": []string{
				`ViaDirectGroup = ss, 192.0.2.2, 8388, encrypt-method=aes-256-gcm, password=p, underlying-proxy=🐸 direct`,
			},
		},
	}
	collisionOut := renderWith("surge", collisionCfg, collisionOverlay)
	for _, want := range []string{
		"🇭🇰 香港 = fallback,",
		"\n香港 = fallback,",
		"🐸 #1 专线 = select,",
		"🐸 ;1 专线 = select,",
		"🐸 A, B = select,",
		"🐸 A=B = select,",
		"🐸 direct = select,",
		"⌀ Servers = select,",
		"🐸 坏图标组 = select,",
		"ViaDirectGroup = ss, 192.0.2.2, 8388, encrypt-method=aes-256-gcm, password=p, underlying-proxy=🐸 direct\n",
	} {
		if !strings.Contains(collisionOut, want) {
			t.Fatalf("collision / unsafe-identifier guard missing %q in:\n%s", want, collisionOut)
		}
	}
	if strings.Contains(collisionOut, "[skipped:") {
		t.Fatalf("collision / reserved-name guard produced skipped lines:\n%s", collisionOut)
	}
}
