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
	for _, forbidden := range []string{"B1::", "EMOJI::", "SF::", "icon:"} {
		if strings.Contains(clashOut, forbidden) {
			t.Errorf("clash should omit Surge-only icons when auto_match=false, found %q:\n%s", forbidden, clashOut)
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
