package render

import (
	"regexp"
	"strings"
)

// presetIconEntry defines a cross-client built-in icon preset (`preset:<id>`).
// Keep entries strictly 1:1 in sync with frontend/src/utils/groupIconCatalog.ts.
type presetIconEntry struct {
	ID          string
	Qure        string
	ClashVerge  string
	SurgeNative string
	Emoji       string
}

var presetIconCatalog = []presetIconEntry{
	// Group 1: system (18)
	{ID: "proxy", Qure: "Proxy.png", ClashVerge: "adjust.svg", SurgeNative: "B1::Arrows::Chevron", Emoji: "🚀"},
	{ID: "auto", Qure: "Auto.png", ClashVerge: "speed.svg", SurgeNative: "B1::Arrows::Circular Arrows", Emoji: "♻️"},
	{ID: "manual", Qure: "Static.png", ClashVerge: "merry_go.svg", SurgeNative: "B1::User Interface::In Progress", Emoji: "🐸"},
	{ID: "fallback", Qure: "Available.png", ClashVerge: "ambulance.svg", SurgeNative: "B1::Arrows::Return", Emoji: "🔄"},
	{ID: "balance", Qure: "Round_Robin.png", ClashVerge: "balance.svg", SurgeNative: "B1::Arrows::Shuffle", Emoji: "⚖️"},
	{ID: "direct", Qure: "Direct.png", ClashVerge: "link.svg", SurgeNative: "B1::Business::Accuracy", Emoji: "🎯"},
	{ID: "final", Qure: "Final.png", ClashVerge: "fish.svg", SurgeNative: "B1::Animals::Clown Fish", Emoji: "🐠"},
	{ID: "global", Qure: "Global.png", ClashVerge: "flags/un.svg", SurgeNative: "B1::Maps::Around the Globe", Emoji: "🌍"},
	{ID: "speedtest", Qure: "Speedtest.png", ClashVerge: "speed.svg", SurgeNative: "B1::Transport::Speedometer", Emoji: "⚡"},
	{ID: "reject", Qure: "Reject.png", ClashVerge: "block.svg", SurgeNative: "B1::User Interface::Cancel", Emoji: "🛑"},
	{ID: "adblock", Qure: "Advertising.png", ClashVerge: "bug.svg", SurgeNative: "B1::Hands::Hand", Emoji: "🚫"},
	{ID: "security", Qure: "Lock.png", ClashVerge: "guard.svg", SurgeNative: "B1::Security::Shield", Emoji: "🛡️"},
	{ID: "home", Qure: "WiFi.png", ClashVerge: "openwrt.svg", SurgeNative: "B1::Security::Smart Home Checked", Emoji: "🏠"},
	{ID: "server", Qure: "Server.png", ClashVerge: "", SurgeNative: "B1::Network::Server", Emoji: "🖥️"},
	{ID: "rocket", Qure: "Rocket.png", ClashVerge: "", SurgeNative: "B1::Transport::Rocket", Emoji: "🚀"},
	{ID: "bypass", Qure: "Bypass.png", ClashVerge: "", SurgeNative: "B1::Arrows::Forward", Emoji: "↪️"},
	{ID: "vip", Qure: "VIP.png", ClashVerge: "", SurgeNative: "B1::User Interface::Star", Emoji: "⭐"},
	{ID: "download", Qure: "Download.png", ClashVerge: "", SurgeNative: "B1::Folders::Downloads Folder", Emoji: "⬇️"},

	// Group 2: streaming (22)
	{ID: "streaming", Qure: "Streaming.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "📺"},
	{ID: "youtube", Qure: "YouTube.png", ClashVerge: "youtube.svg", SurgeNative: "B1::Logos::YouTube", Emoji: "▶️"},
	{ID: "youtube-music", Qure: "YouTube_Music.png", ClashVerge: "youtube.svg", SurgeNative: "B1::Logos::YouTube", Emoji: "🎵"},
	{ID: "netflix", Qure: "Netflix.png", ClashVerge: "netflix.svg", SurgeNative: "B1::Logos::Netflix Desktop App", Emoji: "🎬"},
	{ID: "disney", Qure: "Disney.png", ClashVerge: "disney_plus.svg", SurgeNative: "B1::Logos::Disney Plus", Emoji: "🏰"},
	{ID: "spotify", Qure: "Spotify.png", ClashVerge: "", SurgeNative: "B1::Logos::Spotify", Emoji: "🎧"},
	{ID: "tiktok", Qure: "TikTok.png", ClashVerge: "tiktok.svg", SurgeNative: "B1::Logos::TikTok", Emoji: "🎶"},
	{ID: "apple-tv", Qure: "Apple_TV.png", ClashVerge: "", SurgeNative: "B1::Logos::Apple TV", Emoji: "📺"},
	{ID: "apple-music", Qure: "Apple_Music.png", ClashVerge: "", SurgeNative: "B1::Logos::Apple Logo", Emoji: "🎵"},
	{ID: "bilibili", Qure: "bilibili.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "📺"},
	{ID: "emby", Qure: "Emby.png", ClashVerge: "", SurgeNative: "B1::Folders::Movies Folder(2)", Emoji: "🎞️"},
	{ID: "infuse", Qure: "Infuse.png", ClashVerge: "", SurgeNative: "B1::Cinema::Film Reel", Emoji: "🎬"},
	{ID: "bahamut", Qure: "Bahamut.png", ClashVerge: "", SurgeNative: "B1::Cinema::Film Reel", Emoji: "🎞️"},
	{ID: "hbo", Qure: "HBO.png", ClashVerge: "", SurgeNative: "B1::Cinema::Film Reel", Emoji: "🎬"},
	{ID: "hulu", Qure: "Hulu.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "📺"},
	{ID: "prime-video", Qure: "Prime_Video.png", ClashVerge: "amazon.svg", SurgeNative: "B1::Cinema::Film Reel", Emoji: "🎬"},
	{ID: "bbc", Qure: "BBC_iPlayer.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "📺"},
	{ID: "twitch", Qure: "Twitch.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "🟣"},
	{ID: "abema", Qure: "AbemaTV.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "📺"},
	{ID: "hkmt-media", Qure: "HKMTMedia.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "🎬"},
	{ID: "domestic-media", Qure: "DomesticMedia.png", ClashVerge: "", SurgeNative: "B1::Cinema::TV Show", Emoji: "📺"},
	{ID: "netease-music", Qure: "Netease_Music.png", ClashVerge: "", SurgeNative: "B1::Logos::SoundCloud", Emoji: "🎵"},

	// Group 3: services (21)
	{ID: "ai", Qure: "AI.png", ClashVerge: "", SurgeNative: "B1::Computer Hardware::AI Computer", Emoji: "🧠"},
	{ID: "google", Qure: "Google.png", ClashVerge: "google.svg", SurgeNative: "B1::Logos::Google", Emoji: "🔍"},
	{ID: "google-drive", Qure: "Google_Drive.png", ClashVerge: "", SurgeNative: "B1::Folders::Cloud Folder", Emoji: "☁️"},
	{ID: "gmail", Qure: "Gmail.png", ClashVerge: "", SurgeNative: "B1::Messaging::Mail", Emoji: "📧"},
	{ID: "apple", Qure: "Apple.png", ClashVerge: "apple.svg", SurgeNative: "B1::Logos::Apple Logo", Emoji: "🍏"},
	{ID: "icloud", Qure: "iCloud.png", ClashVerge: "", SurgeNative: "B1::Logos::iCloud", Emoji: "☁️"},
	{ID: "app-store", Qure: "App_Store.png", ClashVerge: "app_store.svg", SurgeNative: "B1::Logos::App Store", Emoji: "📱"},
	{ID: "testflight", Qure: "TestFlight.png", ClashVerge: "", SurgeNative: "B1::Transport::Airplane Take Off", Emoji: "✈️"},
	{ID: "github", Qure: "GitHub.png", ClashVerge: "github.svg", SurgeNative: "B1::Logos::GitHub", Emoji: "🐙"},
	{ID: "microsoft", Qure: "Microsoft.png", ClashVerge: "microsoft.svg", SurgeNative: "B1::Logos::Windows 10", Emoji: "🪟"},
	{ID: "onedrive", Qure: "OneDrive.png", ClashVerge: "onedrive.svg", SurgeNative: "B1::Folders::Cloud Folder", Emoji: "☁️"},
	{ID: "cloudflare", Qure: "Cloudflare.png", ClashVerge: "cloudflare.svg", SurgeNative: "B1::Network::Cloud", Emoji: "☁️"},
	{ID: "amazon", Qure: "Amazon.png", ClashVerge: "amazon.svg", SurgeNative: "B1::Logos::Amazon Shopping App", Emoji: "🛒"},
	{ID: "paypal", Qure: "PayPal.png", ClashVerge: "", SurgeNative: "B1::Ecommerce::PayPal", Emoji: "💳"},
	{ID: "crypto", Qure: "Cryptocurrency.png", ClashVerge: "", SurgeNative: "B1::Ecommerce::Bitcoin", Emoji: "🪙"},
	{ID: "scholar", Qure: "Scholar.png", ClashVerge: "", SurgeNative: "B1::Business::Idea", Emoji: "🎓"},
	{ID: "notion", Qure: "Notion.png", ClashVerge: "", SurgeNative: "B1::User Interface::Settings", Emoji: "📝"},
	{ID: "azure", Qure: "Azure.png", ClashVerge: "", SurgeNative: "B1::Network::Cloud", Emoji: "☁️"},
	{ID: "mail", Qure: "Mail.png", ClashVerge: "", SurgeNative: "B1::Messaging::Mail", Emoji: "✉️"},
	{ID: "taobao", Qure: "Taobao.png", ClashVerge: "", SurgeNative: "B1::Ecommerce::Shopping Cart", Emoji: "🛍️"},
	{ID: "bot", Qure: "Bot.png", ClashVerge: "", SurgeNative: "B1::Messaging::Chat Message Sent", Emoji: "🤖"},

	// Group 4: social (15)
	{ID: "game", Qure: "Game.png", ClashVerge: "", SurgeNative: "B1::Gaming::Game Controller", Emoji: "🎮"},
	{ID: "steam", Qure: "Steam.png", ClashVerge: "steam.svg", SurgeNative: "B1::Logos::Steam", Emoji: "🎮"},
	{ID: "epic", Qure: "Epic_Games.png", ClashVerge: "epic.svg", SurgeNative: "B1::Gaming::Game Controller", Emoji: "🕹️"},
	{ID: "nintendo", Qure: "Nintendo.png", ClashVerge: "", SurgeNative: "B1::Logos::Nintendo Switch", Emoji: "🎮"},
	{ID: "playstation", Qure: "PlayStation.png", ClashVerge: "", SurgeNative: "B1::Logos::PlayStation", Emoji: "🎮"},
	{ID: "xbox", Qure: "Xbox.png", ClashVerge: "xbox.svg", SurgeNative: "B1::Logos::Xbox", Emoji: "🎮"},
	{ID: "telegram", Qure: "Telegram.png", ClashVerge: "telegram.svg", SurgeNative: "B1::Logos::Telegram App", Emoji: "✈️"},
	{ID: "twitter", Qure: "Twitter.png", ClashVerge: "twitter.svg", SurgeNative: "B1::Logos::Twitter", Emoji: "🐦"},
	{ID: "discord", Qure: "Discord.png", ClashVerge: "discord.svg", SurgeNative: "B1::Logos::Discord", Emoji: "💬"},
	{ID: "instagram", Qure: "Instagram.png", ClashVerge: "instagram.svg", SurgeNative: "B1::Logos::Instagram", Emoji: "📷"},
	{ID: "facebook", Qure: "Facebook.png", ClashVerge: "facebook.svg", SurgeNative: "B1::Logos::Facebook", Emoji: "📘"},
	{ID: "line", Qure: "Line.png", ClashVerge: "", SurgeNative: "B1::Messaging::Speech Bubble", Emoji: "💬"},
	{ID: "linkedin", Qure: "Linkedin.png", ClashVerge: "", SurgeNative: "B1::Business::Organization", Emoji: "💼"},
	{ID: "wechat", Qure: "WeChat.png", ClashVerge: "", SurgeNative: "B1::Messaging::Speech Bubble", Emoji: "💬"},
	{ID: "weibo", Qure: "Weibo.png", ClashVerge: "", SurgeNative: "B1::Messaging::Speech Bubble", Emoji: "🌐"},

	// Group 5: regions (30)
	{ID: "hk", Qure: "Hong_Kong.png", ClashVerge: "flags/hk.svg", SurgeNative: "EMOJI::🇭🇰", Emoji: "🇭🇰"},
	{ID: "tw", Qure: "Taiwan.png", ClashVerge: "flags/tw.svg", SurgeNative: "EMOJI::🇹🇼", Emoji: "🇹🇼"},
	{ID: "jp", Qure: "Japan.png", ClashVerge: "flags/jp.svg", SurgeNative: "EMOJI::🇯🇵", Emoji: "🇯🇵"},
	{ID: "sg", Qure: "Singapore.png", ClashVerge: "flags/sg.svg", SurgeNative: "EMOJI::🇸🇬", Emoji: "🇸🇬"},
	{ID: "us", Qure: "United_States.png", ClashVerge: "flags/us.svg", SurgeNative: "EMOJI::🇺🇸", Emoji: "🇺🇸"},
	{ID: "kr", Qure: "Korea.png", ClashVerge: "flags/kr.svg", SurgeNative: "EMOJI::🇰🇷", Emoji: "🇰🇷"},
	{ID: "gb", Qure: "United_Kingdom.png", ClashVerge: "flags/gb.svg", SurgeNative: "EMOJI::🇬🇧", Emoji: "🇬🇧"},
	{ID: "de", Qure: "Germany.png", ClashVerge: "flags/de.svg", SurgeNative: "EMOJI::🇩🇪", Emoji: "🇩🇪"},
	{ID: "fr", Qure: "France.png", ClashVerge: "flags/fr.svg", SurgeNative: "EMOJI::🇫🇷", Emoji: "🇫🇷"},
	{ID: "ca", Qure: "Canada.png", ClashVerge: "flags/ca.svg", SurgeNative: "EMOJI::🇨🇦", Emoji: "🇨🇦"},
	{ID: "au", Qure: "Australia.png", ClashVerge: "flags/au.svg", SurgeNative: "EMOJI::🇦🇺", Emoji: "🇦🇺"},
	{ID: "ru", Qure: "Russia.png", ClashVerge: "flags/ru.svg", SurgeNative: "EMOJI::🇷🇺", Emoji: "🇷🇺"},
	{ID: "in", Qure: "India.png", ClashVerge: "flags/in.svg", SurgeNative: "EMOJI::🇮🇳", Emoji: "🇮🇳"},
	{ID: "tr", Qure: "Turkey.png", ClashVerge: "flags/tr.svg", SurgeNative: "EMOJI::🇹🇷", Emoji: "🇹🇷"},
	{ID: "my", Qure: "Malaysia.png", ClashVerge: "flags/my.svg", SurgeNative: "EMOJI::🇲🇾", Emoji: "🇲🇾"},
	{ID: "th", Qure: "Thailand.png", ClashVerge: "flags/th.svg", SurgeNative: "EMOJI::🇹🇭", Emoji: "🇹🇭"},
	{ID: "ph", Qure: "Philippines.png", ClashVerge: "flags/ph.svg", SurgeNative: "EMOJI::🇵🇭", Emoji: "🇵🇭"},
	{ID: "br", Qure: "Brazil.png", ClashVerge: "flags/br.svg", SurgeNative: "EMOJI::🇧🇷", Emoji: "🇧🇷"},
	{ID: "ar", Qure: "Argentina.png", ClashVerge: "flags/ar.svg", SurgeNative: "EMOJI::🇦🇷", Emoji: "🇦🇷"},
	{ID: "fi", Qure: "Finland.png", ClashVerge: "flags/fi.svg", SurgeNative: "EMOJI::🇫🇮", Emoji: "🇫🇮"},
	{ID: "ua", Qure: "Ukraine.png", ClashVerge: "flags/ua.svg", SurgeNative: "EMOJI::🇺🇦", Emoji: "🇺🇦"},
	{ID: "mo", Qure: "Macao.png", ClashVerge: "flags/mo.svg", SurgeNative: "EMOJI::🇲🇴", Emoji: "🇲🇴"},
	{ID: "cn", Qure: "China.png", ClashVerge: "flags/cn.svg", SurgeNative: "EMOJI::🇨🇳", Emoji: "🇨🇳"},
	{ID: "eg", Qure: "Egypt.png", ClashVerge: "flags/eg.svg", SurgeNative: "EMOJI::🇪🇬", Emoji: "🇪🇬"},
	{ID: "eu", Qure: "Europe_Map.png", ClashVerge: "flags/eu.svg", SurgeNative: "EMOJI::🇪🇺", Emoji: "🇪🇺"},
	{ID: "asia", Qure: "Asia_Map.png", ClashVerge: "", SurgeNative: "B1::Maps::Asia", Emoji: "🌏"},
	{ID: "america", Qure: "America_Map.png", ClashVerge: "", SurgeNative: "B1::Maps::America", Emoji: "🌎"},
	{ID: "oceania", Qure: "Oceania_Map.png", ClashVerge: "", SurgeNative: "B1::Maps::Around the Globe", Emoji: "🌏"},
	{ID: "africa", Qure: "Africa_Map.png", ClashVerge: "", SurgeNative: "B1::Maps::Around the Globe", Emoji: "🌍"},
	{ID: "world", Qure: "World_Map.png", ClashVerge: "flags/un.svg", SurgeNative: "B1::Maps::Around the Globe", Emoji: "🌐"},
}

var presetIconIndex = func() map[string]presetIconEntry {
	idx := make(map[string]presetIconEntry, len(presetIconCatalog))
	for _, entry := range presetIconCatalog {
		idx[entry.ID] = entry
	}
	return idx
}()

func lookupPresetIcon(id string) (presetIconEntry, bool) {
	entry, ok := presetIconIndex[id]
	return entry, ok
}

type presetMatchRule struct {
	match *regexp.Regexp
	id    string
}

// Keep the ordered rules strictly in sync with frontend/src/utils/groupIconCatalog.ts.
var presetServiceRules = []presetMatchRule{
	{regexp.MustCompile(`\byoutube\b|油管`), "youtube"},
	{regexp.MustCompile(`\bnetflix\b|奈飞|网飞`), "netflix"},
	{regexp.MustCompile(`\bdisney\b|迪士尼`), "disney"},
	{regexp.MustCompile(`\btiktok\b`), "tiktok"},
	{regexp.MustCompile(`\bspotify\b`), "spotify"},
	{regexp.MustCompile(`\bbilibili\b|哔哩哔哩|b站`), "bilibili"},
	{regexp.MustCompile(`\bemby\b`), "emby"},
	{regexp.MustCompile(`\bbahamut\b|巴哈姆特`), "bahamut"},
	{regexp.MustCompile(`港台媒体|港澳台`), "hkmt-media"},
	{regexp.MustCompile(`国内媒体|国内影音`), "domestic-media"},
	{regexp.MustCompile(`\b(streaming|media)\b|流媒体|国际媒体|海外媒体|国外媒体|📺`), "streaming"},
	{regexp.MustCompile(`\b(ai|openai|llm|bot|gpt|anthropic|perplexity)\b|人工智能|大模型|🧠|🤖`), "ai"},
	{regexp.MustCompile(`\bonedrive\b`), "onedrive"},
	{regexp.MustCompile(`\bdownload\b|下载|网盘|⬇️`), "download"},
	{regexp.MustCompile(`\bicloud\b`), "icloud"},
	{regexp.MustCompile(`\bapple\b|苹果|🍏|🍎`), "apple"},
	{regexp.MustCompile(`\b(final|fallback)\b|漏网之鱼|兜底|🐠`), "final"},
	{regexp.MustCompile(`\b(adblock|advertising)\b|广告`), "adblock"},
	{regexp.MustCompile(`\breject\b|拦截|拒绝|🛑`), "reject"},
	{regexp.MustCompile(`\b(telegram|tg)\b|电报`), "telegram"},
	{regexp.MustCompile(`\bgoogle\b|谷歌`), "google"},
	{regexp.MustCompile(`\bgithub\b`), "github"},
	{regexp.MustCompile(`\bmicrosoft\b|微软`), "microsoft"},
	{regexp.MustCompile(`\bsteam\b`), "steam"},
	{regexp.MustCompile(`\bnintendo\b|任天堂`), "nintendo"},
	{regexp.MustCompile(`\b(playstation|psn)\b`), "playstation"},
	{regexp.MustCompile(`\bxbox\b`), "xbox"},
	{regexp.MustCompile(`\bgame\b|游戏|🎮`), "game"},
	{regexp.MustCompile(`\btwitter\b|推特`), "twitter"},
	{regexp.MustCompile(`\bdiscord\b`), "discord"},
	{regexp.MustCompile(`\binstagram\b`), "instagram"},
	{regexp.MustCompile(`\bfacebook\b`), "facebook"},
	{regexp.MustCompile(`\bpaypal\b|支付|金融`), "paypal"},
	{regexp.MustCompile(`\bscholar\b|学术`), "scholar"},
	{regexp.MustCompile(`自动测速`), "auto"}, // More specific than 测速.
	{regexp.MustCompile(`\bspeedtest\b|延迟辅助|测速`), "speedtest"},
	{regexp.MustCompile(`\bdirect\b|全球直连|国内直连|直连|🎯`), "direct"},
	{regexp.MustCompile(`\bauto\b|自动选择|♻️|⚡`), "auto"},
	{regexp.MustCompile(`\bmanual\b|手动选择|节点切换|🐸`), "manual"},
	{regexp.MustCompile(`\bglobal\b|全局`), "global"},
	{regexp.MustCompile(`\bproxy\b|默认代理|节点选择|代理|🚀`), "proxy"},
	{regexp.MustCompile(`\b(home|lan)\b|回家|内网|🏠`), "home"},
}

var presetRegionRules = []presetMatchRule{
	{regexp.MustCompile(`\b(hong kong|hongkong|hk)\b|香港|🇭🇰`), "hk"},
	{regexp.MustCompile(`\b(taiwan|tw)\b|台湾|台灣|🇹🇼`), "tw"},
	{regexp.MustCompile(`\b(japan|tokyo|osaka|jp)\b|日本|东京|大阪|🇯🇵`), "jp"},
	{regexp.MustCompile(`\b(singapore|sg)\b|新加坡|狮城|🇸🇬`), "sg"},
	{regexp.MustCompile(`\b(united states|america|usa?)\b|美国|美國|🇺🇸|🇺🇲`), "us"},
	{regexp.MustCompile(`\b(korea|seoul|kr)\b|韩国|韓國|🇰🇷`), "kr"},
	{regexp.MustCompile(`\b(united kingdom|britain|london|uk|gb)\b|英国|英國|🇬🇧`), "gb"},
	{regexp.MustCompile(`\b(germany|frankfurt|de)\b|德国|德國|🇩🇪`), "de"},
	{regexp.MustCompile(`\b(france|paris|fr)\b|法国|法國|🇫🇷`), "fr"},
	{regexp.MustCompile(`\b(canada|ca)\b|加拿大|🇨🇦`), "ca"},
	{regexp.MustCompile(`\b(australia|sydney|au)\b|澳大利亚|澳洲|🇦🇺`), "au"},
	{regexp.MustCompile(`\b(russia|ru)\b|俄罗斯|俄羅斯|🇷🇺`), "ru"},
	{regexp.MustCompile(`\bindia\b|印度|🇮🇳`), "in"},
	{regexp.MustCompile(`\b(turkey|tr)\b|土耳其|🇹🇷`), "tr"},
	{regexp.MustCompile(`\bmalaysia\b|马来西亚|馬來西亞|🇲🇾`), "my"},
	{regexp.MustCompile(`\b(thailand|th)\b|泰国|泰國|🇹🇭`), "th"},
	{regexp.MustCompile(`\bphilippines\b|菲律宾|菲律賓|🇵🇭`), "ph"},
	{regexp.MustCompile(`\bbrazil\b|巴西|🇧🇷`), "br"},
	{regexp.MustCompile(`\bargentina\b|阿根廷|🇦🇷`), "ar"},
	{regexp.MustCompile(`\bfinland\b|芬兰|🇫🇮`), "fi"},
	{regexp.MustCompile(`\bukraine\b|乌克兰|🇺🇦`), "ua"},
	{regexp.MustCompile(`\b(macao|macau)\b|澳门|澳門|🇲🇴`), "mo"},
	{regexp.MustCompile(`\b(china|cn)\b|中国|中國|🇨🇳`), "cn"},
	{regexp.MustCompile(`\b(europe|eu)\b|欧洲|歐洲|🇪🇺`), "eu"},
	{regexp.MustCompile(`\basia\b|亚洲|亞洲`), "asia"},
	{regexp.MustCompile(`美洲`), "america"},
	{regexp.MustCompile(`\boceania\b|大洋洲`), "oceania"},
	{regexp.MustCompile(`\bafrica\b|非洲`), "africa"},
}

func autoMatchPresetIDWithFallback(name, kind string, allowRegionFallback bool) string {
	switch name {
	case primary, primaryAlt:
		return "proxy"
	case manual:
		return "manual"
	case auto:
		return "auto"
	case helper:
		return "speedtest"
	case "GLOBAL":
		return "global"
	case direct:
		return "direct"
	case "🐠 漏网之鱼", "漏网之鱼":
		return "final"
	case "🏠 Home":
		return "home"
	}
	if strings.HasPrefix(name, "🏠 Home (") {
		return "home"
	}
	first, second := presetServiceRules, presetRegionRules
	if kind == "region" {
		first, second = second, first
	}
	lower := strings.ToLower(name)
	for _, rules := range [][]presetMatchRule{first, second} {
		for _, rule := range rules {
			if rule.match.MatchString(lower) {
				return rule.id
			}
		}
	}
	if allowRegionFallback && kind == "region" {
		return "world"
	}
	return ""
}

func autoMatchPresetID(name, kind string) string {
	return autoMatchPresetIDWithFallback(name, kind, true)
}

func resolvePresetFor(target, id string, cfg obj) string {
	entry, ok := lookupPresetIcon(id)
	if !ok {
		return ""
	}
	pack, packOK := activeGroupIconPreset(cfg)
	surgeMode, modeOK := effectiveSurgeMode(cfg, pack)
	if !packOK || !modeOK {
		return ""
	}
	var customBase string
	if cfg != nil && cfg.has("base_url") && cfg.get("base_url") != nil && cfg.get("base_url") != "" {
		s, ok := cfg.get("base_url").(string)
		if !ok || !ValidateGroupIconBaseURL(s) {
			return ""
		}
		customBase = s
	}

	if target == "surge" {
		if surgeMode == GroupIconSurgeModeNative {
			if ValidateSurgeGroupIcon(entry.SurgeNative) {
				return entry.SurgeNative
			}
			return ""
		}
		// Surge image mode: Clash Verge SVGs are not reliably supported by Surge iOS UIImage,
		// so fall back to raster Qure PNG without mixing Clash Verge custom base_url.
		base := DefaultQureFallbackBaseURL
		if pack == GroupIconPresetQure {
			if customBase != "" {
				base = customBase
			} else {
				base = DefaultQureBaseURL
			}
		}
		u := strings.TrimRight(base, "/") + "/" + entry.Qure
		if ValidateGroupIconURL(u) {
			return u
		}
		return ""
	}

	if target == "clash" {
		if pack == GroupIconPresetClashVerge {
			if entry.ClashVerge != "" {
				base := DefaultClashVergeBaseURL
				if customBase != "" {
					base = customBase
				}
				u := strings.TrimRight(base, "/") + "/" + entry.ClashVerge
				if ValidateGroupIconURL(u) {
					return u
				}
				return ""
			}
			// Smooth fallback to Qure PNG on Fastly jsDelivr when Clash Verge lacks an icon.
			u := strings.TrimRight(DefaultQureFallbackBaseURL, "/") + "/" + entry.Qure
			if ValidateGroupIconURL(u) {
				return u
			}
			return ""
		}
		base := DefaultQureBaseURL
		if customBase != "" {
			base = customBase
		}
		u := strings.TrimRight(base, "/") + "/" + entry.Qure
		if ValidateGroupIconURL(u) {
			return u
		}
		return ""
	}

	return ""
}
