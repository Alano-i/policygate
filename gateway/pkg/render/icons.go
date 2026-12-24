package render

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultQureBaseURL  = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color"
	GroupIconPresetQure = "qure"
	GroupIconNone       = "none"
	maxGroupIconURLLen  = 512
	maxGroupIconBaseLen = 440
)

var iconHostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// ValidateGroupIconURL checks the literal URL before it becomes an unquoted
// Surge option. Never trim whitespace or normalize an unsafe input into a URL.
func ValidateGroupIconURL(raw string) bool {
	if len(raw) == 0 || len(raw) > maxGroupIconURLLen || !utf8.ValidString(raw) ||
		!strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") ||
		strings.ContainsAny(raw, ",|\"'\x60\\<>{}^#") {
		return false
	}
	for _, r := range raw {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || u.Fragment != "" {
		return false
	}
	if _, err := url.PathUnescape(raw); err != nil {
		return false
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return false
		}
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && ip.Is6() == strings.HasPrefix(u.Host, "[")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !iconHostLabel.MatchString(label) {
			return false
		}
	}
	return !strings.ContainsAny(u.Host, "[]") && strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// ValidateGroupIconBaseURL reserves room for a filename and excludes queries.
func ValidateGroupIconBaseURL(raw string) bool {
	return len(raw) <= maxGroupIconBaseLen && !strings.Contains(raw, "?") && ValidateGroupIconURL(raw)
}

// ValidateGroupIconValue also permits inheritance and explicit suppression.
func ValidateGroupIconValue(raw string) bool {
	return raw == "" || strings.EqualFold(raw, GroupIconNone) || ValidateGroupIconURL(raw)
}

func resolveGroupIcon(groupName, kind string, explicitIcon any, cfg obj) string {
	for _, value := range []any{explicitIcon, cfg.sub("system_overrides").get(groupName)} {
		if value == nil || value == "" {
			continue
		}
		icon, ok := value.(string)
		if !ok || !ValidateGroupIconURL(icon) { // Includes the "none" sentinel.
			return ""
		}
		return icon
	}
	if !cfg.yes("auto_match") || cfg.has("preset") && cfg.get("preset") != "" && cfg.get("preset") != GroupIconPresetQure {
		return ""
	}
	file := qureFile(groupName, kind)
	if file == "" {
		return ""
	}
	base := DefaultQureBaseURL
	if cfg.has("base_url") && cfg.get("base_url") != "" {
		var ok bool
		base, ok = cfg.get("base_url").(string)
		if !ok || !ValidateGroupIconBaseURL(base) {
			return ""
		}
	}
	icon := strings.TrimRight(base, "/") + "/" + file
	if !ValidateGroupIconURL(icon) {
		return ""
	}
	return icon
}

type qureRule struct {
	match *regexp.Regexp
	file  string
}

// Keep the ordered, case-sensitive filenames in sync with utils/groupIcons.ts.
var qureServices = []qureRule{
	{regexp.MustCompile(`\byoutube\b|油管`), "YouTube.png"},
	{regexp.MustCompile(`\bnetflix\b|奈飞|网飞`), "Netflix.png"},
	{regexp.MustCompile(`\bdisney\b|迪士尼`), "Disney.png"},
	{regexp.MustCompile(`\btiktok\b`), "TikTok.png"},
	{regexp.MustCompile(`\bspotify\b`), "Spotify.png"},
	{regexp.MustCompile(`\bbilibili\b|哔哩哔哩|b站`), "bilibili.png"},
	{regexp.MustCompile(`\bemby\b`), "Emby.png"},
	{regexp.MustCompile(`\bbahamut\b|巴哈姆特`), "Bahamut.png"},
	{regexp.MustCompile(`港台媒体|港澳台`), "HKMTMedia.png"},
	{regexp.MustCompile(`国内媒体|国内影音`), "DomesticMedia.png"},
	{regexp.MustCompile(`\b(streaming|media)\b|流媒体|国际媒体|海外媒体|国外媒体|📺`), "Streaming.png"},
	{regexp.MustCompile(`\b(ai|openai|llm|bot|gpt|anthropic|perplexity)\b|人工智能|大模型|🧠|🤖`), "AI.png"},
	{regexp.MustCompile(`\bonedrive\b`), "OneDrive.png"},
	{regexp.MustCompile(`\bdownload\b|下载|网盘|⬇️`), "Download.png"},
	{regexp.MustCompile(`\bicloud\b`), "iCloud.png"},
	{regexp.MustCompile(`\bapple\b|苹果|🍏|🍎`), "Apple.png"},
	{regexp.MustCompile(`\b(final|fallback)\b|漏网之鱼|兜底|🐠`), "Final.png"},
	{regexp.MustCompile(`\b(adblock|advertising)\b|广告`), "Advertising.png"},
	{regexp.MustCompile(`\breject\b|拦截|拒绝|🛑`), "Reject.png"},
	{regexp.MustCompile(`\b(telegram|tg)\b|电报`), "Telegram.png"},
	{regexp.MustCompile(`\bgoogle\b|谷歌`), "Google.png"},
	{regexp.MustCompile(`\bgithub\b`), "GitHub.png"},
	{regexp.MustCompile(`\bmicrosoft\b|微软`), "Microsoft.png"},
	{regexp.MustCompile(`\bsteam\b`), "Steam.png"},
	{regexp.MustCompile(`\bnintendo\b|任天堂`), "Nintendo.png"},
	{regexp.MustCompile(`\b(playstation|psn)\b`), "PlayStation.png"},
	{regexp.MustCompile(`\bxbox\b`), "Xbox.png"},
	{regexp.MustCompile(`\bgame\b|游戏|🎮`), "Game.png"},
	{regexp.MustCompile(`\btwitter\b|推特`), "Twitter.png"},
	{regexp.MustCompile(`\bdiscord\b`), "Discord.png"},
	{regexp.MustCompile(`\binstagram\b`), "Instagram.png"},
	{regexp.MustCompile(`\bfacebook\b`), "Facebook.png"},
	{regexp.MustCompile(`\bpaypal\b|支付|金融`), "PayPal.png"},
	{regexp.MustCompile(`\bscholar\b|学术`), "Scholar.png"},
	{regexp.MustCompile(`自动测速`), "Auto.png"}, // More specific than 测速.
	{regexp.MustCompile(`\bspeedtest\b|延迟辅助|测速`), "Speedtest.png"},
	{regexp.MustCompile(`\bdirect\b|全球直连|国内直连|直连|🎯`), "Direct.png"},
	{regexp.MustCompile(`\bauto\b|自动选择|♻️|⚡`), "Auto.png"},
	{regexp.MustCompile(`\bmanual\b|手动选择|节点切换|🐸`), "Static.png"},
	{regexp.MustCompile(`\bglobal\b|全局`), "Global.png"},
	{regexp.MustCompile(`\bproxy\b|默认代理|节点选择|代理|🚀`), "Proxy.png"},
	{regexp.MustCompile(`\b(home|lan)\b|回家|内网|🏠`), "WiFi.png"},
}

var qureRegions = []qureRule{
	{regexp.MustCompile(`\b(hong kong|hongkong|hk)\b|香港|🇭🇰`), "Hong_Kong.png"},
	{regexp.MustCompile(`\b(taiwan|tw)\b|台湾|台灣|🇹🇼`), "Taiwan.png"},
	{regexp.MustCompile(`\b(japan|tokyo|osaka|jp)\b|日本|东京|大阪|🇯🇵`), "Japan.png"},
	{regexp.MustCompile(`\b(singapore|sg)\b|新加坡|狮城|🇸🇬`), "Singapore.png"},
	{regexp.MustCompile(`\b(united states|america|usa?)\b|美国|美國|🇺🇸|🇺🇲`), "United_States.png"},
	{regexp.MustCompile(`\b(korea|seoul|kr)\b|韩国|韓國|🇰🇷`), "Korea.png"},
	{regexp.MustCompile(`\b(united kingdom|britain|london|uk|gb)\b|英国|英國|🇬🇧`), "United_Kingdom.png"},
	{regexp.MustCompile(`\b(germany|frankfurt|de)\b|德国|德國|🇩🇪`), "Germany.png"},
	{regexp.MustCompile(`\b(france|paris|fr)\b|法国|法國|🇫🇷`), "France.png"},
	{regexp.MustCompile(`\b(canada|ca)\b|加拿大|🇨🇦`), "Canada.png"},
	{regexp.MustCompile(`\b(australia|sydney|au)\b|澳大利亚|澳洲|🇦🇺`), "Australia.png"},
	{regexp.MustCompile(`\b(russia|ru)\b|俄罗斯|俄羅斯|🇷🇺`), "Russia.png"},
	{regexp.MustCompile(`\bindia\b|印度|🇮🇳`), "India.png"},
	{regexp.MustCompile(`\b(turkey|tr)\b|土耳其|🇹🇷`), "Turkey.png"},
	{regexp.MustCompile(`\bmalaysia\b|马来西亚|馬來西亞|🇲🇾`), "Malaysia.png"},
	{regexp.MustCompile(`\b(thailand|th)\b|泰国|泰國|🇹🇭`), "Thailand.png"},
	{regexp.MustCompile(`\bphilippines\b|菲律宾|菲律賓|🇵🇭`), "Philippines.png"},
	{regexp.MustCompile(`\bbrazil\b|巴西|🇧🇷`), "Brazil.png"},
	{regexp.MustCompile(`\bargentina\b|阿根廷|🇦🇷`), "Argentina.png"},
	{regexp.MustCompile(`\bfinland\b|芬兰|🇫🇮`), "Finland.png"},
	{regexp.MustCompile(`\bukraine\b|乌克兰|🇺🇦`), "Ukraine.png"},
	{regexp.MustCompile(`\b(macao|macau)\b|澳门|澳門|🇲🇴`), "Macao.png"},
	{regexp.MustCompile(`\b(china|cn)\b|中国|中國|🇨🇳`), "China.png"},
	{regexp.MustCompile(`\b(europe|eu)\b|欧洲|歐洲|🇪🇺`), "Europe_Map.png"},
	{regexp.MustCompile(`\basia\b|亚洲|亞洲`), "Asia_Map.png"},
	{regexp.MustCompile(`美洲`), "America_Map.png"},
	{regexp.MustCompile(`\boceania\b|大洋洲`), "Oceania_Map.png"},
	{regexp.MustCompile(`\bafrica\b|非洲`), "Africa_Map.png"},
}

func qureFile(name, kind string) string {
	switch name {
	case primary:
		return "Proxy.png"
	case manual:
		return "Static.png"
	case auto:
		return "Auto.png"
	case helper:
		return "Speedtest.png"
	case "GLOBAL":
		return "Global.png"
	case direct:
		return "Direct.png"
	case "🐠 漏网之鱼":
		return "Final.png"
	case "🏠 Home":
		return "WiFi.png"
	}
	if strings.HasPrefix(name, "🏠 Home (") {
		return "WiFi.png"
	}
	first, second := qureServices, qureRegions
	if kind == "region" {
		first, second = second, first
	}
	lower := strings.ToLower(name)
	for _, rules := range [][]qureRule{first, second} {
		for _, rule := range rules {
			if rule.match.MatchString(lower) {
				return rule.file
			}
		}
	}
	if kind == "region" {
		return "World_Map.png"
	}
	return ""
}
