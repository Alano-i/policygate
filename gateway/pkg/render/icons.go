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
	DefaultQureBaseURL   = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color"
	DefaultIcons8BaseURL = "https://img.icons8.com/fluency/96"
	GroupIconPresetQure  = "qure"
	GroupIconNone        = "none"
	maxGroupIconURLLen   = 512
	maxGroupIconBaseLen  = 440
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

func validSurgeB1Part(part string) bool {
	if part == "" || part != strings.TrimSpace(part) || strings.Contains(part, "  ") {
		return false
	}
	for _, r := range part {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(" ()&._+-", r)) {
			return false
		}
	}
	return true
}

func validSurgeSFSymbol(sym string) bool {
	if len(sym) == 0 || len(sym) > 96 {
		return false
	}
	isAlphaNum := func(b byte) bool {
		return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
	}
	if !isAlphaNum(sym[0]) || !isAlphaNum(sym[len(sym)-1]) {
		return false
	}
	for i := 0; i < len(sym); i++ {
		b := sym[i]
		if !isAlphaNum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

func isEmojiBaseRune(r rune) bool {
	return (r >= 0x1F1E6 && r <= 0x1F1FF) || // 区域指示符（国旗 Emoji）
		(r >= 0x1F300 && r <= 0x1FAFF) || // 表情、符号、扩展象形符号（含肤色修饰符）
		(r >= 0x2600 && r <= 0x27BF) || // 杂项与装饰符号（♻️、⚡、❤️、✨ 等）
		(r >= 0x2300 && r <= 0x23FF) || // 技术符号（⌚、⏰、⏩ 等）
		(r >= 0x2B00 && r <= 0x2BFF) || // 箭头与几何符号（⭐、⭕ 等）
		r == 0x00A9 || r == 0x00AE || // ©️ ®️
		r == 0x203C || r == 0x2049 || r == 0x2122 || r == 0x2139 ||
		(r >= 0x2194 && r <= 0x2199) || r == 0x21A9 || r == 0x21AA ||
		r == 0x24C2 || (r >= 0x25AA && r <= 0x25FE) ||
		r == 0x2934 || r == 0x2935 || r == 0x3030 || r == 0x303D || r == 0x3297 || r == 0x3299
}

func validSurgeEmoji(emoji string) bool {
	if len(emoji) == 0 || len(emoji) > 64 || !utf8.ValidString(emoji) {
		return false
	}
	hasEmoji := false
	hasKeycapBase := false
	hasKeycapMark := false
	for _, r := range emoji {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
		if r == '\u200d' {
			// 允许 ZWJ 连接复合 Emoji（如 👨‍👩‍👧、🏳️‍🌈）
			continue
		}
		if unicode.Is(unicode.Cf, r) {
			// 拒绝其他不可见格式控制字符（如零宽空格 U+200B、双向覆盖 U+202E、BOM U+FEFF 等）
			return false
		}
		if r == '\ufe0e' || r == '\ufe0f' || (r >= 0xE0020 && r <= 0xE007F) {
			// 允许 Emoji 变体选择符与国旗 Subdivision Tag 序列
			continue
		}
		if r == '\u20e3' {
			hasKeycapMark = true
			continue
		}
		if r <= 0x7f {
			// 仅允许数字键帽组合 Emoji（如 1️⃣、#️⃣、*️⃣）中的基字符，阻断任意 ASCII 参数注入。
			if !(r >= '0' && r <= '9' || r == '#' || r == '*') {
				return false
			}
			hasKeycapBase = true
			continue
		}
		if !isEmojiBaseRune(r) {
			return false
		}
		hasEmoji = true
	}
	if hasKeycapBase && !hasKeycapMark {
		return false
	}
	return hasEmoji || (hasKeycapBase && hasKeycapMark)
}

// ValidateSurgeGroupIcon 校验 Surge 原生内置策略组图标语法（B1::<Category>::<Name> / EMOJI::<Emoji> / SF::<Symbol>）。
func ValidateSurgeGroupIcon(raw string) bool {
	if len(raw) == 0 || len(raw) > 128 || !utf8.ValidString(raw) {
		return false
	}
	switch {
	case strings.HasPrefix(raw, "B1::"):
		rest := raw[len("B1::"):]
		cat, name, ok := strings.Cut(rest, "::")
		if !ok || strings.Contains(name, "::") {
			return false
		}
		return validSurgeB1Part(cat) && validSurgeB1Part(name)
	case strings.HasPrefix(raw, "EMOJI::"):
		return validSurgeEmoji(raw[len("EMOJI::"):])
	case strings.HasPrefix(raw, "SF::"):
		return validSurgeSFSymbol(raw[len("SF::"):])
	default:
		return false
	}
}

var (
	surgeB1NumberedSuffix = regexp.MustCompile(`\((\d+)\)$`)
	surgeB1SlugSeparator  = regexp.MustCompile(`[^a-z0-9-]+`)
	// 与 frontend/src/utils/surgeIconCatalog.ts 保持一致的 Icons8 Fluency 精确文件名映射。
	surgeB1NameSlugs = map[string]string{
		"apple logo":          "mac-os",
		"app store":           "apple-app-store",
		"google":              "google-logo",
		"youtube":             "youtube-play",
		"discord":             "discord-logo",
		"instagram":           "instagram-new",
		"facebook":            "facebook-new",
		"amazon shopping app": "amazon_shopping_app",
		"playstation":         "play-station",
		"nintendo switch":     "nintendo-switch-logo",
		"asia":                "globe-asia",
		"protect":             "security-checked",
		"notification":        "appointment-reminders",
		"smart home":          "smart-home-automation",
		"no rotation":         "rotate-right-1-1-1",
		"hand":                "hand-cursor",
		"game controller":     "controller",
		"wi-fi":               "wifi",
		"apple fruit":         "apple",
	}
)

// SurgeB1Icons8URL 将合法的 Surge B1::<Category>::<Name> 映射为同款 Icons8 Fluency PNG 地址。
func SurgeB1Icons8URL(raw string) string {
	if !strings.HasPrefix(raw, "B1::") || !ValidateSurgeGroupIcon(raw) {
		return ""
	}
	_, name, ok := strings.Cut(raw[len("B1::"):], "::")
	if !ok {
		return ""
	}
	low := strings.ToLower(strings.TrimSpace(name))
	slug := surgeB1NameSlugs[low]
	if slug == "" {
		slug = surgeB1NumberedSuffix.ReplaceAllString(low, "--v$1")
		slug = strings.Trim(surgeB1SlugSeparator.ReplaceAllString(slug, "-"), "-")
	}
	if slug == "" {
		return ""
	}
	u := DefaultIcons8BaseURL + "/" + slug + ".png"
	if !ValidateGroupIconURL(u) {
		return ""
	}
	return u
}

// ValidateGroupIconValue also permits inheritance, explicit suppression, and Surge built-in icons.
func ValidateGroupIconValue(raw string) bool {
	return raw == "" || strings.EqualFold(raw, GroupIconNone) || ValidateGroupIconURL(raw) || ValidateSurgeGroupIcon(raw)
}

var defaultSystemGroupIcons = map[string]string{
	manual:   "EMOJI::🐸",
	auto:     "EMOJI::♻️",
	helper:   "EMOJI::🍃",
	"GLOBAL": "EMOJI::🌍",
	direct:   "EMOJI::🎯",
}

var legacySystemGroupAliases = map[string]string{
	manual: "🐸 手动选择",
	auto:   "♻️ 自动选择",
	helper: "🍃 延迟辅助",
	direct: "🎯 全球直连",
}

// DefaultSystemGroupIcon 返回内置系统策略组的默认 Surge EMOJI:: 图标（无默认时返回空字符串）。
func DefaultSystemGroupIcon(name string) string {
	return defaultSystemGroupIcons[NormalizeSystemGroupName(name)]
}

func resolveGroupIcon(groupName, kind string, explicitIcon any, cfg obj) string {
	return resolveGroupIconFor("surge", groupName, kind, explicitIcon, cfg)
}

func resolveGroupIconFor(target, groupName, kind string, explicitIcon any, cfg obj) string {
	if target != "clash" && target != "surge" {
		return ""
	}
	canonName := NormalizeSystemGroupName(groupName)
	overrides := cfg.sub("system_overrides")
	overrideVal := overrides.get(canonName)
	if overrideVal == nil {
		overrideVal = overrides.get(groupName)
	}
	if overrideVal == nil {
		if legacy := legacySystemGroupAliases[canonName]; legacy != "" {
			overrideVal = overrides.get(legacy)
		}
	}
	var emojiHint string
	for _, value := range []any{explicitIcon, overrideVal} {
		if value == nil || value == "" {
			continue
		}
		icon, ok := value.(string)
		if !ok {
			if target == "surge" {
				return defaultSystemGroupIcons[canonName]
			}
			return ""
		}
		if strings.EqualFold(icon, GroupIconNone) {
			return ""
		}
		if ValidateGroupIconURL(icon) {
			return icon
		}
		if ValidateSurgeGroupIcon(icon) {
			if target == "surge" {
				return icon
			}
			if cfg.yes("clash_b1_icons") {
				if mapped := SurgeB1Icons8URL(icon); mapped != "" {
					return mapped
				}
			}
			if emojiHint == "" && strings.HasPrefix(icon, "EMOJI::") {
				emojiHint = icon[len("EMOJI::"):]
			}
			// Clash 不支持 Surge 内置前缀；未映射时允许在开启 auto_match 时继续回退 Qure 图床。
			continue
		}
		if target == "surge" {
			return defaultSystemGroupIcons[canonName]
		}
		return ""
	}
	if cfg.yes("auto_match") && (!cfg.has("preset") || cfg.get("preset") == "" || cfg.get("preset") == GroupIconPresetQure) {
		file := qureFile(canonName, kind)
		if (file == "" || kind == "region" && file == "World_Map.png") && emojiHint != "" {
			if hinted := qureFile(emojiHint, kind); hinted != "" {
				file = hinted
			}
		}
		if file != "" {
			base := DefaultQureBaseURL
			if cfg.has("base_url") && cfg.get("base_url") != "" {
				var ok bool
				base, ok = cfg.get("base_url").(string)
				if !ok || !ValidateGroupIconBaseURL(base) {
					return ""
				}
			}
			icon := strings.TrimRight(base, "/") + "/" + file
			if ValidateGroupIconURL(icon) {
				return icon
			}
		}
		return ""
	}
	if target == "surge" {
		return defaultSystemGroupIcons[canonName]
	}
	return ""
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
	switch NormalizeSystemGroupName(name) {
	case primary, primaryAlt:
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
	case "🐠 漏网之鱼", "漏网之鱼":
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
