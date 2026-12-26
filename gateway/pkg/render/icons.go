package render

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultQureBaseURL         = "https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color"
	DefaultQureFallbackBaseURL = "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color"
	DefaultClashVergeBaseURL   = "https://fastly.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons"
	DefaultTwemojiBaseURL      = "https://fastly.jsdelivr.net/gh/jdecked/twemoji@v17.0.3/assets/72x72"
	DefaultIcons8BaseURL       = "https://img.icons8.com/fluency/96"

	GroupIconPresetQure       = "qure"
	GroupIconPresetClashVerge = "clash-verge"
	GroupIconSurgeModeImage   = "image"
	GroupIconSurgeModeNative  = "native"
	GroupIconNone             = "none"
	GroupIconPresetPrefix     = "preset:"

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
	return (r >= 0x1F000 && r <= 0x1F1E5) || // 麻将、扑克与封闭表意文字（🀄、🃏、🆘 等）
		(r >= 0x1F200 && r <= 0x1F2FF) || // 封闭表意文字补充块
		(r >= 0x1F300 && r <= 0x1FAFF && !(r >= 0x1F3FB && r <= 0x1F3FF)) || // 表情、符号、扩展象形符号（排除孤立肤色修饰符）
		(r >= 0x2600 && r <= 0x27BF) || // 杂项与装饰符号（♻️、⚡、❤️、✨ 等）
		(r >= 0x2300 && r <= 0x23FF) || // 技术符号（⌚、⏰、⏩ 等）
		(r >= 0x2B00 && r <= 0x2BFF) || // 箭头与几何符号（⭐、⭕ 等）
		r == 0x00A9 || r == 0x00AE || // ©️ ®️
		r == 0x203C || r == 0x2049 || r == 0x2122 || r == 0x2139 ||
		(r >= 0x2194 && r <= 0x2199) || r == 0x21A9 || r == 0x21AA ||
		r == 0x24C2 || (r >= 0x25AA && r <= 0x25FE) ||
		r == 0x2934 || r == 0x2935 || r == 0x3030 || r == 0x303D || r == 0x3297 || r == 0x3299
}

func isRegionalIndicator(r rune) bool {
	return r >= 0x1F1E6 && r <= 0x1F1FF
}

func isSkinToneModifier(r rune) bool {
	return r >= 0x1F3FB && r <= 0x1F3FF
}

func consumeEmojiUnit(runes []rune, i int) (int, bool) {
	if i >= len(runes) {
		return i, false
	}
	r := runes[i]
	switch {
	case r <= 0x7f && (r >= '0' && r <= '9' || r == '#' || r == '*'):
		// 键帽 Emoji 序列：[0-9#*] + 可选 U+FE0F + U+20E3
		i++
		if i < len(runes) && runes[i] == '\ufe0f' {
			i++
		}
		if i >= len(runes) || runes[i] != '\u20e3' {
			return i, false
		}
		return i + 1, true
	case isRegionalIndicator(r):
		// 国旗区域指示符必须成对出现
		if i+1 >= len(runes) || !isRegionalIndicator(runes[i+1]) {
			return i, false
		}
		return i + 2, true
	case r == 0x1F3F4 && i+1 < len(runes) && runes[i+1] >= 0xE0020 && runes[i+1] <= 0xE007E:
		// 黑旗 Subdivision Tag 序列：U+1F3F4 + 若干 Tag (U+E0020..U+E007E) + 结束符 U+E007F
		i++
		tags := 0
		for i < len(runes) && runes[i] >= 0xE0020 && runes[i] <= 0xE007E {
			tags++
			i++
		}
		if tags == 0 || i >= len(runes) || runes[i] != 0xE007F {
			return i, false
		}
		return i + 1, true
	case isEmojiBaseRune(r):
		i++
		if i < len(runes) && (runes[i] == '\ufe0e' || runes[i] == '\ufe0f') {
			i++
		}
		if i < len(runes) && isSkinToneModifier(runes[i]) {
			i++
		}
		return i, true
	default:
		return i, false
	}
}

func isEmojiContinuationRune(r rune) bool {
	return r == '\u200d' || r == '\ufe0e' || r == '\ufe0f' || r == '\u20e3' ||
		isRegionalIndicator(r) || isSkinToneModifier(r) || (r >= 0xE0020 && r <= 0xE007F)
}

// StripLeadingGroupEmoji 剥离策略组名称开头的装饰性 Emoji 簇及紧随空白；
// 若名称不以合法 Emoji 开头，或剥离后剩余文本为空，则原样返回原名称。
func StripLeadingGroupEmoji(name string) string {
	if name == "" || !utf8.ValidString(name) {
		return name
	}
	runes := []rune(name)
	i, matched := 0, false
	for i < len(runes) {
		next, ok := consumeEmojiUnit(runes, i)
		if !ok {
			break
		}
		matched = true
		i = next
		for i+1 < len(runes) && runes[i] == '\u200d' {
			zwjNext, zwjOK := consumeEmojiUnit(runes, i+1)
			if !zwjOK {
				return name
			}
			i = zwjNext
		}
	}
	if !matched {
		return name
	}
	hadSpace := false
	for i < len(runes) && unicode.IsSpace(runes[i]) {
		hadSpace = true
		i++
	}
	if i >= len(runes) {
		return name
	}
	if !hadSpace && isEmojiContinuationRune(runes[i]) {
		return name
	}
	return string(runes[i:])
}

func validSurgeEmoji(emoji string) bool {
	if len(emoji) == 0 || len(emoji) > 64 || !utf8.ValidString(emoji) {
		return false
	}
	runes := []rune(emoji)
	i, units := 0, 0
	for i < len(runes) {
		r := runes[i]
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
		if r == '\u200d' {
			// ZWJ 只能连接两个合法 Emoji 单元，禁止在首尾或连续出现。
			if units == 0 || i+1 >= len(runes) || runes[i+1] == '\u200d' {
				return false
			}
			i++
			continue
		}
		next, ok := consumeEmojiUnit(runes, i)
		if !ok {
			return false
		}
		i = next
		units++
	}
	return units > 0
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

// ValidateGroupIconPreset validates group_icons.preset ("" | "qure" | "clash-verge").
func ValidateGroupIconPreset(raw string) bool {
	return raw == "" || raw == GroupIconPresetQure || raw == GroupIconPresetClashVerge
}

// ValidateGroupIconSurgeMode validates group_icons.surge_mode ("" | "image" | "native").
func ValidateGroupIconSurgeMode(raw string) bool {
	return raw == "" || raw == GroupIconSurgeModeImage || raw == GroupIconSurgeModeNative
}

// ValidatePresetGroupIcon validates built-in preset references ("preset:<id>").
func ValidatePresetGroupIcon(raw string) bool {
	if !strings.HasPrefix(raw, GroupIconPresetPrefix) {
		return false
	}
	id := raw[len(GroupIconPresetPrefix):]
	if id == "" {
		return false
	}
	_, ok := lookupPresetIcon(id)
	return ok
}

// ValidateGroupIconValue validates scalar group icon declarations (including Surge built-ins and presets).
func ValidateGroupIconValue(raw string) bool {
	return raw == "" ||
		strings.EqualFold(raw, GroupIconNone) ||
		ValidateGroupIconURL(raw) ||
		ValidatePresetGroupIcon(raw) ||
		ValidateSurgeGroupIcon(raw)
}

// ValidateGroupIconValueFor validates a target-specific scalar icon value.
// On Clash, Surge-only syntaxes (SF:: and B1::) are explicitly rejected.
func ValidateGroupIconValueFor(target, raw string) bool {
	if raw == "" ||
		strings.EqualFold(raw, GroupIconNone) ||
		ValidateGroupIconURL(raw) ||
		ValidatePresetGroupIcon(raw) {
		return true
	}
	switch target {
	case "surge":
		return ValidateSurgeGroupIcon(raw)
	case "clash":
		return strings.HasPrefix(raw, "EMOJI::") && ValidateSurgeGroupIcon(raw)
	default:
		return false
	}
}

// ValidateGroupIconSpec validates a single group icon value, accepting either
// a scalar string or a per-client split object ({ surge?, clash? }).
func ValidateGroupIconSpec(v any) bool {
	switch val := v.(type) {
	case string:
		return ValidateGroupIconValue(val)
	case obj:
		if val == nil {
			return false
		}
		for _, k := range val.keys {
			if k != "surge" && k != "clash" {
				return false
			}
			s, ok := val.get(k).(string)
			if !ok || !ValidateGroupIconValueFor(k, s) {
				return false
			}
		}
		return true
	case map[string]any:
		if val == nil {
			return false
		}
		for k, item := range val {
			if k != "surge" && k != "clash" {
				return false
			}
			s, ok := item.(string)
			if !ok || !ValidateGroupIconValueFor(k, s) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func twemojiCodepoints(emoji string) string {
	runes := []rune(emoji)
	hasZWJ := slices.Contains(runes, '\u200d')
	parts := make([]string, 0, len(runes))
	for _, r := range runes {
		if r == '\ufe0e' || (r == '\ufe0f' && !hasZWJ) {
			continue
		}
		parts = append(parts, strconv.FormatInt(int64(r), 16))
	}
	return strings.Join(parts, "-")
}

// TwemojiURL deterministically converts a valid Emoji into a Twemoji 72x72 PNG URL.
func TwemojiURL(emoji, baseURL string) string {
	if !ValidateSurgeGroupIcon("EMOJI::" + emoji) {
		return ""
	}
	base := baseURL
	if base == "" {
		base = DefaultTwemojiBaseURL
	}
	if !ValidateGroupIconBaseURL(base) {
		return ""
	}
	cp := twemojiCodepoints(emoji)
	if cp == "" {
		return ""
	}
	u := strings.TrimRight(base, "/") + "/" + cp + ".png"
	if !ValidateGroupIconURL(u) {
		return ""
	}
	return u
}

func activeGroupIconPreset(cfg obj) (string, bool) {
	if cfg == nil || !cfg.has("preset") || cfg.get("preset") == nil || cfg.get("preset") == "" {
		return GroupIconPresetQure, true
	}
	s, ok := cfg.get("preset").(string)
	if !ok || !ValidateGroupIconPreset(s) {
		return "", false
	}
	if s == "" {
		return GroupIconPresetQure, true
	}
	return s, true
}

func effectiveSurgeMode(cfg obj, activePack string) (string, bool) {
	var raw string
	if cfg != nil && cfg.has("surge_mode") && cfg.get("surge_mode") != nil {
		s, ok := cfg.get("surge_mode").(string)
		if !ok || !ValidateGroupIconSurgeMode(s) {
			return "", false
		}
		raw = s
	}
	if raw == GroupIconSurgeModeNative || raw == GroupIconSurgeModeImage {
		return raw, true
	}
	if cfg != nil && cfg.yes("auto_match") && activePack == GroupIconPresetQure {
		return GroupIconSurgeModeImage, true
	}
	return GroupIconSurgeModeNative, true
}

func extractSplitIconSide(value any, target string) (side string, isSplit bool, valid bool) {
	switch m := value.(type) {
	case obj:
		if m == nil {
			return "", false, false
		}
		for _, k := range m.keys {
			if k != "surge" && k != "clash" {
				return "", true, false
			}
			if _, ok := m.get(k).(string); !ok {
				return "", true, false
			}
		}
		if m.has(target) {
			s, _ := m.get(target).(string)
			return s, true, true
		}
		return "", true, true
	case map[string]any:
		if m == nil {
			return "", false, false
		}
		for k, item := range m {
			if k != "surge" && k != "clash" {
				return "", true, false
			}
			if _, ok := item.(string); !ok {
				return "", true, false
			}
		}
		if item, exists := m[target]; exists {
			s, _ := item.(string)
			return s, true, true
		}
		return "", true, true
	default:
		return "", false, false
	}
}

func cfgEmojiBaseURL(cfg obj) (base string, configured bool, valid bool) {
	if cfg == nil || !cfg.has("emoji_base_url") || cfg.get("emoji_base_url") == nil || cfg.get("emoji_base_url") == "" {
		return "", false, true
	}
	s, ok := cfg.get("emoji_base_url").(string)
	if !ok || !ValidateGroupIconBaseURL(s) {
		return "", true, false
	}
	return s, true, true
}

func resolveClashEmojiIcon(emoji, kind string, cfg obj, fromSplit bool) string {
	emojiBase, hasCustomEmojiBase, emojiBaseOK := cfgEmojiBaseURL(cfg)
	if !emojiBaseOK {
		return ""
	}
	if fromSplit || hasCustomEmojiBase {
		return TwemojiURL(emoji, emojiBase)
	}
	if cfg != nil && cfg.yes("auto_match") {
		if id := autoMatchPresetIDWithFallback(emoji, kind, false); id != "" {
			return resolvePresetFor("clash", id, cfg)
		}
	}
	return TwemojiURL(emoji, DefaultTwemojiBaseURL)
}

func resolveGroupIcon(groupName, kind string, explicitIcon any, cfg obj) string {
	return resolveGroupIconFor("surge", groupName, kind, explicitIcon, cfg)
}

func resolveGroupIconFor(target, groupName, kind string, explicitIcon any, cfg obj) string {
	if target != "clash" && target != "surge" {
		return ""
	}
	overrideVal := cfg.sub("system_overrides").get(groupName)
	for _, value := range []any{explicitIcon, overrideVal} {
		if value == nil || value == "" {
			continue
		}
		if side, isSplit, ok := extractSplitIconSide(value, target); isSplit {
			if !ok {
				return ""
			}
			if side == "" {
				continue
			}
			if strings.EqualFold(side, GroupIconNone) {
				return ""
			}
			if ValidateGroupIconURL(side) {
				return side
			}
			if ValidatePresetGroupIcon(side) {
				return resolvePresetFor(target, side[len(GroupIconPresetPrefix):], cfg)
			}
			if ValidateSurgeGroupIcon(side) {
				if target == "surge" {
					return side
				}
				if strings.HasPrefix(side, "EMOJI::") {
					return resolveClashEmojiIcon(side[len("EMOJI::"):], kind, cfg, true)
				}
				return ""
			}
			return ""
		}

		icon, ok := value.(string)
		if !ok {
			return ""
		}
		if strings.EqualFold(icon, GroupIconNone) {
			return ""
		}
		if ValidateGroupIconURL(icon) {
			return icon
		}
		if ValidatePresetGroupIcon(icon) {
			return resolvePresetFor(target, icon[len(GroupIconPresetPrefix):], cfg)
		}
		if ValidateSurgeGroupIcon(icon) {
			if target == "surge" {
				return icon
			}
			if strings.HasPrefix(icon, "EMOJI::") {
				return resolveClashEmojiIcon(icon[len("EMOJI::"):], kind, cfg, false)
			}
			if cfg.yes("clash_b1_icons") {
				if mapped := SurgeB1Icons8URL(icon); mapped != "" {
					return mapped
				}
			}
			// Clash 不支持未开启复用的 B1:: 与 SF::，继续尝试下一槽位或自动匹配。
			continue
		}
		return ""
	}
	if cfg != nil && cfg.yes("auto_match") {
		if id := autoMatchPresetID(groupName, kind); id != "" {
			return resolvePresetFor(target, id, cfg)
		}
	}
	return ""
}
