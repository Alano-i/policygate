package rulesets

import (
	"strings"

	"policygate/gateway/pkg/render"
)

var Sources = render.SurgeSources()

var precedence = map[string]string{
	"category-ai-!cn":                  "google",
	"youtube":                          "google",
	"github":                           "microsoft",
	"onedrive":                         "microsoft",
	"category-game-platforms-download": "steam",
	"steam@cn":                         "steam",
}
var Hints = map[string][]string{
	"binance": {"binance.com", "binance.me", "bnbstatic.com", "binance.us"},
	"okx":     {"okx.com", "okex.com"},
	"paypal":  {"paypal.com", "paypalobjects.com", "paypal.me"},
	"category-game-platforms-download": {
		"steamcontent.com",
		"steamserver.net",
		"steampipe.akamaized.net",
		"epicgames-download1.akamaized.net",
		"blzddist1-a.akamaihd.net",
		"xboxlive.com",
	},
	"steam@cn": {"steamchina.com", "dl.steam.clngaa.com", "xz.pphimalayanrt.com", "steamcontent.com"},
	"youtube":  {"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "yt.be"},
	"netflix":  {"netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "fast.com"},
	"tiktok":   {"tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly"},
	"google": {
		"google.com",
		"google.co.jp",
		"googleapis.com",
		"gstatic.com",
		"gmail.com",
		"googleusercontent.com",
		"g.co",
		"android.com",
		"chrome.com",
		"chromium.org",
	},
	"github":   {"github.com", "githubusercontent.com", "github.io", "githubassets.com", "ghcr.io"},
	"telegram": {"telegram.org", "t.me", "telegra.ph", "tdesktop.com", "telesco.pe"},
	"steam":    {"steampowered.com", "steamcommunity.com", "steamstatic.com", "s.team"},
	"onedrive": {"onedrive.live.com", "1drv.ms", "1drv.com", "sharepoint.com"},
	"microsoft": {
		"microsoft.com",
		"windowsupdate.com",
		"windows.com",
		"live.com",
		"office.com",
		"office365.com",
		"msn.com",
		"bing.com",
		"azure.com",
		"visualstudio.com",
	},
	"apple": {"apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "me.com"},
	"cn": {
		"cn",
		"baidu.com",
		"qq.com",
		"weixin.qq.com",
		"wechat.com",
		"taobao.com",
		"tmall.com",
		"jd.com",
		"bilibili.com",
		"zhihu.com",
		"163.com",
		"126.com",
		"aliyun.com",
		"aliyuncs.com",
		"douyin.com",
		"xiaohongshu.com",
		"weibo.com",
		"mi.com",
		"miui.com",
		"huawei.com",
		"meituan.com",
		"pinduoduo.com",
	},
}

var aliases = map[string]string{
	"bilibili":    "BiliBili",
	"spotify":     "Spotify",
	"disney":      "Disney",
	"twitter":     "Twitter",
	"x":           "Twitter",
	"discord":     "Discord",
	"twitch":      "Twitch",
	"reddit":      "Reddit",
	"wikipedia":   "Wikipedia",
	"docker":      "Docker",
	"cloudflare":  "Cloudflare",
	"amazon":      "Amazon",
	"ebay":        "eBay",
	"binance":     "Binance",
	"okx":         "OKX",
	"epicgames":   "Epic",
	"blizzard":    "Blizzard",
	"xbox":        "Xbox",
	"playstation": "PlayStation",
	"nintendo":    "Nintendo",
	"bahamut":     "Bahamut",
	"pixiv":       "Pixiv",
	"dmm":         "DMM",
	"niconico":    "Niconico",
	"douyin":      "DouYin",
	"weibo":       "Weibo",
	"zhihu":       "Zhihu",
	"wechat":      "WeChat",
	"tencent":     "Tencent",
	"alibaba":     "Alibaba",
	"bytedance":   "ByteDance",
	"jd":          "JingDong",
	"iqiyi":       "iQIYI",
	"youku":       "Youku",
	"netease":     "NetEase",
}

// Vendor-specific categories use the installed geosite database for matches.
// Cache the renderer's aliases for offline list suggestions.
func init() {
	for _, name := range strings.Split(Sources["category-ai-!cn"], ", ") {
		key := strings.ToLower(name)
		aliases[key] = name
	}
}

// A provider's more specific lists must precede its catch-all list.
func Parent(category string) string {
	if strings.HasPrefix(category, "google-") {
		return "google"
	}
	return precedence[category]
}
