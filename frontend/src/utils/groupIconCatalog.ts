export type PresetIconCategory = "system" | "streaming" | "services" | "social" | "regions";

export interface PresetIconItem {
  id: string;
  category: PresetIconCategory;
  label: string;
  keywords: string;
  qure: string;
  clashVerge: string;
  surgeNative: string;
  emoji: string;
}

export const PRESET_ICON_CATEGORIES: { id: PresetIconCategory; label: string }[] = [
  { id: "system", label: "系统/通用" },
  { id: "streaming", label: "流媒体/影音" },
  { id: "services", label: "常用服务" },
  { id: "social", label: "游戏/社媒" },
  { id: "regions", label: "地区/国家" },
];

// Keep the 106 built-in entries strictly 1:1 in sync with gateway/pkg/render/icon_catalog.go.
const RAW_PRESETS: [
  id: string,
  category: PresetIconCategory,
  label: string,
  keywords: string,
  qure: string,
  clashVerge: string,
  surgeNative: string,
  emoji: string,
][] = [
  // Group 1: system (18)
  ["proxy", "system", "默认代理", "默认代理 节点选择 代理 proxy", "Proxy.png", "adjust.svg", "B1::Arrows::Chevron", "🚀"],
  ["auto", "system", "自动选择", "自动选择 自动测速 延迟选优 auto", "Auto.png", "speed.svg", "B1::Arrows::Circular Arrows", "♻️"],
  ["manual", "system", "手动选择", "手动选择 节点切换 static manual", "Static.png", "merry_go.svg", "B1::User Interface::In Progress", "🐸"],
  ["fallback", "system", "故障转移", "故障转移 自动切换 回退 fallback", "Available.png", "ambulance.svg", "B1::Arrows::Return", "🔄"],
  ["balance", "system", "负载均衡", "负载均衡 轮询 散列 balance", "Round_Robin.png", "balance.svg", "B1::Arrows::Shuffle", "⚖️"],
  ["direct", "system", "全球直连", "全球直连 国内直连 直连 direct", "Direct.png", "link.svg", "B1::Business::Accuracy", "🎯"],
  ["final", "system", "漏网之鱼", "漏网之鱼 兜底 final catchall", "Final.png", "fish.svg", "B1::Animals::Clown Fish", "🐠"],
  ["global", "system", "全局", "全局 全球 global", "Global.png", "flags/un.svg", "B1::Maps::Around the Globe", "🌍"],
  ["speedtest", "system", "测速辅助", "延迟辅助 测速 speedtest", "Speedtest.png", "speed.svg", "B1::Transport::Speedometer", "⚡"],
  ["reject", "system", "全局拦截", "拦截 拒绝 阻断 reject block", "Reject.png", "block.svg", "B1::User Interface::Cancel", "🛑"],
  ["adblock", "system", "广告过滤", "广告 去广告 adblock advertising", "Advertising.png", "bug.svg", "B1::Hands::Hand", "🚫"],
  ["security", "system", "隐私安全", "安全 防护 隐私 净化 security privacy", "Lock.png", "guard.svg", "B1::Security::Shield", "🛡️"],
  ["home", "system", "回家内网", "回家 内网 局域网 家宽 home lan wifi openwrt", "WiFi.png", "openwrt.svg", "B1::Security::Smart Home Checked", "🏠"],
  ["server", "system", "自建节点", "服务器 节点 机房 server vps", "Server.png", "", "B1::Network::Server", "🖥️"],
  ["rocket", "system", "高速专线", "加速 专线 火箭 rocket", "Rocket.png", "", "B1::Transport::Rocket", "🚀"],
  ["bypass", "system", "分流绕过", "绕过 分流 转发 bypass", "Bypass.png", "", "B1::Arrows::Forward", "↪️"],
  ["vip", "system", "优选线路", "优选 收藏 精品 vip star", "VIP.png", "", "B1::User Interface::Star", "⭐"],
  ["download", "system", "下载网盘", "下载 网盘 同步 download", "Download.png", "", "B1::Folders::Downloads Folder", "⬇️"],

  // Group 2: streaming (22)
  ["streaming", "streaming", "国际流媒体", "流媒体 国际媒体 海外媒体 影音 streaming media", "Streaming.png", "", "B1::Cinema::TV Show", "📺"],
  ["youtube", "streaming", "YouTube", "油管 视频 流媒体 youtube", "YouTube.png", "youtube.svg", "B1::Logos::YouTube", "▶️"],
  ["youtube-music", "streaming", "YouTube Music", "油管音乐 音乐 youtube music", "YouTube_Music.png", "youtube.svg", "B1::Logos::YouTube", "🎵"],
  ["netflix", "streaming", "Netflix", "奈飞 网飞 剧集 流媒体 netflix", "Netflix.png", "netflix.svg", "B1::Logos::Netflix Desktop App", "🎬"],
  ["disney", "streaming", "Disney+", "迪士尼 影视 流媒体 disney", "Disney.png", "disney_plus.svg", "B1::Logos::Disney Plus", "🏰"],
  ["spotify", "streaming", "Spotify", "音乐 播客 流媒体 spotify", "Spotify.png", "", "B1::Logos::Spotify", "🎧"],
  ["tiktok", "streaming", "TikTok", "抖音 短视频 海外 tiktok", "TikTok.png", "tiktok.svg", "B1::Logos::TikTok", "🎶"],
  ["apple-tv", "streaming", "Apple TV+", "苹果电视 影视 流媒体 appletv", "Apple_TV.png", "", "B1::Logos::Apple TV", "📺"],
  ["apple-music", "streaming", "Apple Music", "苹果音乐 音乐 apple music", "Apple_Music.png", "", "B1::Logos::Apple Logo", "🎵"],
  ["bilibili", "streaming", "Bilibili", "哔哩哔哩 b站 动画 bilibili", "bilibili.png", "", "B1::Cinema::TV Show", "📺"],
  ["emby", "streaming", "Emby", "媒体库 影视 emby jellyfin plex", "Emby.png", "", "B1::Folders::Movies Folder(2)", "🎞️"],
  ["infuse", "streaming", "Infuse", "播放器 影音 infuse", "Infuse.png", "", "B1::Cinema::Film Reel", "🎬"],
  ["bahamut", "streaming", "巴哈姆特", "动画疯 动漫 台湾 bahamut", "Bahamut.png", "", "B1::Cinema::Film Reel", "🎞️"],
  ["hbo", "streaming", "HBO Max", "美剧 影视 流媒体 hbo max", "HBO.png", "", "B1::Cinema::Film Reel", "🎬"],
  ["hulu", "streaming", "Hulu", "美剧 流媒体 hulu", "Hulu.png", "", "B1::Cinema::TV Show", "📺"],
  ["prime-video", "streaming", "Prime Video", "亚马逊视频 影视 prime video", "Prime_Video.png", "amazon.svg", "B1::Cinema::Film Reel", "🎬"],
  ["bbc", "streaming", "BBC iPlayer", "英国电视 直播 bbc iplayer", "BBC_iPlayer.png", "", "B1::Cinema::TV Show", "📺"],
  ["twitch", "streaming", "Twitch", "游戏直播 直播 twitch", "Twitch.png", "", "B1::Cinema::TV Show", "🟣"],
  ["abema", "streaming", "AbemaTV", "日本电视 动画 abema", "AbemaTV.png", "", "B1::Cinema::TV Show", "📺"],
  ["hkmt-media", "streaming", "港台影音", "港台媒体 港澳台 影音 hkmt", "HKMTMedia.png", "", "B1::Cinema::TV Show", "🎬"],
  ["domestic-media", "streaming", "国内影音", "国内媒体 国内影音 爱奇艺 腾讯视频", "DomesticMedia.png", "", "B1::Cinema::TV Show", "📺"],
  ["netease-music", "streaming", "网易云音乐", "网易云 音乐 netease", "Netease_Music.png", "", "B1::Logos::SoundCloud", "🎵"],

  // Group 3: services (21)
  ["ai", "services", "AI 智能", "人工智能 大模型 对话 ai openai llm anthropic perplexity", "AI.png", "", "B1::Computer Hardware::AI Computer", "🧠"],
  ["google", "services", "Google", "谷歌 搜索 服务 google", "Google.png", "google.svg", "B1::Logos::Google", "🔍"],
  ["google-drive", "services", "Google Drive", "谷歌云盘 网盘 google drive", "Google_Drive.png", "", "B1::Folders::Cloud Folder", "☁️"],
  ["gmail", "services", "Gmail", "谷歌邮箱 邮件 gmail", "Gmail.png", "", "B1::Messaging::Mail", "📧"],
  ["apple", "services", "Apple", "苹果 苹果服务 ios macos apple", "Apple.png", "apple.svg", "B1::Logos::Apple Logo", "🍏"],
  ["icloud", "services", "iCloud", "苹果云盘 同步 备份 icloud", "iCloud.png", "", "B1::Logos::iCloud", "☁️"],
  ["app-store", "services", "App Store", "苹果商店 应用商店 appstore", "App_Store.png", "app_store.svg", "B1::Logos::App Store", "📱"],
  ["testflight", "services", "TestFlight", "测试版 苹果测试 testflight", "TestFlight.png", "", "B1::Transport::Airplane Take Off", "✈️"],
  ["github", "services", "GitHub", "代码 开源 开发者 git github", "GitHub.png", "github.svg", "B1::Logos::GitHub", "🐙"],
  ["microsoft", "services", "Microsoft", "微软 微软服务 windows microsoft", "Microsoft.png", "microsoft.svg", "B1::Logos::Windows 10", "🪟"],
  ["onedrive", "services", "OneDrive", "微软云盘 网盘 onedrive", "OneDrive.png", "onedrive.svg", "B1::Folders::Cloud Folder", "☁️"],
  ["cloudflare", "services", "Cloudflare", "云 安全 cdn warp cloudflare", "Cloudflare.png", "cloudflare.svg", "B1::Network::Cloud", "☁️"],
  ["amazon", "services", "Amazon", "亚马逊 购物 电商 aws amazon", "Amazon.png", "amazon.svg", "B1::Logos::Amazon Shopping App", "🛒"],
  ["paypal", "services", "PayPal", "支付 跨境 金融 paypal", "PayPal.png", "", "B1::Ecommerce::PayPal", "💳"],
  ["crypto", "services", "加密货币", "比特币 区块链 web3 crypto", "Cryptocurrency.png", "", "B1::Ecommerce::Bitcoin", "🪙"],
  ["scholar", "services", "学术科研", "学术 论文 文献 scholar", "Scholar.png", "", "B1::Business::Idea", "🎓"],
  ["notion", "services", "Notion", "笔记 知识库 协作 notion", "Notion.png", "", "B1::User Interface::Settings", "📝"],
  ["azure", "services", "Azure", "微软云 云计算 azure", "Azure.png", "", "B1::Network::Cloud", "☁️"],
  ["mail", "services", "通用邮箱", "邮件 邮箱 mail email", "Mail.png", "", "B1::Messaging::Mail", "✉️"],
  ["taobao", "services", "淘宝购物", "淘宝 电商 购物 taobao", "Taobao.png", "", "B1::Ecommerce::Shopping Cart", "🛍️"],
  ["bot", "services", "智能助手", "机器人 自动化 bot assistant", "Bot.png", "", "B1::Messaging::Chat Message Sent", "🤖"],

  // Group 4: social (15)
  ["game", "social", "游戏加速", "游戏 联机 手柄 game", "Game.png", "", "B1::Gaming::Game Controller", "🎮"],
  ["steam", "social", "Steam", "游戏 平台 商店 steam", "Steam.png", "steam.svg", "B1::Logos::Steam", "🎮"],
  ["epic", "social", "Epic Games", "游戏 平台 epic", "Epic_Games.png", "epic.svg", "B1::Gaming::Game Controller", "🕹️"],
  ["nintendo", "social", "Nintendo", "任天堂 switch 掌机 nintendo", "Nintendo.png", "", "B1::Logos::Nintendo Switch", "🎮"],
  ["playstation", "social", "PlayStation", "索尼 ps5 psn 主机 playstation", "PlayStation.png", "", "B1::Logos::PlayStation", "🎮"],
  ["xbox", "social", "Xbox", "微软主机 xgp 游戏 xbox", "Xbox.png", "xbox.svg", "B1::Logos::Xbox", "🎮"],
  ["telegram", "social", "Telegram", "电报 tg 通讯 聊天 telegram", "Telegram.png", "telegram.svg", "B1::Logos::Telegram App", "✈️"],
  ["twitter", "social", "Twitter / X", "推特 社交 twitter x", "Twitter.png", "twitter.svg", "B1::Logos::Twitter", "🐦"],
  ["discord", "social", "Discord", "语音 社区 游戏 聊天 discord", "Discord.png", "discord.svg", "B1::Logos::Discord", "💬"],
  ["instagram", "social", "Instagram", "ins 图片 社交 instagram", "Instagram.png", "instagram.svg", "B1::Logos::Instagram", "📷"],
  ["facebook", "social", "Facebook", "脸书 meta 社交 facebook", "Facebook.png", "facebook.svg", "B1::Logos::Facebook", "📘"],
  ["line", "social", "LINE", "通讯 聊天 日韩 台湾 line", "Line.png", "", "B1::Messaging::Speech Bubble", "💬"],
  ["linkedin", "social", "LinkedIn", "领英 职场 社交 linkedin", "Linkedin.png", "", "B1::Business::Organization", "💼"],
  ["wechat", "social", "微信", "微信 通讯 聊天 wechat", "WeChat.png", "", "B1::Messaging::Speech Bubble", "💬"],
  ["weibo", "social", "微博", "微博 社交 新浪 weibo", "Weibo.png", "", "B1::Messaging::Speech Bubble", "🌐"],

  // Group 5: regions (30)
  ["hk", "regions", "香港", "香港 hk hong kong", "Hong_Kong.png", "flags/hk.svg", "EMOJI::🇭🇰", "🇭🇰"],
  ["tw", "regions", "台湾", "台湾 台灣 tw taiwan", "Taiwan.png", "flags/tw.svg", "EMOJI::🇹🇼", "🇹🇼"],
  ["jp", "regions", "日本", "日本 东京 大阪 jp japan tokyo osaka", "Japan.png", "flags/jp.svg", "EMOJI::🇯🇵", "🇯🇵"],
  ["sg", "regions", "新加坡", "新加坡 狮城 sg singapore", "Singapore.png", "flags/sg.svg", "EMOJI::🇸🇬", "🇸🇬"],
  ["us", "regions", "美国", "美国 美國 us usa united states america", "United_States.png", "flags/us.svg", "EMOJI::🇺🇸", "🇺🇸"],
  ["kr", "regions", "韩国", "韩国 韓國 首尔 kr korea seoul", "Korea.png", "flags/kr.svg", "EMOJI::🇰🇷", "🇰🇷"],
  ["gb", "regions", "英国", "英国 英國 伦敦 uk gb united kingdom britain london", "United_Kingdom.png", "flags/gb.svg", "EMOJI::🇬🇧", "🇬🇧"],
  ["de", "regions", "德国", "德国 德國 法兰克福 de germany frankfurt", "Germany.png", "flags/de.svg", "EMOJI::🇩🇪", "🇩🇪"],
  ["fr", "regions", "法国", "法国 法國 巴黎 fr france paris", "France.png", "flags/fr.svg", "EMOJI::🇫🇷", "🇫🇷"],
  ["ca", "regions", "加拿大", "加拿大 ca canada", "Canada.png", "flags/ca.svg", "EMOJI::🇨🇦", "🇨🇦"],
  ["au", "regions", "澳大利亚", "澳大利亚 澳洲 悉尼 au australia sydney", "Australia.png", "flags/au.svg", "EMOJI::🇦🇺", "🇦🇺"],
  ["ru", "regions", "俄罗斯", "俄罗斯 俄羅斯 ru russia", "Russia.png", "flags/ru.svg", "EMOJI::🇷🇺", "🇷🇺"],
  ["in", "regions", "印度", "印度 in india", "India.png", "flags/in.svg", "EMOJI::🇮🇳", "🇮🇳"],
  ["tr", "regions", "土耳其", "土耳其 tr turkey", "Turkey.png", "flags/tr.svg", "EMOJI::🇹🇷", "🇹🇷"],
  ["my", "regions", "马来西亚", "马来西亚 馬來西亞 my malaysia", "Malaysia.png", "flags/my.svg", "EMOJI::🇲🇾", "🇲🇾"],
  ["th", "regions", "泰国", "泰国 泰國 th thailand", "Thailand.png", "flags/th.svg", "EMOJI::🇹🇭", "🇹🇭"],
  ["ph", "regions", "菲律宾", "菲律宾 菲律賓 ph philippines", "Philippines.png", "flags/ph.svg", "EMOJI::🇵🇭", "🇵🇭"],
  ["br", "regions", "巴西", "巴西 br brazil", "Brazil.png", "flags/br.svg", "EMOJI::🇧🇷", "🇧🇷"],
  ["ar", "regions", "阿根廷", "阿根廷 ar argentina", "Argentina.png", "flags/ar.svg", "EMOJI::🇦🇷", "🇦🇷"],
  ["fi", "regions", "芬兰", "芬兰 fi finland", "Finland.png", "flags/fi.svg", "EMOJI::🇫🇮", "🇫🇮"],
  ["ua", "regions", "乌克兰", "乌克兰 ua ukraine", "Ukraine.png", "flags/ua.svg", "EMOJI::🇺🇦", "🇺🇦"],
  ["mo", "regions", "澳门", "澳门 澳門 mo macao macau", "Macao.png", "flags/mo.svg", "EMOJI::🇲🇴", "🇲🇴"],
  ["cn", "regions", "中国大陆", "中国 中國 国内 cn china", "China.png", "flags/cn.svg", "EMOJI::🇨🇳", "🇨🇳"],
  ["eg", "regions", "埃及", "埃及 eg egypt", "Egypt.png", "flags/eg.svg", "EMOJI::🇪🇬", "🇪🇬"],
  ["eu", "regions", "欧洲", "欧洲 歐洲 欧盟 eu europe", "Europe_Map.png", "flags/eu.svg", "EMOJI::🇪🇺", "🇪🇺"],
  ["asia", "regions", "亚洲", "亚洲 亞洲 亚太 asia", "Asia_Map.png", "", "B1::Maps::Asia", "🌏"],
  ["america", "regions", "美洲", "美洲 北美 南美 america", "America_Map.png", "", "B1::Maps::America", "🌎"],
  ["oceania", "regions", "大洋洲", "大洋洲 oceania", "Oceania_Map.png", "", "B1::Maps::Around the Globe", "🌏"],
  ["africa", "regions", "非洲", "非洲 africa", "Africa_Map.png", "", "B1::Maps::Around the Globe", "🌍"],
  ["world", "regions", "全球 / 其他", "其他地区 全球 世界 world global", "World_Map.png", "flags/un.svg", "B1::Maps::Around the Globe", "🌐"],
];

export const PRESET_ICON_CATALOG: PresetIconItem[] = RAW_PRESETS.map(
  ([id, category, label, keywords, qure, clashVerge, surgeNative, emoji]) => ({
    id,
    category,
    label,
    keywords,
    qure,
    clashVerge,
    surgeNative,
    emoji,
  })
);

const PRESET_INDEX = new Map<string, PresetIconItem>(
  PRESET_ICON_CATALOG.map((item) => [item.id, item])
);

export function lookupPresetIcon(id: string): PresetIconItem | undefined {
  return PRESET_INDEX.get(id);
}

export function searchPresetIcons(query: string, category?: PresetIconCategory | "all"): PresetIconItem[] {
  const q = query.trim().toLowerCase();
  if (!q) {
    if (!category || category === "all") return PRESET_ICON_CATALOG;
    return PRESET_ICON_CATALOG.filter((item) => item.category === category);
  }
  return PRESET_ICON_CATALOG.filter(
    (item) =>
      item.id.includes(q) ||
      item.label.toLowerCase().includes(q) ||
      item.keywords.toLowerCase().includes(q) ||
      item.emoji.includes(q)
  );
}

// Match the ordered rules strictly in sync with gateway/pkg/render/icon_catalog.go.
const exactPreset = new Map<string, string>([
  ["🚀 默认代理", "proxy"],
  ["默认代理", "proxy"],
  ["手动选择", "manual"],
  ["🐸 手动选择", "manual"],
  ["自动选择", "auto"],
  ["♻️ 自动选择", "auto"],
  ["延迟辅助", "speedtest"],
  ["🍃 延迟辅助", "speedtest"],
  ["GLOBAL", "global"],
  ["全球直连", "direct"],
  ["🎯 全球直连", "direct"],
  ["🐠 漏网之鱼", "final"],
  ["漏网之鱼", "final"],
  ["🏠 Home", "home"],
]);

const servicePresetRules: [RegExp, string][] = [
  [/\byoutube\b|油管/, "youtube"],
  [/\bnetflix\b|奈飞|网飞/, "netflix"],
  [/\bdisney\b|迪士尼/, "disney"],
  [/\btiktok\b/, "tiktok"],
  [/\bspotify\b/, "spotify"],
  [/\bbilibili\b|哔哩哔哩|b站/, "bilibili"],
  [/\bemby\b/, "emby"],
  [/\bbahamut\b|巴哈姆特/, "bahamut"],
  [/港台媒体|港澳台/, "hkmt-media"],
  [/国内媒体|国内影音/, "domestic-media"],
  [/\b(streaming|media)\b|流媒体|国际媒体|海外媒体|国外媒体|📺/, "streaming"],
  [/\b(ai|openai|llm|bot|gpt|anthropic|perplexity)\b|人工智能|大模型|🧠|🤖/, "ai"],
  [/\bonedrive\b/, "onedrive"],
  [/\bdownload\b|下载|网盘|⬇️/, "download"],
  [/\bicloud\b/, "icloud"],
  [/\bapple\b|苹果|🍏|🍎/, "apple"],
  [/\b(final|fallback)\b|漏网之鱼|兜底|🐠/, "final"],
  [/\b(adblock|advertising)\b|广告/, "adblock"],
  [/\breject\b|拦截|拒绝|🛑/, "reject"],
  [/\b(telegram|tg)\b|电报/, "telegram"],
  [/\bgoogle\b|谷歌/, "google"],
  [/\bgithub\b/, "github"],
  [/\bmicrosoft\b|微软/, "microsoft"],
  [/\bsteam\b/, "steam"],
  [/\bnintendo\b|任天堂/, "nintendo"],
  [/\b(playstation|psn)\b/, "playstation"],
  [/\bxbox\b/, "xbox"],
  [/\bgame\b|游戏|🎮/, "game"],
  [/\btwitter\b|推特/, "twitter"],
  [/\bdiscord\b/, "discord"],
  [/\binstagram\b/, "instagram"],
  [/\bfacebook\b/, "facebook"],
  [/\bpaypal\b|支付|金融/, "paypal"],
  [/\bscholar\b|学术/, "scholar"],
  [/自动测速/, "auto"], // More specific than 测速.
  [/\bspeedtest\b|延迟辅助|测速/, "speedtest"],
  [/\bdirect\b|全球直连|国内直连|直连|🎯/, "direct"],
  [/\bauto\b|自动选择|♻️|⚡/, "auto"],
  [/\bmanual\b|手动选择|节点切换|🐸/, "manual"],
  [/\bglobal\b|全局/, "global"],
  [/\bproxy\b|默认代理|节点选择|代理|🚀/, "proxy"],
  [/\b(home|lan)\b|回家|内网|🏠/, "home"],
];

const regionPresetRules: [RegExp, string][] = [
  [/\b(hong kong|hongkong|hk)\b|香港|🇭🇰/, "hk"],
  [/\b(taiwan|tw)\b|台湾|台灣|🇹🇼/, "tw"],
  [/\b(japan|tokyo|osaka|jp)\b|日本|东京|大阪|🇯🇵/, "jp"],
  [/\b(singapore|sg)\b|新加坡|狮城|🇸🇬/, "sg"],
  [/\b(united states|america|usa?)\b|美国|美國|🇺🇸|🇺🇲/, "us"],
  [/\b(korea|seoul|kr)\b|韩国|韓國|🇰🇷/, "kr"],
  [/\b(united kingdom|britain|london|uk|gb)\b|英国|英國|🇬🇧/, "gb"],
  [/\b(germany|frankfurt|de)\b|德国|德國|🇩🇪/, "de"],
  [/\b(france|paris|fr)\b|法国|法國|🇫🇷/, "fr"],
  [/\b(canada|ca)\b|加拿大|🇨🇦/, "ca"],
  [/\b(australia|sydney|au)\b|澳大利亚|澳洲|🇦🇺/, "au"],
  [/\b(russia|ru)\b|俄罗斯|俄羅斯|🇷🇺/, "ru"],
  [/\bindia\b|印度|🇮🇳/, "in"],
  [/\b(turkey|tr)\b|土耳其|🇹🇷/, "tr"],
  [/\bmalaysia\b|马来西亚|馬來西亞|🇲🇾/, "my"],
  [/\b(thailand|th)\b|泰国|泰國|🇹🇭/, "th"],
  [/\bphilippines\b|菲律宾|菲律賓|🇵🇭/, "ph"],
  [/\bbrazil\b|巴西|🇧🇷/, "br"],
  [/\bargentina\b|阿根廷|🇦🇷/, "ar"],
  [/\bfinland\b|芬兰|🇫🇮/, "fi"],
  [/\bukraine\b|乌克兰|🇺🇦/, "ua"],
  [/\b(macao|macau)\b|澳门|澳門|🇲🇴/, "mo"],
  [/\b(china|cn)\b|中国|中國|🇨🇳/, "cn"],
  [/\b(europe|eu)\b|欧洲|歐洲|🇪🇺/, "eu"],
  [/\basia\b|亚洲|亞洲/, "asia"],
  [/美洲/, "america"],
  [/\boceania\b|大洋洲/, "oceania"],
  [/\bafrica\b|非洲/, "africa"],
];

export function autoMatchPresetId(
  name: string,
  kind: "service" | "region" | "overlay",
  allowRegionFallback = true
): string {
  if (name.startsWith("🏠 Home (")) return "home";
  const exactId = exactPreset.get(name);
  if (exactId) return exactId;
  const lower = name.toLowerCase();
  for (const rules of kind === "region" ? [regionPresetRules, servicePresetRules] : [servicePresetRules, regionPresetRules]) {
    for (const [pattern, id] of rules) {
      if (pattern.test(lower)) return id;
    }
  }
  return allowRegionFallback && kind === "region" ? "world" : "";
}
