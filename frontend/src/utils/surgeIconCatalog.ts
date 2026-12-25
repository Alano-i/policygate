export interface SurgeB1Item {
  category: string;
  name: string;
  value: string;
  slug: string;
  keywords?: string;
}

export interface SurgeCategoryMeta {
  id: string;
  label: string;
  zhLabel: string;
}

export const SURGE_B1_CATEGORIES: SurgeCategoryMeta[] = [
  { id: "featured", label: "Featured", zhLabel: "常用精选" },
  { id: "Logos", label: "Logos", zhLabel: "品牌与应用" },
  { id: "Arrows", label: "Arrows", zhLabel: "箭头与流转" },
  { id: "Maps", label: "Maps", zhLabel: "地图与全球" },
  { id: "Security", label: "Security", zhLabel: "安全与防护" },
  { id: "Network", label: "Network", zhLabel: "网络与云端" },
  { id: "User Interface", label: "User Interface", zhLabel: "界面与状态" },
  { id: "Household", label: "Household", zhLabel: "智能家居" },
  { id: "Business", label: "Business", zhLabel: "商务与通知" },
  { id: "Ecommerce", label: "Ecommerce", zhLabel: "支付与金融" },
  { id: "Messaging", label: "Messaging", zhLabel: "通讯与消息" },
  { id: "Folders", label: "Folders", zhLabel: "文件夹与媒体" },
  { id: "Cinema", label: "Cinema", zhLabel: "影视与流媒体" },
  { id: "Transport", label: "Transport", zhLabel: "测速与交通" },
  { id: "Computer Hardware", label: "Computer Hardware", zhLabel: "硬件与终端" },
  { id: "Gaming", label: "Gaming", zhLabel: "游戏与主机" },
  { id: "City", label: "City", zhLabel: "城市与银行" },
  { id: "Animals", label: "Animals", zhLabel: "动物（漏网之鱼）" },
  { id: "Hands", label: "Hands", zhLabel: "手势与拦截" },
  { id: "Baby", label: "Baby", zhLabel: "亲子与童话" },
  { id: "Plants", label: "Plants", zhLabel: "水果与植物" },
];

// 全部经 Icons8 Fluency CDN 实测 200 OK 的 Surge B1::<Category>::<Name> 精选目录
const RAW_CURATED: [category: string, name: string, slug: string, keywords: string, featured?: boolean][] = [
  // Arrows
  ["Arrows", "Chevron", "chevron", "默认代理 节点选择 箭头 向上", true],
  ["Arrows", "Return", "return", "自动切换 返回 回退", true],
  ["Arrows", "Circular Arrows", "circular-arrows", "自动选择 循环 刷新 轮询", true],
  ["Arrows", "No Rotation", "rotate-right-1-1-1", "运营商劫持 禁止旋转 拦截", true],
  ["Arrows", "Synchronize", "synchronize", "同步 更新 自动"],
  ["Arrows", "Forward", "forward", "转发 前进 代理"],
  ["Arrows", "Sort", "sort", "排序 分流"],
  ["Arrows", "Shuffle", "shuffle", "负载均衡 随机"],

  // Logos
  ["Logos", "Apple Logo", "mac-os", "苹果 apple ios macos 苹果服务 苹果ai", true],
  ["Logos", "Apple TV", "apple-tv", "苹果电视 appletv 流媒体", true],
  ["Logos", "iCloud", "icloud", "苹果云盘 同步 备份"],
  ["Logos", "App Store", "apple-app-store", "苹果商店 应用"],
  ["Logos", "Google", "google-logo", "谷歌 搜索 youtube", true],
  ["Logos", "YouTube", "youtube-play", "油管 视频 流媒体", true],
  ["Logos", "Netflix Desktop App", "netflix-desktop-app", "奈飞 网飞 流媒体 影视", true],
  ["Logos", "Telegram App", "telegram-app", "电报 tg 通讯 聊天", true],
  ["Logos", "WhatsApp", "whatsapp", "聊天 通讯 电话", true],
  ["Logos", "TikTok", "tiktok", "抖音 短视频 海外", true],
  ["Logos", "Spotify", "spotify", "音乐 流媒体 播客", true],
  ["Logos", "Disney Plus", "disney-plus", "迪士尼 流媒体 影视"],
  ["Logos", "Discord", "discord-logo", "社区 语音 游戏 聊天"],
  ["Logos", "Twitter", "twitter", "推特 x 社交"],
  ["Logos", "Instagram", "instagram-new", "ins 社交 图片"],
  ["Logos", "Facebook", "facebook-new", "脸书 meta 社交"],
  ["Logos", "GitHub", "github", "代码 开源 开发者 git", true],
  ["Logos", "Docker", "docker", "容器 镜像 开发 运维", true],
  ["Logos", "Figma", "figma", "设计 ui 协作", true],
  ["Logos", "SoundCloud", "soundcloud", "音频 云 cloudflare", true],
  ["Logos", "Amazon Shopping App", "amazon_shopping_app", "亚马逊 购物 电商 aws", true],
  ["Logos", "Windows 10", "windows-10", "微软服务 microsoft 系统 onedrive", true],
  ["Logos", "Steam", "steam", "游戏 平台 下载"],
  ["Logos", "PlayStation", "play-station", "索尼 ps5 psn 主机游戏"],
  ["Logos", "Xbox", "xbox", "微软 主机游戏 xgp"],
  ["Logos", "Nintendo Switch", "nintendo-switch-logo", "任天堂 switch 游戏"],

  // Maps
  ["Maps", "America", "america", "自建 地球 美洲 全球 节点", true],
  ["Maps", "Around the Globe", "around-the-globe", "家宽专线 环球 全球 漫游", true],
  ["Maps", "Asia", "globe-asia", "亚洲 地球 亚太"],
  ["Maps", "Europe", "europe", "欧洲 地球"],
  ["Maps", "Compass", "compass", "指南针 路由 导航"],
  ["Maps", "Marker", "marker", "定位 地区 坐标"],

  // Security & Network
  ["Security", "Smart Home Checked", "smart-home-checked", "在家直连 回家 安全内网 家庭", true],
  ["Security", "Shield", "shield", "防护 防火墙 安全 隐私", true],
  ["Security", "Protect", "security-checked", "保护 验证 安全"],
  ["Security", "Lock", "lock", "加密 锁 专线"],
  ["Security", "Key", "key", "密钥 认证 令牌"],
  ["Security", "Privacy", "privacy", "隐私 匿名"],
  ["Network", "Wi-Fi", "wifi", "无线 局域网 内网 家宽", true],
  ["Network", "Server", "server", "服务器 节点 机房 vps"],
  ["Network", "Cloud", "cloud", "云服务 云端"],
  ["Network", "Firewall", "firewall", "防火墙 阻断 过滤"],

  // User Interface
  ["User Interface", "In Progress", "in-progress", "手动选择 进度 状态 切换", true],
  ["User Interface", "Settings", "settings", "设置 系统 配置"],
  ["User Interface", "Checkmark", "checkmark", "可用 正常 选中"],
  ["User Interface", "Cancel", "cancel", "拒绝 拦截 关闭"],
  ["User Interface", "Search", "search", "搜索 探测"],
  ["User Interface", "Star", "star", "收藏 优选 专线"],
  ["User Interface", "Lightning Bolt", "lightning-bolt", "极速 闪电 低延迟 加速", true],

  // Household & City
  ["Household", "Smart Home", "smart-home-automation", "回家 home 智能家居 内网", true],
  ["Household", "Home", "home", "家庭 住宅 局域网"],
  ["City", "Bank Building", "bank-building", "香港银行 金融 银行 大厦", true],
  ["City", "City Buildings", "city-buildings", "城市 商业"],

  // Business & Ecommerce
  ["Business", "Notification", "appointment-reminders", "apns推送 通知 提醒 铃铛", true],
  ["Business", "Accuracy", "accuracy", "区域过滤 靶心 精准 命中", true],
  ["Business", "Bullish", "bullish", "行情 股票 趋势"],
  ["Business", "Idea", "idea", "智能 灵感 ai"],
  ["Business", "Organization", "organization", "企业 团队 组织"],
  ["Ecommerce", "PayPal", "paypal", "支付 talkatone 美区 钱包", true],
  ["Ecommerce", "Bitcoin", "bitcoin", "加密货币 比特币 区块链 web3", true],
  ["Ecommerce", "Bank Cards", "bank-cards", "银行卡 信用卡 外币"],
  ["Ecommerce", "Shopping Cart", "shopping-cart", "海淘 购物 电商"],

  // Messaging & Folders & Cinema
  ["Messaging", "Chat Message Sent", "chat-message-sent", "对话 ai 助手 消息 气泡 muse", true],
  ["Messaging", "Speech Bubble", "speech-bubble", "聊天 客服 评论"],
  ["Messaging", "Mail", "mail", "邮件 邮箱"],
  ["Folders", "Movies Folder(2)", "movies-folder--v2", "tmdb 影视库 电影 媒体夹", true],
  ["Folders", "Downloads Folder", "downloads-folder", "下载 网盘 文件", true],
  ["Folders", "Cloud Folder", "cloud-folder", "云盘 同步 归档"],
  ["Cinema", "Film Reel", "film-reel", "电影 胶片 视频"],
  ["Cinema", "TV Show", "tv-show", "剧集 电视 直播"],

  // Transport, Hardware, Gaming, Animals, Hands, Baby, Plants
  ["Transport", "Speedometer", "speedometer", "测速 speedtest 带宽 仪表盘", true],
  ["Transport", "Rocket", "rocket", "火箭 默认代理 起飞 加速", true],
  ["Transport", "Airplane Take Off", "airplane-take-off", "出海 国际 漫游"],
  ["Computer Hardware", "Apple Watch", "apple-watch", "苹果手表 穿戴 apple"],
  ["Computer Hardware", "AI Computer", "ai-computer", "人工智能 算力 大模型 ai openai", true],
  ["Computer Hardware", "Workstation", "workstation", "电脑 主机 桌面"],
  ["Computer Hardware", "Router", "router", "路由器 网关 旁路由"],
  ["Computer Hardware", "Console", "console", "终端 命令行 ssh"],
  ["Gaming", "Game Controller", "controller", "游戏 手柄 娱乐", true],
  ["Gaming", "Joystick", "joystick", "摇杆 街机 游戏 apple"],
  ["Animals", "Clown Fish", "clown-fish", "漏网之鱼 小丑鱼 兜底 final", true],
  ["Animals", "Cat", "cat", "猫咪 宠物"],
  ["Animals", "Dolphin", "dolphin", "海豚 海洋"],
  ["Hands", "Hand", "hand-cursor", "广告 拦截 阻止 手势", true],
  ["Baby", "Fairytale", "fairytale", "童话 安安 亲子 城堡", true],
  ["Plants", "Apple Fruit", "apple", "红苹果 水果 apple"],
  ["Plants", "Bitten Apple", "bitten-apple", "咬一口苹果 水果 apple"],
  ["Plants", "Pineapple", "pineapple", "菠萝 水果 apple"],
];

export const SURGE_B1_CURATED: SurgeB1Item[] = RAW_CURATED.map(([category, name, slug, keywords]) => ({
  category,
  name,
  value: `B1::${category}::${name}`,
  slug,
  keywords,
}));

export const SURGE_B1_FEATURED: SurgeB1Item[] = RAW_CURATED.filter((x) => x[4]).map(
  ([category, name, slug, keywords]) => ({
    category,
    name,
    value: `B1::${category}::${name}`,
    slug,
    keywords,
  })
);

const VALUE_TO_SLUG = new Map<string, string>(
  SURGE_B1_CURATED.map((item) => [item.value.toLowerCase(), item.slug])
);

const NAME_TO_SLUG = new Map<string, string>(
  SURGE_B1_CURATED.map((item) => [item.name.toLowerCase(), item.slug])
);

// Icons8 新版名称到 Surge B1 经典名称的已知精确修正
const SLUG_TO_SURGE_OVERRIDE = new Map<string, { category: string; name: string }>([
  ["mac-os", { category: "Logos", name: "Apple Logo" }],
  ["google-logo", { category: "Logos", name: "Google" }],
  ["youtube-play", { category: "Logos", name: "YouTube" }],
  ["amazon_shopping_app", { category: "Logos", name: "Amazon Shopping App" }],
  ["appointment-reminders", { category: "Business", name: "Notification" }],
  ["smart-home-automation", { category: "Household", name: "Smart Home" }],
  ["rotate-right-1-1-1", { category: "Arrows", name: "No Rotation" }],
  ["hand-cursor", { category: "Hands", name: "Hand" }],
]);

export function icons8FluencyUrl(slug: string): string {
  return `https://img.icons8.com/fluency/96/${slug}.png`;
}

export function surgeB1ToSlug(iconValue: string): string {
  const direct = VALUE_TO_SLUG.get(iconValue.toLowerCase());
  if (direct) return direct;
  const parts = iconValue.split("::");
  if (parts.length !== 3) return "";
  const name = parts[2].trim();
  const byName = NAME_TO_SLUG.get(name.toLowerCase());
  if (byName) return byName;
  return name
    .toLowerCase()
    .replace(/\((\d+)\)$/, "--v$1")
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

export function surgeB1PreviewUrl(iconValue: string): string {
  const slug = surgeB1ToSlug(iconValue);
  return slug ? icons8FluencyUrl(slug) : "";
}

export function searchLocalSurgeB1(query: string, category = "featured"): SurgeB1Item[] {
  const q = query.trim().toLowerCase();
  if (!q) {
    if (category === "featured") return SURGE_B1_FEATURED;
    if (category === "all") return SURGE_B1_CURATED;
    return SURGE_B1_CURATED.filter((item) => item.category === category);
  }
  return SURGE_B1_CURATED.filter(
    (item) =>
      item.name.toLowerCase().includes(q) ||
      item.category.toLowerCase().includes(q) ||
      item.value.toLowerCase().includes(q) ||
      (item.keywords || "").toLowerCase().includes(q)
  );
}

const VALID_B1_PART_RE = /^[A-Za-z0-9 ()&._+-]+$/;

function validCleanB1Segment(part: string): boolean {
  return Boolean(part && part === part.trim() && !part.includes("  ") && VALID_B1_PART_RE.test(part));
}

// 在线查询 Icons8 Fluency 全库（仅当用户在图标库面板主动输入搜索关键字时触发）
export async function searchRemoteSurgeB1(query: string, signal?: AbortSignal): Promise<SurgeB1Item[]> {
  const term = query.trim();
  if (term.length < 2) return [];
  const url = `https://search.icons8.com/api/iconsets/v5/search?platform=fluency&amount=30&term=${encodeURIComponent(term)}`;
  const res = await fetch(url, { signal });
  if (!res.ok) return [];
  const data = (await res.json()) as {
    icons?: { name?: string; commonName?: string; category?: string }[];
  };
  const out: SurgeB1Item[] = [];
  const seen = new Set<string>();
  for (const raw of data.icons || []) {
    const slug = (raw.commonName || "").trim();
    if (!slug || !/^[a-zA-Z0-9_-]+$/.test(slug)) continue;
    const override = SLUG_TO_SURGE_OVERRIDE.get(slug);
    const category = (override?.category || (raw.category || "").split(",")[0] || "Logos").replace(/\s+/g, " ").trim();
    const name = (override?.name || raw.name || "").replace(/\s+/g, " ").trim();
    if (!validCleanB1Segment(category) || !validCleanB1Segment(name)) continue;
    const value = `B1::${category}::${name}`;
    if (value.length > 128 || seen.has(value.toLowerCase())) continue;
    seen.add(value.toLowerCase());
    out.push({ category, name, value, slug });
  }
  return out;
}

export interface SurgeEmojiItem {
  emoji: string;
  label: string;
  value: string;
}

const RAW_EMOJIS: [string, string][] = [
  ["🇭🇰", "香港 HK"],
  ["🇹🇼", "台湾 TW"],
  ["🇯🇵", "日本 JP"],
  ["🇸🇬", "新加坡 SG"],
  ["🇺🇸", "美国 US"],
  ["🇰🇷", "韩国 KR"],
  ["🇬🇧", "英国 UK"],
  ["🇩🇪", "德国 DE"],
  ["🇫🇷", "法国 FR"],
  ["🇨🇦", "加拿大 CA"],
  ["🇦🇺", "澳大利亚 AU"],
  ["🇷🇺", "俄罗斯 RU"],
  ["🇮🇳", "印度 IN"],
  ["🇹🇷", "土耳其 TR"],
  ["🇲🇾", "马来西亚 MY"],
  ["🇹🇭", "泰国 TH"],
  ["🇵🇭", "菲律宾 PH"],
  ["🇧🇷", "巴西 BR"],
  ["🇦🇷", "阿根廷 AR"],
  ["🇨🇳", "国内 CN"],
  ["🇪🇺", "欧洲 EU"],
  ["🇲🇴", "澳门 MO"],
  ["🚀", "默认代理"],
  ["♻️", "自动选择"],
  ["🐸", "手动选择"],
  ["🎯", "全球直连"],
  ["🐠", "漏网之鱼"],
  ["🏠", "家宽回家"],
  ["📺", "流媒体"],
  ["🧠", "AI 智能"],
  ["⬇️", "下载网盘"],
  ["🍏", "苹果服务"],
  ["🎮", "游戏加速"],
  ["🛡️", "隐私安全"],
  ["⚡", "高速专线"],
  ["🌍", "GLOBAL"],
  ["🌐", "全球节点"],
];

export const SURGE_EMOJI_CATALOG: SurgeEmojiItem[] = RAW_EMOJIS.map(([emoji, label]) => ({
  emoji,
  label,
  value: `EMOJI::${emoji}`,
}));
