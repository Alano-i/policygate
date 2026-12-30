# 外部订阅（External Subscriptions）使用指南

PolicyGate 支持同时管理多个第三方 **外部订阅** 与 **自建节点**：一次配置，自动解析、过滤、去重并按地区规则编排，输出至 `sing-box`（1.12+，原生网关内置 1.14.9）、`Mihomo` 与 `Surge`。

---

## 支持的订阅格式（自动识别）

PolicyGate 拉取远端订阅后会自动识别以下三种主流格式，无需手动指定：

1. **Clash / Mihomo YAML**（包含 `proxies:` 列表，推荐在订阅配置中使用 `clash-verge` 或 `mihomo` User-Agent 获取最完整节点参数）
2. **`sing-box` JSON**（包含 `outbounds:` 数组，自动过滤 `direct` / `block` / `dns` / `selector` / `urltest` 等内置非代理出站）
3. **Base64 编码或明文 URI 列表**（每行一条节点链接；另支持原生 Surge `Tag = snell` 配置行、`snell://` 链接与 Clash YAML `snell` 节点）

遇到个别不支持或格式损坏的节点条目（例如旧版 `ssr`）时，PolicyGate 会安全跳过并记录跳过数量与原因，**绝不会导致整份订阅解析失败**。

---

## 协议支持与三端兼容性矩阵

所有外部订阅与自建节点都会先归一化为标准的 **`sing-box`** 出站结构，再按各客户端实际能力渲染：

| 协议 / 传输特性 | `sing-box` (1.12+) | `Mihomo` (Clash) | `Surge` | 说明 |
| --- | :---: | :---: | :---: | --- |
| `Trojan` (TCP / WebSocket) | ✅ | ✅ | ✅ | Surge 严格尊重 `tls.insecure`（不再硬编码跳过校验） |
| `Trojan` (gRPC) | ✅ | ✅ | ⏭️ 自动跳过 | Surge 不支持 Trojan gRPC，自动从 Surge 组中剔除 |
| `VMess` (TCP / WebSocket) | ✅ | ✅ | ✅ | Surge 自动启用 `vmess-aead=true` |
| `VMess` (gRPC) | ✅ | ✅ | ⏭️ 自动跳过 | 自动从 Surge 剔除，绝不退化为 `= direct` |
| `Shadowsocks` (AEAD / simple-obfs) | ✅ | ✅ | ✅ | 完整保留 `obfs-local` / `simple-obfs` 插件与 `udp-relay=true` |
| `Shadowsocks` (SS2022 AES-GCM) | ✅ | ✅ | ✅ | 支持 `2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`（不含 `v2ray-plugin`） |
| `Shadowsocks` (SS2022 ChaCha20 / v2ray-plugin) | ✅ | ✅ | ⏭️ 自动跳过 | 完整支持 `sing-box` 与 `Mihomo`，ChaCha20 与 `v2ray-plugin` 自动从 Surge 剔除 |
| `VLESS` (TCP / WS / gRPC · TLS / Reality / Vision) | ✅ | ✅ | ✅ | 适配 Surge（需 Surge iOS 6.0+ / Mac 6.12+），原生支持 `reality-public-key` / `flow=xtls-rprx-vision` / `ws` / `grpc`；不兼容组合（如 `WS+Reality`、无 TLS 的 `gRPC`）自动从 Surge 剔除 |
| `Hysteria2`（无 obfs） | ✅ | ✅ | ✅ | 支持 `sni` / `insecure` / `mport` 多端口跳跃 / 带宽参数 |
| `Hysteria2`（含 salamander obfs） | ✅ | ✅ | ⏭️ 自动跳过 | PolicyGate 的 Surge 渲染暂不输出 salamander obfs，自动剔除 |
| `TUIC v5` | ✅ | ✅ | ⏭️ 自动跳过 | 支持 `congestion_control` / `udp_relay_mode` / `alpn` / `disable_sni` |
| `AnyTLS` | ✅ | ✅ | ✅ | 适配 `sing-box`（1.12+）、`Mihomo` 与 Surge（需 Surge iOS 5.17.0+ / Mac 6.4.3+），`sing-box` 与 `Mihomo` 同时保留 `utls` 与空闲会话参数 |
| `SOCKS5` | ✅ | ✅ | ✅ | 支持无认证与用户名/密码配对认证、UDP 转发及链式中转；旧版 `SOCKS4/4a` 与 `sing-box` 专有 `uot` 自动从 `Mihomo` 与 `Surge` 中剔除 |
| `SOCKS5`（显式开启 TLS） | ⏭️ 自动跳过 | ✅ | ✅ | 显式 TLS 节点仅在 `Mihomo`（`tls` / `skip-cert-verify`）与 `Surge`（`socks5-tls`，按配置带出 SNI）生效，`sing-box` 端自动安全跳过且不降级为明文 |
| `Snell` (v1–v6) | ⏭️ 自动跳过 | ✅ (v1–v3) | ✅ (v1–v6) | 支持原生 Surge 配置行、`snell://` 与 Clash YAML 解析及可视化管理；v4–v6 仅导出至 Surge（v6 支持 12–255 字节 PSK、`mode` 与 `dns-ip-preference`），`sing-box` 端自动安全跳过并裁剪关联空分组 |

> **安全边界**：Surge 渲染采用**能力白名单**机制，任何不兼容节点都会被直接剔除并同步更新策略组，避免节点被错误回落为 `= direct` 导致流量直连泄露。

### 跨端链式代理（`detour` / `dialer-proxy` / `underlying-proxy`）

在「节点与订阅 → 自建节点」中新增或编辑**落地节点**，从「前置中转」选择已启用的手动节点、已同步的订阅节点、地区组或场景组。例如，给 `US-Resi` 选择 `HK-CN2` 后，连接顺序为客户端 → HK-CN2 → US-Resi → 目标服务。也可以选择「🇭🇰 香港」，由该组决定中转节点。选择「不使用中转」可清除设置。

- **防环检查**。保存与预演会检查完整分组关系，保留原有成员。中转组直接或通过子组包含落地节点时，请改选其他中转或调整地区过滤词。下拉列表会隐藏包含全部启用节点的「自动选择」「手动选择」以及直接或间接引用它们的场景组。系统保留项、自身、空组和失效目标均不可用。
- **引用保护**。删除、停用或重命名中转节点前，先修改引用它的落地节点。订阅中转按合并后的名称引用，若同步后该名称消失，列表会显示「中转不可用」。发布前可修改中转，也可先停用自建落地节点，保留原配置。
- **外部订阅**。订阅内的同源引用会随前缀和重名编号更新，依赖被过滤节点的落地节点也会被剔除。导入时会清除 `DIRECT`、`REJECT` 等内置中转并保留节点。只读节点的中转缺失或成环时，编译会汇总提示，渲染时跳过这些节点，其他有效节点仍可正常发布。
- **三端输出**。手动设置和导入的链路统一输出为 sing-box 的 `detour`、Mihomo 的 `dialer-proxy` 与 Surge 的 `underlying-proxy`。如果中转节点仅支持部分客户端，例如 TUIC 中转无法用于 Surge，编译会提示并从 Surge 配置中跳过依赖它的落地节点。

---

## 策略组图标（Surge `icon-url` 与 Clash `icon`）

在「场景与地区」展开「策略组图标」可选择图标包自动匹配（`Qure Color` 彩色 PNG 或 `Clash Verge` 极简 SVG），或点击组名旁的图标按钮在 4 个分组（通用图标 / Emoji / Surge 原生 / 自定义与分端）中单独设置。保存只更新草稿，预演并发布后订阅才会更新。关闭自动匹配保证未手动设图标的策略组列表零外链请求；手动预设、Emoji 桥接及打开弹窗浏览缩略图仍按需加载对应图床。sing-box 始终忽略图标配置。

`policy.yaml` 的可选配置示例（合并到现有策略中）：

```yaml
group_icons:
  auto_match: true
  preset: clash-verge               # "" | "qure"（默认）| "clash-verge"
  surge_mode: native                # ""（智能默认）| "image" | "native"
  base_url: https://fastly.jsdelivr.net/gh/clash-verge-rev/clash-verge-rev.github.io@main/docs/assets/icons
  emoji_base_url: ""                # 留空自动；填镜像前缀则强制 Clash 端 EMOJI:: 走 Twemoji
  clash_b1_icons: false             # 兼容选项：仅将直接填写的顶层 B1:: 映射为 Icons8 PNG
  strip_emoji: false                # 开启后，自动隐藏有图标策略组名称开头的重复前缀 Emoji
  system_overrides:
    "♻️ 自动选择": "preset:auto"
    "🍃 延迟辅助": "none"
    "GLOBAL":
      surge: "SF::globe"
      clash: "preset:global"
```

- **106 项通用内置预设（`preset:<id>`）**：在 `scenes[]`、`regions.list[]` 或 `system_overrides` 中配置如 `icon: "preset:youtube"` / `"preset:jp"`，可自动双端分发——Clash 侧输出当前所选图标包（`qure` PNG 或 `clash-verge` SVG，Clash Verge 未覆盖项自动回退至 Fastly jsDelivr 上的 Qure PNG，不混拼自定义前缀）；Surge 侧按 `surge_mode` 输出原生内置 `B1::`/`EMOJI::`（0 外链）或光栅 Qure PNG（当 `preset: clash-verge` 且 `surge_mode: image` 时自动使用 Qure PNG 保护 Surge iOS 兼容性）。
- **Emoji 双端确定性桥接（`EMOJI::<表情>`）**：Surge 原样输出 `EMOJI::`；Clash 侧规则区分标量与分端：
  - **顶层标量 `EMOJI::`**：未显式配置 `emoji_base_url` 且开启 `auto_match: true` 时，词表命中的常见国旗/场景表情优先随当前图标包（`qure` / `clash-verge`）输出，未命中表情回退为默认 `Twemoji` 72×72 PNG（`jdecked/twemoji@v17.0.3`）；一旦显式填写 `emoji_base_url`，则强制走所填 Twemoji 镜像。
  - **分端 `{ clash: "EMOJI::..." }`**：无论是否开启 `auto_match`，均固定桥接为 Twemoji PNG（优先使用 `emoji_base_url`，未配置时使用默认 Twemoji 镜像）。
- **可选分端覆写（`{ surge, clash }`）**：当需要为两套客户端分别定制时，可在 `icon` 或 `system_overrides` 写入对象形式（例如 `{ surge: "SF::sparkles", clash: "preset:ai" }`）。任一侧留空将继续继承系统覆写或全局自动匹配；设为 `"none"` 表示仅禁用该端；`clash` 侧明确拒绝 Surge 专有的 `SF::` 与 `B1::` 语法（HTTP 422）。
- **Surge 原生图标库与显式在线搜索**：面板「通用图标」与「Emoji」均纯本地瞬时检索；「Surge 原生」内置 96 项本地精选 `B1::` 图标与 `SF::` 输入区，输入关键词仅在本地筛选，**仅在用户主动点击「在线搜索」按钮时**才会向 `search.icons8.com` 发起扩展检索。
- **5 个内置系统策略组**（`🐸 手动选择`、`♻️ 自动选择`、`🍃 延迟辅助`、`GLOBAL`、`🎯 全球直连`）保留原有名称；未启用 `auto_match` 且未手动覆写时保持 0 外链，优先级依次为单组 `icon`、`system_overrides`、全局自动匹配。
- **有图标策略组自动去前缀 Emoji（`strip_emoji`）**：默认 `false` 不改变任何组名；开启后，面板展示以及导出 `Surge` / `Clash` 订阅时，仅对**当前目标端实际产出了非空有效图标**的策略组自动剥离名称开头的装饰性 Emoji 并同步重写规则与子项引用（无图标端与 `sing-box` 网关配置原样保留；若剥离后与现有节点、保留字或其他策略组重名，或形成不安全行首标识符，则自动回退保留原名）。
- **校验与安全边界**：`base_url` 与 `emoji_base_url` 最长 440 字节、禁止查询参数，图标地址不经过 `settings.gh_proxy`；自定义外链须为 HTTP(S) 且最长 512 字节，禁止凭据、片段、空白、控制字符、逗号、引号和竖线等；`preset:<id>` 须在 106 项内置清单内；非法值在保存、重命名与编译时均会被拒绝（HTTP 422 且不回显用户输入）。预览图加载受限会自动降级为本地 Emoji 或徽章，不影响保存。

## 场景组策略类型、自建节点直选与策略组级联重命名

- **场景组策略类型（`scenes[].type`）**：支持 `selector`（默认，省略字段）、`urltest`（自动测速）与 `fallback`（故障转移），可在「场景与地区」卡片右上角 `⋯` 菜单中切换；卡片上的「N 条规则」徽章支持一键跳转「路由规则工作台」并自动按该目标组筛选。
  - **三端 `fallback` 行为说明**：Clash 与 Surge 使用各自原生 `fallback` 策略组；`sing-box` 本身无原生 `fallback` 出站类型，渲染产物保持标准合法 `selector`（含首项 `default`，不注入私有字段，保证独立导出与 `legacy_ssh` 模式可直接 `sing-box check`）；原生 `policygate-gateway` 会依据发布时同步下发的 `fallback_spec` 通过本地 Clash API 驱动按优先级定 IP 故障转移（主节点健康不切备、连续失败自动切备、恢复防抖回切、手动切节点自动进入 `rescue` 接管模式并支持在概览页一键「恢复自动」）。
  - **可选参数**：`regions.list[].interval` 与 `scenes[].interval` 支持按组覆写探测周期（`10s`~`1h`）；`regions.fallback_max_failed`（`1..10`，默认 `3`）、`regions.fallback_recover_times`（`1..10`，默认 `2`）、`regions.fallback_cooldown`（`1s`~`1h`，默认 `30s`）与 `regions.fallback_auto_failback`（默认 `true`）用于按需微调故障转移灵敏度。
- **场景组直选已启用自建节点**：在「管理候选出口」弹窗与新建场景下拉框中，可将已启用的自建节点（不含外部订阅节点）直接选入单个场景的候选出口，无需额外创建仅含单节点的地区组；编译器与后端自动拦截重名遮蔽（含新建与重命名策略组）、跨层中转循环依赖，并同步提供三端兼容裁剪与防误删/防误停用保护。
- **地区组卡片与匹配规则入口**：「地区组 (Regions)」与「场景组 (Scenes)」统一采用等高无描边大图标卡片；匹配正则与优先关键词收纳在地区组卡片右上角 `⋯` 菜单的「管理匹配规则」弹窗内（同时提供 2×2 策略类型切换与重命名），点击 `+N` 或节点数徽章可在悬浮面板中查看全部命中节点。
  - **节点池层 `smart` 智能选路**：`regions.list[].type` 支持 `fallback`（默认）、`urltest`、`smart` 与 `selector`，`regions.auto_type`（控制内置 `♻️ 自动选择`）支持 `urltest`（默认）与 `smart`（场景组继续仅支持 `selector` / `urltest` / `fallback`，显式配置 `smart` 将在编译期报错）。启用 `smart` 后，Surge 端输出原生 `smart` 组（不附带 `url`/`interval`/`tolerance`；若 `♻️ 自动选择` 遇到 0 节点空库则自动回退为 `url-test` 以避开 `COMPATIBLE` 限制），网关 `sing-box` 与 Clash 订阅确定性渲染为 `urltest` / `url-test`（不触发发布预演降级警告）。
- **策略组级联重命名（`POST /api/policy/rename-group`）**：支持在卡片标题或 `⋯` 菜单中重命名场景组/地区组（可选一键去除前缀 Emoji 并迁移为 `EMOJI::` 图标），自动事务化同步 `policy.yaml`（场景候选、分流规则、设备分流、高级 DNS/路由/HTTP 客户端、图标覆写与 `final`）、`nodes.json` 中转、`device_boosts.json`、`singbox-overlay.json`（含 `route/dns` 规则与 `rule_set[].download_detour`）以及 `client-overlay.json` 关联引用；失败时自动回滚，完成后仍需预演并发布生效。
- **客户端 Overlay Surge 扩展段落（`client-overlay.json`）**：除 `general_extra`、`extra_proxies`、`extra_groups`、`extra_rules_prepend`、`process_rules`、`host` 与 `mitm` 外，`surge` 对象还支持可选字符串数组 `url_rewrite`（渲染为 `[URL Rewrite]`）与 `ssid_setting`（渲染为 `[SSID Setting]`）；空数组默认不输出对应段落标题，包含控制字符（水平制表符 `\t` 除外）或伪造 `[Section]` 头部的非法条目会被渲染器拒绝。

---

## 信息节点过滤、前缀与去重

- **默认排除正则**（每个订阅均可自定义编辑）：
  ```regex
  (剩余|流量|到期|过期|官网|群组|频道|通知|重置|维护|客服|套餐|失效|失联|地址|Expire|Traffic|Reset|Website)
  ```
  自动剔除订阅源附带的流量提示、到期提醒与官网公告条目。
- **可选包含正则**：例如填写 `香港|日本|新加坡|美国|台湾`，只保留关心的地区节点。
- **节点名称前缀**：多订阅源并存时建议设置前缀（如 `[外部订阅 A] `、`[备用订阅] `），既便于区分来源，也避免名称冲突。
- **确定性全局去重**：自建节点与所有已启用订阅合并时，若存在同名节点，会自动按稳定顺序编号为 `节点名 #2`、`节点名 #3`，确保 `sing-box` 与 `Mihomo` 校验始终通过。
- **地区自动归类**：在订阅卡片点击 **「预览节点」**，可即时查看每个节点命中的地区分组及三端兼容徽章。

---

## 代理拉取与定时同步

- **代理拉取（`use_proxy`）**：当部分无法直连的远端订阅地址在直连环境下访问受限时，在 `.env` 中配置 `SUB_FETCH_PROXY`（例如 `http://192.168.1.2:7890`），并在对应订阅编辑页勾选「通过代理网关拉取」即可。
- **定时刷新与自动发布**：
  - 每个订阅支持独立设置刷新周期（默认每 `12` 小时，`0` 表示仅手动同步）。
  - 每次同步后若检测到节点集合变化，PolicyGate 会自动标记 **「草稿有未发布改动」**，待你在 **「预演与发布」** 确认后上线。
  - 若开启 **「自动发布」**（默认关闭），仅当同步检测到节点差异时才会自动运行完整校验并原子切换线上配置。

---

## 密钥隔离与防泄露设计

- 订阅链接（含用户 Token）**仅保存在 `SECRETS_DIR/subscriptions.json`**（文件权限 `0600`）。
- 解析后的节点出站配置（含节点密码/UUID）**仅保存在 `SECRETS_DIR/subscriptions_cache/<id>.json`**（目录 `0700`、文件 `0600`）。
- 仅非敏感元数据（`Subscription-Userinfo` 流量/到期信息、协议计数、同步状态、脱敏错误）保存在 `DATA_DIR/cache/subscriptions_meta.json`。
- 所有 REST API 响应与日志均经过脱敏处理：**永不返回原始订阅 URL，永不返回节点密钥**；编辑订阅时将 URL 留空即可保留原链接不变。
