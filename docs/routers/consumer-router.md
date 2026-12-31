# 普通家用硬路由（华硕 / TP-Link / 小米 / 华为等）配置指南

本指南面向使用常见品牌家用无线路由器（无策略路由 PBR 功能，甚至部分原厂固件不支持修改 DHCP 默认网关）的用户，提供**三种按风险从低到高递进**的落地方式。

> 示例地址：家用硬路由 `192.168.1.1`、局域网网段 `192.168.1.0/24`、PolicyGate 宿主机（如迷你主机 / NAS / 树莓派 / 虚拟机）`192.168.1.2`、单台测试设备 `192.168.1.100`。

---

## 方案选择与拓扑图

![普通家用硬路由单网口旁路由拓扑](../assets/topology-side-router.svg)

```text
[方案一 单设备灰度]   测试手机/电脑 (手设 GW/DNS=192.168.1.2) ──▶ PolicyGate (192.168.1.2) ──▶ 硬路由 (192.168.1.1)
                     其余全屋设备 (保持 DHCP 自动) ─────────────────────────────────────────▶ 硬路由 (192.168.1.1)
[方案二 华硕/梅林全屋] 全屋终端 (DHCP GW/DNS=192.168.1.2) ────▶ PolicyGate (192.168.1.2) ──▶ 硬路由 (192.168.1.1)
[方案三 锁定固件出路]  A. 关硬路由 DHCP 改由独立 DHCP 下发  /  B. 零改动硬路由，直接用「纯客户端订阅」模式
```

---

## PolicyGate 侧匹配 `.env.stack` 参数（方案一 / 二 / 三A 通用）

```ini
GATEWAY_NETWORK_MODE=side_router
GATEWAY_PROXY_ENGINE=tproxy
GATEWAY_LAN_IFACE=eth0
GATEWAY_LAN_SUBNET=192.168.1.0/24
GATEWAY_LAN_IP=192.168.1.2
GATEWAY_TRANSIT_IFACE=
GATEWAY_PBR_GW=
GATEWAY_BUILTIN_DNS_ENABLED=1
GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS=223.5.5.5,119.29.29.29
```

> 宿主机自身务必配置静态 IP `192.168.1.2/24`（宿主机默认网关指向硬路由 `192.168.1.1`），并关闭宿主机 ICMP 重定向：`sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0`。

---

## 方案一：单设备手动指定静态网关与 DNS（零影响全屋，推荐首选）

**无需改动硬路由任何配置**，只在 1 台需要透明代理的电脑、手机、Apple TV 或游戏主机上手动配置静态 IP：

1. **在硬路由后台查看局域网网段**（例如 `192.168.1.0/24`，硬路由管理地址 `192.168.1.1`），并为 PolicyGate 宿主机绑定静态地址 `192.168.1.2`。
2. **在目标终端修改网络设置**：
   - **macOS / iOS**：`设置 → 无线局域网 → 点击当前 Wi-Fi 右侧 ⓘ → 配置 IP 选「手动」`；
   - **Windows**：`设置 → 网络和 Internet → 编辑 IP 分配 → 手动（IPv4）`；
   - **Android / 电视盒子 / 游戏主机**：Wi-Fi 高级设置切换为静态 IP。
3. **按如下字段填写**：
   - **IP 地址**：网段内空闲地址（如 `192.168.1.100`，避开 DHCP 动态池冲突）；
   - **子网掩码**：`255.255.255.0`（或前缀长度 `24`）；
   - **路由器 / 默认网关**：`192.168.1.2`；
   - **DNS 服务器**：**仅填 `192.168.1.2`**（删除原有的 `192.168.1.1` 或公共 DNS）。

---

## 方案二：支持自定义 DHCP 网关的固件（如华硕 / 梅林 / 部分企业级硬路由）

若你的硬路由管理页允许自定义 DHCP 网关，可一步覆盖全屋设备：

1. **先确保 PolicyGate 宿主机使用本机静态 IP**：
   - 在修改硬路由 DHCP **之前**，务必在 PolicyGate 宿主机本机配置静态 IP `192.168.1.2/24`（默认网关固定指向硬路由 `192.168.1.1`，DNS 指向 `192.168.1.1` 或 `223.5.5.5`）；切勿仅依赖硬路由的「手动指定 IP 列表」，因为普通静态租约仍会下发 LAN 级默认网关 `192.168.1.2` 导致宿主机自指失联。
2. **华硕 / 梅林（Asuswrt-Merlin）菜单路径**：
   - 进入 `内部网络 (LAN) → DHCP 服务器`；
   - **默认网关** 填写 `192.168.1.2`；
   - **DNS 服务器 1** 填写 `192.168.1.2`，**DNS 服务器 2 留空**；
   - 将 **「通告路由器的 IP 作为本地 DNS 服务器」** 设为 **否**；
   - 如需避免地址池冲突，将 DHCP 起始池设为 `192.168.1.10` 以上（避开 `192.168.1.2`）；
   - 点击 **应用本页面设置**。
3. **关闭硬路由 IPv6**（重要）：
   - 进入 `高级设置 → IPv6`，记录原连接类型后设为 **禁用（Disable）**，避免局域网终端绕开 IPv4 旁路由。

---

## 方案三：原厂固件锁定无法修改 DHCP 网关时的两种出路

部分原厂家用路由（如小米、华为、部分 TP-Link 型号）的 Web/App 后台隐藏或锁定了「DHCP 默认网关」字段，提供两条成熟出路：

1. **出路 A（需要全屋透明代理）：先关闭硬路由 DHCP，再启动独立 DHCP-only 服务**
   - **步骤 1（先准备配置，暂不启动）**：在局域网 Linux 宿主机准备轻量 `dnsmasq` 配置。**若与 PolicyGate 运行在同一台宿主机上，必须配置 `port=0`（纯 DHCP 模式）关闭 `dnsmasq` 的 DNS 功能，严禁抢占 PolicyGate 内置 DNS 的 `:53` 端口**：
     ```ini
     # /etc/dnsmasq.d/pg-dhcp.conf（同机部署务必保留 port=0）
     port=0
     interface=eth0
     bind-interfaces
     dhcp-range=192.168.1.100,192.168.1.200,12h
     dhcp-option=3,192.168.1.2
     dhcp-option=6,192.168.1.2
     ```
   - **步骤 2（先关闭硬路由 DHCP）**：进入硬路由后台关闭其自带的 `DHCP 服务器`（例如小米路由 `常用设置 → 局域网设置 → DHCP 服务关闭`；华为路由 `更多功能 → 网络设置 → 局域网 → DHCP 服务器关闭`）；
   - **步骤 3（再启动独立 DHCP）**：确认硬路由 DHCP 已关闭后，再启动独立 `dnsmasq` 服务，确保局域网内**始终仅存在一个** DHCP 服务器；终端重新连 Wi-Fi 即可自动获得旁路由网关与 DNS。
2. **出路 B（追求极致省心、零全屋断网风险）：保持硬路由原状，使用纯客户端订阅模式（`client_only`）**
   - 硬路由不做任何改动，PolicyGate 保持 `client_only` 运行，在手机/电脑上导入 PolicyGate 生成的 `sing-box` / `Mihomo` / `Surge` 订阅链接即可。

---

## 3 命令验收清单

```bash
# 1. 在测试终端核对已生效的网关与内置 DNS
dig +short +time=2 @192.168.1.2 www.baidu.com

# 2. 验证国内网站直连正常
curl -I --max-time 5 https://www.baidu.com

# 3. 验证海外出站正常，并在 PolicyGate「实时连接」确认出现终端 IP
curl -I --max-time 5 https://www.google.com
```

---

## 华硕路由器只读设备名称同步（SSH / HTTP(S) WebUI 双模式）

PolicyGate 原生内置华硕路由器只读设备名采集能力，无需在路由器安装任何插件，即可兼容 **ASUSWRT / ASUSWRT-Merlin / KoolShare / AiMesh** 固件，为「实时连接、流量大盘、DNS 查询日志、设备中心、客户端分流选择器」补充局域网设备名称、MAC、厂商、型号、有线/无线接口与在线状态：

- **三种认证模式**：
  - **SSH 私钥（推荐）**：支持直接粘贴无口令 OpenSSH / PEM 私钥、一键复用面板托管 SSH 密钥（`SECRETS_DIR/ssh/id_ed25519`），或指定容器内绝对路径（禁止符号链接）。首次连接采用 TOFU 将主机指纹写入 `SECRETS_DIR/asus_known_hosts`（`0600`），后续变更严格拦截。
  - **SSH 密码**：填写华硕路由器 SSH 地址、端口（默认 `22`）、用户名（默认 `admin`）与密码，单次只读采集 `nvram`、`clientlist.json`、`nmp_cl_json.js`、DHCP 租约、`custom_clientlist`、`dhcp_staticlist`、`sdn_rl` 与 ARP 邻接表。
  - **HTTP(S) WebUI（免开 SSH）**：无需开启路由器 SSH 服务，填写管理页地址（如 `http://192.168.1.1` 或 `https://192.168.1.1:8443`）、管理员用户名与密码（自签证书可按需关闭 `verify_ssl` 校验）；优先使用 DUTUtil App Token（`POST /login.cgi`），并按固件自动回退至 3006+ SHA-256 Nonce 挑战登录（`POST /get_Nonce.cgi` → `POST /login_v2.cgi` + 结束自动 `GET /Logout.asp`），若遇明确密码错误 / 验证码 / 锁定状态（含 `3xx` 跳转携带的 `error_status`）则立即停止而不重复试错，随后通过 `POST /appGet.cgi` 只读拉取设备表。
- **网页热配入口**：登录面板后进入 `系统设置 → 外部订阅代理与可选集成 → 华硕路由器设备名称同步（asus.env）`（亦可在初始化引导第 3 步切换「华硕」配置）。点击 **「测试华硕路由器」** 预览最多 5 台示例设备，保存后立即触发首次同步并每 10 分钟自动刷新。
- **多源解析优先级**：`手动别名 > UniFi > 爱快 > OpenWrt > 华硕 > WireGuard > 原始 IP`（仅在同步成功时更新缓存，失败时保留旧缓存不阻塞主链路）。
- **安全边界与快照迁移**：
  - 凭据以 `0600` 权限原子写入 `SECRETS_DIR/asus.env` 与 `SECRETS_DIR/asus_id`，纳入全局日志脱敏；出站连接统一拦截回环、未指定、组播、链路本地与云元数据地址（HTTP(S) 模式额外禁用代理与重定向，响应体上限 4 MiB）。
  - 完整配置快照仅导出/恢复默认相对路径下的 `secrets/asus.env` 与粘贴私钥 `secrets/asus_id`（始终不导出 `asus_known_hosts`）；切换为非私钥模式或恢复无私钥快照时自动清理过期 `asus_id`。

---

## 家用硬路由专属避坑提示

1. **务必关闭硬路由 IPv6**：现代家用硬路由默认开启运营商 IPv6 下发。如果 PolicyGate 未配置 IPv6 代理（默认 `GATEWAY_ENABLE_IPV6=0`），手机/电脑会优先走硬路由下发的 IPv6 地址直连，造成海外网站超时或分流规则失效。
2. **关闭硬路由上的「DNS 劫持 / 硬件加速冲突」**：部分硬路由自带「安全 DNS」「防 DNS 劫持」功能，会强行截获局域网 `:53` 请求；启用旁路由时请关闭硬路由的 DNS 劫持选项。
3. **DNS 列表只留一个地址**：在终端或硬路由 DHCP 设置中，不要把 `192.168.1.1` 或 `223.5.5.5` 填在「备用 DNS」，否则系统会随机跳过 PolicyGate 内置 DNS。
4. **严格遵守「先关硬路由 DHCP、再启独立 DHCP」顺序，且同机 `dnsmasq` 必加 `port=0`**：同时存在两个 DHCP 服务会让终端随机拿到不同网关导致网络飘忽不定；若 `dnsmasq` 漏写 `port=0` 会直接和 PolicyGate 内置 `:53` DNS 端口冲突。

---

## 10 秒一键回滚方案

- **方案一（单设备手动设置）**：在手机或电脑的 Wi-Fi/以太网设置里把 IP 与 DNS 改回 **「自动（DHCP）」**，**10 秒内恢复直连**，执行 `dig +short www.baidu.com` 确认恢复。
- **方案二（华硕/梅林全屋旁路由）**：浏览器打开硬路由管理页 `http://192.168.1.1` → `内部网络 (LAN) → DHCP 服务器`，清空「默认网关」与「DNS 服务器 1」（恢复默认主路由 `192.168.1.1`）并应用（如需恢复 IPv6，同步在 `高级设置 → IPv6` 改回原模式），终端续租后执行 `dig +short www.baidu.com` 验收。
- **方案三 A（独立 DHCP）**：先停止独立 `dnsmasq` DHCP 容器/服务，再在硬路由后台 `http://192.168.1.1` 重新打开原厂 DHCP 开关，终端重连 Wi-Fi 后执行 `dig +short www.baidu.com` 确认全屋恢复直连。
