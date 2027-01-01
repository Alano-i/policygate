# UniFi（UCG / UDM / Gateway 系列）配置指南

本指南适用于 UniFi Cloud Gateway（UCG-Ultra / UCG-Max / UCG-Fiber）、Dream Machine（UDM / UDM-Pro / UDM-SE）及 UniFi Gateway 系列路由器。

> 示例地址：UniFi 主路由 `192.168.1.1`、LAN 网段 `192.168.1.0/24`、PolicyGate 宿主机 `192.168.1.2`、中转 VLAN 90（UniFi `10.0.0.1` ↔ PolicyGate `10.0.0.2`）、单机测试终端 `192.168.1.100`。实际部署请确保 LAN 与中转网段互不重叠。
>
> **高可用浮动 VIP 替换提示**：若已部署双机高可用（主 `192.168.1.2` / 备 `192.168.1.3`），UniFi 无需配置任何 VRRP 协议——只需将 DHCP 网关/DNS 中的 `192.168.1.2` 替换为 LAN 浮动 VIP `192.168.1.250`，并将 PBR 下一跳 `10.0.0.2` 替换为 Transit 浮动 VIP `10.0.0.250`；PBR 源地址须同时排除两台网关固定 IP（`192.168.1.2` 与 `192.168.1.3`），详见 [双网关高可用运维手册](../HA-BY-AGENT.md)。

---

## 方案选择与拓扑图

- **方案一：单网口旁路由（`side_router`）** — 无需新建 VLAN，仅改 DHCP Gateway IP 与 DNS Server，适合快速落地。
- **方案二：独立中转口 / VLAN 多线策略路由 PBR（`pbr_return` · 推荐）** — 主路由保持默认网关，支持按单机灰度与低影响面回滚。
- **可选进阶：[UniFi API 深度联动配置（设备名同步 + DDNS 公网 IP）](#unifi-api-深度联动配置设备名同步--ddns-公网-ip)** — 免重启网页热配只读 API Key，自动同步全网设备名并在 DDNS 中直读主路由 WAN 口公网 IP。

![UniFi PBR 对称回程拓扑](../assets/topology-pbr-return.svg)

```text
[方案一 旁路由]  终端 (GW/DNS=192.168.1.2) ──▶ PolicyGate (eth0 192.168.1.2) ──▶ UniFi (192.168.1.1) ──▶ WAN
[方案二 多线PBR] 终端 (GW=192.168.1.1) ──▶ UniFi (PBR + Exclude NAT, 10.0.0.1) ⇄ VLAN 90 ⇄ PolicyGate (10.0.0.2)
```

---

## 方案一：单网口旁路由（`side_router`）

### 1. PolicyGate 侧匹配 `.env.stack` 参数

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

确认宿主机内核参数已开启转发并关闭重定向：

```bash
sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
```

### 2. UniFi Network 控制台配置步骤

1. **先在宿主机本机配置静态 IP 与默认网关（防网关自指环路）**：
   - 在修改 LAN DHCP 前，先将 PolicyGate 宿主机本机网络设为静态 IP `192.168.1.2/24`，**默认网关固定指向 UniFi `192.168.1.1`**、宿主机 DNS 指向 `192.168.1.1` 或 `223.5.5.5`，并在 UniFi `Client Devices → Fixed IP Address` 登记预留避免地址冲突。
   - **切勿仅靠 UniFi Fixed IP 租约而不改宿主机静态配置**：MAC 静态租约仍会下发 LAN 级 DHCP Gateway 指向宿主机自身，导致网关失去上游路由！
2. **修改 LAN DHCP 网关与 DNS**：进入 `Settings → Networks → Default`，将配置切换为 `Manual`：
   - 展开 `DHCP Service Management` → `Show Options`；
   - 勾选 **DHCP Gateway IP**，填入 `192.168.1.2`；
   - 勾选 **DHCP DNS Server**，主 DNS 填 `192.168.1.2`，**留空备用 DNS**（避免终端绕开 PolicyGate 内置 DNS）。
3. **IPv6 RA 收口（重要）**：进入 `Settings → Networks → Default → IPv6`，在未开启 `GATEWAY_ENABLE_IPV6=1` 时设为 **None**，避免局域网终端通过 IPv6 RA 绕开 IPv4 旁路由。
4. 点击 **Apply Changes**，并在单台终端重新获取 DHCP 租约后验证。

---

## 方案二：独立中转口 / VLAN 多线策略路由 PBR（`pbr_return` · 推荐）

### 1. PolicyGate 侧匹配 `.env.stack` 参数

```ini
GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_PROXY_ENGINE=tproxy
GATEWAY_LAN_IFACE=eth0
GATEWAY_LAN_SUBNET=192.168.1.0/24
GATEWAY_LAN_IP=192.168.1.2
GATEWAY_TRANSIT_IFACE=eth0.90
GATEWAY_PBR_GW=10.0.0.1
PBR_PEER_IP=10.0.0.1
GATEWAY_BUILTIN_DNS_ENABLED=1
GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS=223.5.5.5,119.29.29.29
```

### 2. UniFi Network 控制台配置步骤

1. **创建独立中转 VLAN（或独立中转口）**：
   - 路径：`Settings → Networks → New Virtual Network`；
   - 命名如 `Transit-PG`，VLAN ID 设为 `90`，关闭 Auto-Scale Network，Host Address 设为 `10.0.0.1/24`，关闭该中转网段的 DHCP Server 与 IPv6；
   - 在 `Ports` 中确认连接 PolicyGate 宿主机的交换机端口已放行 VLAN 90（Tagged VLAN Management 允许 VLAN 90）。
   - 在 PolicyGate 宿主机配置 `eth0.90` 静态 IP `10.0.0.2/24`（**不给中转口配置默认网关**，宿主机默认路由留在 `eth0` → `192.168.1.1`）。
2. **添加策略路由（仅选 1 台测试终端灰度）**：
   - 路径：`Settings → Routing → Policy-Based Routes → Create Entry`；
   - **What to Route**：`All Traffic`；
   - **Source**：先选择 1 台测试设备（如 `192.168.1.100`），**严禁把 PolicyGate 宿主机 `192.168.1.2` 包含在 Source 内**；
   - **Interface / Next Hop**：指向中转 VLAN 上的 PolicyGate 地址 `10.0.0.2`（若使用备用 WAN 口作为中转口，则选该 WAN 接口）。
3. **配置 Exclude NAT（保留真实终端源 IP）**：
   - 路径：`Settings → Routing → NAT`；
   - 为中转出口添加 **Exclude NAT / Masquerade** 规则，确保流量到达 PolicyGate 时源 IP 仍为终端真实 IP（如 `192.168.1.100`），而非被伪装成 `10.0.0.1`。
4. **DNS 灰度与放量**：
   - **灰度阶段**：暂不改动全屋 DHCP Option 6，**仅在测试终端 `192.168.1.100` 手动将 DNS 设为 `192.168.1.2`**，确认稳定后再按需放量。
   - **全屋放量**：确认灰度无误后，进入 `Settings → Networks → Default → DHCP Service Management → DHCP DNS Server`，设为 `192.168.1.2`（终端默认网关仍保持 Auto `192.168.1.1`）。
5. **主路由 WAN/中转健康探针对齐**：
   - PolicyGate 的 `policygate-dataplane.sh` 会自动依据 `PBR_PEER_IP`（默认等于 `GATEWAY_PBR_GW`，即 `10.0.0.1`）对中转口来自主路由的 `:53` 探针放行并 DNAT 到本机 DNS，同时在 `DOCKER-USER` 放行转发与 ICMP 探针；若 UniFi 健康探针源地址与 `GATEWAY_PBR_GW` 不同，请显式在 `.env.stack` 中对齐 `PBR_PEER_IP`。

---

## UniFi API 深度联动配置（设备名同步 + DDNS 公网 IP）

完成上述任一数据面组网后，可进一步启用 PolicyGate 内置的 **UniFi 本地只读 API 联动**，无需安装额外插件即可打通控制面信息：

### 开启后解锁的能力

1. **全网设备名自动同步（赋能 4 个页面）**：自动拉取局域网全部终端在 UniFi 中的自定义别名、主机名、MAC、在线状态、所属网络/VLAN 及有线/无线连接类型，同时自动同步并本地缓存 UniFi 设备硬件图标（在设备中心亦支持手动检索本地 UniFi 指纹库、切换或导入自定义图标），直接赋能 **实时连接、流量大盘、DNS 查询日志、设备中心** 4 个页面，彻底告别裸 IP。
2. **远程接入（DDNS）直读主路由 WAN 口真实公网 IP**：启用 UniFi 联动后，在面板 **「系统设置 → 远程接入（回家入站）」** 托管模式 DDNS 中会自动解锁 **「已对接的 UniFi 网关 WAN 口」** 选项，可点击 **「刷新 WAN 口」** 选择在线公网接口（如 `wan1` / `wan2`），直接由主路由本地 API 读取真实公网 IP，无需完全依赖外部公网探测源。

### 第 1 步 · 在 UniFi Network 创建只读 Integration API Key

1. 登录 UniFi Network 控制台，进入 **`Settings → Control Plane → Integrations`**。
2. 创建一个新的 **Integration API Key**（仅需读取网络客户端与网关设备信息，**无需写权限**，也无需向 PolicyGate 提供 UniFi 管理员账号或密码）。
3. 复制生成的 API Key（PolicyGate 仅通过 `X-API-Key` 请求头调用本地只读接口，安全隔离）。

### 第 2 步 · 在 PolicyGate 网页热配置并一键测试

- **日常配置入口**：打开 PolicyGate 面板 **「系统设置 → 外部订阅代理与可选集成 → UniFi 设备名称同步」**。
- **首次引导入口**：在 **「初始化引导 → 第 3 步（DNS 与可选集成）」** 展开 **「更多可选集成（UniFi 设备名称同步 · Docker 容器归属探针）」**。

按界面字段填写并测试：

1. **UniFi 地址**：填入本地控制台地址，例如 `https://192.168.1.1`。
2. **UniFi API Key**：粘贴第 1 步创建的只读 API Key。
3. **Site**：默认 `default`（多站点部署时填写对应站点名）。
4. **校验 UniFi HTTPS 证书**：UniFi 本地控制台使用自签证书时，**保持不勾选**；仅在已配置受信任 CA 证书时勾选。
5. 点击 **「测试 UniFi」**（引导页为 **「测试 UniFi 连接」**），确认返回 `连接正常：获取到 N 台客户端记录` 后点击 **「保存 UniFi」** 即可立即生效。

> **免重启与兼容说明**：保存后立即热生效，**无需重启容器**。老版本通过 `./secrets/unifi.env` 或环境变量配置的方式仍保留兼容，新部署推荐直接在网页「系统设置」完成热配置与在线测试。

---

## 3 命令验收清单

```bash
# 1. 在 PolicyGate 宿主机检查内置 DNS 与数据面路由（PBR 模式同时检查 table 90 与 nftables）
dig +short +time=2 @192.168.1.2 www.baidu.com && ip -4 route show table 90

# 2. 在测试终端（192.168.1.100）验证国内直连
curl -I --max-time 5 https://www.baidu.com

# 3. 在测试终端验证海外出站，并在面板「实时连接」确认看到真实客户端 IP 192.168.1.100
curl -I --max-time 5 https://www.google.com
```

---

## UniFi 专属避坑提示

1. **静态 IP 避坑（切忌原地 DHCP 改 Static 不重置租期）**：在宿主机或中转接口将原本通过 DHCP 获取的同 IP 直接改成静态配置时，若未停止原 DHCP 客户端或未重置接口，旧 DHCP 租期到期后可能触发接口删 IP 导致突发断网。请重启网络服务（`netplan apply` / `systemctl restart systemd-networkd`）并执行 `ip -4 addr show` 确认地址 `valid_lft forever`。
2. **严禁把 PolicyGate 宿主机加入 PBR Source**：若 `192.168.1.2` 也命中指向 `10.0.0.2` 的 PBR 规则，会立即形成 `UniFi → PolicyGate → UniFi` 路由死循环。
3. **Exclude NAT 必须生效**：如果忘记配置 Exclude NAT，PolicyGate 流量大盘和实时连接中所有设备都会挤成同一个 `10.0.0.1`，且无法按设备规则分流。
4. **IPv6 RA 注意事项**：未启用 `GATEWAY_ENABLE_IPV6=1` 时，若 UniFi 默认网络继续下发 IPv6 RA，双栈终端会优先走 IPv6 直连导致部分海外站点超时或绕开分流。

---

## 完整回滚方案

- **方案二（PBR）**：
  1. 进入 `Settings → Routing → Policy-Based Routes`，禁用或删除 PolicyGate 条目（仅停流或保留有效 DNS / 未改全屋 DHCP DNS 时，即刻秒级恢复直连）；
  2. 若全屋 DHCP Option 6 已唯一指向已停机的 `192.168.1.2`，同步进入 `Settings → Networks → Default` 将 `DHCP DNS Server` 恢复为 `Auto`（或主路由/公共 DNS）并让终端重连/续租；
  3. 在终端执行 `dig +short www.baidu.com`（或 `nslookup www.baidu.com`）确认域名解析与上网恢复。
- **方案一（旁路由）**：进入 `Settings → Networks → Default`，取消勾选 `DHCP Gateway IP` 并把 `DHCP DNS Server` 恢复为 `Auto`，按需恢复原 IPv6 设置 → 点击 `Apply Changes`，终端重连 Wi-Fi 续租后执行 `dig +short www.baidu.com` 确认恢复。
