# 爱快（iKuai）配置指南

本指南适用于物理机或虚拟机部署的爱快（iKuaiOS）软路由，覆盖单网口 DHCP 旁路由与多线 / 下一跳策略分流（PBR）两种方案。

> 示例地址：爱快主路由 `192.168.1.1`、LAN 网段 `192.168.1.0/24`、PolicyGate 宿主机 `192.168.1.2`、中转口网段 `10.0.0.0/24`（爱快 `10.0.0.1` ↔ PolicyGate `10.0.0.2`）、测试终端 `192.168.1.100`。实际部署请确保 LAN 与中转网段互不重叠。

---

## 方案选择与拓扑图

![爱快单网口旁路由拓扑](../assets/topology-side-router.svg)

```text
[方案一 旁路由]  终端 (DHCP GW/DNS=192.168.1.2) ──▶ PolicyGate (192.168.1.2) ──▶ 爱快 (192.168.1.1) ──▶ WAN
[方案二 下一跳PBR] 终端 (GW=192.168.1.1) ──▶ 爱快 (端口/下一跳分流 10.0.0.1) ⇄ 中转口 ⇄ PolicyGate (10.0.0.2)
```

---

## 方案一：DHCP 单网口旁路由（`side_router`）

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

### 2. 爱快 Web 管理后台配置步骤

1. **先在宿主机本机配置静态 IP 与默认网关（防网关自指环路）**：
   - 在修改爱快 LAN DHCP 前，先将 PolicyGate 宿主机本机配置为静态 IP `192.168.1.2/24`（**默认网关固定指向爱快 `192.168.1.1`**，DNS 指向 `192.168.1.1` 或 `223.5.5.5`），并在 `网络设置 → DHCP设置 → DHCP静态分配` 中登记预留防冲突；
   - **切勿仅靠 DHCP 静态分配**：静态绑定仍会下发 LAN 级默认网关 `192.168.1.2` 指向宿主机自身，会导致网关失去上游出口！
2. **修改 DHCP 下发默认网关与主 DNS**：
   - 路径：`网络设置 → DHCP设置 → DHCP服务端 → 修改（lan1）`；
   - **网关** 设为 `192.168.1.2`；
   - **首选 DNS** 设为 `192.168.1.2`，**备选 DNS 留空**（避免客户端随机绕过 PolicyGate 内置 DNS）。
3. **关闭冗余 IPv6 下发**：
   - 路径：`网络设置 → IPv6 → IPv6设置`；
   - 若未开启 `GATEWAY_ENABLE_IPV6=1`，记录原设置后关闭 LAN 口的 DHCPv6 / RA 通告，防止设备走 IPv6 绕开旁路由。

---

## 方案二：多线 / 下一跳策略分流 PBR（`pbr_return`）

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

### 2. 爱快 Web 管理后台配置步骤

1. **配置独立中转接口（扩展网卡 / VLAN）**：
   - 路径：`网络设置 → 内外网设置 → 内网口（或 扩展网卡 / VLAN）`；
   - 创建与 PolicyGate 宿主机 `eth0.90`（`10.0.0.2/24`）直连的中转接口，爱快侧地址设为 `10.0.0.1/24`；
   - 若通过虚拟 WAN 口作为下一跳中转，请务必在该接口或 NAT 转发策略中避免不必要的源地址伪装，保留终端真实 IP。
2. **配置端口分流 / 下一跳策略路由（仅选 1 台测试终端灰度）**：
   - 路径：`流控分流 → 分流设置 → 端口分流`（或 `多线负载 / 下一跳网关`）；
   - **分流方式**：`下一跳网关`（指向 `10.0.0.2`）或绑定已建立的中转线路；
   - **源地址**：先填写单台测试设备 `192.168.1.100`，确认稳定后再放开至业务终端分组（**务必将 PolicyGate 宿主机 `192.168.1.2` 排除在外**）。
3. **DNS 灰度与放量**：
   - **灰度阶段**：暂不改动全屋 DHCP DNS，**仅在测试终端 `192.168.1.100` 手动设 DNS=`192.168.1.2`**。
   - **放量阶段**：核对 `网络设置 → 静态路由` 无冲突且灰度全通过后，再到 `网络设置 → DHCP设置 → DHCP服务端` 将首选 DNS 设为 `192.168.1.2`（网关保持 `192.168.1.1`）。

---

## 爱快（iKuai）只读设备名称同步（3.x / 4.x）

PolicyGate 原生支持以只读方式对接爱快 3.x / 4.x，自动为「实时连接、流量大盘、DNS 查询日志、设备中心、客户端分流选择器」补充局域网终端设备名称、厂商与在线状态，无需重启服务即可热配生效：

- **两种认证方式**：
  - **API 令牌（4.0+ 推荐）**：在爱快 4.0+ 后台进入 `登录管理 → 个人API令牌` 创建只读令牌（可设永久有效），无需保存管理员账号密码，通过 `Authorization: Bearer` 直连 `/api/v4.0/...` OpenAPI。
  - **账号密码（3.x / 4.x 兼容）**：填写爱快管理地址及只读/管理账号密码，兼容旧版 3.x 及 4.x 固件。
- **网页热配入口**：登录面板后进入 `系统设置 → 外部订阅代理与可选集成 → 爱快 (iKuai) 设备名称同步`，选择认证方式并测试连通、保存即可生效。
- **合并数据源**：自动汇总爱快的终端备注名、在线/离线终端监控以及 DHCP 静态与动态租约，优先级由备注名向租约主机名回退。
- **刷新机制**：配置生效后每 10 分钟在后台自动刷新一次，也可在 **「流量大盘」** 页面点击手动同步按钮立即刷新。
- **凭据隔离**：登录凭据（API 令牌或账号密码）单独保存在 `SECRETS_DIR/ikuai.env`（权限 `0600`），且纳入全局日志与配置快照脱敏范围；请勿在公开聊天、工单或日志中粘贴爱快令牌或密码。

---

## 3 命令验收清单

```bash
# 1. 在 PolicyGate 宿主机核对内置 DNS 与数据面规则
dig +short +time=2 @192.168.1.2 www.baidu.com && docker exec policygate-gateway /usr/local/libexec/policygate-dataplane.sh status | head -n 30

# 2. 在测试终端（192.168.1.100）验证国内直连
curl -I --max-time 5 https://www.baidu.com

# 3. 在测试终端验证海外代理出站
curl -I --max-time 5 https://www.google.com
```

---

## 爱快专属避坑提示

1. **避免路由环路**：在爱快「端口分流」或「协议分流」的源地址列表中，**绝不可**把 `192.168.1.0/24` 整段直接引流到 `10.0.0.2` 而不排除 `192.168.1.2`；请使用 IP 分组显式排除 PolicyGate 宿主机（或仅选需要代理的终端段）。
2. **避免重复 NAT 掩盖源 IP**：若把中转口建成普通外网 WAN 口且保留默认源 NAT，PolicyGate 看到的源 IP 全是 `10.0.0.1`，会丧失单设备流量统计和按客户端分流能力。优先采用内网中转口 + 下一跳网关，或在 NAT 规则中对中转口关闭源 NAT。
3. **DHCP 备选 DNS 不要混填公网 DNS**：爱快 DHCP 若同时填了 `192.168.1.2` 和 `223.5.5.5`，操作系统会并发或随机查询后者，导致域名分流失效与查询日志缺失。
4. **宿主机防重定向**：采用单网口旁路由时，宿主机必须生效 `net.ipv4.conf.all.send_redirects=0` 与 `net.ipv4.conf.eth0.send_redirects=0`。

---

## 完整回滚方案

- **方案二（PBR 分流）**：
  1. 进入 `流控分流 → 分流设置 → 端口分流`，点击对应规则的 **停用**（仅停流或保留有效 DNS / 未改全屋 DHCP DNS 时，即刻秒级直连）；
  2. 若全屋 DHCP Option 6 已唯一指向已停机的 `192.168.1.2`，同步进入 `网络设置 → DHCP设置 → DHCP服务端` 将首选 DNS 改回 `192.168.1.1`（或运营商/公共 DNS）并让终端续租；
  3. 在终端执行 `dig +short www.baidu.com`（或 `nslookup www.baidu.com`）确认域名解析与上网恢复。
- **方案一（DHCP 旁路由）**：进入 `网络设置 → DHCP设置 → DHCP服务端 → 修改`，将网关与首选 DNS 改回 `192.168.1.1` 并保存（按需恢复原 IPv6 设置），终端重连续租后执行 `dig +short www.baidu.com` 确认恢复。
