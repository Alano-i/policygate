# OPNsense / pfSense 配置指南

本指南适用于以 **OPNsense**（24.x / 25.x）或 **pfSense**（CE / Plus）作为主路由的网络环境，涵盖 DHCPv4 单网口旁路由与 Gateway + LAN Policy Routing 策略路由两种方案。

> 示例地址：OPNsense/pfSense 主路由 `192.168.1.1`、LAN 网段 `192.168.1.0/24`、PolicyGate 宿主机 `192.168.1.2`、中转接口 `TRANSIT_PG`（主路由 `10.0.0.1` ↔ PolicyGate `10.0.0.2`，网段 `10.0.0.0/24`）、测试终端 `192.168.1.100`。
>
> **高可用浮动 VIP 替换提示**：若已部署双机高可用（主 `192.168.1.2` / 备 `192.168.1.3`），OPNsense/pfSense 无需配置 CARP/VRRP——只需将 DHCPv4 网关/DNS 中的 `192.168.1.2` 替换为 LAN 浮动 VIP `192.168.1.250`，并将 `PolicyGate_GW` 网关地址与 Monitor IP 由 `10.0.0.2` 改为 Transit 浮动 VIP `10.0.0.250`；`PG_HOST` 别名须同时纳入 `192.168.1.2` 与 `192.168.1.3`，详见 [双网关高可用运维手册](../HA-BY-AGENT.md)。

---

## 方案选择与拓扑图

![OPNsense PBR 策略路由拓扑](../assets/topology-pbr-return.svg)

```text
[方案一 旁路由]  终端 (DHCP GW/DNS=192.168.1.2) ──▶ PolicyGate (192.168.1.2) ──▶ OPNsense (192.168.1.1) ──▶ WAN
[方案二 PBR]     终端 (GW=192.168.1.1) ──▶ OPNsense (保留原有隔离规则 → 目标 !LOCAL_NETS 且排除 192.168.1.2 走 PolicyGate_GW, 无 Outbound NAT) ⇄ 10.0.0.0/24 ⇄ PolicyGate (10.0.0.2)
```

---

## 方案一：ISC / Kea DHCPv4 单网口旁路由（`side_router`）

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

### 2. OPNsense / pfSense Web UI 配置步骤

1. **先为 PolicyGate 宿主机固定静态网络（切忌仅靠不覆写网关的 Static Mapping）**：
   - 在修改 LAN DHCPv4 **之前**，务必在 PolicyGate 宿主机本机配置静态 IP `192.168.1.2/24`、默认网关固定指向主路由 `192.168.1.1`、DNS 指向 `192.168.1.1`（或 `223.5.5.5`）；
   - 若使用 OPNsense/pfSense 的 DHCP Static Mapping，**切勿把条目里的 `Gateway` / `DNS` 留空**（留空会继承 LAN 级 `192.168.1.2` 导致宿主机把自己设成默认网关、彻底失去上游路由！），必须在宿主机对应 Static Mapping 中显式覆写 `Gateway = 192.168.1.1` 与独立上游 DNS。
2. **修改 DHCPv4 网关与 DNS**：
   - **ISC DHCPv4**：进入 `Services → ISC DHCPv4 → [LAN]`（pfSense：`Services → DHCP Server → LAN`）：
     - `DNS servers` 仅填 `192.168.1.2`；
     - `Gateway` 填 `192.168.1.2`；保存并应用。
   - **Kea DHCPv4（OPNsense 24.7+）**：进入 `Services → Kea DHCP → Kea DHCPv4 → Subnets → 编辑 192.168.1.0/24`：
     - 取消自动填充后将 `Routers (gateway)` 与 `DNS servers` 均设为 `192.168.1.2`，保存并应用。
3. **同网段非对称状态放行（重要）**：
   - 进入 `Firewall → Settings → Advanced`（pfSense：`System → Advanced → Firewall & NAT`），勾选 **Bypass firewall rules for traffic on the same interface**（或允许同接口非对称回包），避免 pf 状态防火墙误拦旁路由回程包。
4. **收口 LAN IPv6 RA（若未启用 `GATEWAY_ENABLE_IPV6=1`）**：
   - 先记录 `Services → Router Advertisements → [LAN]` 当前模式（以便回滚恢复），再将其设为 `Disabled`。

---

## 方案二：Gateway + LAN Policy Routing 策略路由 PBR（`pbr_return` · 推荐）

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

### 2. OPNsense / pfSense Web UI 配置步骤

1. **创建中转接口（VLAN 或独立网口）**：
   - 路径：`Interfaces → Assignments`（如需 VLAN，先在 `Interfaces → Other Types → VLAN` 新增 VLAN 90）；
   - 启用接口并命名为 `TRANSIT_PG`，IPv4 Configuration Type 选 `Static IPv4`，地址设为 `10.0.0.1/24`（**不勾选 Block private networks**，且不给该接口选 Upstream Gateway）。
2. **新增 PolicyGate 网关（注意网关监控探针）**：
   - 路径：`System → Gateways → Configuration → Add`（pfSense：`System → Routing → Gateways → Add`）；
   - **Interface**：`TRANSIT_PG`；
   - **IP address**：`10.0.0.2`；
   - **Name**：`PolicyGate_GW`；
   - **网关监控探针注意事项**：OPNsense 默认使用 `dpinger` 对网关发起 ICMP 监控。推荐将 `Monitor IP` 设为 `10.0.0.2`（直接探测 PolicyGate 中转口 ICMP），**不要**把监控 IP 设为公网 DNS（否则探针会被静态路由固定到中转口且在代理节点抖动时误判整条网关宕机）；若不希望自动摘除网关，可勾选 `Disable Gateway Action` 或按需勾选 `Disable Gateway Monitoring`。
3. **配置地址别名（避免破坏内网隔离并排除 PolicyGate 自身）**：
   - 路径：`Firewall → Aliases → Add`；
   - 新建 **`LOCAL_NETS`**（类型 `Network(s)`）：填入 `192.168.0.0/16`、`10.0.0.0/8`、`172.16.0.0/12`（及你自定义的本地网段）；
   - 新建 **`PG_HOST`**（类型 `Host(s)`）：填入 `192.168.1.2`（用于在全网放量时明确排除 PolicyGate 宿主机自身）。
4. **在不覆盖既有拒绝/隔离规则的前提下配置 LAN Policy Routing**：
   - 路径：`Firewall → Rules → LAN`；
   - **严禁**把宽泛的「`Pass LAN net → LOCAL_NETS`」置顶到你原有的 `Block / Reject` 或 VLAN 隔离规则之上（OPNsense / pfSense 按自上而下首次命中生效，置顶宽泛 Pass 会直接绕过既有的内网隔离策略！）；
   - **正确位置**：完整保留所有既有拦截、VLAN 隔离与管理访问规则不动，仅在**原本允许 LAN 上网的 `Default allow LAN to any` 规则正上方**添加以下规则：
     - **（全网放量前必加）PolicyGate 自身直通**：Action `Pass`，Source `PG_HOST`（`192.168.1.2`），Destination `Invert` 勾选 + `LOCAL_NETS`（即 `!LOCAL_NETS`），Gateway **`default`**（防止 PolicyGate 自身出站流量回环进入 PBR）；
     - **策略路由引流规则（先单机灰度）**：Action `Pass`，Source 先填单台测试终端 `192.168.1.100/32`（验证通过后放量时改为受控终端别名或 `LAN net`，因上方已先匹配 `PG_HOST` 走 `default` 所以不会造成自指回环），Destination 勾选 **`Invert`（反选）+ `LOCAL_NETS`**（仅非本地公网流量命中本规则；访问路由器管理页、NAS 和跨 VLAN 流量继续交给原有隔离与默认路由规则处理），**Gateway** 选择 **`PolicyGate_GW`**。
   - **收紧 `TRANSIT_PG` 接口规则（切勿放开 `any → LAN net`）**：
     - 进入 `Firewall → Rules → TRANSIT_PG`；
     - 终端出向走 `PolicyGate_GW` 时 pf 已自动建立状态表允许对称回程包，**不要**新增宽泛的 `Pass Source: any → Destination: LAN net`；
     - 仅需按最小权限放行必要的健康探测（例如 `Pass` Protocol `ICMP`，Source `10.0.0.2/32`，Destination `TRANSIT_PG address`）。
5. **配置 Outbound NAT（排除中转口源 NAT）**：
   - 路径：`Firewall → NAT → Outbound`；
   - 切换为 **Hybrid outbound NAT rule generation**；
   - 新增规则：勾选 **Do not NAT**，Interface 选 `TRANSIT_PG`，Source 选 `LAN net`，保存并点击 **Apply Changes**，确保 PolicyGate 收到终端真实源 IP。
6. **灰度阶段仅在测试机改 DNS，验收通过后再改 LAN DHCP DNS**：
   - **灰度阶段**：**不要**先改全屋 LAN DHCPv4 DNS；仅在单台测试终端 `192.168.1.100` 手动将 DNS 设为 `192.168.1.2` 完成验收。
   - **全网放量阶段**：确认灰度正常并已添加 `PG_HOST → default` 排除规则后，再将 LAN DHCPv4 的 DNS 改为 `192.168.1.2`（Gateway 保持默认 `192.168.1.1`）。

---

## 3 命令验收清单

```bash
# 1. 在 PolicyGate 宿主机确认 table 90 对称回程与内置 DNS 正常
ip -4 route show table 90 && dig +short +time=2 @192.168.1.2 www.baidu.com

# 2. 在测试终端（192.168.1.100）验证内网互访与国内直连未受影响
curl -I --max-time 5 http://192.168.1.1 && curl -I --max-time 5 https://www.baidu.com

# 3. 在测试终端验证海外代理出站，并在面板「实时连接」核对真实源 IP 192.168.1.100
curl -I --max-time 5 https://www.google.com
```

---

## OPNsense / pfSense 专属避坑提示

1. **不要为了防绕行把宽泛私网 Pass 顶到隔离规则之上**：通过给 PBR 规则设置 `Destination = Invert LOCAL_NETS`（反选本地网段）并放置在原有允许上网规则位置，既能防止内网互访走 `PolicyGate_GW`，又完整保留既有的 VLAN 隔离和拒绝规则。
2. **放量时务必排除 PolicyGate 自身 `192.168.1.2`**：如果全网规则的 Source 直接写 `LAN net` 而未在上方排除 `PG_HOST`（`192.168.1.2`），PolicyGate 自己的出站连接会被 OPNsense 再次扔回 `PolicyGate_GW` 形成路由环路。
3. **忘记配置 `Do not NAT` 导致源 IP 丢失**：OPNsense 即使对非 WAN 接口也可能在自动规则或误标记为 Upstream Gateway 时触发 Outbound NAT；务必确认 `TRANSIT_PG` 未勾选 Upstream Gateway 且存在 Hybrid `Do not NAT` 规则。
4. **网关监控探针误判**：将 `dpinger` 监控目标直接设为中转对端 `10.0.0.2` 可真实反映 PolicyGate 容器存活，避免公网抖动误触发路由表切换。
5. **未关 IPv6 RA 导致双栈绕行**：未启用 `GATEWAY_ENABLE_IPV6=1` 时，建议在 `Services → Router Advertisements → [LAN]` 设为 `Disabled`（并记录原模式供回滚恢复）。

---

## 回滚方案（含 DNS 恢复）

- **方案二（Policy Routing）**：
  1. 进入 `Firewall → Rules → LAN`，点击 `Gateway = PolicyGate_GW` 规则左侧的禁用开关并点 **Apply Changes**。
     > **关于秒级回退的前提**：仅当尚未修改全屋 DHCP Option 6（如灰度阶段仅测单机），或 DNS 仍由主路由 / 备用上游提供时，禁用 PBR 规则后即可 1 秒恢复直连。
  2. **若全屋 DHCPv4 DNS 已唯一指向已停机的 `192.168.1.2`**：同步进入 `Services → ISC/Kea DHCPv4 → LAN`，清空自定义 `DNS servers`（恢复主路由 `192.168.1.1` 或公共 DNS）并保存应用；客户端重新续租（或重连 Wi-Fi）后执行 `dig +short www.baidu.com` 确认域名解析与网络恢复。
- **方案一（DHCP 旁路由）**：
  1. 进入 `Services → ISC/Kea DHCPv4 → LAN`，清空自定义 `Gateway` 与 `DNS servers` 并保存应用；
  2. 若此前关闭过 LAN IPv6 RA 且需要恢复，回到 `Services → Router Advertisements → [LAN]` 恢复原模式；
  3. 终端重新续租（或开关 Wi-Fi）后执行 `dig +short www.baidu.com` 确认恢复直连。
