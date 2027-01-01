# MikroTik RouterOS（v7）配置指南

本指南适用于运行 **RouterOS v7** 的 MikroTik 路由器（RB5009 / CCR / hAP / CHR 等），提供 DHCP 单网口旁路由与 `/routing table` + mangle 策略路由 PBR 两种完整方案。

> 示例地址：RouterOS 主路由 `192.168.1.1`、LAN 网段 `192.168.1.0/24`、PolicyGate 宿主机 `192.168.1.2`、中转 VLAN 90（RouterOS `10.0.0.1` ↔ PolicyGate `10.0.0.2`，网段 `10.0.0.0/24`）、单机测试终端 `192.168.1.100`。
>
> **高可用浮动 VIP 替换提示**：若已部署双机高可用（主 `192.168.1.2` / 备 `192.168.1.3`），RouterOS 无需配置 VRRP——只需将 DHCP `gateway`/`dns-server` 中的 `192.168.1.2` 替换为 LAN 浮动 VIP `192.168.1.250`，并将路由表 `to-policygate` 下一跳 `10.0.0.2` 替换为 Transit 浮动 VIP `10.0.0.250`；`pg-exclude` 地址表须同时排除 `192.168.1.2` 与 `192.168.1.3`，详见 [双网关高可用运维手册](../HA-BY-AGENT.md)。

---

## 方案选择与拓扑图

![RouterOS v7 PBR 策略路由拓扑](../assets/topology-pbr-return.svg)

```text
[方案一 旁路由]   终端 (DHCP GW/DNS=192.168.1.2) ──▶ PolicyGate (192.168.1.2) ──▶ RouterOS (192.168.1.1) ──▶ WAN
[方案二 v7 PBR]   终端 (GW=192.168.1.1) ──▶ RouterOS (in-interface-list=LAN mangle + 排除 FastTrack, 无 src-nat) ⇄ VLAN 90 (10.0.0.0/24) ⇄ PolicyGate (10.0.0.2)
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

### 2. RouterOS WinBox / CLI 配置步骤

1. **先确保 PolicyGate 宿主机保留指向主路由的上游路由（防自指断网）**：
   - 在修改 `/ip dhcp-server network` **之前**，在 PolicyGate 宿主机本机配置静态 IP `192.168.1.2/24`（宿主机默认网关固定为 RouterOS `192.168.1.1`，DNS 固定为 `192.168.1.1` 或 `223.5.5.5`）；
   - 如必须由 RouterOS DHCP 分配，切勿仅点 `Make Static`（普通静态租约仍会下发 LAN 级 `gateway=192.168.1.2` 导致宿主机失去上游路由！），必须创建独立 `/ip dhcp-server option` / `option-set`（Option 3=`192.168.1.1`、Option 6=`192.168.1.1`）并绑定到该静态租约。
2. **修改 `/ip dhcp-server network`（UI 路径：`IP → DHCP Server → Networks`）**：
   ```rsc
   /ip dhcp-server network set [find address="192.168.1.0/24"] gateway=192.168.1.2 dns-server=192.168.1.2
   ```
3. **收口 IPv6 ND（若未启用 IPv6 透明代理，先记录原配置以便回滚）**：
   ```rsc
   /ipv6 nd print
   /ipv6 nd set [find interface=bridge] advertise-dns=no disabled=yes
   ```

---

## 方案二：RouterOS v7 `/routing table` + mangle 策略路由 PBR（`pbr_return` · 推荐）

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

### 2. RouterOS v7 完整 CLI 配置（含 LAN 入向限定、FastTrack 排除与 Exclude NAT）

1. **创建中转 VLAN 接口并配置地址**（UI：`Interfaces → VLAN` & `IP → Addresses`）：
   ```rsc
   /interface vlan add name=vlan90-pg vlan-id=90 interface=bridge
   /ip address add address=10.0.0.1/24 interface=vlan90-pg comment="PolicyGate Transit"
   ```
   > 确保 `vlan90-pg` **既不在 `LAN` 接口列表，也不在 `WAN` 接口列表**，避免误触发 LAN 入向 Mangle 或 WAN `masquerade`。
2. **创建 v7 策略路由表与默认路由**（UI：`Routing → Tables` & `IP → Routes`）：
   ```rsc
   /routing table add name=to-policygate fib
   /ip route add dst-address=0.0.0.0/0 gateway=10.0.0.2 routing-table=to-policygate comment="PolicyGate PBR"
   ```
3. **建立豁免地址表（私网 + 可选国内直连网段）**（UI：`IP → Firewall → Address Lists`）：
   ```rsc
   /ip firewall address-list add list=pg-bypass address=192.168.1.0/24 comment="LAN"
   /ip firewall address-list add list=pg-bypass address=10.0.0.0/8 comment="RFC1918"
   /ip firewall address-list add list=pg-bypass address=172.16.0.0/12 comment="RFC1918"
   # 可选：若希望国内 IP 段直接在 RouterOS 侧直连，可将国内 CIDR 导入同一列表或单独建立 cn-direct 列表并在 mangle 排除
   ```
4. **配置 Mangle `mark-connection` + `mark-routing`（两条规则均限定 `in-interface-list=LAN`，先单机灰度 `192.168.1.100`）**：
   ```rsc
   # 如未使用默认 LAN 接口列表，请将 in-interface-list=LAN 替换为你的 LAN 桥接口（如 in-interface=bridge）
   # 仅对需要走 PolicyGate 的新建连接打连接标记（切勿包含 PolicyGate 自身 192.168.1.2）
   /ip firewall mangle add chain=prerouting in-interface-list=LAN src-address=192.168.1.100 \
       dst-address-list=!pg-bypass connection-state=new \
       action=mark-connection new-connection-mark=pg-conn passthrough=yes comment="PolicyGate mark-conn"

   # 仅对 LAN 入向的已打标连接指定路由表 to-policygate（绝不匹配来自 vlan90-pg 的回程包！）
   /ip firewall mangle add chain=prerouting in-interface-list=LAN connection-mark=pg-conn \
       action=mark-routing new-routing-mark=to-policygate passthrough=no comment="PolicyGate mark-route"
   ```
5. **关键一步：配置 FastTrack 排除规则**（UI：`IP → Firewall → Filter Rules`）：
   ```rsc
   # 确保 fasttrack-connection 仅加速未打标流量，避免绕过 mangle 导致策略分流失效
   /ip firewall filter set [find action=fasttrack-connection] connection-mark=no-mark
   ```
6. **确认中转口排除 NAT（Exclude NAT）**：
   - 检查 `/ip firewall nat print`：确保 `masquerade` 规则**仅**匹配公网 WAN 接口（`out-interface-list=WAN`），且 `vlan90-pg` **不在** `WAN` 接口列表中；如存在宽泛 NAT 规则，在顶部添加 `accept` 规则跳过 `out-interface=vlan90-pg`：
     ```rsc
     /ip firewall nat add chain=srcnat out-interface=vlan90-pg action=accept place-before=0 comment="PolicyGate Exclude NAT"
     ```
7. **灰度阶段仅在测试机改 DNS，验收通过后再全网切换**：
   - **灰度阶段**：**不要**先改 LAN 级 DHCP `dns-server`；仅在测试终端 `192.168.1.100` 手动将 DNS 设为 `192.168.1.2` 完成验收（如中途停止 PolicyGate 或回滚灰度，记得把该测试机手动 DNS 切回自动获取或 `192.168.1.1`）。
   - **全网放量阶段**：先将 `192.168.1.2` 加入 `pg-exclude` 地址表并把 Mangle 源条件改为 `src-address=192.168.1.0/24 src-address-list=!pg-exclude`，再更新 LAN DHCP DNS（保持默认网关为 RouterOS `192.168.1.1`）：
     ```rsc
     /ip dhcp-server network set [find address="192.168.1.0/24"] gateway=192.168.1.1 dns-server=192.168.1.2
     ```

---

## 3 命令验收清单

```rsc
# 1. 在 RouterOS 核对路由表与 Mangle 命中计数
/ip route print where routing-table=to-policygate
/ip firewall mangle print stats where comment~"PolicyGate"
```

```bash
# 2. 在测试终端（192.168.1.100）验证 DNS 与国内直连
dig +short +time=2 @192.168.1.2 www.baidu.com && curl -I --max-time 5 https://www.baidu.com

# 3. 在测试终端验证海外出站，并在 PolicyGate「实时连接」核对真实源 IP 192.168.1.100
curl -I --max-time 5 https://www.google.com
```

---

## RouterOS 专属避坑提示

1. **忘记在第二条 Mangle 规则限定 `in-interface-list=LAN`（防回程环路）**：RouterOS 的连接标记（`connection-mark`）会同时匹配同一条连接的往返两个方向。若第二条 `mark-routing` 规则未限定 `in-interface-list=LAN`（或 `in-interface=bridge`），从 `vlan90-pg` 返回的响应包也会被重新路由回 `10.0.0.2`，直接造成回程环路断流。
2. **忘记排除 FastTrack（常见断流原因）**：RouterOS 出厂默认配置包含 `action=fasttrack-connection`，它会让已建立连接直接绕过防火墙 `mangle` 表。表现是「首包能通、网页转圈或分流时好时坏」。务必给 FastTrack 规则加上 `connection-mark=no-mark`。
3. **中转口被误加入 WAN 接口列表导致回程 NAT**：如果 `vlan90-pg` 命中了 `masquerade`，PolicyGate 看到的源地址全部变成 `10.0.0.1`，会破坏终端识别与单设备策略；用 `out-interface=vlan90-pg action=accept` 置顶即可彻底避免。
4. **Mangle 放量全网时必须排除 `192.168.1.2`**：将测试单机扩展为全网段 `192.168.1.0/24` 时，先建 `pg-exclude` 地址表放入 `192.168.1.2`（及无需代理的设备），并在 mangle 中加 `src-address-list=!pg-exclude`。
5. **RouterOS v7 路由表必须勾选 `fib`**：遗漏 `fib` 参数会导致 `/ip route` 无法被 `mark-routing` 使用。

---

## 回滚方案（含 DNS 恢复）

- **方案二（v7 PBR）**：
  1. 在 RouterOS 终端禁用所有 PolicyGate Mangle 规则：
     ```rsc
     /ip firewall mangle disable [find comment~"PolicyGate"]
     ```
     > **关于秒级回退的前提**：仅当尚未修改全屋 DHCP Option 6（例如灰度阶段仅测单机），或 DNS 仍由主路由 / 备用上游提供时，停用 Mangle 后即可 1 秒恢复直连。
  2. **恢复测试机或全屋的 DNS（若 PolicyGate 已停机）**：
     - **灰度阶段**：未改动 LAN DHCP 可保护其他设备，但如果在测试机 `192.168.1.100` 上**手动覆写了 DNS 为 `192.168.1.2`**，仍须将该测试机的 DNS 切回「自动获取（DHCP）」或主路由 `192.168.1.1` 等可用解析器；
     - **全网放量后**：若全屋 DHCP `dns-server` 已唯一指向已停机的 `192.168.1.2`，同步恢复主路由或公共 DNS，让客户端重新续租（或重连 Wi-Fi），并验证普通域名解析恢复：
     ```rsc
     /ip dhcp-server network set [find address="192.168.1.0/24"] gateway=192.168.1.1 dns-server=192.168.1.1
     ```
     ```bash
     # 终端续租后验收普通域名解析与访问
     dig +short www.baidu.com && curl -I --max-time 5 https://www.baidu.com
     ```
- **方案一（DHCP 旁路由）**：执行以下命令恢复默认网关与 DNS（若此前关闭过 IPv6 ND 且需要恢复，同步启用 `/ipv6 nd`），终端续租后用 `dig +short www.baidu.com` 确认恢复：
  ```rsc
  /ip dhcp-server network set [find address="192.168.1.0/24"] gateway=192.168.1.1 dns-server=192.168.1.1
  # 如原本启用了 IPv6 ND，按变更前记录恢复：
  # /ipv6 nd set [find interface=bridge] disabled=no advertise-dns=yes
  ```
