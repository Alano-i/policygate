# OpenWrt 配置指南

本指南适用于以 OpenWrt（22.03 / 23.05 / 24.10 及衍生固件）作为主路由、将 PolicyGate 作为独立代理网关容器部署的网络架构。

> 示例地址：OpenWrt 主路由 `192.168.1.1`、LAN 网段 `192.168.1.0/24`、PolicyGate 宿主机 `192.168.1.2`、中转口 `br-transit`（OpenWrt `10.0.0.1` ↔ PolicyGate `10.0.0.2`）、测试终端 `192.168.1.100`。实际部署请确保 LAN 与中转网段互不重叠。

---

## 方案选择与拓扑图

![OpenWrt 单网口旁路由拓扑](../assets/topology-side-router.svg)

```text
[方案一 旁路由]  终端 (DHCP 选项 3 & 6 = 192.168.1.2) ──▶ PolicyGate (192.168.1.2) ──▶ OpenWrt (192.168.1.1) ──▶ WAN
[方案二 PBR]     终端 (GW=192.168.1.1) ──▶ OpenWrt (pbr / ip rule table 90, 无 Masquerade) ⇄ 中转口 ⇄ PolicyGate (10.0.0.2)
```

---

## 迁移清场清单（接入前必检）

若你的 OpenWrt 此前曾直接运行过其他透明代理插件或自定义防火墙劫持脚本，**切换至独立 PolicyGate 前必须先清场**，避免端口冲突（`:53`、`:7890`、`:7895`）或双重 TProxy 标记劫持：

```sh
# 1. 停用并禁止原代理类服务自启（按实际已安装服务名调整）
for svc in sing-box momo passwall openclash homeproxy daed; do
  [ -x "/etc/init.d/$svc" ] && /etc/init.d/"$svc" stop && /etc/init.d/"$svc" disable
done

# 2. 检查 nftables 与 /etc/nftables.d/ 是否残留 TProxy / DNS :53 劫持规则
nft list ruleset | grep -E 'tproxy|dport 53|789[0-9]' || echo "Clean"
ls -la /etc/nftables.d/

# 3. 确认 dnsmasq 上游已恢复干净（不再指向已停止的本机高端口代理 DNS）
uci show dhcp.@dnsmasq[0]
```

---

## 方案一：单网口旁路由（LuCI & 增量 `uci` DHCP 选项 `3` / `6`）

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

### 2. 前置必做：先固定宿主机上游路由（严防 DHCP 自指环路）

**在修改 OpenWrt LAN DHCP 选项 3/6 之前，必须完成以下二选一**：
- **方式 A（推荐）**：在 PolicyGate 宿主机本机配置静态 IP `192.168.1.2/24`，**默认网关固定指向 OpenWrt `192.168.1.1`**、宿主机 DNS 指向 `192.168.1.1` 或 `223.5.5.5`，并在 OpenWrt 静态地址分配中登记该 IP 避开冲突；
- **方式 B（若宿主机必须保留 DHCP）**：在 OpenWrt 为该宿主机单独配置 `host` 级 DHCP tag 例外，覆盖下发 `3,192.168.1.1` 与 `6,192.168.1.1`。

> **关键警告**：切勿仅在 OpenWrt「静态地址分配」里做 MAC 绑定就修改 LAN DHCP 选项 3！普通 MAC 静态租约**仍然会继承 LAN 级的 Option 3（`192.168.1.2`）**，导致 PolicyGate 宿主机把默认网关指向自己并瞬间失去上游路由！

### 3. OpenWrt LuCI 界面配置

1. **记录原有配置**：打开 `网络 → 接口 → LAN → 编辑 → DHCP 服务器`，先记下既有的 **DHCP 选项** 与 **IPv6 设置**（如 `ra` / `dhcpv6` 原值为 `server` 还是 `disabled`）。
2. **增量添加 DHCP 选项 3（默认网关）与选项 6（DNS）**：
   - 路径：`网络 → 接口 → LAN → 编辑 → DHCP 服务器 → 高级设置 → DHCP 选项`；
   - 在保留其他自定义选项的前提下，新增两行：`3,192.168.1.2` 与 `6,192.168.1.2`。
3. **收口 IPv6 RA / DHCPv6**：
   - 路径：`网络 → 接口 → LAN → 编辑 → DHCP 服务器 → IPv6 设置`；
   - 未开启 `GATEWAY_ENABLE_IPV6=1` 时，将 **路由通告服务（RA）** 与 **DHCPv6 服务** 均设为 **已禁用**，点击保存并应用。

### 4. OpenWrt `uci` 等效增量命令（不清空其他自定义选项）

```sh
# 1. 先备份/查看原有 dhcp_option 与 IPv6 设置，便于完整回滚
uci show dhcp.lan.dhcp_option 2>/dev/null || true
uci get dhcp.lan.ra 2>/dev/null || true
uci get dhcp.lan.dhcpv6 2>/dev/null || true

# 2. 仅增量移除旧 3,/6, 并添加目标项，不盲目清空其他 dhcp_option
uci del_list dhcp.lan.dhcp_option='3,192.168.1.2' 2>/dev/null || true
uci del_list dhcp.lan.dhcp_option='6,192.168.1.2' 2>/dev/null || true
uci add_list dhcp.lan.dhcp_option='3,192.168.1.2'
uci add_list dhcp.lan.dhcp_option='6,192.168.1.2'
uci set dhcp.lan.ra='disabled'
uci set dhcp.lan.dhcpv6='disabled'
uci commit dhcp
/etc/init.d/dnsmasq restart
# 标准 OpenWrt 由独立 odhcpd 管理 IPv6 RA/DHCPv6，顺手重启使其立即生效：
[ -x /etc/init.d/odhcpd ] && /etc/init.d/odhcpd restart
```

---

## 方案二：搭配 `pbr` 插件或自定义策略路由表（`pbr_return`）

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

### 2. OpenWrt 中转接口与策略路由步骤

1. **新建独立中转接口（严禁开启 Masquerade）**：
   - 路径：`网络 → 接口 → 添加新接口`，名称 `transit`，协议 `静态地址`，设备选独立网口或 VLAN（如 `eth0.90` / `br-transit`），IP 填 `10.0.0.1/24`；
   - 路径：`网络 → 防火墙`，新建防火墙区域 `transit`：允许必要的 `lan ↔ transit` 转发，**不要勾选「IP 动态伪装（Masquerade）」**，保留终端真实源 IP。
2. **先单机灰度（保持 DNS 变更仅作用于灰度测试机）**：
   - 暂不改动全屋 DHCP Option 6，先仅在测试终端 `192.168.1.100` 手动将 DNS 设为 `192.168.1.2`。
   - **方式 A：临时单机灰度（`ip rule` + `ip route`，重启自动清空）**：
     ```sh
     ip route replace default via 10.0.0.2 dev br-transit table 90
     ip rule add pref 100 from 192.168.1.100/32 lookup 90
     ```
   - **方式 B：持久化使用 `pbr` 插件（`opkg install pbr luci-app-pbr`）**：
     在 `服务 → 策略路由（Policy Routing）` 中为接口 `transit`（网关 `10.0.0.2`）添加规则，源地址先填 `192.168.1.100`（全网放量时显式排除 `192.168.1.2`）。
3. **灰度验收通过后再增量下发全屋 DHCP DNS（网关仍为 OpenWrt `192.168.1.1`）**：
   ```sh
   uci del_list dhcp.lan.dhcp_option='6,192.168.1.2' 2>/dev/null || true
   uci add_list dhcp.lan.dhcp_option='6,192.168.1.2'
   uci commit dhcp && /etc/init.d/dnsmasq restart
   ```

---

## 3 命令验收清单

```sh
# 1. 在 OpenWrt 检查 DHCP 选项或策略路由表 90
uci show dhcp.lan | grep dhcp_option || ip rule show | grep 'lookup 90'

# 2. 在测试终端（192.168.1.100）验证 DNS 与国内直连
dig +short +time=2 @192.168.1.2 www.baidu.com && curl -I --max-time 5 https://www.baidu.com

# 3. 在测试终端验证海外代理出站
curl -I --max-time 5 https://www.google.com
```

---

## OpenWrt 专属避坑提示

1. **防火墙同区域转发（LAN 旁路由丢包）**：如果使用单网口旁路由并发现局域网终端频繁断连或 TCP 重置，在 `网络 → 防火墙 → 常规设置` 检查 `SYN-flood 防御` 及 `lan` 区域设置，确保允许 `lan` 内同网段回包转发（或在 `网络 → 防火墙 → 通信规则` 放行无效状态回包）。
2. **`transit` 区域不要开 Masquerade**：一旦勾选 IP 动态伪装，PolicyGate 侧看到的客户端 IP 将全变成 `10.0.0.1`。
3. **清理残留旧代理规则**：历史代理插件常在 `/etc/nftables.d/` 遗留 `table inet fw4` 注入或 `dnsmasq` 转发配置，务必按上方清场清单逐一核对。

---

## 完整回滚方案

- **方案二（PBR）**：
  1. 执行 `ip rule del pref 100 lookup 90`（或 `/etc/init.d/pbr stop`）停用策略引流（若网关 DNS 在线或未改全屋 DHCP Option 6，即刻秒级直连）；
  2. 若全屋 DHCP Option 6 已唯一指向已停机的 `192.168.1.2`，同步增量移除并重启 `dnsmasq`：
     ```sh
     uci del_list dhcp.lan.dhcp_option='6,192.168.1.2'
     uci commit dhcp && /etc/init.d/dnsmasq restart
     ```
  3. 终端重新获取 DHCP 租约（或切一次 Wi-Fi），执行 `dig +short www.baidu.com` 确认域名解析恢复。
- **方案一（DHCP 旁路由）**：仅移除新增的 `3,` / `6,` 选项（不伤及其他自定义选项），并恢复接入前记录的原 `ra` / `dhcpv6` 设置（如原为 `server`）：
  ```sh
  uci del_list dhcp.lan.dhcp_option='3,192.168.1.2'
  uci del_list dhcp.lan.dhcp_option='6,192.168.1.2'
  # 按接入前记录恢复原有 IPv6 设置（例如 server；原为 disabled 则保持 disabled）：
  uci set dhcp.lan.ra='server'
  uci set dhcp.lan.dhcpv6='server'
  uci commit dhcp && /etc/init.d/dnsmasq restart
  [ -x /etc/init.d/odhcpd ] && /etc/init.d/odhcpd restart
  ```
  终端续租后执行 `dig +short www.baidu.com` 验收恢复。
