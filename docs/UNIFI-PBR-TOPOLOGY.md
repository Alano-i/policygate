# 同拓扑实战部署指南：UniFi PBR + OpenWrt (`sing-box`) + AdGuard Home + PolicyGate

本文档完整记录了 **UniFi 主路由（策略路由 PBR + Exclude NAT）→ OpenWrt (`sing-box` + `pbr-return`) → AdGuard Home → Docker 宿主机运行 PolicyGate** 这一家庭网络拓扑的落地步骤与排障清单。

---

## 架构总览：为什么采用 RealIP + UniFi PBR（而非 FakeIP）？

```mermaid
flowchart LR
    LAN["局域网终端 / Docker 宿主机\n(192.168.1.0/24)"] -->|"DNS:53"| AGH["AdGuard Home\n(192.168.1.3)\n乐观缓存 / AAAA 禁用"]
    AGH -->|"上游 :1053\n(Fallback: 223.5.5.5)"| GW["OpenWrt 代理网关\nsing-box 1.12+ + pbr-return\n(LAN 192.168.1.2 / PBR 10.20.0.2)"]
    LAN -->|"默认网关 192.168.1.1"| UNIFI["UniFi 主路由 (UCG)\nPBR + Exclude NAT"]
    UNIFI -->|"Transit VLAN (br0-lan.90)\n保留真实源 IP"| GW
    GW -->|"对称回程 (pbr-return table 90)"| UNIFI
    PG["PolicyGate (Docker)\n(192.168.1.50:8080)"] -.->|"下发 sing-box 配置 / Clash API / 体检"| GW
    PG -.->|"查询日志 / 重写管理"| AGH
```

与「旁路由接管全网 DHCP 网关 + FakeIP」相比，这套拓扑有四点实际收益：

1. **主路由保持为默认网关**：终端默认网关始终指向 UniFi 主路由；代理网关维护或重启时，关闭 PBR 规则即可恢复直连，AdGuard Home 的 `fallback_dns` 保障国内基础解析不中断。
2. **RealIP + 真实客户端源 IP**：不使用 FakeIP（`198.18.0.0/15`），减少 NAS、游戏主机和局域网服务的 DNS 兼容问题；配合 `Exclude NAT`，`sing-box` 与 PolicyGate 能看到每台终端的真实源 IP。
3. **规则与节点集中维护**：外部订阅、自建节点、地区分组和分流场景都在 PolicyGate 中维护一份，经预演校验后同步输出给 OpenWrt (`sing-box`) 与移动终端（`Mihomo` / `Surge`）。
4. **链路状态可观测**：PolicyGate 内置「链路体检」与「实时日志」，可按需检查 AdGuard Home、RealIP DNS、代理网关连通性与 `pbr-return` 对称回程状态。

> 以下示例统一使用 RFC1918 示例网段：局域网 `192.168.1.0/24`、UniFi 网关 `192.168.1.1`、OpenWrt 网关 `192.168.1.2`、AdGuard Home `192.168.1.3`、PolicyGate Docker 宿主机 `192.168.1.50`、中转 VLAN 接口 `br0-lan.90`（UniFi 侧 `10.20.0.1`）。请按你的实际网段替换。

---

## 第一步：配置 UniFi 主路由（中转 VLAN + PBR + Exclude NAT）

1. **创建中转网络（Transit VLAN）**：
   - 在 UniFi Network 中新建一个专用 VLAN（例如 VLAN 90，网段 `10.20.0.0/24`，UniFi 网关地址 `10.20.0.1`），将其 Trunk/放行至 OpenWrt 代理网关所在端口。
   - 在 OpenWrt 网关上配置对应的 VLAN 接口（例如 `br0-lan.90`，静态地址 `10.20.0.2/24`）。
2. **添加策略路由（Policy-Based Routing）**：
   - 路径：*Settings → Routing → Policy-Based Routes → Create Entry*。
   - **What to Route**：`All Traffic`（或按需指定设备/网段）。
   - **Source**：需要走代理分流的局域网网段或设备组（排除 OpenWrt 自身、AdGuard Home 若无需代理则按需配置）。
   - **Interface / Next Hop**：指向 OpenWrt 中转 VLAN 地址 `10.20.0.2`。
3. **关闭该转发路径的源地址转换（Exclude NAT）**：
   - 路径：*Settings → Routing → NAT*，对中转 VLAN 出向流量配置 **Exclude NAT / Masquerade**，确保数据包到达 OpenWrt 时保留局域网终端的真实源 IP（如 `192.168.1.88`），而非被伪装成 `10.20.0.1`。

---

## 第二步：配置 OpenWrt `sing-box` 网关并部署 `pbr-return`

1. **准备 `sing-box` 1.12+ 运行环境**：
   - 在 OpenWrt / ImmortalWrt 网关上安装 `sing-box`（1.12+），确保支持 TProxy 入站（示例端口 `7895`）、DNS 入站（`1053`）以及 Clash API（`0.0.0.0:9095`）。
   - 将仓库中的 [`examples/singbox-overlay.example.json`](../examples/singbox-overlay.example.json) 复制到 PolicyGate 的 `./secrets/singbox-overlay.json`，按实际入站与 `clash_api.secret` 修改。
2. **部署 `extras/pbr-return`（对称回程 + 外网 UDP/53 DNAT 修复）**：
   ```bash
   cd extras/pbr-return
   cp pbr-return.env.example pbr-return.env
   # 编辑 pbr-return.env：填写 ROUTER_SSH、PBR_IFACE、PBR_GW、LAN_SUBNET、LAN_IP、DNS_PORT
   chmod +x deploy.sh
   ./deploy.sh
   ```
   部署脚本会自动完成：
   - 写入 `/etc/pbr-return.env`、`/usr/sbin/pbr-return.sh`、`/etc/init.d/pbr-return` 与热插拔钩子 `/etc/hotplug.d/iface/90-pbr-return`。
   - 注册 `fw4` 防火墙 include，并写入 `/etc/sysupgrade.conf` 防止固件升级丢失。
   - 立即生效并输出 `ip rule` / `ip route` / `nft list table inet pbr_return` 状态。

---

## 第三步：配置 AdGuard Home（RealIP DNS 入口）

将局域网 DHCP 的 DNS 服务器指向 AdGuard Home（例如 `192.168.1.3`），并在 AdGuard Home 中建议采用以下配置：

- **上游 DNS 服务器（`upstream_dns`）**：指向 OpenWrt `sing-box` 的 DNS 入站端口，例如 `192.168.1.2:1053`。
- **后备 DNS 服务器（`fallback_dns`）**：`223.5.5.5`（当代理网关重启或异常时，保障国内基础解析可用）。
- **乐观缓存（`cache_optimistic`）**：`true`（显著降低重复查询延迟）。
- **禁用 IPv6 解析（`aaaa_disabled`）**：`true`（若局域网代理链路以 IPv4 为主，可避免 IPv6 绕行或回落延迟）。

如希望在 PolicyGate 中直接查看查询日志、命中模拟与内网域名重写，既可在启动 PolicyGate 后直接前往网页端 **「DNS 管理」** 填写地址与凭据并点击 **「测试连接」→「保存并启用」**（后端会自动以 `0600` 权限保存至 `/secrets/agh.env` 且即时生效），也可以提前手动将 [`examples/agh.env.example`](../examples/agh.env.example) 复制为 `./secrets/agh.env`（`chmod 600`）。

---

## 第四步：部署 PolicyGate 容器（及可选 `conn-agent`）

1. **初始化配置与密钥目录**：
   ```bash
   cp .env.example .env
   mkdir -p data secrets && chmod 700 secrets
   cp examples/singbox-overlay.example.json secrets/singbox-overlay.json
   cp examples/client-overlay.example.json secrets/client-overlay.json
   chmod 600 secrets/*.json
   ```
2. **编辑 `.env`**：
   - 先设置 `ADMIN_AUTH_TOKEN` 并限制管理端口来源。跨主机访问使用 HTTPS。
   - 设置 `SUB_BASE_URL=http://192.168.1.50:8080`
   - 设置 `GATEWAY_API_URL=http://192.168.1.2:9095`
   - 如需远程 `sing-box check`、发布后自动重载网关与 `pbr-return` 体检，配置 `ROUTER_SSH=root@192.168.1.2`、`GATEWAY_RELOAD_CMD=/etc/init.d/sing-box restart`。v2.0 面板使用纯 Go SSH。在网页端生成密钥并核对网关主机指纹，密钥和 `known_hosts` 保存在 `./secrets/ssh/`，无需修改 Compose。
   - 若远端订阅地址直连受限，可配置 `SUB_FETCH_PROXY=http://192.168.1.2:7890`。
3. **启动 PolicyGate**：
   ```bash
   docker compose up -d --build
   ```
   浏览器访问 `http://192.168.1.50:8080`。
4. **（可选）接入 Docker 容器归属探针 `conn-agent`**：
   - 参考 [`extras/conn-agent/README.md`](../extras/conn-agent/README.md) 在 Docker 宿主机启动 `conn-agent`，并在 `.env` 中设置 `CONN_AGENTS`。
5. **（可选）接入 UniFi API 联动（设备名同步 + DDNS 公网 IP）**：
   - 启动 PolicyGate 后，直接前往网页端 **「系统设置 → 外部订阅代理与可选集成 → UniFi 设备名称同步」**，填入 UniFi 地址（如 `https://192.168.1.1`）与只读 Integration API Key，点击 **「测试 UniFi」→「保存 UniFi」** 即可热生效（免重启容器），同时赋能实时连接、流量大盘、DNS 查询日志、设备中心 4 个页面及 DDNS WAN 口 IP 读取；完整步骤见 [`docs/routers/unifi.md`](routers/unifi.md)。
   - 老版本通过 [`examples/unifi.env.example`](../examples/unifi.env.example) / `./secrets/unifi.env` 配置仍保留兼容。

---

## 第五步：接入外部订阅 / 自建节点并完成首次发布

1. 打开 **「节点与订阅 → 外部订阅」**，点击 **「添加订阅」**，填入外部订阅链接并勾选 **「保存后立即拉取并解析节点」**。
2. 点击订阅卡片上的 **「预览节点」**，确认节点已自动过滤无效提示条目，并正确匹配到「香港 / 日本 / 美国 / 新加坡 / 台湾」等地区分组及三端兼容状态（`sing-box` / `Mihomo` / `Surge`）。
3. 如需混合使用自建节点，切换到 **「自建节点」** 标签粘贴 URI 或手动录入。
4. 前往 **「路由规则工作台」** 测试常见域名（如 `youtube.com`、`github.com`、`baidu.com`），确认分流路径符合预期。
5. 前往 **「预演与发布」**：
   - 点击 **「1. 运行预演校验」**（自动执行策略编译、三端配置生成、`sing-box check`、`mihomo -t` 与 Surge 规则完整性检查）。
   - 预演全部通过后，点击 **「2. 发布到线上」**。
6. 在 **「节点与订阅 → 客户端订阅链接」** 中复制 `sing-box (代理网关)` 链接配置到 OpenWrt，复制 `Mihomo` / `Surge` 链接配置到手机和电脑客户端。

---

## 回滚与故障排查清单

1. **链路体检**：
   - 打开 **「实时总览 → 链路体检」**，并发检测 5 个环节：
     - **AdGuard Home**：检查在线状态与上游/后备配置。
     - **RealIP DNS 纯净度**：自动拦截并告警 FakeIP（`198.18.0.0/15`、`28.0.0.0/8`）。
     - **代理网关连通性**：校验 Clash API 版本并对主策略组进行非破坏性延迟探测。
     - **对称回程 (`pbr-return`)**：只读探测 OpenWrt 上的 `nftables pbr_return` 表与 `ip rule`。
     - **容器探针 (`conn-agent`)**：检查已配置宿主机的探针在线状态。
2. **实时日志定位**：
   - 打开 **「实时总览 → 实时日志」**，实时订阅网关 `sing-box` / `Mihomo` 日志流，可按级别与关键词过滤，快速定位规则命中或 DNS 异常。
3. **配置回滚**：
   - 每次发布均在 `./data/history/` 保留策略快照；如新策略不符合预期，前往 **「预演与发布 → 历史版本」** 恢复到草稿区或直接回滚发布。
4. **紧急旁路回退**：
   - 若 OpenWrt 网关需停机维护，在 UniFi 控制台临时关闭 PBR 规则即可立即切回主路由直连；如需临时清除 OpenWrt 侧回程规则，执行 `/etc/init.d/pbr-return stop`。
