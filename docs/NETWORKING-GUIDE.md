# PolicyGate 图文组网、双容器分离与断网自救手册

本文档面向所有自托管网络用户，通过清晰的拓扑图、路由器分步指南与离线排障清单，帮助你从零选择组网模式、落地双容器无断流架构，并在极端断网场景下快速自救。

> **示例地址约定**：本文及 `docs/routers/` 统一采用 RFC 1918 示例地址：主路由 `192.168.1.1`、局域网网段 `192.168.1.0/24`、PolicyGate 宿主机 `192.168.1.2`、单机测试终端 `192.168.1.100`、中转 VLAN 网段 `10.0.0.0/24`（主路由侧 `10.0.0.1`，PolicyGate 侧 `10.0.0.2`）。实际部署时请替换为你的真实网段，并确保 LAN 与中转网段互不重叠。

面板内的组网手册优先显示网关最近上报的地址和网卡。未配置中转时，手册用 `172.28.90.0/24` 举例，与主网重叠时改用 `172.28.10.0/24`。请核对标有「推算」或「示例」的值。展开「按规划预览」可临时修改，点「恢复默认」回到当前基线。登录页只显示示例。

---

## 1. 三种组网模式对比与选型

| 维度 | 模式一：纯客户端订阅 (`client_only`) | 模式二：单网口旁路由 (`side_router`) | 模式三：多线策略路由 PBR (`pbr_return` · 推荐) |
| :--- | :--- | :--- | :--- |
| **核心流量路径** | 终端客户端自行分流，经主路由出网 | 终端网关/DNS 指向 PolicyGate，再由主路由出网 | 终端默认网关仍是主路由，主路由通过中转口 PBR 引流至 PolicyGate 并对称回程 |
| **对主路由的改动** | **零改动** | 仅改 DHCP 默认网关与 DNS（或单机手设静态网关） | 新建中转 VLAN/接口 + PBR 策略路由 + Exclude NAT |
| **覆盖设备范围** | 仅安装客户端的手机/电脑 | 局域网全屋设备（含电视/主机）或灰度单机 | 可按设备组/网段精细圈定任意局域网终端 |
| **故障影响面（Blast Radius）** | **极低**：绝不会导致全屋断网 | **中等**：旁路由停机时指向它的设备断网，需将网关与 DNS 改回主路由并续租 | **最低**：仅停流或保留有效 DNS 时，禁 PBR 即可秒级直连；若全屋 DHCP Option 6 唯一指向已宕机网关，需同步恢复主路由 DNS 并续租 |
| **真实源 IP 可观测** | 仅在客户端本地 | 完整保留终端真实源 IP | 配合 Exclude NAT 完整保留真实源 IP（RealIP 无 FakeIP 副作用） |
| **最适合的人群** | 移动设备为主、无独立 Linux 宿主机或先零风险体验 | 单网卡迷你主机 / 虚拟机 / 家用硬路由用户 | UniFi、爱快、OpenWrt、RouterOS、OPNsense 等支持 PBR 的网络 |

### 1.1 模式一：纯客户端订阅（`client_only`）

![纯客户端订阅拓扑图](assets/topology-client-only.svg)

- **图例说明**：PolicyGate 仅以控制面运行（`docker-compose.yml` 或 `GATEWAY_NETWORK_MODE=none`），统一托管代理节点、外部订阅与分流策略，通过 `/sub` 生成 `sing-box`、`Mihomo`、`Surge` 订阅链接；主路由完全不变，终端客户端本地执行分流。

### 1.2 模式二：单网口旁路由（`side_router`）

![单网口旁路由拓扑图](assets/topology-side-router.svg)

- **图例说明**：PolicyGate 宿主机只需单张 LAN 网卡（`eth0`，静态 IP `192.168.1.2`）。**修改全屋 DHCP 前必须先在宿主机本机配置静态 IP 与默认网关指向主路由 `192.168.1.1`**（不要仅靠 MAC 静态租约，否则宿主机仍会收到指向自己的 LAN 级网关导致失去上游路由）。局域网终端将默认网关与 DNS 设为 `192.168.1.2`，由 `gateway` 内置 `:53` DNS + TProxy `:7895` 透明分流后再经主路由出网。
- **关键前提**：宿主机必须设置 `net.ipv4.ip_forward=1`、`rp_filter=0`、`send_redirects=0`，且未启用 IPv6 代理时应关闭主路由 IPv6 RA 广播。

### 1.3 模式三：多线策略路由 PBR（`pbr_return`，推荐生产）

![多线策略路由 PBR 拓扑图](assets/topology-pbr-return.svg)

- **图例说明**：所有终端的默认网关依然留在主路由 `192.168.1.1`（灰度阶段仅在测试终端手动指向 DNS `192.168.1.2`，确认稳定后再按需调整全屋 DHCP DNS）。主路由通过独立中转 VLAN（如 VLAN 90，`10.0.0.1` ↔ `10.0.0.2`；中转网段可任选家里未占用的私网段，避开现有主网/VLAN/Docker 网段）配合 **PBR + Exclude NAT** 将需要代理分流的流量送到 PolicyGate；PolicyGate 的 `policygate_pbr` 自动打标（`0x1000` / `table 90`）保证对称回程，网关自身出网经 LAN 口走主路由默认 WAN。
- **核心收益与回退前提**：既具备全屋透明代理与 RealIP 真实终端统计，又保留了主路由默认网关的兜底能力——在仅停流/保留有效 DNS（或配置了备用解析 / 主路由代转发）时，停用 PBR 规则即可秒级回退直连；若全屋 DHCP Option 6 唯一指向已停机的 PolicyGate，回滚时须同步恢复主路由 DNS 下发并让终端续租。

---

## 2. 六大路由器支持能力对比与分步索引

**数据面组网**（单网口旁路由 / 多线 PBR）在以下六大主流路由器平台**全部完整支持**；每份手册均包含拓扑简图、PolicyGate 侧匹配 `.env` 参数、UI 菜单路径 / CLI 命令、3 条验收命令、平台专属避坑项与完整回滚方案。

| 路由器平台 | 数据面组网（旁路由 / PBR） | 控制面 API 深度联动 | 图文配置手册 |
| :--- | :--- | :--- | :--- |
| **UniFi（UCG / UDM / Gateway）** | ✅ 完整支持（单网口旁路由 · 中转 VLAN 多线 PBR，含 Exclude NAT 与探针对齐） | ✅ **原生内置 API 联动**（设备名/MAC/在线状态自动同步 + DDNS 读取 WAN 口 IP，网页「系统设置」热配） | [docs/routers/unifi.md](routers/unifi.md) |
| **爱快（iKuai）** | ✅ 完整支持（DHCP 旁路由 · 下一跳/端口策略分流 PBR） | ✅ **原生内置只读设备同步**（兼容 3.x / 4.x，合并备注名/在线监控/DHCP 租约，网页「系统设置」热配生效） | [docs/routers/ikuai.md](routers/ikuai.md) |
| **OpenWrt** | ✅ 完整支持（LuCI / 增量 UCI DHCP 选项 `3,`/`6,` · `pbr`/`ip rule` · 旧代理清场清单） | ✅ **原生内置纯 Go SSH 只读设备同步**（零插件通吃 OpenWrt / ImmortalWrt / iStoreOS，采集 DHCP 租约/ARP/UCI 静态主机名，网页「系统设置」热配生效） | [docs/routers/openwrt.md](routers/openwrt.md) |
| **MikroTik RouterOS（v7）** | ✅ 完整支持（DHCP 旁路由 · `/routing table` + LAN 入向 mangle PBR，含 FastTrack 排除） | 数据面完整支持；设备识别使用手动设备别名 + `conn-agent` 容器归因 | [docs/routers/routeros.md](routers/routeros.md) |
| **OPNsense / pfSense** | ✅ 完整支持（ISC/Kea DHCP 旁路由 · Gateways + 保隔离 LAN Policy Routing + Outbound NAT） | 数据面完整支持；设备识别使用手动设备别名 + `conn-agent` 容器归因 | [docs/routers/opnsense.md](routers/opnsense.md) |
| **普通家用硬路由（华硕 / TP-Link / 小米 / 华为等）** | ✅ 完整支持（单设备零影响灰度 · 华硕/梅林全屋旁路由 · 原厂锁机替代方案） | ✅ **华硕路由器（ASUSWRT / Merlin / KoolShare / AiMesh）原生内置只读设备同步**（支持纯 Go SSH 私钥/密码与 HTTP(S) WebUI 免开 SSH 双模式，网页「系统设置」热配生效）；其余家用硬路由使用手动设备别名 + `conn-agent` 容器归因 | [docs/routers/consumer-router.md](routers/consumer-router.md) |

> **上线黄金法则（切忌一步全屋切流）**：无论采用哪种路由器，首次接管请务必先**备份路由器配置** → 仅对 **1 台测试终端**（如 `192.168.1.100`）配置旁路由或 PBR 与 DNS 灰度（暂不动全屋 DHCP Option 6） → 完成国内直连、海外出站与 DNS 三项验收 → 再放量至全屋。

---

## 3. 推荐架构：双容器分离部署与无断流运维

![双容器分离部署架构图](assets/topology-split-containers.svg)

### 3.1 为什么推荐双容器分离部署（`docker-compose.stack.yml`）？

默认执行 `docker compose -f docker-compose.stack.yml --env-file .env.stack up -d` 仅启动两个轻量容器：
- **`gateway`（数据面）**：运行 `policygate --role=gateway`、`sing-box` 与内置 Go DNS（监听 TCP/UDP `:53` → 上游 `127.0.0.1:1053`），仅持最小网络能力（`NET_ADMIN`、`NET_RAW`、`NET_BIND_SERVICE`），**完全不依赖 `panel`**，支持配置崩溃自动回滚 LKG（Last Known Good）。
- **`panel`（控制面）**：运行 `policygate --role=panel`（约 24 MB），处于独立桥接网络且 `cap_drop: [ALL]` + `no-new-privileges:true`（零网络特权），通过共享 Unix Domain Socket（`/run/policygate/gateway-ctl.sock`）+ Bearer 令牌控制 `gateway`。
- **可选扩展 Profile**：仅在需要去广告过滤面板时追加 `--profile agh`（同时在 `.env.stack` 设 `GATEWAY_BUILTIN_DNS_ENABLED=0`）；需要 Docker 容器流量归因时追加 `--profile conn-agent`。

### 3.2 控制面零断流升级命令

升级 PolicyGate 面板版本、前端或配置时，只重建 `panel` 容器，数据面 `gateway` 的透明转发与内置 `:53` DNS **零中断**。**务必保留原部署时的 `--env-file .env.stack` 以及任何自定义 `-f` 覆盖文件**（例如 `-f docker-compose.lxc-override.yml`），否则会丢失 `ADMIN_TOKEN`、端口绑定与目标镜像标签：

```bash
# 方式 A：拉取 GHCR 预构建镜像并无断流重建控制面（默认使用 GHCR 2.7.0，按需用 PANEL_IMAGE 指定升级版本或私有镜像）：
PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
  docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
  docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel

# 方式 B：本地源码构建并无断流重建控制面：
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel
```

> 验证控制面恢复：执行 `curl -fsS http://127.0.0.1:8080/health` 返回 `{"status":"ok"}`（自定义绑定地址/端口按 `.env.stack` 替换），同时通过 `docker ps` 确认 `policygate-gateway` 的 `Up` 运行时长未重置。

### 3.3 存量 3+1（外接 AdGuard Home）升级路径二选一

新版 `docker-compose.stack.yml` 已将 `dns`（AdGuard Home）移入可选 `profiles: ["agh"]`。若你此前按旧版 3+1 方式部署（`.env.stack` 中 `GATEWAY_BUILTIN_DNS_ENABLED=0` 且 `AGH_URL` 指向同机 AdGuard Home），**直接用不带 `--profile agh` 的旧命令完全重启栈将不再拉起 `dns` 容器，导致 `:53` 无监听**。请按需二选一：

- **路径 A：继续沿用外接 AdGuard Home**
  保留 `.env.stack` 中 `GATEWAY_BUILTIN_DNS_ENABLED=0`、`GATEWAY_DNS_PORT=1053`、`AGH_URL=http://host.docker.internal:3000`（或实际 AGH 地址），并在所有整栈启动/更新命令追加 `--profile agh`：
  ```bash
  docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh up -d
  ```
- **路径 B：迁移至内置 `:53` DNS，精简为 2 容器（推荐）**
  1. 停止并移除旧 `dns` 容器以释放宿主机 TCP/UDP `:53`：
     ```bash
     docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh stop dns
     docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh rm -f dns
     ```
  2. 编辑 `.env.stack`：设置 `GATEWAY_BUILTIN_DNS_ENABLED=1`、清空 `AGH_URL=`、注释或移除显式的 `GATEWAY_DNS_PORT=1053`（可选补充 `GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS=223.5.5.5,119.29.29.29`）。
  3. 用默认 2 容器命令拉起 `gateway` + `panel`：
     ```bash
     docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
     ```
  4. 打开面板 **「DNS 管理」** 或 **「系统设置」**，若此前持久化保存了外接 AGH 凭据（`secrets/agh.env`）或 `dns_provider=adguard`（`secrets/runtime_settings.json`），手动切换 DNS 引擎为 **「内置 DNS 服务」**（或移除旧 AGH 连接配置），最后执行 `dig +short +time=2 @127.0.0.1 www.baidu.com` 验收。

### 3.4 单容器 AIO 无损迁移至双容器分离部署

如果你当前运行着单容器 AIO（`docker-compose.aio.yml`），按以下 4 步即可**完整保留 `./data`（策略/历史/流量库）与 `./secrets`（节点/订阅/凭据/运行时设置）**无缝迁移到双容器分离栈：

1. **备份目录与环境文件**：
   ```bash
   tar -czf policygate-aio-backup-$(date +%Y%m%d).tar.gz ./data ./secrets .env.aio
   ```
2. **准备 `.env.stack`、控制面令牌（`0600`）并规划 Clash API 可达监听**：
   ```bash
   cp -n .env.stack.example .env.stack
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   ```
   将原 `.env.aio` 中的 `ADMIN_TOKEN`、`SUB_BASE_URL`、`GATEWAY_NETWORK_MODE`、`GATEWAY_LAN_IFACE`、`GATEWAY_LAN_SUBNET`、`GATEWAY_LAN_IP`、`GATEWAY_TRANSIT_IFACE`、`GATEWAY_PBR_GW`、`PBR_PEER_IP` 与 `GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS` 同步填入 `.env.stack`。

   > **Clash API 跨容器可达性说明（关键）**：默认原生网关模板将 `clash_api.external_controller` 仅监听在回环地址 `127.0.0.1:9095`。在 Linux Docker 桥接网络中，`panel` 通过 `http://host.docker.internal:9095` **无法访问仅绑定 `127.0.0.1` 的宿主端口**。请选择以下两种可行方案之一：
   > - **方案一（推荐同机简洁方案）**：使用未追踪的覆盖文件（参考 [NATIVE-GATEWAY-STACK.md](NATIVE-GATEWAY-STACK.md) 的 `docker-compose.lxc-override.yml`）让 `panel` 同样使用 `network_mode: host`（仍保留 `cap_drop: [ALL]` 与 `no-new-privileges:true`），`.env.stack` 与面板设置保持 `GATEWAY_API_URL=http://127.0.0.1:9095`（注意启动前务必设置 `ADMIN_TOKEN` 并限制宿主机 `:8080` 防火墙来源）。
   > - **方案二（保持 `panel` 独立桥接网络）**：在面板 **「系统设置 → 2. 代理网关与模板」** 将 Clash API 监听地址改为受保护的宿主机网桥/内网管理地址（如 `192.168.1.2:9095` 或 `0.0.0.0:9095` + 宿主机防火墙限源），**必须设置非空强密钥**，同步将 `GATEWAY_API_URL` 指向该可达地址（如 `http://host.docker.internal:9095` 或 `http://192.168.1.2:9095`）并重新发布使新监听生效。
3. **停止 AIO 并拉起双容器分离栈（仅数十秒切换窗口）**：
   ```bash
   # 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
   docker compose -f docker-compose.stack.yml --env-file .env.stack config -q &&
   docker compose -f docker-compose.stack.yml --env-file .env.stack pull &&
   docker compose -f docker-compose.aio.yml --env-file .env.aio down &&
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
   # 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
   ```
4. **联调验收与重下发**：
   ```bash
   docker compose -f docker-compose.stack.yml --env-file .env.stack ps
   curl -fsS http://127.0.0.1:8080/health
   ```
   打开 Web 面板：
   - 在 **「系统设置 → 2. 代理网关与模板」** 确认显示 **`分离部署`** 徽标，点击 **「探测原生网关」** 与 **「测试 Clash API」** 均返回成功；
   - 如 **「预演与发布」** 提示「网关未同步」，点击 **「重新下发」** 即可原子同步原有线上配置，无需重新编辑任何规则或节点。

### 3.5 高可用双网关浮动 VIP 拓扑（内置 PGHA 认证单播 UDP 选举）

![双机高可用浮动 VIP 拓扑图](assets/topology-ha-dual-gateway.svg)

在单机稳定运行后，可在同一二层局域网内增加一台独立备用原生网关（`192.168.1.3` / 中转口 `10.0.0.3`），由面板统一编排为 **主备双机浮动 VIP 集群（内置 PGHA 认证单播 UDP 选举协议，类 VRRP 浮动 VIP 机制，零外部 `keepalived`）**：

- **路由器零感知切换**：无需在主路由配置任何热备/VRRP 或动态路由协议，只需将原单机网关 IP 替换为浮动 VIP——**LAN 浮动 VIP**（示例 `192.168.1.250`）承接全屋 `:53` DNS（支持 `IP_PKTINFO` 源地址精确回包）及旁路由网关；`pbr_return` 模式同步绑定 **Transit 浮动 VIP**（示例 `10.0.0.250`）作为主路由策略路由下一跳。
- **多网卡原子组与降低脑裂风险**：LAN VIP 与 Transit VIP 由同一选举状态机原子接管或回滚（绝不跨宿主机分裂），并配合 3 连发 GARP 与主路由 L2 ARP 仲裁（`192.168.1.1`）降低网络分区脑裂风险（非数学法定人数仲裁）；主路由 PBR 源地址须同时排除主网关（`192.168.1.2`）与备用网关（`192.168.1.3`）。
- **零风险渐进式上线**：备用网关加入并保存集群配置后进入 **影子热备** 模式，接受「备用 → 主网关」顺序校验与双机 DNS 同步；通过面板 13 类 `ha-preflight` 预检、启用高可用、单机灰度与可控切换演练确认通过后再切流。完整部署与回滚步骤见 [**双网关高可用（浮动 VIP）AI Agent 运维与演练手册**](HA-BY-AGENT.md)。

---

## 4. 断网 3 分钟离线自救手册

> 当你已经断网、连不上任何外部文档或 AI 助手时，直接按此表由上到下定位并先恢复基础联网，再从容排障。Web 面板右上角 `?` 图标也内置了同等纯离线手册。

| 现象 | 宿主机 / 终端检查命令 | 常见根因 | 快速修复 / 完整回滚 |
| :--- | :--- | :--- | :--- |
| **全屋断网，国内外皆不通** | `docker ps -a --filter name=policygate` <br> `ping -c 2 192.168.1.1` <br> `dig +short +time=2 @127.0.0.1 www.baidu.com` | 1. `gateway` 容器退出、宿主机未开启 `ip_forward=1`，或旁路由 DHCP 导致宿主机网关自指 <br> 2. PBR 模式下主路由把流量转给已停机网关，且 DHCP Option 6 唯一指向该已停机网关 | **先止血（包含 DNS 恢复）**：<br> • **PBR 模式**：① 在主路由禁掉 PolicyGate PBR 规则（若网关 DNS 仍在线或未改全屋 DHCP DNS，即刻秒级直连）；② 若全屋 DHCP Option 6 唯一指向已停机的 `192.168.1.2`，同步将主路由 DHCP DNS 改回 `192.168.1.1`/自动并让终端重连/续租；③ 在终端执行 `dig +short www.baidu.com` 或 `nslookup www.baidu.com` 确认域名解析恢复。<br> • **旁路由模式**：终端或主路由将 DHCP 网关与 DNS 同步改回 `192.168.1.1` 并续租。<br> 随后执行 `docker compose -f docker-compose.stack.yml --env-file .env.stack logs --tail=80 gateway` 查明原因。 |
| **国内站点正常，海外站点超时** | `curl -I --max-time 5 -x http://127.0.0.1:7890 https://www.google.com` <br> `docker logs --tail=60 policygate-gateway` | 1. 订阅源失效、代理节点离线或选中了超时节点 <br> 2. 首次启动仍停留在仅含 `direct` 出站的引导配置，尚未发布 | 打开面板「实时总览」测试延迟并切换可用节点；若尚未发布，在「节点与订阅」更新节点后于「预演与发布」完成首次发布。 |
| **ping 公网 IP 通，但域名无法解析** | `ss -lunpt \| grep ':53 '` <br> `dig +time=2 @127.0.0.1 www.baidu.com` <br> `dig +time=2 -p 1053 @127.0.0.1 www.baidu.com` | 1. 宿主机 `systemd-resolved`、同机 `dnsmasq`（未设 `port=0`）或外接 AdGuard Home 与内置 DNS 争抢 `:53` <br> 2. 存量 3+1 用户升级新版 `docker-compose.stack.yml` 后未加 `--profile agh` 且未开启 `GATEWAY_BUILTIN_DNS_ENABLED=1` | 确认宿主机仅有一个进程监听 `:53`；存量外接 AGH 用户按第 3.3 节加 `--profile agh` 或切换内置 DNS；在「DNS 管理」配置国内备用上游（如 `223.5.5.5`、`119.29.29.29`），筛选「失败 / 备用上游」日志定位原因。 |
| **全屋上网正常，但 Web 面板 `:8080` 打不开** | `docker logs --tail=50 policygate-panel` <br> `curl -fsS http://127.0.0.1:8080/health` <br> `grep -E 'PANEL_BIND_IP\|POLICYGATE_PORT' .env.stack` | 1. `PANEL_BIND_IP=127.0.0.1` 仅限本机回环访问 <br> 2. `panel` 容器异常退出或重建时漏带 `--env-file .env.stack`（数据面不受影响） | 若为回环绑定，本机执行 `ssh -L 8080:127.0.0.1:8080 user@192.168.1.2` 访问；分离部署可带 `--env-file .env.stack` 执行 `docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel` 零断流恢复。 |
| **客户端连接异常或部分设备绕过规则** | `ip -4 route show table 90` <br> `nft list table inet policygate_tproxy` <br> 终端执行 `ipconfig /all` 或 `ip route` | 1. 主路由开启了 IPv6 RA，终端优先走 IPv6 直连 <br> 2. RouterOS Mangle 漏限 LAN 入向或 FastTrack 绕过，或 OpenWrt 遗留旧代理防火墙规则 | 关闭未代理网段的 IPv6 RA；对照 `docs/routers/` 核对 LAN 入向限定、FastTrack 排除、Exclude NAT 与旧插件清场清单。 |

---

## 相关文档

- [README.md](../README.md) — 项目概览、部署方式对比与快速开始
- [手动安装指南](INSTALL-MANUAL.md) — 单容器 AIO、双容器分离栈与原地升级完整步骤
- [AI 助手辅助安装手册](INSTALL-BY-AGENT.md) — 面向运维 Agent 的分阶段预检、部署与验收 Runbook
- [双网关高可用（浮动 VIP）运维手册](HA-BY-AGENT.md) — 备用网关部署、Join Token 接入、13 类预检与可控切换演练
- [Agent 运维技能规范](../skills/policygate-ops/SKILL.md) — 可复用的标准化运维 Agent Skill
- [原生 `sing-box` 网关栈指南](NATIVE-GATEWAY-STACK.md) — 权限矩阵、双模式、内核升级与非特权 LXC 验收
- [UniFi PBR 底层原理解析](UNIFI-PBR-TOPOLOGY.md) — Exclude NAT、RealIP DNS 与对称回程深入说明
