# PolicyGate 双网关高可用（浮动 VIP）运维手册

> **给运维 Agent**：本手册用于把单机 PolicyGate 原生网关（Docker 分离栈 / AIO / Linux `systemd`）扩展为主备双网关浮动 VIP 集群。请严格遵守 `[AUTO]` / `[NEED_HUMAN]` 边界：修改宿主机内核参数、启用浮动 VIP、调整主路由 PBR/DHCP 前都必须先经用户确认；**不要在聊天或日志里输出任何令牌、密钥或订阅链接**。

![双机高可用浮动 VIP 拓扑图](assets/topology-ha-dual-gateway.svg)

---

## 运行时切换不依赖控制面（2 机 vs 3 机怎么选）

- **主备切换完全不靠面板（控制面）**：启用高可用后，主备两台网关各自把集群配置存到本地 `ha-config.json`，直接通过单播 UDP（默认 `5394`）互发认证心跳、各自用二层 ARP 探主路由作仲裁，并自行挂上或摘掉浮动 VIP。哪怕主网关和跑在上面的 Web 面板一起整机断电，备用网关约 **3 秒**自动接管全屋上网和 `:53` DNS。
- **常规 2 机（推荐绝大多数用户）**：主节点跑 `panel + gateway`（双容器分离栈、Linux `systemd` 分离模式或一体化 `aio`），备节点只跑纯 `gateway`。主节点整机断电时上网和 `:53` DNS 照常不断，只是期间暂时打不开 Web 面板、收不到主节点发出的告警通知；等主节点恢复开机后，面板自动回来。
- **进阶 3 机（可选）**：如果希望主网关整机断电时 Web 面板照常能打开、切换通知照常发送，可以把 `panel` 单独部署在第 3 台常开机器（如 NAS），两台网关都只跑纯数据面 `gateway`。

---

## 已有单机无损升级双机热备（5 步速查）

已有单机稳定运行后，不需要重装或改动现有规则，按以下 5 步即可平滑扩展为双机热备：

1. **升级原单机**：将现有单机升级到支持高可用的版本（`v2.8.0+`），原单机配置、订阅和转发流量零改动；
2. **准备第二台纯备网关**：在同二层局域网准备第二台 Linux 机器，只装纯备网关（Docker `docker-compose.gateway.yml` 或原生 `systemd` `--mode gateway`，不装面板）；
3. **令牌接入网关池**：打开主面板 **「系统设置 → 2. 代理网关与模板 → 多网关池」** 点 **「添加备用网关」** 生成一次性接入令牌，在备机执行 `policygate gateway join --token-stdin`，自动同步线上配置与内置 DNS；
4. **配置高可用并演练**：在 **「双机高可用（浮动 VIP）」** 表单填好空闲浮动 VIP 与主路由仲裁 IP → 点 **「保存配置」** → **「运行预检」** → **「启用高可用」** → 用 1 台测试设备测通并点 **「切换演练」**；
5. **主路由切换浮动 VIP**：把主路由的策略路由下一跳（`pbr_return`）和 DHCP 网关/DNS 改成浮动 VIP（PBR 源地址同时排除主备两台网关 IP），完成全网上线。

### 给 AI 助手的一句话提示词（可直接复制）

如需交由具备终端操作能力的任意 AI 助手协助完成双机高可用部署与演练，可直接发送以下提示词：

```text
请先阅读当前仓库的 docs/HA-BY-AGENT.md，严格按照其中的 [AUTO] / [NEED_HUMAN] 边界和安全红线，分阶段带我把现有单机 PolicyGate 扩展为双机高可用（浮动 VIP）集群：先核对两台宿主机网络与 IP 规划、部署纯备网关并接入网关池，再依次完成高可用配置保存、面板预检、启用高可用、单台测试设备验证和切换演练；在确认全部通过并给出明确回滚方案前，绝不要擅自修改我的主路由配置，也不要在聊天或日志中输出任何令牌、密钥或订阅链接。
```

---

## 工作机制

- **内置单播 UDP 选举（无需 `keepalived`）**：主备网关通过内置 PGHA 认证单播 UDP `:5394`（HMAC-SHA256）互发心跳，按需绑定/释放 Linux 浮动 VIP 并发送 3 次 GARP（Request + Reply）。路由器无需配置 VRRP（本协议不与外部 RFC VRRP 互通）。
- **双网卡 VIP 同步漂移**：在多线 PBR（`pbr_return`）场景下，LAN VIP（`192.168.1.250/24`）和中转口 VIP（`10.0.0.250/24`，主路由 PBR）由同一状态机一起接管或释放，不会分裂在两台宿主机上。
- **主路由 ARP 仲裁**：主备节点持续通过二层 ARP 探测主路由地址（如 `192.168.1.1`），连续失联 3 次自动退让 VIP，用来降低单侧网线断连时的脑裂风险（属于二层连通性检查，不是数学法定人数仲裁）。
- **重载保护、主动交接与默认不自动抢回**：日常发布或热重载期间进入保护窗口（默认 10 秒），保持 VIP 不切换；正常停机或点击「切走 VIP」时主动交接，实测通常 `< 1 秒`，硬断电或进程强杀约 `3–4 秒`由备机接管；主机恢复后默认不自动抢回（`preempt=false`），确认健康和配置同步后手动切回。
- **分步接入，不影响现网**：新接入的备用网关默认处于 `disabled`（不绑定 VIP），保存集群配置后进入 **待命热备（`shadow_standby`）**，只同步策略和内置 DNS、不接管流量；跑通预检、启用高可用、单机灰度与切换演练之前，现网主网关不受影响。

---

## Phase 0 `[NEED_HUMAN]` — 前置条件核对

部署备用网关前，先和用户核对以下条件（示例网段沿用全站约定，按实际局域网替换）：

| 前置项 | 要求 | 示例值 |
| :--- | :--- | :--- |
| **同二层广播域** | 主备两台宿主机在同一 L2 局域网段（`pbr_return` 模式还需接入同一中转 VLAN） | LAN `192.168.1.0/24`；中转口 `10.0.0.0/24` |
| **每网段 3 个静态 IP** | 主网关固定 IP + 备用网关固定 IP + 1 个未分配的浮动 VIP（避开 DHCP 地址池） | LAN：`.2` / `.3` / VIP `.250`<br>中转口：`.2` / `.3` / VIP `.250` |
| **宿主机权限与网络模式** | 容器用 `network_mode: host` 且具备 `NET_ADMIN`、`NET_RAW`、`NET_BIND_SERVICE`（`docker-compose.gateway.yml` 与原生 `systemd` 已配好） | 宿主机 `:53` 无冲突 |
| **宿主机内核参数** | 两台宿主机均已开启 `net.ipv4.ip_forward=1`、`rp_filter=0`（`side_router` 另需 `send_redirects=0`） | `/etc/sysctl.d/99-policygate.conf` |
| **防火墙放行** | 主备之间放行单播 UDP `5394`；面板主机可访问备机控制口 TCP `9096` 与监控口 TCP `9095` | 仅限内网来源 |
| **主路由防环豁免** | `pbr_return` 模式下，主路由 PBR 源地址必须**同时排除主网关（`192.168.1.2`）和备用网关（`192.168.1.3`）** | 避免网关自身流量回环 |
| **NAS 宿主机建议** | 商业 NAS 部署备用网关时，优先用内置的**轻量 Linux 虚拟机**（独立内核、可写 `/proc/sys`、能正常发二层 GARP），避开定制网桥或权限限制 | Debian / Ubuntu 轻量 VM |

> **注意**：主备两台网关的 `network_mode`（`pbr_return` 或 `side_router`）、`proxy_engine` 和网卡名（如 `eth0`、`eth0.90`）需要一致，版本均需为支持高可用的 `v2.8.0+`。如果主面板只监听 `127.0.0.1:8080`，后续可以直接在页面用「手动填写」添加备机，不用开放面板局域网监听。

**⏸️ 检查点**：确认三组 IP 规划、网卡名和主备网络模式后进入 Phase 1。

---

## Phase 1 `[AUTO]` + `[NEED_HUMAN]` — 部署备用原生网关

按备用宿主机的环境二选一（**备用宿主机不用部署 `panel`**）：

### 方式 A：Docker 独立备用网关（`docker-compose.gateway.yml`）

> **版本注意**：`docker-compose.gateway.yml` 的默认回退标签仍指向历史单机镜像，直接 `up -d` 可能拉到不含 HA 的旧版。请务必在 `.env.gateway` 中显式指定 `v2.8.0+` 的 `GATEWAY_IMAGE`（或 `POLICYGATE_VERSION`），或在源码目录加 `--build` 本地构建。

1. `[AUTO]` 在备用宿主机（`192.168.1.3`）拉取支持 HA 的仓库版本，生成 `0600` 控制令牌（**不要打印令牌内容**）：
   ```bash
   umask 077
   mkdir -p ./secrets && chmod 700 ./secrets
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   ```
2. `[NEED_HUMAN]` 新建未追踪的 `.env.gateway`（不要修改受追踪的 `docker-compose.gateway.yml`），对齐主网关的 `GATEWAY_NETWORK_MODE` 和网卡名，把 `GATEWAY_LAN_IP` 改为备机固定 IP（如 `192.168.1.3`），指定 `v2.8.0+` 镜像标签（或改用 `--build`）；向用户展示配置与回滚命令（`docker compose -f docker-compose.gateway.yml --env-file .env.gateway down`）获确认后启动：
   ```ini
   # .env.gateway 示例（按实际网络和版本调整；本地 --build 可省去 GATEWAY_IMAGE）
   GATEWAY_IMAGE=ghcr.io/jsl9208/policygate-gateway:2.8.0
   GATEWAY_CTL_LISTEN=192.168.1.3:9096
   GATEWAY_NETWORK_MODE=pbr_return
   GATEWAY_PROXY_ENGINE=tproxy
   GATEWAY_LAN_IFACE=eth0
   GATEWAY_LAN_SUBNET=192.168.1.0/24
   GATEWAY_LAN_IP=192.168.1.3
   GATEWAY_TRANSIT_IFACE=eth0.90
   GATEWAY_PBR_GW=10.0.0.1
   PBR_PEER_IP=10.0.0.1
   GATEWAY_BUILTIN_DNS_ENABLED=1
   GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS=223.5.5.5,119.29.29.29
   ```
   ```bash
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway config -q
   # 方式 A1（使用已发布的 v2.8.0+ 镜像）：
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d
   # 方式 A2（从当前源码目录本地构建）：
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d --build
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway ps
   ```
   > **Docker CLI 执行位置**：`policygate gateway join`、`policygate ha-preflight` 和 `policygate ha-status` 都通过 `docker exec policygate-gateway policygate ...` 在网关容器内运行。

### 方式 B：Linux 原生 `systemd` 备用网关（`--mode gateway`）

> **注意**：`policygate-systemd.sh install` 默认 `--gateway-network-mode none`，装备机时必须显式传与主网关一致的网络模式。安装后只有 `policygate-manage` 软链到 `/usr/local/bin/`，CLI 命令需用 `/opt/policygate/current/bin/policygate` 并传入 `GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token`（本地排查再加载 `/etc/policygate/policygate.env`）。

1. `[AUTO]` 按 [systemd 部署手册](SYSTEMD-INSTALL.md) 校验 `v2.8.0+` Release 和 `SHA256SUMS` 后跑只读预检：
   ```bash
   sudo bash policygate-systemd.sh preflight --gateway-network-mode pbr-return
   # 单网口旁路由改用：--gateway-network-mode side-router
   ```
2. `[NEED_HUMAN]` 确认内核参数、网络模式和 `:53` 监听范围后，只装网关服务（不装 `panel`）：
   ```bash
   # 多线 PBR 模式（与主网关一致）：
   sudo bash policygate-systemd.sh install --mode gateway \
     --gateway-network-mode pbr-return --pbr-gw 10.0.0.1

   # 单网口旁路由模式（与主网关一致）：
   sudo bash policygate-systemd.sh install --mode gateway \
     --gateway-network-mode side-router

   sudo policygate-manage status
   ```
   检查 `/etc/policygate/policygate.env` 里的 `GATEWAY_LAN_IFACE`、`GATEWAY_LAN_IP`（设为 `192.168.1.3`）、`GATEWAY_TRANSIT_IFACE`（若为 PBR）是否与主网关一致，并在防火墙里把 TCP `9096`、`9095` 限制为只对面板主机开放。

---

## Phase 2 `[AUTO]` — 令牌接入与初始同步检查

### 2.1 用接入令牌把备用网关加入网关池

1. 在主面板 **「系统设置 → 2. 代理网关与模板 → 多网关池 → 添加备用网关」** 生成接入令牌（或调用 `POST /api/gateways/join-token`）。令牌默认 10 分钟内单次有效，仅存在内存中。
2. `[AUTO]` 在备用宿主机通过标准输入传入令牌接入，避免令牌留在进程命令行里（**不要在终端打印令牌**）：
   ```bash
   # 原生 systemd 宿主机：
   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | sudo env \
     GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token \
     /opt/policygate/current/bin/policygate gateway join \
     --panel http://192.168.1.2:8080 \
     --ctl-url http://192.168.1.3:9096 \
     --api-url http://192.168.1.3:9095 \
     --name "备用网关 B" \
     --token-stdin --json

   # Docker 备用网关容器：
   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | docker exec -i policygate-gateway \
     policygate gateway join \
     --panel http://192.168.1.2:8080 \
     --ctl-url http://192.168.1.3:9096 \
     --api-url http://192.168.1.3:9095 \
     --name "备用网关 B" \
     --token-stdin --json
   ```
3. **核对返回的 JSON**：
   - 记下面板生成的动态 **`gateway_id`**（形如 `gw-<随机后缀>`，下文统一写为 **`<STANDBY_ID>`**，**不要猜 ID**）；
   - 确认 **`initial_config_synced: true`** 和 **`initial_dns_synced: true`**；如果有一项为 `false`，先在「系统设置 → 多网关池」点 **「补发」**，并在「DNS 管理」点 **「同步至全部网关」**。
   > **主面板仅监听回环时**：如果主面板只绑了 `127.0.0.1:8080`、备机连不上，直接在 WebUI 切到 **「手动填写」** 填入 `http://192.168.1.3:9096` 和控制令牌，保存后点行内 **「补发」**。

### 2.2 核验备用网关监控接口可达（演练前必需）

> **注意**：`gateway join --api-url` 只登记地址；备用网关首次启动的引导配置默认把 Clash API 监听在 `127.0.0.1:9095`，且 `join` 在初始配置同步前读取监控密钥。如果面板连不上备机的 `/version`，后面切换演练会中止。

1. 在主面板 **「系统设置 → 2. 代理网关与模板 → 模板参数 / 网关覆盖」** 确认 `Clash API 监听地址` 允许面板访问（如 `0.0.0.0:9095`）且已设强密钥（防火墙仅放行面板主机 IP 访问 TCP `9095`），发布一次或对备机点 **「补发」**。
2. 如果是加入后才改的监控密钥，在 **「系统设置 → 多网关池 → 备用网关 B → 编辑」** 里同步更新 `实时监控接口地址`（`http://192.168.1.3:9095`）和 `监控接口密钥`。
3. `[AUTO]` 在面板宿主机测一次 `/version`（不要打印密钥）：
   ```bash
   curl -fsS --max-time 3 -H "Authorization: Bearer ${STANDBY_CLASH_SECRET}" \
     http://192.168.1.3:9095/version
   ```

### 2.3 备机独立链路体检

此时新接入的备机处于 **`disabled`** 状态（不绑定任何 VIP）：

1. 在主面板 **「实时总览」** 顶部切到 **「备用网关 B」**，点 **「链路体检」**（或调用 `POST /api/diagnostics/run?gateway_id=<STANDBY_ID>`），确认启用的检查项都是 `ok`（未配容器探针时的 `conn_agents` 和 `side_router` 模式下的 `pbr_return` 返回 `skipped` 属正常）。
2. 在 **「DNS 管理」** 确认顶部显示 **「多网关已同步」**；在 **「系统设置 → 多网关池」** 确认主备两台都显示 **「已同步」** 且内核版本一致。

---

## Phase 3 `[AUTO]` — 保存高可用配置与运行预检

1. 在主面板 **「系统设置 → 2. 代理网关与模板 → 双机高可用（浮动 VIP）」** 填写：
   - **浮动 VIP**：
     - `side_router` 模式：填 1 条 `LAN（DNS / 旁路由）`（如 `eth0` → `192.168.1.250/24`）；
     - `pbr_return` 模式：填 2 条——`LAN（DNS / 旁路由）`（`eth0` → `192.168.1.250/24`）和 `中转口（主路由 PBR）`（`eth0.90` → `10.0.0.250/24`）。
   - **主路由 IP（仲裁）**：填主路由 LAN IP（如 `192.168.1.1`，`pbr_return` 可追加 `10.0.0.1`）。
   - **高级参数** 保持默认（UDP `5394`、1000/3000 ms、10 秒重载保护、默认不自动抢回）。
2. 点 **「保存配置」**（`PUT /api/ha/config`）：主备节点同步集群配置并进入待命热备（`shadow_standby`，仍绑定 `0` 个 VIP）。调 `GET /api/ha/status` 确认两端 `online: true`、`state: "shadow_standby"`、`config_gen` 等于 `config.revision`。
3. 点 **「运行预检」**（`POST /api/ha/preflight`）。
   - **面板预检 vs 本机 CLI 预检**：面板 `POST /api/ha/preflight` 覆盖全部 13 项检查（包括跨节点策略、DNS、配置版本、网络模式和内核版本一致性，并给出 `ready_to_activate`）；本机 CLI `ha-preflight` 只测单机权限、网卡、ARP 冲突、`:53`、仲裁和对端 UDP 心跳，**不能替代面板预检**。
4. 如需在宿主机终端单机排查（**`--peer` 填对端节点 IP**：在主网关 `192.168.1.2` 上填 `--peer 192.168.1.3:5394`，在备机 `192.168.1.3` 上填 `--peer 192.168.1.2:5394`）：
   ```bash
   # Docker（在主网关容器内示例；备机容器请把 --peer 改为 192.168.1.2:5394）：
   docker exec policygate-gateway policygate ha-preflight --json \
     --vip 192.168.1.250/24@eth0 \
     --vip 10.0.0.250/24@eth0.90 \
     --witness 192.168.1.1 \
     --peer 192.168.1.3:5394 \
     --network-mode pbr_return
   docker exec policygate-gateway policygate ha-status --json

   # 原生 systemd（在主网关示例；备机请把 --peer 改为 192.168.1.2:5394）：
   sudo bash -c 'set -a; source /etc/policygate/policygate.env; set +a; \
     GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token \
     /opt/policygate/current/bin/policygate ha-preflight --json \
       --vip 192.168.1.250/24@eth0 \
       --vip 10.0.0.250/24@eth0.90 \
       --witness 192.168.1.1 \
       --peer 192.168.1.3:5394 \
       --network-mode pbr_return'
   sudo env GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token \
     /opt/policygate/current/bin/policygate ha-status --json
   ```

### 常见预检失败速查

| 检查项 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| 权限不足（`NET_ADMIN` / `NET_RAW`） | 容器缺权限或非特权 LXC 未放行 | 检查 `docker-compose.gateway.yml` 能力项或 LXC 配置后重启网关 |
| 网卡缺失或不在同网段 | 两台宿主机网卡名不同或中转 VLAN 未起 | 统一两台宿主机的网卡名或补起 VLAN 子接口，核对子网 |
| 地址冲突（ARP Conflict） | 局域网里已有设备占用这个 VIP | 停掉冲突设备，或换一个 DHCP 池外的空闲 IP（如 `.250` → `.249`）重新保存并预检 |
| 对端心跳超时（UDP `5394`） | 防火墙挡了主备间 UDP `5394`，或配置未同步 | 两端放行对端固定 LAN IP 的 UDP `5394`，重新保存配置 |
| 主路由仲裁不可达 | 主路由 IP 填错或跨三层 | 改填与 LAN 同二层的主路由 IP（如 `192.168.1.1`） |
| 策略 / DNS / 模式不一致 | 备机还没补发策略、DNS 或网络模式不匹配 | 在网关池点「补发」，在「DNS 管理」点「同步至全部网关」 |

确认面板预检无 `fail` 项且 `ready_to_activate: true` 后进入 Phase 4。

---

## Phase 4 `[NEED_HUMAN]` — 启用高可用、单机灰度与切换演练

> **顺序要求**：`预检通过` → `启用高可用 (activate)` → `单机灰度 (192.168.1.100)` → `切换演练 (failover-test)` → `主路由全网切换`。未启用高可用前调 `failover-test` 会返回 HTTP `409`。

### 4.1 启用双机高可用

向用户确认预检结果和浮动 VIP 后，点 **「启用高可用」**（`POST /api/ha/activate`）：
- 面板在两端核对配置版本并启用高可用，主网关绑定全部浮动 VIP 并发送 3 次 GARP；
- **HTTP `409` 说明**：只有预检未通过的 `409` 会附带 `preflight` 报告（不改动现网）；并发锁或前置状态冲突的 `409` 只返回 `{ok: false, error}`；
- 如果启用中途失败且提示未确认两端释放 VIP，先点面板 **「重试停用并释放 VIP」**（`POST /api/ha/deactivate`）确认释放干净后再排查。

### 4.2 单台设备灰度（`192.168.1.100`）

**先不动全屋 DHCP 或全网 PBR**，只拿 1 台测试设备（`192.168.1.100`）验证浮动 VIP：
- **`side_router` 模式**：把测试设备的默认网关和 DNS 手动设为 `192.168.1.250`；
- **`pbr_return` 模式**：把主路由针对 `192.168.1.100` 的 PBR 下一跳改为 `10.0.0.250`（确认 PBR 源地址已同时排除 `192.168.1.2` 和 `192.168.1.3`），测试设备 DNS 设为 `192.168.1.250`。

`[AUTO]` 在测试设备跑 3 条验收命令（重点确认 UDP `:53` 回包源 IP 精确为 `192.168.1.250`，不是 `.2`）：

```bash
dig +time=2 @192.168.1.250 www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com
```

### 4.3 `[AUTO]` 运行切换演练（Failover Drill）

在主面板 **「双机高可用（浮动 VIP）」** 点 **「切换演练」**（或调用 `POST /api/ha/failover-test`，请求体 `{"revert_after_verify": true, "verify_timeout_sec": 8}`）：

1. 主网关主动让权，备用网关绑定全部浮动 VIP 并广播 GARP；
2. 面板向 LAN VIP `192.168.1.250:53` 发真实 UDP DNS 查询并探测备机 Clash API `/version`；
3. 验证通过后自动切回主网关并复测，返回 `ok`、`drill_passed`、`reverted`、`failover_ms` 和 `switchback_ms`；
4. **必须检查响应体和当前归属（别只看 HTTP 200）**：
   - 验证或切回失败时，接口仍可能返回 **HTTP `200`**，响应体为 `{"ok": false, "drill_passed": false, "reverted": false, "error": "..."}`；
   - 主网关本地 20 秒保护定时器**只有在没检测到健康活跃对端时**才会自动抢回；如果备机已经接管正常，系统会保留备机继续服务，避免双主；
   - **进入 Phase 5 的前提**：同时满足 `ok === true`、`drill_passed === true`、`reverted === true`，且 `GET /api/ha/status` 显示 `active_gateway_id === "gw-primary"`、主网关全部 VIP 均 `bound: true`。否则停止切流，先按 `error` 排查。

> **日常运维提示**：
> - **计划维护宿主机（切走 VIP）**：升级或重启宿主机前，在对应节点点 **「切走 VIP」**，或调 `POST /api/ha/drain`（请求体 `{"gateway_id": "gw-primary"}` 或 `{"gateway_id": "<STANDBY_ID>"}`）。该接口下发后即返回，**重启前务必在面板或 `GET /api/ha/status` 确认对端已上报 `online: true`、`state: "active"` 且全部 VIP `bound: true`**（正常主动交接通常 `< 1 秒`）。维护完调 `POST /api/ha/resume`（带同一 `gateway_id`）或点 **「恢复待命」**。
> - **默认不自动抢回**：故障切到备机后，顶栏会出现琥珀色 **「高可用已切备」** 提示；等主网关恢复且配置/DNS 同步后，在 **「实时总览」** 或 **「系统设置」** 点 **「切回主网关」**（`POST /api/ha/switchback`）。
> - **告警通知**：接入备机或启用高可用后，在 **「系统设置 → 主动异常通知」** 可勾选「高可用主备切换」「高可用切换防抖」「备用网关离线」。

---

## Phase 5 `[NEED_HUMAN]` — 主路由全网切换到浮动 VIP

单机灰度、演练结果（`ok && drill_passed && reverted`）和主网关归属都确认没问题后，向用户列出具体改动和回滚步骤，获确认后把主路由里的固定 IP 换成浮动 VIP（**路由器无需配置 VRRP**）：

| 原单机配置 | 替换为浮动 VIP | 适用模式 |
| :--- | :--- | :--- |
| DHCP DNS 服务器（`192.168.1.2`） | **`192.168.1.250`** | `side_router` / `pbr_return` |
| DHCP 默认网关（`192.168.1.2`） | **`192.168.1.250`** | 仅 `side_router` |
| PBR 策略路由下一跳（`10.0.0.2`） | **`10.0.0.250`** | 仅 `pbr_return` |
| PBR 源地址豁免（原仅排除 `192.168.1.2`） | **同时排除 `192.168.1.2` 和 `192.168.1.3`** | 仅 `pbr_return` |

各主流路由器的操作路径见对应指南：
[UniFi](routers/unifi.md) · [爱快 iKuai](routers/ikuai.md) · [OpenWrt](routers/openwrt.md) · [RouterOS v7](routers/routeros.md) · [OPNsense / pfSense](routers/opnsense.md) · [普通家用硬路由](routers/consumer-router.md)

---

## 回滚步骤（先切回主路由并确认租约，再停用高可用）

1. **先改回主路由和灰度设备，确认终端租约已更新（不要先停用高可用再改路由）**：
   - 退回单主网关：把主路由 DHCP DNS / 旁路由网关改回 `192.168.1.2`（`pbr_return` 同时把 PBR 下一跳改回 `10.0.0.2`），并把手动改过配置的灰度设备（如 `192.168.1.100`）还原；
   - 或直接全网直连：在主路由停用 PBR，把 DHCP 网关和 DNS 改回 `192.168.1.1`，同时还原灰度设备；
   - 让代表性终端重新获取 DHCP 租约，运行 `dig +short www.baidu.com` 和路由检查，**确认终端不再走 `192.168.1.250` / `10.0.0.250`** 后再做第 2 步。
2. **停用高可用并确认两端都已释放 VIP**：
   - 在面板 **「系统设置 → 双机高可用（浮动 VIP）」** 点 **「停用高可用」**（或调 `POST /api/ha/deactivate`）；
   - 调 `GET /api/ha/status` 确认 `config.enabled === false`，且**主备两端均在线、状态回到 `shadow_standby` / `disabled`、所有 `vip_bindings[].bound === false`**；
   - 如果有节点断连导致未确认释放，网络恢复后务必点 **「重试停用并释放 VIP」**（或重试 `POST /api/ha/deactivate`）直到两端确认释放；主网关原有的策略、节点和历史版本不受影响。

---

## 相关文档

- [README.md](../README.md) — 项目概览与多网关高可用特性
- [AI 助手辅助安装手册](INSTALL-BY-AGENT.md) — 单机部署、分离栈与初始化引导
- [图文组网、双容器分离与断网自救手册](NETWORKING-GUIDE.md) — 3 种组网模式与双网关浮动 VIP 拓扑
- [Linux 原生 systemd 手册](SYSTEMD-INSTALL.md) — 含 `--mode gateway` 独立备用网关安装
- [Agent 运维技能规范](../skills/policygate-ops/SKILL.md) — 包含 Workflow 6 多网关高可用流程
