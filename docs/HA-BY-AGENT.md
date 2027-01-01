# PolicyGate 双网关高可用（浮动 VIP）AI Agent 运维与演练手册

> **致通用 AI Agent**：本手册用于将已有单机 PolicyGate 原生网关（Docker 分离栈 / AIO / Linux `systemd`）扩展为 **主备双网关高可用集群（内置 PGHA 认证单播 UDP 选举协议 · 类 VRRP 浮动 VIP 机制 · 多网卡原子 VIP 组 · `IP_PKTINFO` `:53` DNS 源地址固定）**。请严格遵守 `[AUTO]` / `[NEED_HUMAN]` 边界：所有涉及宿主机内核参数、启用浮动 VIP、修改主路由 PBR/DHCP 的操作均须先经人类确认；**绝不在聊天或日志中回显任何令牌、密钥或订阅链接**。

![双机高可用浮动 VIP 拓扑图](assets/topology-ha-dual-gateway.svg)

---

## 核心设计保障

- **单内核内置 PGHA 选举（零外部 `keepalived`）**：基于内置 PGHA 认证单播 UDP `:5394`（HMAC-SHA256 鉴权）选举协议、Linux 浮动 VIP 绑定与 3 连发 GARP（Request + Reply），提供类 VRRP 的无感主备切换体验（不依赖也不与外部 RFC VRRP 协议设备互通），**无需安装或维护 `keepalived`**。
- **多网卡原子 VIP 组**：在多线 PBR（`pbr_return`）场景下，LAN VIP（`192.168.1.250/24`）与 Transit VIP（`10.0.0.250/24`）由同一选举状态机原子接管或回滚，杜绝 DNS 与中转网关分裂在两台宿主机。
- **L2 仲裁降低脑裂风险**：主备节点持续通过二层 ARP 探测主路由地址（如 `192.168.1.1`），连续失联 3 次自动退让 VIP，显著降低单侧网线脱落导致的脑裂风险（属二层连通性围栏机制，并非数学法定人数仲裁协议）。
- **常规热重载保护 + 优雅停机交接 + 默认不自动抢回**：策略发布或常规热重载期间进入保护窗口（默认 10 秒）保持 VIP 不切换；正常停机/维护排空优雅交接实测通常 `< 1 秒`，硬断电或进程强杀约 `3–4 秒`由对端接管；故障恢复后默认不自动抢回（`preempt=false`），由运维确认健康与配置同步后一键切回。
- **渐进式零影响接入**：备用网关新接入时默认处于 `disabled`（0 VIP 绑定），保存集群配置后进入 **影子热备（`shadow_standby`）**，仅同步策略与内置 DNS、不接管任何流量；完成 **13 类只读预检**、人工确认启用、单机灰度与可控切换演练前，现网主网关流量保持完全不受影响。

---

## Phase 0 `[NEED_HUMAN]` — 前置条件核对清单

在部署备用网关前，请先与用户确认以下条件（示例网段沿用全站约定，请替换为实际局域网地址）：

| 前置项 | 生产要求 | 示例值 |
| :--- | :--- | :--- |
| **同二层广播域** | 主备两台宿主机必须位于同一 L2 局域网段（`pbr_return` 模式还需同时接入同一中转 VLAN） | LAN `192.168.1.0/24`；Transit `10.0.0.0/24` |
| **3 个静态地址（每网段）** | 主网关固定 IP + 备用网关固定 IP + 1 个未分配的浮动 VIP（须避开 DHCP 地址池） | LAN：`.2` / `.3` / VIP `.250`<br>Transit：`.2` / `.3` / VIP `.250` |
| **宿主机权限与网络模式** | 容器须使用 `network_mode: host` 且具备 `NET_ADMIN`、`NET_RAW`、`NET_BIND_SERVICE`（`docker-compose.gateway.yml` 与原生 `systemd` 已默认配置） | 同机不与宿主机 `:53` 冲突 |
| **宿主内核参数** | 两台宿主机均已开启 `net.ipv4.ip_forward=1`、`rp_filter=0`（`side_router` 另须 `send_redirects=0`） | `/etc/sysctl.d/99-policygate.conf` |
| **防火墙放行** | 主备节点之间允许单播 UDP `5394` 互通；Panel 主机可访问备用网关控制口 TCP `9096` 与受保护的监控口 TCP `9095` | 仅限内网可信来源 |
| **主路由防环豁免** | `pbr_return` 模式下，主路由 PBR 源地址必须**同时排除主网关（`192.168.1.2`）与备用网关（`192.168.1.3`）** | 避免网关自身流量回环 |
| **NAS 宿主机建议** | 若在商业 NAS 上部署备用网关，优先选择 NAS 内置的**轻量级 Linux 虚拟机**（独立内核、可写 `/proc/sys`、稳定发送二层 GARP），避免宿主机定制网桥或权限受限 | Debian / Ubuntu 轻量 VM |

> **安全边界提示**：主备两台网关的 `network_mode`（`pbr_return` 或 `side_router`）、`proxy_engine` 与网卡命名（如 `eth0`、`eth0.90`）应保持一致，且两端版本须为支持双机高可用的 `v3.0+` 构建。若主面板仅监听 `127.0.0.1:8080`，后续可使用 WebUI 手动添加备用网关，无需强制放开面板局域网监听。

**⏸️ 检查点**：确认三组 IP 规划、网卡名及主备网络模式后进入 Phase 1。

---

## Phase 1 `[AUTO]` + `[NEED_HUMAN]` — 部署备用原生网关

根据备用宿主机的运行环境任选其一（**备用宿主机无需部署 `panel` 控制面**）：

### 方式 A：Docker 独立备用网关（`docker-compose.gateway.yml`）

> **镜像版本提示**：`docker-compose.gateway.yml` 默认回退标签仍指向历史单机镜像，直接执行 `up -d` 可能拉起不含 HA 能力的旧版本。请务必在 `.env.gateway` 中显式指定支持高可用的 `v3.0+` `GATEWAY_IMAGE`（或 `POLICYGATE_VERSION`），或在当前源码仓库目录使用 `--build` 本地构建镜像！

1. `[AUTO]` 在备用宿主机（`192.168.1.3`）克隆支持 HA 的仓库版本并生成 `0600` 控制令牌（**严禁打印令牌内容**）：
   ```bash
   umask 077
   mkdir -p ./secrets && chmod 700 ./secrets
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   ```
2. `[NEED_HUMAN]` 编写未追踪的 `.env.gateway`（切勿修改受追踪的 `docker-compose.gateway.yml`），对齐主网关的 `GATEWAY_NETWORK_MODE` 与网卡名，将 `GATEWAY_LAN_IP` 设为备用宿主机固定 IP（例如 `192.168.1.3`），并固定 `v3.0+` 镜像标签（或改用 `--build`）；向人类展示计划及回滚命令（`docker compose -f docker-compose.gateway.yml --env-file .env.gateway down`）获确认后启动：
   ```ini
   # .env.gateway 示例（按实际网络与版本调整；若源码本地构建可省略 GATEWAY_IMAGE）
   GATEWAY_IMAGE=ghcr.io/jsl9208/policygate-gateway:3.0.0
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
   # 方式 A1（使用已发布的 v3.0+ 镜像）：
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d
   # 方式 A2（从当前支持 HA 的源码目录本地构建）：
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d --build
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway ps
   ```
   > **Docker CLI 执行位置**：所有 `policygate gateway join`、`policygate ha-preflight` 与 `policygate ha-status` 命令均须通过 `docker exec policygate-gateway policygate ...` 在网关容器内执行（宿主机未安装二进制）。

### 方式 B：Linux 原生 `systemd` 备用网关（`--mode gateway`）

> **网络模式与二进制路径提示**：`policygate-systemd.sh install` 默认 `--gateway-network-mode none`，安装备用网关时必须显式传入与主网关一致的网络模式；安装后仅 `policygate-manage` 软链至 `/usr/local/bin/`，原生 CLI 命令须使用 `/opt/policygate/current/bin/policygate` 并传入 `GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token`（以及服务环境文件 `/etc/policygate/policygate.env`）。

1. `[AUTO]` 按 [systemd 部署手册](SYSTEMD-INSTALL.md) 校验 `v3.0+` Release 与 `SHA256SUMS` 后运行只读预检：
   ```bash
   sudo bash policygate-systemd.sh preflight --gateway-network-mode pbr-return
   # 若为单网口旁路由，改用：--gateway-network-mode side-router
   ```
2. `[NEED_HUMAN]` 确认内核参数、网络模式与 `:53` 监听范围后，仅安装数据面网关服务（不安装 `panel`）：
   ```bash
   # 多线 PBR 模式（与主网关一致）：
   sudo bash policygate-systemd.sh install --mode gateway \
     --gateway-network-mode pbr-return --pbr-gw 10.0.0.1

   # 单网口旁路由模式（与主网关一致）：
   sudo bash policygate-systemd.sh install --mode gateway \
     --gateway-network-mode side-router

   sudo policygate-manage status
   ```
   确认 `/etc/policygate/policygate.env` 中 `GATEWAY_LAN_IFACE`、`GATEWAY_LAN_IP`（设为 `192.168.1.3`）、`GATEWAY_TRANSIT_IFACE`（若为 PBR）与主网关拓扑对齐，并限制宿主机 TCP `9096` 与 `9095` 仅对面板主机开放。

---

## Phase 2 `[AUTO]` — 一次性 Join Token 无密钥接入与初始同步验收

### 2.1 通过 Join Token 将备用网关加入集群

1. 在主面板 **「系统设置 → 2. 代理网关与模板 → 多网关备用池 → 添加备用网关」** 生成一次性短效接入令牌（或由管理员调用 `POST /api/gateways/join-token`），令牌默认 10 分钟内单次有效、仅存内存。
2. `[AUTO]` 在备用宿主机通过标准输入传入令牌执行接入，避免令牌出现在进程命令行参数中（**不要在终端回显令牌**）：
   ```bash
   # 原生 systemd 宿主机（使用已安装二进制与 /etc/policygate/gateway-ctl.token）：
   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | sudo env \
     GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token \
     /opt/policygate/current/bin/policygate gateway join \
     --panel http://192.168.1.2:8080 \
     --ctl-url http://192.168.1.3:9096 \
     --api-url http://192.168.1.3:9095 \
     --name "备用网关 B" \
     --token-stdin --json

   # Docker 备用网关容器（在容器内执行）：
   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | docker exec -i policygate-gateway \
     policygate gateway join \
     --panel http://192.168.1.2:8080 \
     --ctl-url http://192.168.1.3:9096 \
     --api-url http://192.168.1.3:9095 \
     --name "备用网关 B" \
     --token-stdin --json
   ```
3. **核对返回的 JSON 结果**：
   - 记录面板动态生成的真实 **`gateway_id`**（形如 `gw-<随机后缀>`，下文统一记作 **`<STANDBY_ID>`**，**切勿硬编码猜测 ID**）；
   - 同时确认 **`initial_config_synced: true`** 与 **`initial_dns_synced: true`**；若任一项为 `false`，先在面板「系统设置 → 多网关池」点击行内 **「补发」** 并在「DNS 管理」点击 **「同步至全部网关」** 补齐。
   > **回环面板回退路径**：若主面板仅绑定 `127.0.0.1:8080`、备用宿主机无法直连，直接在主面板 WebUI 切换至 **「手动填写地址」** 标签页添加 `http://192.168.1.3:9096` 与对应控制令牌，再点击行内 **「补发」** 完成初始策略与内置 DNS 同步。

### 2.2 核验备用网关 Clash 监控接口可达（演练前必需）

> **重要**：`gateway join --api-url` 仅向面板登记地址；备用网关首次启动的引导配置默认仅在 `127.0.0.1:9095` 监听 Clash API，且 `join` 在初始配置同步前读取监控密钥。若面板无法通过 `api_url` 认证访问备用网关的 `/version`，后续切换演练会因监控探测失败而中止。

1. 在主面板 **「系统设置 → 2. 代理网关与模板 → 模板参数 / 网关覆盖」** 确认 `Clash API 监听地址` 允许面板访问（例如 `0.0.0.0:9095`）且已设置非空强密钥（并在宿主机防火墙限制 TCP `9095` 仅放行面板主机 IP），发布或对备用网关点击 **「补发」** 使监听地址与密钥同步落地。
2. 如在加入后才设置或更新监控密钥，在 **「系统设置 → 多网关池 → 备用网关 B → 编辑」** 中确认 `实时监控接口地址`（`http://192.168.1.3:9095`）与 `监控接口密钥` 一致。
3. `[AUTO]` 在主面板宿主机验证监控口鉴权可达（不打印密钥内容）：
   ```bash
   # 从面板宿主机只读探测备用网关 Clash API /version（替换实际密钥变量）：
   curl -fsS --max-time 3 -H "Authorization: Bearer ${STANDBY_CLASH_SECRET}" \
     http://192.168.1.3:9095/version
   ```

### 2.3 新接入备用网关独立 5 环验收

新接入的备用网关在保存 HA 集群配置前处于 **`disabled`** 状态（不会绑定任何 VIP）：

1. 在主面板 **「实时总览」** 顶部切换至 **「备用网关 B」**，点击 **「链路体检」**（或调用 `POST /api/diagnostics/run?gateway_id=<STANDBY_ID>`），确认启用的链路检查项均为 `ok`（其中未配置容器探针时的 `conn_agents`，以及 `side_router` 模式下的 `pbr_return` 返回 `skipped` 属正常，无需报错阻断）。
2. 在 **「DNS 管理」** 确认顶部徽标显示 **「多网关已同步」**；在 **「系统设置 → 多网关池」** 确认主备两台节点均显示 **「已同步」** 且内核版本一致。

---

## Phase 3 `[AUTO]` — 保存集群配置进入影子热备与 13 类只读预检

1. 在主面板 **「系统设置 → 2. 代理网关与模板 → 双机高可用（浮动 VIP）」** 填写：
   - **多网卡浮动 VIP 组**：
     - `side_router` 模式：添加 1 条 `LAN` 绑定（如 `eth0` → `192.168.1.250/24`）；
     - `pbr_return` 模式：添加 2 条绑定——`LAN`（`eth0` → `192.168.1.250/24`）与 `Transit`（`eth0.90` → `10.0.0.250/24`）。
   - **仲裁主路由 IP**：填入主路由 LAN IP（如 `192.168.1.1`，`pbr_return` 可追加 `10.0.0.1`）。
   - 保持 **「高级协议参数」** 默认值（UDP `5394`、1000/3000 ms、10 秒热重载保护、默认不自动抢回）。
2. 点击 **「保存高可用配置」**（对应 `PUT /api/ha/config`）：此时主备两台网关才同步集群配置并进入 **`shadow_standby`（影子热备）** 模式（仍绑定 `0` 个 VIP）。可通过 `GET /api/ha/status` 验证两端均上报 `online: true`、`state: "shadow_standby"`、`config_gen` 与 `config.revision` 一致。
3. 点击 **「运行预检 (13 类)」**（对应 `POST /api/ha/preflight`）。
   - **面板预检 vs 本机 CLI 预检的区别**：面板 `POST /api/ha/preflight` 会并发覆盖全部 **13 类预检项**（按节点和每条 VIP 绑定展开，包括跨节点策略/DNS/集群版本/网络模式/内核版本一致性检查，并输出 `ready_to_activate`）；宿主机本地 CLI `ha-preflight` 仅校验本机权限、网卡、ARP 冲突、本机 `:53`、仲裁与对端 UDP 心跳，**无法替代面板的跨节点一致性预检**。
4. 如需在宿主机终端做单机只读排查（注意 **`--peer` 必须填写对端节点 IP**：在主网关 `192.168.1.2` 上填 `--peer 192.168.1.3:5394`，在备用网关 `192.168.1.3` 上填 `--peer 192.168.1.2:5394`）：
   ```bash
   # Docker 宿主机（在主网关容器内执行示例；在备用容器内请将 --peer 改为 192.168.1.2:5394）：
   docker exec policygate-gateway policygate ha-preflight --json \
     --vip 192.168.1.250/24@eth0 \
     --vip 10.0.0.250/24@eth0.90 \
     --witness 192.168.1.1 \
     --peer 192.168.1.3:5394 \
     --network-mode pbr_return
   docker exec policygate-gateway policygate ha-status --json

   # 原生 systemd 宿主机（在主网关执行示例，加载网关服务环境；在备用网关请改 --peer 为 192.168.1.2:5394）：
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

### 常见预检失败类与修复速查

| 检查类 | 典型原因 | 修复方法 |
| :--- | :--- | :--- |
| 权限不足（`NET_ADMIN` / `NET_RAW`） | 容器缺少网络管理/二层报文能力或非特权 LXC 未放行 | 核对 `docker-compose.gateway.yml` 能力项或 LXC 配置后重启网关 |
| 网卡缺失或不在同网段 | 两台宿主机接口名不同或中转 VLAN 未起 | 统一两台宿主机的接口名（或创建对应 VLAN 子接口）并核对子网 |
| 虚拟地址冲突（ARP Conflict） | 局域网已有其他主机占用了所选 VIP | 换用 DHCP 池外的空闲地址（如 `.250` → `.249`）重新保存并预检 |
| 双向心跳超时（UDP `5394`） | 宿主机防火墙拦截了主备间 UDP `5394` 或影子配置未同步 | 在两台宿主机放行对端固定 LAN IP 的 UDP `5394` 并重新保存配置 |
| 仲裁不可达 | 仲裁主路由 IP 填写错误或跨三层路由 | 填写与 LAN 同二层的主路由地址（如 `192.168.1.1`） |
| 策略 / DNS / 模式不一致 | 备用网关尚未补发最新策略、DNS 重写或网络模式不匹配 | 在网关池点击「补发」并在「DNS 管理」点击「同步至全部网关」 |

**面板预检确认全部 13 类无 `fail` 项且 `ready_to_activate: true`** 后，方可进入 Phase 4。

---

## Phase 4 `[NEED_HUMAN]` — 启用高可用、单机灰度与可控切换演练

> **严格顺序**：`13 类预检通过` → `启用高可用 (activate)` → `单机灰度 (192.168.1.100)` → `可控切换演练 (failover-test)` → `主路由全网切换`。未启用高可用前直接调用 `failover-test` 会被服务端以 HTTP `409` 拒绝。

### 4.1 启用双机高可用

向用户确认预检摘要与浮动 VIP 地址后，点击 **「启用高可用」**（对应 `POST /api/ha/activate`）：
- 面板会在两端原子校验配置版本并激活 PGHA 选举，由主网关绑定全部浮动 VIP 并发送 3 连发 GARP；
- **HTTP `409` 响应说明**：仅因预检未通过被拒绝的 `409` 响应会附带 `preflight` 报告（且不改动现网状态）；其他并发锁/前置状态冲突类 `409` 仅返回 `{ok: false, error}`；
- 若激活过程中途出错且面板提示未能确认两端释放地址，务必先点击面板 **「重试停用并释放 VIP」**（`POST /api/ha/deactivate`）确认两端释放完毕，再排查重试。

### 4.2 单设备灰度验证（`192.168.1.100`）

**先不动全屋 DHCP 或全网 PBR**，仅在 1 台测试终端（`192.168.1.100`）验证浮动 VIP：
- **`side_router` 模式**：将该测试终端的默认网关与 DNS 手动指向 LAN VIP `192.168.1.250`；
- **`pbr_return` 模式**：将主路由针对 `192.168.1.100` 的 PBR 下一跳改为 Transit VIP `10.0.0.250`（确保主路由 PBR 源地址已同时排除 `192.168.1.2` 与 `192.168.1.3`），并将该测试终端的 DNS 设为 `192.168.1.250`。

`[AUTO]` 在测试终端执行 3 条验收命令（重点确认 UDP `:53` 响应源地址精确等于 `192.168.1.250`，不退化为主机 IP `.2`）：

```bash
dig +time=2 @192.168.1.250 www.baidu.com
curl -I --max-time 5 https://www.baidu.com
curl -I --max-time 5 https://www.google.com
```

### 4.3 `[AUTO]` 执行可控切换演练（Failover Drill）

在主面板 **「双机高可用（浮动 VIP）」** 点击 **「切换演练」**（或调用 `POST /api/ha/failover-test`，请求体 `{"revert_after_verify": true, "verify_timeout_sec": 8}`）：

1. 主网关主动让权，备用网关绑定全部浮动 VIP 并广播 GARP；
2. 面板向 LAN VIP `192.168.1.250:53` 发起真实 UDP DNS 探针并校验备用网关 Clash API `/version`；
3. 验收通过后自动切回主网关并再次核验，返回 `ok`、`drill_passed`、`reverted`、`failover_ms` 与 `switchback_ms`；
4. **必须核对返回值与实际归属（切勿只看 HTTP 200）**：
   - 演练验证或回切异常时，接口仍可能返回 **HTTP `200`**，但响应体为 `{"ok": false, "drill_passed": false, "reverted": false, "error": "..."}`；
   - 主网关本地 20 秒保护定时器**仅在未检测到健康活跃对端时**才自动自恢复；若备用网关已健康接管并正在提供服务，系统会优先保留活跃备用节点继续服务，不会强行双主抢回；
   - **进入 Phase 5 前硬门槛**：必须同时确认 `ok === true`、`drill_passed === true`、`reverted === true`，并通过 `GET /api/ha/status` 确认 `active_gateway_id === "gw-primary"` 且主网关所有 VIP 均 `bound: true`！否则立即停止切流，排查 `error` 原因。

> **日常运维提示**：
> - **计划维护宿主机（维护排空与归属核验）**：升级或重启某台宿主机前，在面板对应节点行点击 **「维护排空」**，或调用 `POST /api/ha/drain` 并携带明确节点 ID（`{"gateway_id": "gw-primary"}` 或 `{"gateway_id": "<STANDBY_ID>"}`）。`drain` 接口在下发排空指令后即返回，**重启宿主机前必须通过面板或 `GET /api/ha/status` 确认对端已上报 `online: true`、`state: "active"` 且全部 VIP `bound: true`**（正常优雅交接实测通常 `< 1 秒`）。维护完成后调用 `POST /api/ha/resume`（同样传入 `{"gateway_id": "<GATEWAY_ID>"}`）或点击 **「恢复参与」**。
> - **默认不自动抢回**：故障切至备用节点后，顶栏会显示琥珀色 **「高可用已切备」** 提示；确认主网关恢复健康且配置/DNS 均已同步后，在 **「实时总览」** 或 **「系统设置」** 点击 **「切回主节点」**（`POST /api/ha/switchback`）即可。
> - **主动通知**：接入备用网关或启用高可用后，在 **「系统设置 → 主动异常通知」** 中可勾选「高可用主备切换」「高可用频繁切换防抖」「备用网关离线」实时接收告警。

---

## Phase 5 `[NEED_HUMAN]` — 主路由全网切换至浮动 VIP

单机灰度、演练返回值（`ok && drill_passed && reverted`）与主节点实际归属均确认无误后，向用户展示具体改动与回滚步骤，获确认后在主路由将原单机固定 IP 替换为浮动 VIP（**路由器端无需配置任何热备/VRRP 协议**）：

| 原单机配置项 | 替换为浮动 VIP | 适用模式 |
| :--- | :--- | :--- |
| DHCP DNS 服务器（`192.168.1.2`） | **`192.168.1.250`** | `side_router` / `pbr_return` |
| DHCP 默认网关（`192.168.1.2`） | **`192.168.1.250`** | 仅 `side_router` |
| PBR 策略路由下一跳（`10.0.0.2`） | **`10.0.0.250`** | 仅 `pbr_return` |
| PBR 源地址豁免列表（原仅排除 `192.168.1.2`） | **同时排除 `192.168.1.2` 与 `192.168.1.3`** | 仅 `pbr_return` |

各主流路由器具体操作路径与避坑项请直接查阅对应指南：
[UniFi](routers/unifi.md) · [爱快 iKuai](routers/ikuai.md) · [OpenWrt](routers/openwrt.md) · [RouterOS v7](routers/routeros.md) · [OPNsense / pfSense](routers/opnsense.md) · [普通家用硬路由](routers/consumer-router.md)

---

## 一键回滚方案（先切回路由并验收租约，再停用并确认释放 VIP）

1. **先恢复路由器、静态灰度设备并核验终端租约（严禁先释放 VIP 再改路由）**：
   - 退回单主网关：在主路由将 DHCP DNS / 旁路由网关改回主网关固定 IP `192.168.1.2`（`pbr_return` 同步将 PBR 下一跳改回 `10.0.0.2`），并同步还原手动修改过 DNS/网关的灰度测试终端（如 `192.168.1.100`）；
   - 或紧急全网直连：在主路由停用 PBR 规则并将 DHCP 网关与 DNS 改回主路由 `192.168.1.1`，同样还原静态灰度设备配置；
   - 让代表性终端重新获取 DHCP 租约，执行 `dig +short www.baidu.com` 与路由/DNS 检查，**确认终端已不再依赖 `192.168.1.250` / `10.0.0.250`** 后再进入第 2 步。
2. **停用集群高可用并核验两端均已释放 VIP**：
   - 在面板 **「系统设置 → 双机高可用（浮动 VIP）」** 点击 **「停用高可用」**（或调用 `POST /api/ha/deactivate`）；
   - 调用 `GET /api/ha/status` 确认 `config.enabled === false`，且**主备两端均在线、状态回到 `shadow_standby` / `disabled` 且全部 `vip_bindings[].bound === false`**；
   - 若任一节点连接中断导致释放未确认，待连通恢复后务必点击面板 **「重试停用并释放 VIP」**（或重试 `POST /api/ha/deactivate`）直至两端均确认释放；现网主网关的策略、节点、历史与单机运行态均保持完好无损。

---

## 相关文档

- [README.md](../README.md) — 项目概览与多网关高可用特性
- [AI 助手辅助安装手册](INSTALL-BY-AGENT.md) — 单机部署、分离栈与初始化引导 Runbook
- [图文组网、双容器分离与断网自救手册](NETWORKING-GUIDE.md) — 3 种组网模式与双网关浮动 VIP 拓扑
- [Linux 原生 systemd 手册](SYSTEMD-INSTALL.md) — 含 `--mode gateway` 独立备用网关安装
- [Agent 运维技能规范](../skills/policygate-ops/SKILL.md) — 包含 Workflow 6 多网关高可用编排规则
