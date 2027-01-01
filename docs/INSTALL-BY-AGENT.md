# PolicyGate AI Agent 辅助安装操作手册（Runbook）

> **致通用 AI Agent（任意具备终端与文件读写能力的 AI 编程助手）**：当你被用户要求安装或接入 PolicyGate 时，请**严格遵循本手册的分阶段步骤、`[AUTO]` / `[NEED_HUMAN]` 边界与安全红线**执行，不得跳步、不得猜测网络参数、不得索取或回显任何敏感凭据。

---

## 给用户的「一句话启动提示词」

如需由通用运维 Agent / AI 编程助手协助完成安装或路由器对接，可直接载入标准化技能 [`skills/policygate-ops/SKILL.md`](../skills/policygate-ops/SKILL.md)，或将以下提示词（连同仓库地址或本地路径）发给助手：

```text
请先阅读当前仓库的 skills/policygate-ops/SKILL.md 与 docs/INSTALL-BY-AGENT.md，严格按照其中的 [AUTO] / [NEED_HUMAN] 标记和安全红线，分阶段引导我完成 PolicyGate 的环境预检、双容器分离栈（或 AIO）部署、对应路由器对接（参考 docs/routers/）和全链路验收。
```

---

## 适用边界与支持矩阵

v2.0 的三个镜像共用 Go 程序 `policygate`。默认不包含 Python、Node.js、Git、Perl、OpenSSH 客户端、OpenSSL 命令、curl 或 Mihomo。下面的检查命令在宿主机执行。若用户需要本地 Mihomo 校验，可为面板或 AIO 配置 `INCLUDE_MIHOMO=1` 后重建。

| 支持级别 | 部署方式与架构 | 说明与编排入口 |
| :--- | :--- | :--- |
| **推荐：双容器分离** | 方式一，`--role=panel`（约 24 MB）与 `--role=gateway`（含内置 `:53` DNS） | `docker-compose.stack.yml` + `.env.stack`。默认仅启动 `gateway` + `panel` 双容器，UDS + 令牌鉴权；单独重建 `panel`（保留 `--env-file .env.stack` + `--no-deps --force-recreate panel`）不中断转发和 DNS。外接 AdGuard Home 用 `--profile agh`，容器探针用 `--profile conn-agent`。 |
| 原生二进制 | Linux amd64 / arm64，systemd | [无 Docker 部署与验收](SYSTEMD-INSTALL.md)。默认 gateway 与 panel 分离，也可选 AIO，或使用 `--mode gateway` 仅部署备用网关。 |
| 独立备用网关 | Docker 备用节点，`--role=gateway` | `docker-compose.gateway.yml`。用于双机高可用备用宿主机，无需部署面板，完整步骤见 [双网关高可用运维手册](HA-BY-AGENT.md)。 |
| 单容器 | AIO，`--role=aio`，约 120 MB | `docker-compose.aio.yml` + `.env.aio`。两个常驻进程（PolicyGate 和 sing-box 1.14.9），进程内控制无需网关令牌，内置 Go DNS 监听 TCP/UDP `:53`。容器重启期间转发与 DNS 均中断。 |
| 外部网关 / 纯订阅 | 方式二，`--role=panel` | `docker-compose.yml`。使用纯 Go SSH 接入 OpenWrt / Linux（`legacy_ssh`），或仅提供订阅（`client_only`）。 |
| 暂不支持 | FakeIP 静态路由、纯 Mihomo 透明代理主网关 | 原生网关采用 RealIP。 |

---

## Agent 执行契约与安全红线（必读）

### 标记约定
- **`[AUTO]`**：Agent 可在获得本任务授权后直接执行（只读探测、本地目录准备、生成随机本地令牌文件但不回显内容、编写未追踪的 `.env.aio` / `.env.stack` / `docker-compose.override.yml`、容器构建启动、健康检查与只读诊断 API 调用）。
- **`[NEED_HUMAN]`**：Agent **必须在此暂停**，向用户输出清晰的问题清单、浏览器操作指引或精确的变更方案与回滚命令，**等待用户明确回复确认后**才能继续下一步。

### 五条不可逾越的安全与工程红线
1. **绝不在聊天中收集敏感凭据**：**禁止**要求用户在对话中粘贴外部订阅 URL、AdGuard Home 账号密码、`clash_api.secret`、UniFi API Key、爱快（iKuai）账号密码/令牌、OpenWrt SSH 密码或私钥、华硕路由器 SSH 凭据/私钥或 WebUI 密码、`ADMIN_TOKEN`、`ADMIN_AUTH_TOKEN` 或 SSH 私钥原文。管理员令牌由用户在宿主机私有环境文件中设置，其他凭据由用户在网页端直接填写。
2. **绝不泄露或提交机密文件**：**禁止**在终端输出、日志、`echo`、`cat` 回显或 `git add` 中包含 `secrets/` 目录下的任何文件（含 `secrets/gateway-ctl.token`）、`.env`、`.env.aio` 或 `.env.stack` 的敏感内容。
3. **绝不修改受 Git 追踪的 Compose 文件**：**禁止**修改 `docker-compose.yml`、`docker-compose.aio.yml` 或 `docker-compose.stack.yml`。如需自定义端口映射、额外网络或挂载卷，**必须**通过未追踪的 `.env` / `.env.aio` / `.env.stack` 或 `docker-compose.override.yml` 实现，保持仓库工作区干净。
4. **网络/路由变更前必须先展示方案并获确认**：在对宿主机 `sysctl`、路由器 PBR/Exclude NAT、`extras/pbr-return` 或任何防火墙规则执行写入前，**必须**先展示完整配置内容以及**精确回滚命令**，取得用户明确同意后方可执行。
5. **绝不猜测网络参数与凭据**：**禁止**凭空猜测局域网 IP、端口、VLAN 接口名（如 `eth0.90` / `br0-lan.90`）、SSH 用户名或服务重启命令——必须先通过 Phase 0 询问用户，或通过 Phase 1 只读探测核实。

---

## Phase 0 `[NEED_HUMAN]` — 环境摸底提问模板

Agent 接手任务后，第一步向用户发送如下精简问卷（若用户已在初始指令中说明部分信息，仅追问缺失项）：

> 请确认以下基础环境信息（**请勿在聊天中发送任何密码、密钥或外部订阅链接**）：
>
> 1. **部署方式**：你计划采用哪一种？
>    - **Linux 原生二进制**（Debian / Ubuntu VM 或 LXC，systemd 托管双服务或 AIO）
>    - **方式一（推荐 · 双容器分离）**：`docker-compose.stack.yml`（默认仅 `gateway` + `panel`，内置 `:53` DNS，免 SSH，支持无断流升级 `panel`；外接 AdGuard Home 按需追加 `--profile agh`）
>      - 1A. 主路由 PBR + Exclude NAT 模式（`pbr_return`）
>      - 1B. 单网卡标准旁路由模式（`side_router`）
>    - **单容器 AIO**（`docker-compose.aio.yml`，单容器双进程；允许宿主网络权限和维护重启期间转发/DNS 中断吗？TCP/UDP `:53` 能否仅向可信客户端开放？）
>      - AIO-A. 主路由 PBR + Exclude NAT 模式（`pbr_return`）
>      - AIO-B. 单网卡标准旁路由模式（`side_router`）
>    - **方式二（兼容）**：仅部署控制面（`docker-compose.yml`），对接已有网关或纯客户端模式
>      - 2A. 主路由 PBR + 已有 OpenWrt `momo` / `sing-box 1.12.x`（`pbr_router` + `legacy_ssh`）
>      - 2B. 传统旁路由 + 已有 `sing-box 1.12.x`（`side_router` + `legacy_ssh`）
>      - 2C. 仅多端订阅与外部订阅整合，无透明代理网关（`client_only`）
> 2. **宿主机与主路由信息**：Docker 宿主机（或非特权 LXC）的局域网 IP、管理端口（默认 `8080`）、局域网网段（例如 `192.168.1.0/24`）、LAN 网卡名（例如 `eth0`），以及主路由品牌/系统（UniFi / 爱快 / OpenWrt / RouterOS / OPNsense / 家用硬路由）？宿主机是否无本地浏览器（无头环境）？
> 3. **网络拓扑参数（按所选方式回复）**：
>    - 若选 **方式一 `1A`** 或 **AIO-A**（`pbr_return`）：请提供 Transit VLAN 接口名与主路由中转网关 IP（例如 `eth0.90` / `10.0.0.1`），以及使用默认内置 `:53` DNS 还是外接 AdGuard Home（`--profile agh`）。
>    - 若选 **方式一 `1B`** 或 **AIO-B**（`side_router`）：确认 LAN 网卡名，以及使用默认内置 `:53` DNS 还是外接 AdGuard Home。
>    - 若选 **方式二 `2A`/`2B`**：请提供已有网关的局域网 IP 与 Clash API 端口（常见 `9095`），以及是否启用内置 SSH 密钥管理与 `extras/pbr-return`。

**⏸️ 检查点**：等待用户回复后进入 Phase 1。

---

## Linux systemd 独立流程

选择原生二进制时，用以下步骤替代后续 Docker 安装和升级步骤。路由器联调仍按同一安全红线执行。

1. `[AUTO]` 按 [systemd 手册](SYSTEMD-INSTALL.md)核对 Release 与 SHA256 后执行 `sudo bash policygate-systemd.sh preflight`。记录架构、LXC 网络权限和 53 端口占用进程，提供 `--disable-dns` 选项。
2. `[NEED_HUMAN]` 说明 sysctl、DNS 监听范围及回退计划。确认后执行 `sudo bash policygate-systemd.sh install --mode stack`，从 `none` 起步。只报告 `sudo policygate-manage status` 和面板原生网关连接测试结果，禁止回显环境文件或令牌。
3. 分离模式仅升级面板用 `sudo policygate-manage upgrade --panel-only`，前后比对网关 PID。全栈升级、手动 `rollback` 或卸载须安排维护窗口。卸载用 `uninstall --keep-data`，不得自动清理策略数据。
4. 如需为双机高可用部署独立备用网关，在第二台宿主机按主网关同一网络模式执行 `sudo bash policygate-systemd.sh install --mode gateway --gateway-network-mode side-router`（或 `--gateway-network-mode pbr-return --pbr-gw <主路由中转IP>`），随后按 [双网关高可用 AI Agent 运维手册](HA-BY-AGENT.md) 使用 `/opt/policygate/current/bin/policygate` 完成 Join Token 接入、13 类预检与可控切换演练。

## Phase 1 `[AUTO]` — 只读环境预检

Agent 根据 Phase 0 获得的路径，在宿主机执行**纯只读**预检（不得修改系统状态）：

1. **检查 Docker 与 Compose 环境（所有方式）**：
   ```bash
   docker --version
   docker compose version
   docker info >/dev/null && echo "Docker daemon OK"
   ```
2. **检查管理端口占用（所有方式，默认 `8080`）**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   PORT="${PORT##*:}"
   if command -v ss >/dev/null 2>&1 && ports=$(ss -lntu); then
     printf '%s\n' "$ports" | grep ":${PORT}[[:space:]]" || true
   elif command -v netstat >/dev/null 2>&1 && ports=$(netstat -lntu); then
     printf '%s\n' "$ports" | grep ":${PORT}[[:space:]]" || true
   else
     echo "ss/netstat unavailable; verify ports manually" >&2
   fi
   ```
3. **AIO 和方式一的只读预检**：
   ```bash
   uname -r
   lsmod 2>/dev/null | grep -E 'nf_tables|nft_tproxy|nf_tproxy_ipv4|nf_conntrack' || true
   ip -4 -o addr show
   sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.all.send_redirects 2>/dev/null || true
   if command -v ss >/dev/null 2>&1 && ports=$(ss -lntu); then
     printf '%s\n' "$ports" | grep -E ':(53|1053|3000|7890|7895|9095)[[:space:]]' || true
   elif command -v netstat >/dev/null 2>&1 && ports=$(netstat -lntu); then
     printf '%s\n' "$ports" | grep -E ':(53|1053|3000|7890|7895|9095)[[:space:]]' || true
   else
     echo "ss/netstat unavailable; verify ports manually" >&2
   fi
   ```
   > 若宿主机 `:53` 被 `systemd-resolved` 占用，或 `ip_forward=0` / `send_redirects=1`（`side_router` 模式必须为 `0`），记录阻塞项并在变更前经用户确认处理（详见 [原生网关栈指南·第 2.1 节](NATIVE-GATEWAY-STACK.md#21-宿主机前置条件)）。
4. **方式二（对接已有外部网关）专属只读预检**：
   ```bash
   curl -sS --connect-timeout 5 -o /dev/null -w "HTTP %{http_code}\n" "http://<GATEWAY_IP>:<CLASH_PORT>/version" || echo "Clash API unreachable"
   ```
   > 首次切管前返回 `HTTP 401` 属正常（旧配置启用了鉴权密钥）；若已有只读免密 SSH，可按需只读探测 `/etc/init.d/momo` 与 `sing-box version`，**严禁**打印远端完整配置文件。

Agent 向用户汇报 Phase 1 预检摘要；若 AIO 或方式一需修改宿主机 `/etc/sysctl.d/99-policygate.conf` 或关闭 `systemd-resolved` stub listener，先展示命令与回滚方法并等待 `[NEED_HUMAN]` 确认后再执行。

---

## Phase 2 `[AUTO]` — 准备目录、启动与接口冒烟

### 已有 v1.x 部署

`[NEED_HUMAN]` 确认维护窗口、备份及回滚方案后，按[原地升级](INSTALL-MANUAL.md#原地升级)保留 `./data`、`./secrets` 和原令牌。自定义旧面板的本地覆盖文件应在 `build` 下显式设置 `target: panel`。首次启动自动从 `/data/.git` 导入 `/data/history/`，保留旧 SHA 和 `singbox-momo-overlay.json`。核对历史、统计和原订阅后进入验收，跳过新装初始化和首次发布。

### 单容器 AIO

先确认宿主机防火墙已将 TCP/UDP `:53` 限于可信客户端。需要变更防火墙或路由时按红线 4 等待 `[NEED_HUMAN]`。容器使用宿主网络，仅增加 `NET_ADMIN`、`NET_RAW` 和 `NET_BIND_SERVICE`。首次启动保持 `GATEWAY_NETWORK_MODE=none` 与端口空闲。

#### `.env.aio` 关键参数对照

| 变量 | Phase 2 首次启动 | Phase 4 启用透明转发（AIO-A `pbr_return` / AIO-B `side_router`） |
| :--- | :--- | :--- |
| `POLICYGATE_PORT` | `8080`（或自定义端口） | 同左 |
| `SUB_BASE_URL` | `http://<LAN_IP>:8080`（客户端可达地址） | 同左 |
| `GATEWAY_NETWORK_MODE` | `none`（不动宿主路由） | `pbr_return`（AIO-A）或 `side_router`（AIO-B） |
| `GATEWAY_LAN_IFACE` | `auto` 或实际网卡（如 `eth0`） | 明确填写 LAN 网卡名（如 `eth0`） |
| `GATEWAY_LAN_SUBNET` | 可先留空 | LAN 网段（如 `192.168.1.0/24`） |
| `GATEWAY_LAN_IP` | 可先留空 | 宿主机 LAN IP（如 `192.168.1.2`） |
| `GATEWAY_TRANSIT_IFACE` | 留空 | AIO-A 填 Transit 网卡（如 `eth0.90`）；AIO-B 留空 |
| `GATEWAY_PBR_GW` | 留空 | AIO-A 填主路由中转网关 IP（如 `10.0.0.1`）；AIO-B 留空 |
| `GATEWAY_INTERCEPT_EXT_DNS` | Phase 4 切入接管时的默认项（`1`）；Phase 2 为 `none` 时数据面直接退出，不安装防火墙劫持 | `1`（切入后兜底终端硬编码外部 `:53` DNS） |
| `GATEWAY_DNS_PORT` | Phase 4 切入接管时的默认项（留空）；Phase 2 为 `none` 时不生效 | 留空（或 `53`）且启用内置 DNS 时同时劫持 **UDP/TCP `:53`** 至内置 `:53`；显式设 `GATEWAY_DNS_PORT=1053` 时仅劫持 **UDP `:53`** 直转 `sing-box :1053`（如绕过内置 DNS 或关闭内置 DNS 对接外部 AGH） |

> **内置 Go `:53` DNS、迁移设置优先级与外部 AdGuard Home 注意**：
> - `DNS_PROVIDER=auto` 按是否配置了有效的 AdGuard Home URL（来自 `secrets/agh.env` 或 `AGH_URL`）判断，而非仅凭 `agh.env` 文件存在。
> - 若保留或迁移既有 `./data` 与 `./secrets`，`secrets/runtime_settings.json` 中已保存的 `dns_provider` 和 `sub_fetch_proxy` 会覆盖 `.env.aio` 环境变量默认值；启动后务必在 **「系统设置」** 或调用 `GET /api/dns/config` 核对实际生效的 DNS Provider 并按需切换（切勿误以为仅修改 `.env.aio` 即可覆盖已保存的运行时设置）。
> - 若同机已有外部 AdGuard Home 占用宿主机 `:53`，必须在 `.env.aio` 设置 `GATEWAY_BUILTIN_DNS_ENABLED=0`（Phase 4 切入时按需设置 `GATEWAY_DNS_PORT=1053`），避免 `:53` 端口冲突。

> **无头宿主机（无本地浏览器）面板访问二选一**：
> - **方式 A（推荐，保持 `PANEL_BIND_IP=127.0.0.1`）**：在操作端执行 `ssh -L 8080:127.0.0.1:8080 <host>` 转发后，在本机浏览器访问 `http://127.0.0.1:8080`。注意：仅绑定 `127.0.0.1` 时局域网客户端也无法直接访问该地址拉取 `/sub` 订阅，如需向局域网提供订阅须配合反向代理/转发，或改用方式 B 绑定局域网 IP。
> - **方式 B（`[NEED_HUMAN]` 局域网直连）**：由用户在宿主机 `.env.aio` 自行设置强随机 `ADMIN_TOKEN`（禁止粘贴到聊天中）并将 `PANEL_BIND_IP=<LAN_IP>`（或 `0.0.0.0`）配合防火墙限源，再从局域网浏览器打开 `http://<LAN_IP>:8080` 登录。

1. **初始化目录并启动**（`--build` 会拉取基础镜像与 GitHub 官方 `sing-box` Release 并校验 SHA256；若拉取超时或失败，先检查 Docker 代理或镜像加速配置）：
   ```bash
   umask 077
   mkdir -p data secrets && chmod 700 secrets
   cp -n .env.aio.example .env.aio
   # 按 Phase 0 写入非敏感参数（首次启动保持 GATEWAY_NETWORK_MODE=none）
   docker compose --env-file .env.aio -f docker-compose.aio.yml config -q
   # 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
   docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --wait
   # 如需本地源码构建，改用：docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --build --wait
   ```
2. **AIO 启动验收（就绪探针、双进程、`:53` 监听与本机解析）**：
   ```bash
   # 优先使用容器内建探针（自动按容器实际 PANEL_LISTEN 探测 /health?ready=1，兼容自定义端口与仅 LAN 绑定）
   docker exec policygate policygate healthcheck
   # 如需从宿主机直接 curl，显式替换为 .env.aio 中的 <PANEL_BIND_IP>:<POLICYGATE_PORT>（仅绑定 127.0.0.1 或 0.0.0.0 时才可用 127.0.0.1）：
   # curl -fsS "http://<PANEL_BIND_IP>:<POLICYGATE_PORT>/health?ready=1" && echo ""
   # 确认仅有两个常驻进程：policygate --role=aio 与 sing-box
   docker top policygate
   docker exec policygate sing-box version
   # 确认宿主机 TCP/UDP :53 监听与本机解析（未禁用内置 DNS 时）
   if command -v ss >/dev/null 2>&1 && ports=$(ss -lntu); then
     printf '%s\n' "$ports" | grep ':53 ' || true
   elif command -v netstat >/dev/null 2>&1 && ports=$(netstat -lntu); then
     printf '%s\n' "$ports" | grep ':53 ' || true
   else
     echo "ss/netstat unavailable; verify ports manually" >&2
   fi
   dig +short +time=2 @127.0.0.1 example.com || nslookup example.com 127.0.0.1
   ```
   确认 `policygate healthcheck` 返回 0、`sing-box version` 为 `1.14.9`，且 `docker top policygate` 仅显示 `policygate --role=aio` 与 `sing-box` 两个常驻进程。

### 方式一：启动双容器分离原生 `sing-box` 网关栈（推荐）

1. **初始化目录与 `0600` 控制面令牌（严禁回显令牌内容）**：
   ```bash
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   if [ ! -f ./secrets/gateway-ctl.token ]; then
     openssl rand -hex 32 > ./secrets/gateway-ctl.token
     chmod 600 ./secrets/gateway-ctl.token
   fi
   cp -n .env.stack.example .env.stack
   ```
   根据 Phase 0 确认的非敏感网络参数（`SUB_BASE_URL`、`GATEWAY_NETWORK_MODE`、`GATEWAY_LAN_IFACE`、`GATEWAY_LAN_SUBNET`、`GATEWAY_LAN_IP`、`GATEWAY_TRANSIT_IFACE`、`GATEWAY_PBR_GW`、`GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS`、`POLICYGATE_PORT`）写入 `.env.stack`（不改动受追踪的 `docker-compose.stack.yml`）。默认开启内置 `:53` DNS（`GATEWAY_BUILTIN_DNS_ENABLED=1`、`AGH_URL=`）；仅在需要外接 AdGuard Home 时设置 `GATEWAY_BUILTIN_DNS_ENABLED=0`、`GATEWAY_DNS_PORT=1053`、`AGH_URL=http://host.docker.internal:3000` 并追加 `--profile agh`。
2. `[NEED_HUMAN]` 若启用透明转发，先展示宿主路由和防火墙变更及回滚命令，获确认后再**校验并启动双容器分离栈**：
   ```bash
   docker compose -f docker-compose.stack.yml --env-file .env.stack config -q
   docker compose -f docker-compose.stack.yml --env-file .env.stack config --services   # 确认默认仅 gateway 与 panel
   # 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
   # 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
   ```
   > 如用户明确启用外接 AdGuard Home 或容器归因探针，分别追加 `--profile agh` / `--profile conn-agent`。
3. **验证权限边界、健康检查与无断流升级能力**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   PORT="${PORT##*:}"
   for i in $(seq 1 24); do
     if curl -fsS "http://127.0.0.1:${PORT}/health"; then echo ""; break; fi
     sleep 5
   done
   docker compose -f docker-compose.stack.yml --env-file .env.stack ps
   docker inspect --format 'panel: Privileged={{.HostConfig.Privileged}} CapDrop={{.HostConfig.CapDrop}} CapAdd={{.HostConfig.CapAdd}}' policygate-panel
   ```
   > **日常控制面零断流升级**（务必保留 `--env-file .env.stack` 与任何自定义 `-f` 覆盖文件；指定其他版本可用 `PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag>` 或预先写入 `.env.stack`，本地源码构建用 `--build`）：
   > ```bash
   > PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
   >   docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
   > PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
   >   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel
   > ```
   > **存量 3+1（外接 AGH）升级二选一**：继续使用 AGH 请在整栈命令追加 `--profile agh`；若改用内置 `:53` DNS 精简为 2 容器，先停并删旧 `dns` 容器释放 `:53`，在 `.env.stack` 设 `GATEWAY_BUILTIN_DNS_ENABLED=1` 并清空 `AGH_URL`，再拉起 `gateway` + `panel` 并在面板「系统设置」切换 DNS 提供商。从 AIO 无损迁移至双容器分离部署见 [`skills/policygate-ops/SKILL.md`](../skills/policygate-ops/SKILL.md) 与 [图文组网手册](NETWORKING-GUIDE.md#34-单容器-aio-无损迁移至双容器分离部署)。

### 方式二：启动单容器控制面（兼容模式）

默认端口映射会监听所有宿主地址。首次安装先用 `.env` 内的 `POLICYGATE_PORT=127.0.0.1:8080` 限制管理入口，或由用户配置管理员令牌、HTTPS 和访问控制。以下探测仅使用端口号。

1. **初始化目录并启动**：
   ```bash
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   # 默认用 GHCR 2.7.0 面板镜像，免编译。
   docker compose config -q && docker compose up -d
   # 如需本地源码构建，改用：docker compose up -d --build
   ```
   > 需修改端口或挂载时使用 `.env`（`POLICYGATE_PORT=...`）或未追踪的 `docker-compose.override.yml`（替换 `ports:` 使用 `ports: !override`），切勿编辑 `docker-compose.yml`。
2. **等待健康检查通过**：
   ```bash
   PORT="${POLICYGATE_PORT:-8080}"
   PORT="${PORT##*:}"
   for i in $(seq 1 24); do
     if curl -fsS "http://127.0.0.1:${PORT}/health"; then echo ""; break; fi
     sleep 5
   done
   docker compose ps
   ```

### 通用只读接口冒烟

根据实际绑定地址与端口调整探测 URL（`docker compose --env-file` 不会把环境文件变量导出到当前宿主机 shell；仅当绑定 `127.0.0.1` 或 `0.0.0.0` 时才可用 `127.0.0.1`）。若启用管理员鉴权，匿名访问受保护 API 应返回 401，由用户登录后确认状态。不要打印令牌或完整配置。

```bash
PORT="${POLICYGATE_PORT:-8080}"
PORT="${PORT##*:}"
curl -fsS "http://127.0.0.1:${PORT}/api/setup/status" && echo ""
curl -fsS "http://127.0.0.1:${PORT}/api/features" && echo ""
curl -fsS "http://127.0.0.1:${PORT}/api/status" && echo ""
```

未启用鉴权时确认全部返回 HTTP `200` 与脱敏 JSON（方式一的 `/api/status` 应显示 `"driver_name": "native_agent"`、`"ssh_available": false`、`"control_available": true`）。

---

## Phase 3 `[NEED_HUMAN]` — 网页端 4 步初始化引导与首次发布

容器健康启动后，Agent **不得代填敏感凭据**，而是引导用户打开管理面板：
- 宿主机有本地浏览器：直接打开 `http://127.0.0.1:8080`（或已配置的 HTTPS 入口）。
- 无头宿主机（二选一）：(1) 在操作端执行 `ssh -L 8080:127.0.0.1:8080 <host>` 后打开 `http://127.0.0.1:8080`（仅绑定 `127.0.0.1` 时局域网客户端无法直连该地址拉取 `/sub`，需配合反向代理/转发或改绑局域网 IP）；或 (2) `[NEED_HUMAN]` 由用户在 `.env.aio` 设置 `ADMIN_TOKEN` 与 `PANEL_BIND_IP=<LAN_IP>`（或 `0.0.0.0`）并限源重启后，在局域网浏览器打开 `http://<LAN_IP>:8080` 登录。

- **若为单容器 AIO（Phase 2 以 `GATEWAY_NETWORK_MODE=none` 启动后）**：
  1. **第 1 步**：选择目标运行模式（AIO-A 选 `pbr_router`，AIO-B 选 `side_router`），确认局域网可达的 `SUB_BASE_URL`。
  2. **第 2 步**：选择 **「内置原生 `sing-box` 网关（推荐，免 SSH）」** → 点击 **「一键探测原生网关」**，核对控制端点为 `in-process`（无需网关控制令牌），在向导或「系统设置」保存原生网关 Overlay。
  3. **第 3 步**：向导第 3 步仅提供可选的 AdGuard Home 连接配置（不展示内置 DNS 状态）。若使用内置 Go DNS（`:53` → `127.0.0.1:1053`），直接跳过此步，完成向导后在「DNS 管理」/「系统设置」或 `GET /api/dns/config` 核对实际生效的 Provider（保留旧 `./secrets` 时确认未被 `secrets/runtime_settings.json` 或有效 AGH URL 覆盖）；若外接独立 AdGuard Home，则可在此步填写并测试 AGH 地址（同机共用 `:53` 时仍须保持 `GATEWAY_BUILTIN_DNS_ENABLED=0`）。
  4. **第 4 步**：添加外部订阅或自建节点，完成向导后前往 **「预演与发布」** 运行预演校验并勾选「发布后立即重载代理网关」原子推送生效；若为保留已有线上 `./data` 卷的升级/迁移场景，面板提示未同步时可直接点击 **「网关未同步 · 重新下发」**（`POST /api/publish/reapply?sha=<commit_sha>`）重新下发已发布制品而无需改动草稿。完成后进入 Phase 4 切换透明转发。
  - **本机拉取代理提示**：AIO 内置 `sing-box` 在 `127.0.0.1:7890` 监听本地 mixed 代理，但首次冷启动阶段的 `bootstrap-config.json` 仅有 `direct` 出站；需先导入节点并发布含有效代理出站与分流规则的策略后，再在 `.env.aio` 设置 `SUB_FETCH_PROXY=http://127.0.0.1:7890` 或在「系统设置 → 拉取代理」配置（注意：系统设置保存到 `secrets/runtime_settings.json` 的 `sub_fetch_proxy` 优先于环境变量），即可让规则集索引刷新、外部订阅拉取与发布前远端 URL 校验经本机网关代理完成（尤其适用于宿主机直连 GitHub 受限或规则集下载切换代理出口且未配 `gh_proxy` 的场景）。
- **若为方式一（双容器分离原生网关栈）**：
  1. **第 1 步**：选择对应运行模式（`pbr_router` 或 `side_router`），确认 `SUB_BASE_URL`。
  2. **第 2 步**：选择 **「内置原生 `sing-box` 网关（推荐，免 SSH）」** → 点击 **「从网关自动探测」** 通过 UDS `/v1/info` 自动读取 `sing-box` 版本与端口，保存并下一步。
  3. **第 3 步**：默认双容器内置 `:53` DNS 已生效，直接跳过并在完成后进入「DNS 管理」核对状态与备用上游；若显式启用了 `--profile agh`，在此步配置 AdGuard Home 地址并测试。
  4. **第 4 步**：添加外部订阅或自建节点，完成向导后前往 **「预演与发布」** 运行预演校验并勾选「发布后重载网关」直接原子推送生效。
- **若为方式二（对接已有外部网关）**：
  1. **第 1 步**：选择 `pbr_router` / `side_router` / `client_only` 并确认 `SUB_BASE_URL`。
  2. **第 2 步**：选择 **外部 OpenWrt `momo`** 或 **外部通用 Linux `sing-box`**，填入网关 IP，按需通过「一键生成 SSH 密钥」→ 网关粘贴授权命令 →「一键检测并自动匹配」完成对接。
  3. **第 3–4 步**：按需配置 AdGuard Home 与外部订阅，完成向导后执行**首次两步切管**（先取消勾选「发布后重载网关」发布一次 → 复制 `sing-box (代理网关)` 链接填入外部网关手动重载一次 → 后续日常发布直接勾选重载）。

**⏸️ 检查点**：等待用户回复「已完成初始化与发布」后继续。若无需变更网络模式、配置主路由 PBR 或部署 `extras/pbr-return`，直接进入 Phase 5。

---

## Phase 4 `[NEED_HUMAN]` + `[AUTO]`（可选）— 主路由 PBR Exclude NAT 与回程配置

- **AIO（AIO-A `pbr_return` / AIO-B `side_router`）**：
  1. 对照 Phase 2 `.env.aio` 参数表核对 `GATEWAY_NETWORK_MODE`、网卡、网段、IP 与 DNS 劫持项，向用户完整展示即将写入 `.env.aio` 的非敏感参数、宿主路由/防火墙影响及回滚命令（改回 `GATEWAY_NETWORK_MODE=none` 重建，或在主路由停用 PBR）。
  2. 获 `[NEED_HUMAN]` 明确确认后，更新 `.env.aio` 并执行 `docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --wait`。
  3. AIO-A（`pbr_return`）由 `[NEED_HUMAN]` 在主路由仅对 1 台测试终端配置指向本机 Transit IP 的 PBR 与 Exclude NAT；AIO-B（`side_router`）仅在 1 台测试终端将网关与 DNS 指向本机 LAN IP。单机验证通过后再放量，避免全网直接切换。
- **方式一 `pbr_return` / `side_router` 模式**：数据面规则已由原生 `gateway` 容器自动管理，**无需**部署 `extras/pbr-return`；对照用户路由器品牌直接参考对应的分步指南（[UniFi](routers/unifi.md) · [爱快](routers/ikuai.md) · [OpenWrt](routers/openwrt.md) · [RouterOS](routers/routeros.md) · [OPNsense](routers/opnsense.md) · [家用硬路由](routers/consumer-router.md)），先向用户展示变更方案与完整回滚步骤（含 DNS 恢复），获 `[NEED_HUMAN]` 确认后仅对 1 台测试终端完成金丝雀验收（灰度期保持 DNS 变更仅作用于该测试终端），再决定是否放量全屋。
- **方式二 `pbr_router`（已有 OpenWrt）**：
  1. `[NEED_HUMAN]` 在主路由配置 PBR 与 Exclude NAT。
  2. `[AUTO]` 准备 `extras/pbr-return/pbr-return.env` 后，完整展示参数、变更清单与精确回滚命令（`/etc/init.d/pbr-return stop`），等待 `[NEED_HUMAN]` 明确回复「确认部署 `pbr-return`」后方可执行 `./deploy.sh`。

---

## Phase 5 `[AUTO]` — 全链路自动验收与汇报

Agent 调用只读非破坏性诊断接口执行 5 项并发体检：

```bash
PORT="${POLICYGATE_PORT:-8080}"
PORT="${PORT##*:}"
curl -fsS -X POST "http://127.0.0.1:${PORT}/api/diagnostics/run"
```

> 若启用了 `ADMIN_TOKEN` 或 `ADMIN_AUTH_TOKEN`，由用户在浏览器 **「实时总览 → 一键链路体检」** 点击运行并反馈结果，Agent **不得索取管理员令牌**。

### 5 项检查结果解析

| 检查项 `id` | 正常预期 | 异常排查要点 |
| :--- | :--- | :--- |
| `agh` | `ok` | AIO 核对内置 DNS 与 `127.0.0.1:1053`。分离栈核对 AdGuard Home 连通性、上游 `:1053` 与国内 `fallback_dns`（`223.5.5.5`）。 |
| `dns_realip` | `ok` | 若命中 `198.18.0.0/15` 或 `28.0.0.0/8`，立即排查并停用链路中残留的 FakeIP DNS 服务；离线内网可在「系统设置」自定义诊断样本域名。 |
| `gateway_proxy` | `ok`（`client_only` 为 `skipped`） | 在「系统设置」测试网关连接，核对 Clash API 地址与密钥及首次发布状态。 |
| `pbr_return` | `pbr_return` 为 `ok`；`side_router` / `client_only` 为 `skipped` | 原生栈检查 `details.dataplane`（`tproxy_table_present` 与 `send_redirects_disabled`）；OpenWrt 兼容模式执行 `/usr/sbin/pbr-return.sh status`。 |
| `conn_agents` | `ok`（未配置为 `skipped`） | 检查宿主机 `conn-agent` 容器与 `:9105/health` 连通性。 |

### 最终验收报告输出模板（严禁包含任何密钥/Token/真实订阅链接）

Agent 输出简洁验收报告：
1. **部署方式与容器状态**：AIO、方式一（双容器分离原生栈）或方式二（兼容模式）、运行模式、容器健康状态、`panel` 权限边界确认、访问入口；
2. **核心功能就绪情况**：订阅与节点编译发布状态、驱动类型（`native_agent` / `legacy_ssh`）、AdGuard Home / 可选集成状态；
3. **5 项全链路体检明细表**：逐项列出 `status`、`latency_ms` 与 `summary`；
4. **遗留 `warn`/`error` 与建议动作**（若有）；
5. **应急回滚速查**：
   - 策略版本回滚：Web 控制台 **「预演与发布 → 历史版本」** 一键回滚（原生网关运行期故障自动回退 LKG）；
   - AIO 回滚：先切回备用网关和 DNS，再恢复旧镜像和备份；
   - 分离栈内核回滚：`./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --env-file .env.stack --rollback`；
   - OpenWrt 回程停用（兼容模式）：`/etc/init.d/pbr-return stop`；
   - 紧急全网恢复直连：在主路由停用 PBR（或切回原默认网关）；若全屋 DHCP Option 6 唯一指向已停机的 PolicyGate，同步恢复主路由 DNS 下发、刷新终端租约并以 `dig +short www.baidu.com` 验收。

---

## 相关文档

- [README.md](../README.md) — 项目概览、部署方式与兼容矩阵
- [**双网关高可用（浮动 VIP）AI Agent 运维与演练手册**](HA-BY-AGENT.md) — 备用网关部署（`docker-compose.gateway.yml` / `--mode gateway`）、Join Token 接入、13 项预检与切换演练
- [**运维 Agent 标准化技能 (`policygate-ops`)**](../skills/policygate-ops/SKILL.md) — 可复用自动化部署、升级、迁移、双机高可用与非破坏性排障 Skill
- [**图文组网、双容器分离与断网自救手册**](NETWORKING-GUIDE.md) — 3 种组网模式 SVG 图解、零断流升级与离线自救
- **六大路由器分步配置指南**：[UniFi](routers/unifi.md) · [爱快 iKuai](routers/ikuai.md) · [OpenWrt](routers/openwrt.md) · [RouterOS v7](routers/routeros.md) · [OPNsense / pfSense](routers/opnsense.md) · [普通家用硬路由](routers/consumer-router.md)
- [原生 `sing-box` 网关栈指南](NATIVE-GATEWAY-STACK.md) — 原生栈详细配置、内核升级、迁移与 LXC 旁挂验收
- [纯手动安装指南](INSTALL-MANUAL.md) — 适合人类逐步手工执行的安装指南
- [UniFi PBR 同拓扑部署指南](UNIFI-PBR-TOPOLOGY.md) — 主路由 Exclude NAT 与对称回程底层参考
- [外部订阅使用指南](EXTERNAL-SUBSCRIPTIONS.md) — 订阅格式、协议三端兼容性与过滤规则
