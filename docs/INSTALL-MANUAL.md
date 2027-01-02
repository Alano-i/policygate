# PolicyGate v2.7 手动安装指南

## 部署方式

独立面板默认读取 `.env`。AIO 不会自动读取 `.env.aio`，每次启动或重建都要显式传入 `--env-file .env.aio`（使用自定义文件时改为 `--env-file ./custom.env`），否则管理员令牌和网络设置可能未生效。分离栈同样需要传入 `--env-file .env.stack`，切勿将整个文件挂载给网关。

面板业务参数优先在「初始化引导」或「系统设置」中配置。单独复制 Compose 文件也能解析基础配置。若要透传旧版环境变量，请一并复制仓库中的 `compose/` 白名单目录。仅复制独立面板 YAML 时，请将管理员令牌写入同目录的 `.env`。

PolicyGate 用一个 Go 二进制文件运行三种角色。以下命令均在宿主机执行。默认运行镜像不含 Python、Node.js、Git、Perl、OpenSSH 客户端、OpenSSL 命令、curl 或 Mihomo。需要本地 Mihomo 校验时设置 `INCLUDE_MIHOMO=1` 并重建面板或 AIO。

| 选择 | 安装入口 | 权限和运行方式 |
| :--- | :--- | :--- |
| Linux 原生二进制 | [systemd 安装与运维](SYSTEMD-INSTALL.md) | 默认双服务，支持 `--mode aio`。免 Docker，面板绑定回环，透明转发默认关闭。 |
| 仅客户端订阅 / 外部面板（方式二） | `docker-compose.yml` | 仅 `--role=panel`（约 24 MB），通过纯 Go SSH 连接已有 OpenWrt / Linux 网关，或纯 `client_only` 管理多端订阅。 |
| 单容器 AIO | `docker-compose.aio.yml` | `--role=aio` 约 120 MB，宿主网络，进程内网关控制，内置 Go DNS（`:53`）。重启容器会同时中断转发与 DNS。 |
| **推荐：双容器分离部署（方式一）** | `docker-compose.stack.yml` | 默认仅启动 `gateway`（内置 `:53` DNS + TProxy）与 `panel`（约 24 MB，无网络特权）。重启/升级 `panel` 不中断转发和 DNS；外接 AdGuard Home（`--profile agh`）与 `conn-agent`（`--profile conn-agent`）按需开启。 |

原生网关使用 RealIP，不支持 FakeIP 静态路由或以 Mihomo 为透明网关。图文拓扑与六大主流路由器分步配置见 [图文组网与排障手册](NETWORKING-GUIDE.md) 及 `docs/routers/`；AI 助手辅助部署见 [运维 Agent 技能](../skills/policygate-ops/SKILL.md) 与 [分阶段操作手册](INSTALL-BY-AGENT.md)。

> 下文示例统一使用 RFC1918 地址：`192.168.1.1`（主路由）、`192.168.1.2`（代理网关宿主机/LXC）、`192.168.1.3`（AdGuard Home 若独立部署）、`192.168.1.50`（独立运行 `panel` 的 Docker 宿主机）、`10.0.0.1` / `10.0.0.2`（Transit VLAN）。操作时请替换为你的实际网段。

---

## Linux 原生二进制

在 Debian / Ubuntu VM 或 LXC 按 [systemd 手册](SYSTEMD-INSTALL.md)下载并核对官方 SHA256。运行 `sudo bash policygate-systemd.sh preflight`，确认网络权限、内核参数及端口后执行 `sudo bash policygate-systemd.sh install`。保留已有 53 端口服务可加 `--disable-dns`。已安装系统用 `sudo policygate-manage status` 验收，分离模式用 `sudo policygate-manage upgrade --panel-only` 仅更新面板。全栈升级失败自动回退，手动恢复用 `sudo policygate-manage rollback`。卸载默认保留数据。下文的 Compose 命令仅用于容器部署。

## 原地升级

从 v1.x 升级时沿用原部署方式，先不要切换拓扑。

1. 停止旧面板（独立面板执行 `docker compose stop policygate`，分离栈执行 `docker compose -f docker-compose.stack.yml --env-file .env.stack stop panel`）。备份原镜像、编排、环境文件及所有卷。完整保留 `./data` 和 `./secrets`，包括隐藏目录 `.git`、SQLite 的 WAL 文件、SSH 密钥和远程接入私有目录。禁止两个版本同时写入。
2. 更新到 v2.0 源码，保留项目名、管理员令牌和挂载点 `/data`、`/secrets`。旧环境中若固定了 `POLICYGATE_VERSION`，改为 `2.7.0`。自定义面板服务将 `build: .` 改为以下形式，移除旧启动命令和入口覆盖。根 Dockerfile 默认目标为 AIO。

   ```yaml
   build:
     context: .
     target: panel
   ```

3. 独立面板执行 `docker compose pull policygate && docker compose up -d policygate`（本地源码构建用 `docker compose up -d --build policygate`）。双容器分离栈无断流仅重建面板时，**务必保留 `--env-file .env.stack` 及部署时的全部 `-f` 覆盖文件**（防止丢失 `ADMIN_TOKEN`、端口绑定与目标镜像标签）：
   ```bash
   # 拉取 GHCR 预构建镜像并无断流重建控制面（或在 .env.stack 中预先配置 PANEL_IMAGE）：
   PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
     docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
   PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
     docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel

   # 本地源码构建升级（带私有环境文件）：
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel
   ```
   > **存量 3+1（带外接 AdGuard Home）升级提示**：新版 `docker-compose.stack.yml` 已将 `dns` 移入 `profiles: ["agh"]`。请二选一：
   > - **路径 A（继续沿用外接 AGH）**：启动/重建整栈时追加 `--profile agh`（`docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh up -d`）；
   > - **路径 B（迁移到内置 `:53` DNS 精简为 2 容器）**：先停掉并移除旧 `dns` 容器（`docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh stop dns && docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh rm -f dns`）释放 `:53`，在 `.env.stack` 设 `GATEWAY_BUILTIN_DNS_ENABLED=1` 并清空 `AGH_URL`（移除显式 `GATEWAY_DNS_PORT=1053`），用默认 2 容器命令拉起 `gateway` + `panel`，再到面板「DNS 管理 / 系统设置」核对并切换为内置 DNS。
4. 首次启动在缺少历史索引时自动读取 `/data/.git`，将快照写入 `/data/history/`。保留原 SHA，后续发布写入新历史。已有 `singbox-momo-overlay.json` 继续优先读写，无需复制或改名。核对健康状态、原草稿、历史、流量和设备订阅，原有私有版本无需重新发布。若需降级，先停下新面板，再一起恢复旧镜像和对应备份。

## 单容器 AIO

在 Linux 宿主机上预留 TCP/UDP 53、1053 和面板端口，按需检查 7890、7895、9095。只允许可信客户端访问 DNS，限制管理和控制端口。容器使用宿主网络及 `NET_ADMIN`、`NET_RAW`、`NET_BIND_SERVICE`。首次启动保持 `GATEWAY_NETWORK_MODE=none`。`--build` 会拉取基础镜像与 GitHub 官方 `sing-box` Release（构建时校验 SHA256），网络受限时请先配置 Docker 代理或镜像加速。

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets && chmod 700 secrets
cp -n .env.aio.example .env.aio
# 在本地设置 SUB_BASE_URL（以及远程/局域网直连所需的 ADMIN_TOKEN）
docker compose --env-file .env.aio -f docker-compose.aio.yml config -q
# 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --wait
# 如需本地源码构建，改用：docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --build --wait
```

启动后在宿主机验证就绪探针、双常驻进程（`policygate --role=aio` 与官方 `sing-box 1.14.9` 静态 musl）、`:53` 监听与本机解析：

```bash
# 优先使用容器内建探针（自动按容器实际 PANEL_LISTEN 探测 /health?ready=1，兼容自定义端口与仅 LAN 绑定）
docker exec policygate policygate healthcheck
# 若从宿主机 curl，请显式使用 .env.aio 中配置的 <PANEL_BIND_IP>:<POLICYGATE_PORT>（仅绑定 127.0.0.1 或 0.0.0.0 时才可用 127.0.0.1）：
# curl -fsS "http://<PANEL_BIND_IP>:<POLICYGATE_PORT>/health?ready=1" && echo ""
docker top policygate
docker exec policygate sing-box version
if command -v ss >/dev/null 2>&1 && ports=$(ss -lntu); then
  printf '%s\n' "$ports" | grep ':53 ' || true
elif command -v netstat >/dev/null 2>&1 && ports=$(netstat -lntu); then
  printf '%s\n' "$ports" | grep ':53 ' || true
else
  echo "ss/netstat unavailable; verify ports manually" >&2
fi
dig +short +time=2 @127.0.0.1 example.com || nslookup example.com 127.0.0.1
```

面板通过进程内接口（`in-process`）控制网关，无需网关令牌；内置 Go DNS 监听 `:53` 并转发至 `127.0.0.1:1053`。

- **无头宿主机局域网访问（二选一）**：
  1. 推荐通过 SSH 本地转发保持回环监听：`ssh -L 8080:127.0.0.1:8080 <host>`，在本机浏览器打开 `http://127.0.0.1:8080`。注意：仅绑定 `127.0.0.1` 时，局域网客户端也无法直接拉取该地址的 `/sub` 订阅，需通过反向代理/转发暴露，或改用下方方式 2 绑定局域网 IP。
  2. 或在宿主机 `.env.aio` 设置强随机 `ADMIN_TOKEN` 与 `PANEL_BIND_IP=192.168.1.2`（或 `0.0.0.0`）并限制宿主机防火墙来源，重建后在局域网浏览器打开 `http://192.168.1.2:8080` 登录（跨公网远程管理仍需配置 HTTPS 反向代理）。
- **内置 DNS、迁移设置优先级与外部 AdGuard Home 注意**：
  - `DNS_PROVIDER=auto` 依据是否配置了有效 AdGuard Home URL（来自 `secrets/agh.env` 或 `AGH_URL`）判断，而非仅凭 `agh.env` 文件存在。
  - 若保留/迁移既有 `./data` 与 `./secrets`，`secrets/runtime_settings.json` 中已保存的 `dns_provider` 和 `sub_fetch_proxy` 会覆盖 `.env.aio` 环境变量默认值；启动后请在「系统设置」或调用 `GET /api/dns/config` 核对并按需切换实际生效的 DNS Provider。
  - 若同机外部 AdGuard Home 已占用 `:53`，在 `.env.aio` 设置 `GATEWAY_BUILTIN_DNS_ENABLED=0`（切入透明转发时按需设置 `GATEWAY_DNS_PORT=1053`），避免 `:53` 冲突。
- **本机拉取代理提示**：AIO 内置 `sing-box` 在 `127.0.0.1:7890` 提供本地 mixed 代理，但首次冷启动时的 `bootstrap-config.json` 仅有 `direct` 出站；需先导入节点并发布含有效代理出站与分流规则的策略后，再在 `.env.aio` 设置 `SUB_FETCH_PROXY=http://127.0.0.1:7890` 或在「系统设置 → 拉取代理」配置（系统设置保存到 `secrets/runtime_settings.json` 的值优先于环境变量），即可让规则集索引刷新、外部订阅拉取与发布前远端 URL 校验经本机网关代理完成（适用于宿主机直连 GitHub 受限或规则集下载切换代理出口且未配 `gh_proxy` 的场景）。

`.env.aio` 关键参数速查：

| 变量 | 说明与推荐值 |
| :--- | :--- |
| `PANEL_BIND_IP` / `POLICYGATE_PORT` | 默认 `127.0.0.1` / `8080`；局域网直连或向局域网直接提供 `/sub` 前须配置 `ADMIN_TOKEN` 与防火墙限源 |
| `SUB_BASE_URL` | 客户端与网关可达地址（如 `http://192.168.1.2:8080`） |
| `GATEWAY_NETWORK_MODE` | 首次启动用 `none`（不安装任何防火墙转发或 DNS 劫持）；完成首次发布后再切换为 `pbr_return` 或 `side_router` |
| `GATEWAY_LAN_IFACE` / `GATEWAY_LAN_SUBNET` / `GATEWAY_LAN_IP` | LAN 网卡、网段与本机 IP（如 `eth0`、`192.168.1.0/24`、`192.168.1.2`） |
| `GATEWAY_TRANSIT_IFACE` / `GATEWAY_PBR_GW` | 仅 `pbr_return` 填写（如 `eth0.90` / `10.0.0.1`）；`side_router` 留空 |
| `GATEWAY_INTERCEPT_EXT_DNS` / `GATEWAY_DNS_PORT` | 切入 `pbr_return` / `side_router` 后生效（`none` 模式不生效）；默认 `GATEWAY_INTERCEPT_EXT_DNS=1` 且 `GATEWAY_DNS_PORT` 留空（内置 DNS 启用时同时劫持 **UDP/TCP `:53`** 至内置 `:53`）；显式设 `GATEWAY_DNS_PORT=1053` 时仅劫持 **UDP `:53`** 直转 `sing-box :1053` |

在浏览器打开面板，选择原生网关（`in-process`）并保存原生网关 Overlay；向导第 3 步仅提供可选 AdGuard Home 配置（不展示内置 DNS 状态），使用内置 DNS 时直接跳过并在完成后到「DNS 管理」/「系统设置」（或 `GET /api/dns/config`）核对生效状态，外接独立 AGH 时则在第 3 步填写测试。随后添加节点并预演发布（若复用已有线上 `./data` 卷且提示未同步，可在「预演与发布」点击「网关未同步 · 重新下发」）。启用透明转发前，先按下文方式一核对宿主机内核参数，再将目标模式及接口写入 `.env.aio` 并重新运行 `up -d --wait`。先用一台终端验证转发和 DNS。重建 AIO 会同时中断转发与 DNS，维护前先将客户端切至备用网关和 DNS。

## 方式一：双容器分离部署原生 `sing-box` 网关栈（推荐，免 SSH）

默认 `docker compose -f docker-compose.stack.yml up -d` 仅启动两个容器：`gateway`（数据面 + 内置 TCP/UDP `:53` Go DNS）与 `panel`（控制面，无网络特权）。外接 AdGuard Home（`--profile agh`）与容器归因探针（`--profile conn-agent`）均改为按需启用。

完整的权限矩阵、双模式参数、内核升级、从 `momo` 迁移与独立 LXC 旁挂四阶段验收详见 [**原生 `sing-box` 网关栈指南**](NATIVE-GATEWAY-STACK.md)，主流路由器对接步骤见 [**图文组网手册**](NETWORKING-GUIDE.md) 及 `docs/routers/`。核心步骤如下：

### 第 1 步：准备宿主机内核参数与控制令牌

1. 确认宿主机内核 ≥ 5.10，已加载 `nf_tables`、`nft_tproxy`、`nf_tproxy_ipv4`、`nf_conntrack`，且 `:53` 端口未被占用（如停用 `systemd-resolved` stub listener）。
2. 在宿主机/LXC 启用内核转发与防重定向参数（`gateway` 容器运行于 `network_mode: host` 且非特权，`/proc/sys` 为只读）：
   ```bash
   cat <<'EOF' | sudo tee /etc/sysctl.d/99-policygate.conf
   net.ipv4.ip_forward = 1
   net.ipv4.conf.all.rp_filter = 0
   net.ipv4.conf.default.rp_filter = 0
   net.ipv4.conf.all.send_redirects = 0
   net.ipv4.conf.default.send_redirects = 0
   EOF
   sudo sysctl --system
   ```
3. 拉取仓库、复制 `.env.stack.example` 并生成 `0600` 控制面 Bearer 令牌：
   ```bash
   git clone https://github.com/jsl9208/policygate.git policygate
   cd policygate
   cp .env.stack.example .env.stack
   mkdir -p ./data ./secrets && chmod 700 ./secrets
   openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token
   ```

### 第 2 步：编辑 `.env.stack` 并启动双容器分离栈

首次启动保留 `GATEWAY_NETWORK_MODE=none`，核对拓扑后再修改 `.env.stack`（默认开启内置 `:53` DNS，`GATEWAY_BUILTIN_DNS_ENABLED=1`、`AGH_URL=`）：
- **`pbr_return` 模式（推荐）**：设置 `GATEWAY_NETWORK_MODE=pbr_return`、`GATEWAY_LAN_IFACE=eth0`、`GATEWAY_LAN_IP=192.168.1.2`、`GATEWAY_TRANSIT_IFACE=eth0.90`、`GATEWAY_PBR_GW=10.0.0.1`、`SUB_BASE_URL=http://192.168.1.2:8080`。
- **`side_router` 模式（单网卡旁路由）**：设置 `GATEWAY_NETWORK_MODE=side_router`、`GATEWAY_LAN_IFACE=eth0`、`GATEWAY_LAN_IP=192.168.1.2`，留空 `GATEWAY_TRANSIT_IFACE` 与 `GATEWAY_PBR_GW`。
- **（可选）启用外接 AdGuard Home**：在 `.env.stack` 设 `GATEWAY_BUILTIN_DNS_ENABLED=0`、`GATEWAY_DNS_PORT=1053`、`AGH_URL=http://host.docker.internal:3000`，启动时追加 `--profile agh`。

启动双容器默认服务并检查健康状态（如需同机启用容器归因探针，追加 `--profile conn-agent`）：

```bash
docker compose -f docker-compose.stack.yml --env-file .env.stack config -q
docker compose -f docker-compose.stack.yml --env-file .env.stack config --services   # 默认仅输出 gateway 和 panel
# 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
# 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
docker compose -f docker-compose.stack.yml --env-file .env.stack ps
PORT="${POLICYGATE_PORT:-8080}"
curl -fsS "http://127.0.0.1:${PORT##*:}/health"
```

### 第 3 步：网页初始化向导与首次原子发布

1. 在宿主机打开 `http://127.0.0.1:8080`（远程访问使用 HTTPS，修改 `PANEL_BIND_IP` 前设置 `ADMIN_TOKEN` 并限制来源），进入 4 步初始化引导：
   - **第 1 步**：选择对应运行模式（`pbr_router` 或 `side_router`）并核对 `SUB_BASE_URL`。
   - **第 2 步**：选择 **「内置原生 `sing-box` 网关（推荐，免 SSH）」**，点击 **「从网关自动探测」** 自动通过 UDS `/v1/info` 获取真实内核版本、端口与 `/var/lib/policygate-gateway/cache.db`，全程免 SSH，保存并进入下一步。
   - **第 3 步**：默认双容器内置 `:53` DNS 已自动接管，直接跳过此步即可（完成后可在「DNS 管理」查看日志与配置备用上游如 `223.5.5.5`）；若显式启用了 `--profile agh`，在此步填写 `http://host.docker.internal:3000` 测试保存。
   - **第 4 步**：添加外部订阅或自建节点后进入面板。
2. 前往 **「预演与发布」**，运行预演校验并勾选 **「发布后重载网关」** 直接点击发布——PolicyGate 会通过 UDS `/v1/apply` 将渲染后的 `sing-box` 配置原子推送到 `gateway` 并自动探活生效（无需两步切管，若新配置运行期异常将自动回滚至 `config.json.lkg`）。
3. 切流前建议按 [图文组网手册](NETWORKING-GUIDE.md) 及对应路由器手册（`docs/routers/`）先对 1 台测试终端完成灰度验收。

### 第 4 步：从单容器 AIO 无损迁移至双容器分离部署

若此前部署了单容器 AIO，可完整保留 `./data` 与 `./secrets` 无损迁移：

```bash
# 1. 备份既有数据与配置
tar -czf policygate-aio-backup-$(date +%Y%m%d).tar.gz ./data ./secrets .env.aio

# 2. 准备 .env.stack 与 0600 控制面令牌（对齐原 .env.aio 中的模式、网卡与 ADMIN_TOKEN）
cp -n .env.stack.example .env.stack
openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token

# 3. 停用 AIO 并拉起双容器分离栈（默认 Clash API 仅监听 127.0.0.1:9095，桥接 panel 无法经 host.docker.internal 触达回环；请按图文组网手册 3.4 节选择让 panel 同走 host 网络或配置受保护的 Clash API 监听与强密钥）
# 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
docker compose -f docker-compose.stack.yml --env-file .env.stack pull &&
docker compose -f docker-compose.aio.yml --env-file .env.aio down &&
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
# 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
```

切换完成后打开 **「系统设置」** 确认显示 **`分离部署`** 徽标并点击 **「测试 Clash API」** 验收连通性；如提示网关未同步，在 **「预演与发布」** 点击 **「重新下发」** 即可同步原有线上版本。

---

## 方式二：对接已有 OpenWrt `momo` / 通用 Linux 网关（兼容模式）

### 路线 A：快速接入已有网关（网页端 4 步初始化引导）

#### 第 1 步：拉取仓库并直接启动控制面容器

独立面板默认发布到全部宿主地址。启动前请限制防火墙来源，并在本地 `.env` 设置 `ADMIN_TOKEN`（兼容旧名 `ADMIN_AUTH_TOKEN`）。仅供本机访问时可用 `POLICYGATE_PORT=127.0.0.1:8080`。

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets
cp -n .env.example .env
# 编辑 .env 后启动
# 默认用 GHCR 2.7.0 面板镜像，免编译。
docker compose up -d
# 如需本地源码构建，改用：docker compose up -d --build
```

> **端口或挂载自定义说明**：
> - 请勿直接修改受 Git 追踪的 `docker-compose.yml`（默认服务名 `policygate`，容器端口 `8080`）。
> - 仅调整宿主机端口时，新建 `.env` 写入 `POLICYGATE_PORT=18080`（或 `127.0.0.1:18080`）；`SUB_BASE_URL` 需填写网关与局域网设备实际可达的地址。
> - 需要自定义额外网络或挂载卷时，新建未追踪的 `docker-compose.override.yml`（如需彻底替换默认 `ports:`，使用 Compose v2.24+ 的 `ports: !override` 并用 `docker compose config` 核验）。

确认容器已健康运行：

```bash
docker compose ps
PORT="${POLICYGATE_PORT:-8080}"
curl -fsS "http://127.0.0.1:${PORT##*:}/health"
```

#### 第 2 步：在浏览器完成 4 步初始化引导

打开浏览器访问 `http://192.168.1.50:8080`（替换为宿主机 IP 与端口）：

1. **第 1 步 · 运行模式与访问地址**：选择 `pbr_router`、`side_router` 或 `client_only`，并确认 `SUB_BASE_URL` 为局域网可达地址（切勿保留 `localhost` / `127.0.0.1`）。
2. **第 2 步 · 代理网关对接（纯客户端模式自动跳过）**：
   - 选择 **外部 OpenWrt `momo`（SSH 兼容模式）** 或 **外部通用 Linux `sing-box`（SSH 兼容模式）**，填入网关 IP（如 `192.168.1.2`）。
   - 点击 **「一键生成 SSH 密钥」**（`0600` 落盘于 `./secrets/ssh/id_ed25519`），复制 Dropbear / OpenSSH 单行授权命令在网关执行，点击 **「一键检测并自动匹配」** 写入 `known_hosts` 并读取真实端口与缓存路径，保存并下一步。
3. **第 3 步 · DNS 与可选集成（全部可选）**：按需配置 AdGuard Home、外部订阅拉取代理（`SUB_FETCH_PROXY`）、UniFi / 爱快 / OpenWrt / 华硕路由器（SSH / HTTP(S) WebUI 双模式）设备名同步与 `conn-agent`。
4. **第 4 步 · 添加首个外部订阅并进入面板**：粘贴外部订阅地址拉取并保存，完成向导。

#### 第 3 步：首次预演发布与外部网关两步切管

首次将外部 OpenWrt `momo` / `sing-box` 切换为 PolicyGate 托管订阅时，按以下两步执行：

1. **先发布、暂不重载网关**：在 **「预演与发布」** 通过校验后，先取消勾选「发布后重载网关」完成首次发布，使 `/sub?token=...&target=singbox` 就绪。
2. **填入订阅并手动重载一次**：前往 **「节点与订阅 → 客户端订阅链接」** 复制 `sing-box (代理网关)` 链接，粘贴到 OpenWrt `momo` / `sing-box` 订阅设置并手动重载一次；此后日常发布即可直接勾选「发布后重载网关」。

#### 第 4 步：（可选）UniFi Exclude NAT + `extras/pbr-return` 真实源 IP 还原

若使用主路由 PBR 且尚未启用去 NAT 与对称回程：

1. 在主路由（如 UniFi Network）配置指向 OpenWrt Transit IP（`10.0.0.2`）的 Policy-Based Routes，并对 Transit 出向流量添加 **Exclude NAT / Masquerade**。
2. 在 OpenWrt 部署 `extras/pbr-return`（详见 [`extras/pbr-return/README.md`](../extras/pbr-return/README.md)）：
   ```bash
   cd extras/pbr-return
   cp pbr-return.env.example pbr-return.env
   # 编辑 pbr-return.env 填入 ROUTER_SSH、PBR_IFACE、PBR_GW、LAN_SUBNET、LAN_IP、DNS_PORT
   chmod +x deploy.sh && ./deploy.sh
   ```

#### 附录：无头 `.env` 预配置

如需通过脚本预注入配置，可参考 [`.env.example`](../.env.example)：

```bash
cp .env.example .env
mkdir -p data secrets && chmod 700 secrets
cp examples/singbox-overlay.example.json secrets/singbox-overlay.json
cp examples/client-overlay.example.json secrets/client-overlay.json
chmod 600 secrets/*.json
```

### 路线 B：从零搭建外部 OpenWrt RealIP 同拓扑

如需从零搭建「UniFi PBR + Exclude NAT + OpenWrt `sing-box` + AdGuard Home + PolicyGate」，请配合 [**UniFi PBR 同拓扑指南**](UNIFI-PBR-TOPOLOGY.md) 按以下顺序完成：

1. **主路由侧**：创建 Transit VLAN（如 `10.0.0.0/24`）→ 配置 PBR 与 Exclude NAT。
2. **OpenWrt 网关侧**：安装配置 `sing-box 1.12.x`（TProxy `:7895`、DNS `:1053`、Clash API `:9095`）并部署 `extras/pbr-return`。
3. **AdGuard Home 侧**：DHCP DNS 指向 AdGuard Home，上游设为 `192.168.1.2:1053`、后备设为 `223.5.5.5`、开启乐观缓存、禁用 FakeIP。
4. **启动 PolicyGate**：按上方方式二路线 A 启动容器、完成初始化引导与两步切管。

---

## 可选：扩展为双机高可用（添加纯备网关与浮动 VIP）

当你想避免单台网关重启维护、内核升级或突发断电导致全家断网、断 `:53` DNS 时，可以在同一二层局域网内加装一台纯备网关，把现有单机无损升级为双机浮动 VIP 热备集群（无需 `keepalived`，主路由也无需配置 VRRP）。

### 运行时切换不依赖控制面（2 机 vs 3 机怎么选）

- **主备切换完全不靠面板（控制面）**：启用高可用后，主备两台网关各自把集群配置保存在本地 `ha-config.json`，直接通过单播 UDP（默认 `5394`）互发认证心跳、各自用二层 ARP 探主路由作仲裁并自行挂/摘浮动 VIP。哪怕主网关和跑在上面的 Web 面板一起整机断电，备用网关约 **3 秒**自动接管上网和 `:53` DNS。
- **常规 2 机（推荐绝大多数用户）**：主节点跑 `panel + gateway`（双容器分离栈、Linux `systemd` 分离模式或一体化 `aio`），备节点只跑纯 `gateway`。主节点整机断电期间上网和 DNS 照常不断，只是暂时打不开 Web 面板、收不到主节点发出的告警通知，主节点开机后面板自动恢复。
- **进阶 3 机（可选）**：如果希望主网关整机断电时 Web 面板照常能打开、切换通知照常发送，可以把 `panel` 单独部署在第 3 台常开机器（如 NAS），两台网关都只跑纯数据面 `gateway`。

### 已有单机无损升级 5 步速查

1. **升级原单机**：将现有单机升级到支持高可用的版本（`v2.8.0+`），原单机配置和流量零改动；
2. **装第二台纯备网关**：准备第二台同网段 Linux 机器，只部署纯备网关（下方 Docker 或 `systemd` 二选一，不用装面板）；
3. **令牌接入网关池**：打开主面板 **「系统设置 → 2. 代理网关与模板 → 多网关池」** 点 **「添加备用网关」** 生成一次性接入令牌，在备机执行 `policygate gateway join --token-stdin` 入群，自动同步配置与内置 DNS；
4. **配置高可用并演练**：在 **「双机高可用（浮动 VIP）」** 表单填好空闲浮动 VIP 与主路由仲裁 IP → 点 **「保存配置」** → **「运行预检」** → **「启用高可用」** → 用 1 台测试设备测通并点 **「切换演练」**；
5. **切换主路由完成上线**：把主路由的策略路由下一跳（`pbr_return`）和 DHCP 网关/DNS 改成浮动 VIP（PBR 源地址同时排除主备两台网关 IP），完成上线。

### 第二台机器安装纯备网关（二选一）

备机的网络模式、代理引擎和网卡规划必须与主网关保持一致（例如双网卡中转口 `pbr_return` 或单网卡旁路由 `side_router`），且宿主机需放行主备间单播 UDP `5394`，并将 TCP `9096`（控制口）与 TCP `9095`（监控口）限制为仅允许主面板访问。

#### 路径 A：Docker 纯备网关（`docker-compose.gateway.yml`）

1. 在备用宿主机（示例 `192.168.1.3`）生成 `0600` 控制令牌并准备未追踪的 `.env.gateway`（显式指定 `v2.8.0+` 镜像 `GATEWAY_IMAGE` 或本地 `--build`，核对网卡和 `GATEWAY_LAN_IP`）：
   ```bash
   umask 077
   mkdir -p ./secrets && chmod 700 ./secrets
   openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token
   ```
   ```ini
   # .env.gateway 示例（双网卡中转口 pbr_return；单网卡 side_router 留空中转口两项）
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
2. 启动纯备网关并用面板生成的一次性接入令牌加入网关池（令牌经标准输入传入，避免留在命令历史或进程列表中）：
   ```bash
   docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d
   # 本地源码构建改用：docker compose -f docker-compose.gateway.yml --env-file .env.gateway up -d --build

   printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | docker exec -i policygate-gateway \
     policygate gateway join \
     --panel http://192.168.1.2:8080 \
     --ctl-url http://192.168.1.3:9096 \
     --api-url http://192.168.1.3:9095 \
     --name "备用网关 B" \
     --token-stdin --json
   ```

#### 路径 B：Linux 原生 `systemd` 纯备网关（`--mode gateway`）

按 [systemd 安装与运维手册](SYSTEMD-INSTALL.md) 校验 `v2.8.0+` 安装脚本与 `SHA256SUMS` 后，显式指定与主网关一致的网络模式（`install` 默认 `--gateway-network-mode none`，双网卡中转口 `pbr_return` 与单网卡旁路由 `side_router` 参数需与主网关一致）：

```bash
# 双网卡中转口（主路由 PBR）模式：
sudo bash policygate-systemd.sh install --mode gateway \
  --gateway-network-mode pbr-return --pbr-gw 10.0.0.1

# 单网卡旁路由模式：
sudo bash policygate-systemd.sh install --mode gateway \
  --gateway-network-mode side-router

sudo policygate-manage status
```

核对 `/etc/policygate/policygate.env` 中的 `GATEWAY_LAN_IFACE`、`GATEWAY_LAN_IP`（及 `pbr_return` 的 `GATEWAY_TRANSIT_IFACE`）后，用面板生成的一次性接入令牌加入：

```bash
printf '%s\n' "$POLICYGATE_JOIN_TOKEN" | sudo env \
  GATEWAY_CTL_TOKEN_FILE=/etc/policygate/gateway-ctl.token \
  /opt/policygate/current/bin/policygate gateway join \
  --panel http://192.168.1.2:8080 \
  --ctl-url http://192.168.1.3:9096 \
  --api-url http://192.168.1.3:9095 \
  --name "备用网关 B" \
  --token-stdin --json
```

> 若主面板仅监听 `127.0.0.1:8080`、备机无法反向直连，可在面板「添加备用网关」弹窗切到 **「手动填写」**，录入备机控制地址与令牌后点行内 **「补发」**。

### 可复制给 AI 助手的升级提示词

```text
请先阅读当前仓库的 docs/HA-BY-AGENT.md，严格按照其中的 [AUTO] / [NEED_HUMAN] 边界和安全红线，分阶段带我把现有单机 PolicyGate 扩展为双机高可用（浮动 VIP）集群：先核对两台宿主机网络与 IP 规划、部署纯备网关并接入网关池，再依次完成高可用配置保存、面板预检、启用高可用、单台测试设备验证和切换演练；在确认全部通过并给出明确回滚方案前，绝不要擅自修改我的主路由配置，也不要在聊天或日志中输出任何令牌、密钥或订阅链接。
```

完整的 13 项预检排障、单机灰度验证、切换演练与回滚步骤见 [**双网关高可用（浮动 VIP）运维手册**](HA-BY-AGENT.md)；双机拓扑图与各主流主路由改浮动 VIP 指引见 [**图文组网、双容器分离与断网自救手册**](NETWORKING-GUIDE.md#35-双网关高可用浮动-vip-拓扑)。

---

## 验收与回滚速查表

### 1. 一键链路体检标准

访问 Web 控制台 **「实时总览 → 一键链路体检」**（或 `POST /api/diagnostics/run`）：

| 检查项 | 预期状态 | 排查要点 |
| :--- | :--- | :--- |
| **`agh`** | `ok` | AIO 检查内置 DNS 和上游 `:1053`。分离栈检查 AdGuard Home 连通性、上游 `:1053` 与国内后备 `223.5.5.5`。 |
| **`dns_realip`** | `ok` | 若告警 `198.18.0.0/15` 或 `28.0.0.0/8`，说明链路混入 FakeIP，需停用 FakeIP。 |
| **`gateway_proxy`** | `ok`（`client_only` 为 `skipped`） | 在「系统设置」点击「测试网关连接」，核对 Clash API 地址与密钥。 |
| **`pbr_return`** | `pbr_return` 为 `ok`；`side_router` / `client_only` 为 `skipped` | 原生栈检查 `/v1/diagnostics` 中 `policygate_pbr`/`policygate_tproxy` 与 `send_redirects=0`；OpenWrt 兼容模式执行 `/usr/sbin/pbr-return.sh status`。 |
| **`conn_agents`** | `ok`（未配置为 `skipped`） | 检查宿主机 `curl -s http://<宿主机IP>:9105/health`。 |

### 2. 应急回滚操作

| 故障场景 | 回滚方法 |
| :--- | :--- |
| **新发布的路由/节点策略异常** | 在 **「预演与发布 → 历史版本」** 一键回滚发布；原生网关运行期启动失败会自动恢复至 `config.json.lkg`。 |
| **单容器 AIO 升级或转发异常** | 先将客户端切回备用网关和 DNS，再恢复旧镜像与备份（或改回 `GATEWAY_NETWORK_MODE=none` 重建停用透明转发）。 |
| **分离栈 `sing-box` 内核升级异常** | 执行 `./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --env-file .env.stack --rollback`。 |
| **OpenWrt `pbr-return` 规则异常（兼容模式）** | SSH 登录 OpenWrt 执行 `/etc/init.d/pbr-return stop`。 |
| **网关维护或宕机，需全网恢复直连** | 在主路由停用 PBR 规则（或切回原默认网关）；若全屋 DHCP Option 6 唯一指向已停机的 PolicyGate，须同步将主路由 DHCP DNS 改回主路由/可用 DNS 并让客户端续租，最后执行 `dig +short www.baidu.com` 确认恢复。 |

---

## 相关文档

- [README.md](../README.md) — 项目概览、部署方式与兼容矩阵
- [**图文组网、双容器分离与断网自救手册**](NETWORKING-GUIDE.md) — 3 种拓扑图解、无断流升级与离线排障
- **六大路由器配置指南**：[UniFi](routers/unifi.md) · [爱快 iKuai](routers/ikuai.md) · [OpenWrt](routers/openwrt.md) · [RouterOS v7](routers/routeros.md) · [OPNsense / pfSense](routers/opnsense.md) · [普通家用硬路由](routers/consumer-router.md)
- [运维 Agent 标准化技能](../skills/policygate-ops/SKILL.md) — 可复用自动化部署与排障 Skill
- [原生 `sing-box` 网关栈指南](NATIVE-GATEWAY-STACK.md) — 原生栈架构、双模式、升级回滚、迁移与 LXC 旁挂验收
- [AI 助手辅助安装操作手册](INSTALL-BY-AGENT.md) — 通用运维 Agent 分阶段引导安装 Runbook
- [双网关高可用（浮动 VIP）运维手册](HA-BY-AGENT.md) — 纯备网关部署、令牌接入、13 项预检、切换演练与回滚
- [UniFi PBR 同拓扑部署指南](UNIFI-PBR-TOPOLOGY.md) — 主路由 Exclude NAT 与对称回程底层解析
- [外部订阅使用指南](EXTERNAL-SUBSCRIPTIONS.md) — 订阅格式、三端协议兼容性与过滤规则
