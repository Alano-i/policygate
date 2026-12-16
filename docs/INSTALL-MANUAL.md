# PolicyGate v2.0 手动安装指南

## 部署方式

PolicyGate 用一个 Go 二进制文件运行三种角色。以下命令均在宿主机执行。默认运行镜像不含 Python、Node.js、Git、Perl、OpenSSH 客户端、OpenSSL 命令、curl 或 Mihomo。需要本地 Mihomo 校验时设置 `INCLUDE_MIHOMO=1` 并重建面板或 AIO。

| 选择 | Compose 文件 | 权限和运行方式 |
| --- | --- | --- |
| 单容器 AIO | `docker-compose.aio.yml` | `--role=aio` 约 120 MB，宿主网络，进程内网关控制，内置 Go DNS。 |
| 方式一，分离栈 | `docker-compose.stack.yml` | `--role=panel` 约 24 MB，无网络特权。`--role=gateway` 和 AdGuard Home 独立运行，重启面板不中断转发和 DNS。 |
| 方式二，独立面板 | `docker-compose.yml` | `--role=panel` 通过纯 Go SSH 连接已有 OpenWrt 或 Linux 网关，无需安装 `openssh-client`。也可选 `client_only`。 |

原生网关使用 RealIP，不支持 FakeIP 静态路由或以 Mihomo 为透明网关。辅助安装见[分阶段操作手册](INSTALL-BY-AGENT.md)。

> 下文示例统一使用 RFC1918 地址：`192.168.1.1`（主路由）、`192.168.1.2`（代理网关宿主机/LXC）、`192.168.1.3`（AdGuard Home 若独立部署）、`192.168.1.50`（独立运行 `panel` 的 Docker 宿主机）、`10.20.0.1` / `10.20.0.2`（Transit VLAN）。操作时请替换为你的实际网段。

---

## 原地升级

从 v1.x 升级时沿用原部署方式，先不要切换拓扑。

1. 停止旧面板（独立面板执行 `docker compose stop policygate`，分离栈执行 `docker compose -f docker-compose.stack.yml --env-file .env.stack stop panel`）。备份原镜像、编排、环境文件及所有卷。完整保留 `./data` 和 `./secrets`，包括隐藏目录 `.git`、SQLite 的 WAL 文件、SSH 密钥和远程接入私有目录。禁止两个版本同时写入。
2. 更新到 v2.0 源码，保留项目名、管理员令牌和挂载点 `/data`、`/secrets`。旧环境中若固定了 `POLICYGATE_VERSION`，改为 `2.0.0`。自定义面板服务将 `build: .` 改为以下形式，移除旧启动命令和入口覆盖。根 Dockerfile 默认目标为 AIO。

   ```yaml
   build:
     context: .
     target: panel
   ```

3. 独立面板执行 `docker compose up -d --build policygate`。分离栈执行 `docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps panel`。保留部署时的覆盖文件及顺序。
4. 首次启动在缺少历史索引时自动读取 `/data/.git`，将快照写入 `/data/history/`。保留原 SHA，后续发布写入新历史。已有 `singbox-momo-overlay.json` 继续优先读写，无需复制或改名。核对健康状态、原草稿、历史、流量和设备订阅，原有私有版本无需重新发布。若需降级，先停下新面板，再一起恢复旧镜像和对应备份。

## 单容器 AIO

在 Linux 宿主机上预留 TCP/UDP 53、1053 和面板端口，按需检查 7890、7895、9095。只允许可信客户端访问 DNS，限制管理和控制端口。容器使用宿主网络及 `NET_ADMIN`、`NET_RAW`、`NET_BIND_SERVICE`。首次启动保持 `GATEWAY_NETWORK_MODE=none`。

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets
cp -n .env.aio.example .env.aio
# 在本地设置 ADMIN_TOKEN 和 SUB_BASE_URL
docker compose --env-file .env.aio -f docker-compose.aio.yml config -q
docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --build --wait
curl -fsS 'http://127.0.0.1:8080/health?ready=1'
```

常驻两个进程，`policygate` 和官方 sing-box 1.14.9（静态 musl，构建时校验 SHA256）。内置 DNS 从 `:53` 转发至 `127.0.0.1:1053`。面板通过进程内接口控制网关，无需网关令牌。远程管理需配置管理员令牌、HTTPS 和防火墙。

在宿主机打开 `http://127.0.0.1:8080`，保存原生网关 Overlay，添加节点并预演发布。要启用透明转发，先按下文方式一核对内核和网络参数，将所选模式及接口写入 `.env.aio`，重新运行上面的 `up` 命令。先用一台终端验证转发和 DNS。重建 AIO 会中断两项服务，维护前先将客户端切至备用网关和 DNS。

## 方式一：3+1 原生 `sing-box` 网关全栈（推荐，免 SSH）

完整的权限矩阵、双模式参数、内核升级、从 `momo` 迁移与独立 LXC 旁挂四阶段验收详见 [**3+1 原生 `sing-box` 网关栈指南**](NATIVE-GATEWAY-STACK.md)。核心步骤如下：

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

### 第 2 步：编辑 `.env.stack` 并启动 3+1 容器栈

根据网络拓扑修改 `.env.stack`：
- **`pbr_return` 模式（推荐）**：设置 `GATEWAY_NETWORK_MODE=pbr_return`、`GATEWAY_LAN_IFACE=eth0`、`GATEWAY_LAN_IP=192.168.1.2`、`GATEWAY_TRANSIT_IFACE=eth0.90`、`GATEWAY_PBR_GW=10.20.0.1`、`SUB_BASE_URL=http://192.168.1.2:8080`。
- **`side_router` 模式（单网卡旁路由）**：设置 `GATEWAY_NETWORK_MODE=side_router`、`GATEWAY_LAN_IFACE=eth0`、`GATEWAY_LAN_IP=192.168.1.2`，留空 `GATEWAY_TRANSIT_IFACE` 与 `GATEWAY_PBR_GW`。

启动服务并检查健康状态（如需同机启用 `+1` 容器归因探针，追加 `--profile conn-agent`）：

```bash
docker compose -f docker-compose.stack.yml --env-file .env.stack config -q
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
docker compose -f docker-compose.stack.yml --env-file .env.stack ps
PORT="${POLICYGATE_PORT:-8080}"
curl -fsS "http://127.0.0.1:${PORT##*:}/health"
```

### 第 3 步：网页初始化向导与首次原子发布

1. 在宿主机打开 `http://127.0.0.1:8080`（远程访问使用 HTTPS，修改 `PANEL_BIND_IP` 前设置 `ADMIN_TOKEN` 并限制来源），进入 4 步初始化引导：
   - **第 1 步**：选择对应运行模式（`pbr_router` 或 `side_router`）并核对 `SUB_BASE_URL`。
   - **第 2 步**：选择 **「内置原生 `sing-box` 网关（推荐，免 SSH）」**，点击 **「从网关自动探测」** 自动通过 UDS `/v1/info` 获取真实内核版本、端口与 `/var/lib/policygate-gateway/cache.db`，全程免 SSH，保存并进入下一步。
   - **第 3 步**：配置同机 AdGuard Home（`http://host.docker.internal:3000` 或 `http://192.168.1.2:3000`，确保其上游 DNS 指向 `127.0.0.1:1053`、后备 DNS 设为 `223.5.5.5` 并开启 `cache_optimistic`）。
   - **第 4 步**：添加外部订阅或自建节点后进入面板。
2. 前往 **「预演与发布」**，运行预演校验并勾选 **「发布后重载网关」** 直接点击发布——PolicyGate 会通过 UDS `/v1/apply` 将渲染后的 `sing-box` 配置原子推送到 `gateway` 并自动探活生效（无需两步切管，若新配置运行期异常将自动回滚至 `config.json.lkg`）。
3. 切流前建议按 [原生网关栈指南·第 6 节](NATIVE-GATEWAY-STACK.md#6-独立非特权-lxc-旁挂四阶段零风险验收-runbook) 完成单机金丝雀验证。

---

## 方式二：对接已有 OpenWrt `momo` / 通用 Linux 网关（兼容模式）

### 路线 A：快速接入已有网关（网页端 4 步初始化引导）

#### 第 1 步：拉取仓库并直接启动控制面容器

独立面板默认发布到全部宿主地址。启动前请限制防火墙来源，并在本地 `.env` 设置 `ADMIN_AUTH_TOKEN`。仅供本机访问时可用 `POLICYGATE_PORT=127.0.0.1:8080`。

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets
cp -n .env.example .env
# 编辑 .env 后启动
docker compose up -d --build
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
3. **第 3 步 · DNS 与可选集成（全部可选）**：按需配置 AdGuard Home、外部订阅拉取代理（`SUB_FETCH_PROXY`）、UniFi 设备名同步与 `conn-agent`。
4. **第 4 步 · 添加首个外部订阅并进入面板**：粘贴外部订阅地址拉取并保存，完成向导。

#### 第 3 步：首次预演发布与外部网关两步切管

首次将外部 OpenWrt `momo` / `sing-box` 切换为 PolicyGate 托管订阅时，按以下两步执行：

1. **先发布、暂不重载网关**：在 **「预演与发布」** 通过校验后，先取消勾选「发布后重载网关」完成首次发布，使 `/sub?token=...&target=singbox` 就绪。
2. **填入订阅并手动重载一次**：前往 **「节点与订阅 → 客户端订阅链接」** 复制 `sing-box (代理网关)` 链接，粘贴到 OpenWrt `momo` / `sing-box` 订阅设置并手动重载一次；此后日常发布即可直接勾选「发布后重载网关」。

#### 第 4 步：（可选）UniFi Exclude NAT + `extras/pbr-return` 真实源 IP 还原

若使用主路由 PBR 且尚未启用去 NAT 与对称回程：

1. 在主路由（如 UniFi Network）配置指向 OpenWrt Transit IP（`10.20.0.2`）的 Policy-Based Routes，并对 Transit 出向流量添加 **Exclude NAT / Masquerade**。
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

1. **主路由侧**：创建 Transit VLAN（如 `10.20.0.0/24`）→ 配置 PBR 与 Exclude NAT。
2. **OpenWrt 网关侧**：安装配置 `sing-box 1.12.x`（TProxy `:7895`、DNS `:1053`、Clash API `:9095`）并部署 `extras/pbr-return`。
3. **AdGuard Home 侧**：DHCP DNS 指向 AdGuard Home，上游设为 `192.168.1.2:1053`、后备设为 `223.5.5.5`、开启乐观缓存、禁用 FakeIP。
4. **启动 PolicyGate**：按上方方式二路线 A 启动容器、完成初始化引导与两步切管。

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
| **分离栈 `sing-box` 内核升级异常** | 执行 `./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --env-file .env.stack --rollback`。 |
| **OpenWrt `pbr-return` 规则异常（兼容模式）** | SSH 登录 OpenWrt 执行 `/etc/init.d/pbr-return stop`。 |
| **网关维护或宕机，需全网秒级恢复直连** | 在主路由临时禁用 PBR 规则（或切回原网关），配合 AdGuard Home `fallback_dns` 保持解析不断网。 |

---

## 相关文档

- [README.md](../README.md) — 项目概览、部署方式与兼容矩阵
- [3+1 原生 `sing-box` 网关栈指南](NATIVE-GATEWAY-STACK.md) — 原生栈架构、双模式、升级回滚、迁移与 LXC 旁挂验收
- [AI Agent 辅助安装操作手册](INSTALL-BY-AGENT.md) — 通用 AI Agent 分阶段引导安装 Runbook
- [UniFi PBR 同拓扑部署指南](UNIFI-PBR-TOPOLOGY.md) — 主路由 Exclude NAT 与对称回程底层解析
- [外部订阅使用指南](EXTERNAL-SUBSCRIPTIONS.md) — 订阅格式、三端协议兼容性与过滤规则
