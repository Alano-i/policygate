<div align="center">

<img src="frontend/public/icon.svg" width="52" height="52" alt="PolicyGate" />

# PolicyGate

**基于单一 `policy.yaml` 的统一网关控制与策略中心，同时管理 `sing-box` 透明代理、内置 DNS 及 Mihomo / Surge 多端订阅。**

[![Release](https://img.shields.io/github/v/release/jsl9208/policygate?color=2563eb&label=release)](https://github.com/jsl9208/policygate/releases)
[![License](https://img.shields.io/badge/license-AGPL--3.0-10b981)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00add8)](gateway/go.mod)
[![Platform](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-64748b)](docs/INSTALL-MANUAL.md)

[核心特性](#核心特性) · [工作流程](#工作流程) · [界面预览](#界面预览) · [配合 AI 助手使用](#配合-ai-助手使用) · [快速部署](#快速部署) · [路由器配置与文档](#路由器配置与文档)

<br />

<img src="docs/assets/preview-dashboard-dark.png" alt="PolicyGate 态势大屏（暗夜）" width="100%" />

<sub>态势大屏（<code>/dashboard</code>）：纯本地渲染的离线地球与节点连接视图，不依赖第三方地图或定位服务，汇总实时吞吐、内置 DNS、24 小时延迟趋势、VPS 配额与链路巡检。</sub>

<details>
<summary>查看浅色主题态势大屏</summary>
<br />
<img src="docs/assets/preview-dashboard-light.png" alt="PolicyGate 态势大屏（浅色）" width="100%" />
</details>

</div>

---

## 核心特性

- **单一配置编译三端，支持预演与回滚**：通过同一份声明式 `policy.yaml` 同时生成 `sing-box`、Mihomo 与 Surge 配置，支持 106 项跨端策略组图标、Surge 6 VLESS 与策略组原子级联重命名。发布前提供结构化 Diff 预演，变更后可随时回滚至任意历史版本。
- **控制面与数据面分离**：默认仅运行 `gateway` 与 `panel` 两个容器（亦提供 Linux 原生双 systemd 服务，并在「系统设置」支持 Web 端在线原子更新、凌晨自动更新、上一版本回退与 `sing-box` 内核独立手动更新及 5 版本回滚），采用单 Go 二进制部署，无需 Python 或 Node.js 运行环境，独立面板镜像约 24 MB。升级或重建 `panel` 期间，底层透明代理与内置 `:53` DNS 保持在线。
- **多网关备用池与内置双机高可用（浮动 VIP）**：支持 1-to-N 原生网关池、一次性 Join Token 无密钥接入、「备用 → 主网关」顺序校验下发与双机内置 `:53` DNS 实时同步；内置 PGHA 认证单播 UDP 选举协议（类 VRRP 浮动 VIP 机制，零外部 `keepalived`）、多网卡原子 VIP 组（LAN + Transit）、3 连发 GARP、L2 仲裁降低脑裂风险与 `IP_PKTINFO` DNS 源地址固定，提供 13 类只读预检与一键可控切换演练（详见 [双网关高可用运维手册](docs/HA-BY-AGENT.md)）。
- **网关、DNS 与运维能力集成**：集成 TProxy / TUN 透明代理与内置 `:53` DNS（也可按需外接 AdGuard Home），同时提供外部订阅正则过滤去重、UniFi / 爱快 / OpenWrt / 华硕设备名同步、按设备 IP 临时切换出口、VPS 流量配额与熔断、NextTrace 出口体检及去程路由追踪。
- **态势大屏与双主题控制台**：提供适合常驻展示的暗夜 3D 态势大屏，以及支持浅色 / 暗色切换的日常管理控制台；面板支持以 PWA 形式安装到移动设备，并内置可离线查阅的组网排障手册。
- **面向 AI 助手的标准化部署与运维文档**：仓库内置分阶段部署 Runbook 与 `policygate-ops` 运维 Skill，通过 `[AUTO]` / `[NEED_HUMAN]` 划分自动执行与人工确认边界，使 AI 助手能够规范地协助环境预检、部署联调与只读排障。

---

## 工作流程

单一 `policy.yaml` 经控制面统一编译与 Diff 预演后，同步下发至本地网关数据面并分发多端订阅；升级或重建控制面期间，底层代理与内置 DNS 持续运行。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/workflow-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/workflow-light.svg" />
  <img src="docs/assets/workflow-dark.svg" alt="PolicyGate 工作流程与架构图" width="100%" />
</picture>

---

## 界面预览

### 实时总览

顶部支持切换 `规则 / 全局 / 直连` 模式、查看线上同步状态以及跳转态势大屏。主视图汇总内核状态、WebSocket 实时速率、内置 DNS 与 VPS 配额，各策略组折叠态展示延迟状态点，展开后可测速或临时切换节点。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/preview-overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/preview-overview-light.png" />
  <img src="docs/assets/preview-overview-light.png" alt="PolicyGate 浅色控制台实时总览" width="100%" />
</picture>

### 场景与地区

按场景组与地区组两层结构管理分流策略，支持卡片内拖拽调整候选出口顺序，以及跨路由、客户端规则与图标引用的原子级联重命名。页面统一管理 `Qure Color` 与 `Clash Verge` 双图标包和 Surge 原生偏好，默认不加载外部图标链接，`sing-box` 端自动忽略图标字段。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/preview-scenes-icons-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/preview-scenes-icons-light.png" />
  <img src="docs/assets/preview-scenes-icons-light.png" alt="PolicyGate 场景与地区及双端策略组图标" width="100%" />
</picture>

### 出口体检与去程路由

支持对自建或订阅节点执行隔离出口体检（不切换在线策略组），并从网关直连追踪去程路由、标注骨干线路特征。支持在浏览器本地离线生成横版 16:9 与竖版 9:16 的 2× 分享图，默认隐藏首跳与目标 IP。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/preview-route-trace-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/preview-route-trace-light.png" />
  <img src="docs/assets/preview-route-trace-dark.png" alt="PolicyGate 去程路由追踪与 2x 离线分享图预览" width="100%" />
</picture>

### 设备中心

自动汇总 UniFi / 爱快 / OpenWrt / 华硕局域网设备、Docker 容器、实时连接数与固定分流策略。管理员可按设备 IP 或网段设置 5 分钟至 24 小时的临时出口切换，支持随时续期或手动恢复，到期自动切回原策略且不改动 `policy.yaml` 与客户端订阅。未同步到 UniFi 精确图标的设备（如仅接入爱快、OpenWrt 或华硕路由器）会结合名称、主机名、路由器识别型号、本地缓存图标目录及专有厂商信息分层自动匹配默认图标；Docker 容器则按容器名在本地应用图标目录中精确匹配，并处理常见 Compose 实例后缀和末尾主版本号，无法确定时保持占位图标。点击设备或容器图标可打开图标选择器，优先推荐与当前名称匹配的图标，并可按需检索应用图标库、Ubiquiti 硬件库或 UniFi 指纹库（优先本地控制器，未配置时自动回退公开索引），也可通过受控图片链接导入或本地上传自定义图标并缓存于本地，跨设备中心、流量大盘与实时连接保持一致展示。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/preview-devices-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/preview-devices-light.png" />
  <img src="docs/assets/preview-devices-light.png" alt="PolicyGate 浅色设备中心与临时加速" width="100%" />
</picture>

---

## 配合 AI 助手使用

如需使用 AI 编程助手或运维 Agent 协助部署、排障或配置路由器，仓库已提供结构化的上下文与操作约束文档：

| 文档入口 | 说明 |
| :--- | :--- |
| [`docs/INSTALL-BY-AGENT.md`](docs/INSTALL-BY-AGENT.md) | 分阶段预检、部署、路由器联调与验收 Runbook；定义了 `[AUTO]` / `[NEED_HUMAN]` 确认边界、不收集敏感密钥以及禁止修改受追踪 Compose 文件的操作约束。 |
| [`docs/HA-BY-AGENT.md`](docs/HA-BY-AGENT.md) | 双网关高可用（浮动 VIP）运维与演练手册；覆盖独立备用网关部署、Join Token 接入、影子热备体检、13 项 `ha-preflight` 与可控切换演练。 |
| [`skills/policygate-ops/SKILL.md`](skills/policygate-ops/SKILL.md) | `policygate-ops` 运维 Skill，覆盖部署架构选型、控制面独立升级、AIO 迁移、双机高可用与只读排障流程。 |
| [`docs/NETWORKING-GUIDE.md`](docs/NETWORKING-GUIDE.md) · [`docs/routers/`](docs/routers/) | 3 种组网拓扑图解与常见路由器配置参考；如需修改源码或提交 PR，可一并参阅 [`CONTRIBUTING.md`](CONTRIBUTING.md)。 |

提供仓库地址或本地目录后，可直接向助手发送以下指令：

```text
先读 docs/INSTALL-BY-AGENT.md 和 skills/policygate-ops/SKILL.md，严格按里面的 [AUTO] / [NEED_HUMAN] 边界，帮我评估当前环境并分阶段部署 PolicyGate。
```

---

## 快速部署

三个容器镜像共用同一个 Go 二进制 `policygate`，提供 `linux/amd64` 与 `linux/arm64` 构建。Compose 默认拉取 GHCR 预构建镜像（`ghcr.io/jsl9208/policygate:2.7.0`、`policygate-panel`、`policygate-gateway`，版本号可按 Release 替换，亦支持通过 `POLICYGATE_VERSION` 或 `GATEWAY_IMAGE` / `PANEL_IMAGE` / `AIO_IMAGE` 指定镜像）。

| 部署模式 | 入口 | 运行形态与体积 | 适用场景与升级特性 |
| :--- | :--- | :--- | :--- |
| **推荐：双容器分离栈（stack）** | [`docker-compose.stack.yml`](docker-compose.stack.yml) | 默认仅起 `gateway`（内置 `:53` DNS + TProxy）与 `panel`（约 24 MB，`cap_drop: [ALL]`），UDS + 令牌通信；按需开启 `--profile agh` / `--profile conn-agent` | 生产环境推荐；支持 `pbr_return` 与 `side_router`，**控制面升级不中断代理与 DNS** |
| **Linux 原生二进制 + systemd** | [systemd 部署与运维](docs/SYSTEMD-INSTALL.md) | Debian / Ubuntu VM 或 LXC，校验 Release 后运行 `sudo bash policygate-systemd.sh install`，默认双服务 | 无需 Docker；通过 `sudo policygate-manage` 运维，分离模式执行 `sudo policygate-manage upgrade --panel-only` 独立升级面板，保持网关与 DNS 在线 |
| **AIO 单容器** | [`docker-compose.aio.yml`](docker-compose.aio.yml) | `--role=aio`（约 120 MB），单容器双进程（PolicyGate + `sing-box 1.14.9`）+ 内置 `:53` DNS | 适合单机快速试用，无需配置网关令牌；重启容器会短暂中断转发和 DNS |
| **仅客户端订阅 / 外部面板** | [`docker-compose.yml`](docker-compose.yml) | 仅 `--role=panel`（约 24 MB），纯 Go SSH 对接外部 OpenWrt / Linux，或纯 `client_only` 托管订阅 | 不改动主路由，仅统一管理多端订阅，或对接已有外部 `sing-box` 网关 |

### 快速试用（AIO 单容器）

在 Linux 宿主机上确认 TCP/UDP `53` 端口空闲并通过防火墙限制在可信网段内。默认 `GATEWAY_NETWORK_MODE=none` 不会修改宿主机路由，可先在浏览器中完成节点与策略配置，再参照手册切入透明代理：

```sh
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets
cp -n .env.aio.example .env.aio
# 编辑 .env.aio，设置 ADMIN_TOKEN 和客户端可达的 SUB_BASE_URL
# 默认拉取 GHCR 2.7.0 预构建镜像，无需本地编译
docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --wait
curl -fsS 'http://127.0.0.1:8080/health?ready=1'
```

打开 `http://127.0.0.1:8080`，按引导保存原生网关 Overlay、导入节点并预演发布。远程访问请配置 HTTPS 并限制管理入口；启用透明代理前请对照[手动安装指南](docs/INSTALL-MANUAL.md)核对网卡、路由与防火墙设置。

### 控制面独立升级（双容器栈 / 原生 systemd）

```sh
# 双容器分离栈：仅拉取并重建 panel，数据面 gateway 与内置 :53 DNS 保持在线
# 请保留 --env-file .env.stack 及部署时的全部 -f 覆盖文件
PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
  docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
  docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel

# Linux 原生 systemd 分离模式：仅升级面板二进制，保持网关在线
sudo policygate-manage upgrade --panel-only
```

<details>
<summary><strong>本地构建升级、AIO 迁移至双容器栈与 v1.x 原地升级</strong></summary>

#### 1. 本地源码构建并重建 `panel`

```sh
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel
```

> 存量 3+1（外接 AdGuard Home）用户升级 `docker-compose.stack.yml` 时，继续沿用 AGH 请追加 `--profile agh`；若改用内置 `:53` DNS 精简为 2 容器，请按[存量 3+1 切换指引](docs/NETWORKING-GUIDE.md#33-存量-31外接-adguard-home升级路径二选一)先停旧 `dns` 容器再切换配置。

#### 2. AIO 单容器迁移至双容器分离部署（保留 `./data` 与 `./secrets`）

```sh
tar -czf policygate-aio-backup-$(date +%Y%m%d).tar.gz ./data ./secrets .env.aio
cp -n .env.stack.example .env.stack
openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token
# 将 .env.aio 中的网络模式、网卡与 ADMIN_TOKEN 对齐写入 .env.stack 后切换容器
docker compose -f docker-compose.stack.yml --env-file .env.stack pull &&
docker compose -f docker-compose.aio.yml --env-file .env.aio down &&
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
```

详细迁移验证清单见[图文组网手册·双容器迁移](docs/NETWORKING-GUIDE.md#34-单容器-aio-无损迁移至双容器分离部署)与[手动安装指南](docs/INSTALL-MANUAL.md)。

#### 3. 从 v1.x 原地升级

1. 停止旧面板写入，完整备份 `./data`（含 `.git` 与 SQLite WAL）、`./secrets`、环境文件与命名卷，保留原挂载路径、管理员令牌与项目名。
2. 更新源码后，外部网关沿用 `docker-compose.yml` 执行 `docker compose pull && docker compose up -d`（本地构建用 `docker compose up -d --build`；自定义 Compose 的 `build` 必须显式指定 `target: panel`）。分离栈升级步骤见[原地升级指南](docs/INSTALL-MANUAL.md#原地升级)。
3. 首次启动自动从 `/data/.git` 导入 `/data/history/`，原提交 SHA 仍可查阅与回滚；已有 `/secrets/singbox-momo-overlay.json` 无需改名，先检查版本、统计和原订阅即可，不必重新发布。

</details>

<details>
<summary><strong>进阶功能说明（Tailscale、规则集冷启动、配置快照、异常通知、VPS 配额护航与熔断）</strong></summary>

- **态势大屏自动起点校准**：未手动指定网关起点时，带 NextTrace 的原生网关会自动追踪前 6 跳，取首个带坐标的公网跳点估算位置（地理缓存不保存 IP，自动起点缓存 30 天，失败 30 分钟内不重试）；也可在「核心网关 → 本地网关起点」离线手动选城。
- **Tailscale 无公网接入**：在「系统设置」为原生网关填好 Auth Key 与家庭网段，预演发布后到控制台批准子网路由即可访问内网（需要 `sing-box 1.12+` 与 `with_tailscale`，出口节点默认关闭，可选填 Headscale 控制地址）。
- **规则集冷启动**：把与规则集标签同名的 `.srs` 二进制文件（如 `geosite-cn.srs`）放到网关持久卷 `/var/lib/policygate-gateway/rulesets/`，刷新内核探测并发布；`sing-box 1.14+` 会通过 `initial_path` 先读本地种子再在线更新。
- **配置快照与可撤销登录态**：管理员可在「系统设置」导出 JSON 快照、校验并预览恢复范围（敏感凭据默认不打包，需单独勾选）；恢复时保留当前登录口令和订阅令牌，需另行预演发布。Web 面板支持 30 天持久化会话及全部会话强制下线。
- **主动异常通知**：在「系统设置 → 主动异常通知」配置 Telegram、飞书、Bark 或通用 Webhook（Telegram 与 Webhook 可复用订阅代理，同类异常默认 30 分钟冷却，凭据单独保存在 `SECRETS_DIR/notifications.json`）。
- **VPS 配额护航、探针接入与阿里云 CDT 熔断**：在「节点与订阅 → 自建节点」配置 VPS 监控（支持 KiwiVM、SolusVM、哪吒 v2 周期流量告警规则、DStatus 公开接口周期流量与阿里云 CDT）并绑定护航规则，默认 80% 预警、90% 自动降级、回落至 20% 以下恢复。阿里云 CDT 还支持可选的「超额自动熔断」（默认关闭，达阈值时向安全组写入高优先级拒绝规则并保留 SSH 22，月度重置后自动清理，支持演练与强制清除；请持久化 `DATA_DIR/cdt_fuse_state.json`、`DATA_DIR/quota_guard.json` 与 `DATA_DIR/quota_guard_state.json`）。

</details>

<details>
<summary><strong>镜像构成与本地 Go 渲染 / 测试</strong></summary>

默认运行镜像不包含 Python、Node.js、Git、Perl、OpenSSH 客户端、OpenSSL 命令、curl 或 Mihomo，前端在构建阶段静态编译进产物。需要本地 Mihomo 校验时，在环境文件设置 `INCLUDE_MIHOMO=1` 并重建面板或 AIO；不需要 NextTrace 时构建加 `--build-arg INCLUDE_NEXTTRACE=0`。AIO 与独立网关默认内置经官方 SHA256 校验的 `sing-box 1.14.9` 静态 musl 构建。

本地渲染与测试需要 Go 1.23+（`CT10_DOCKER=1` 另需 Docker）：

```sh
cd gateway
go run ./cmd/policygate render < pkg/render/testdata/single.json
go vet ./...
go test -race -count=1 ./...
go test -v -count=1 ./test/contract/...
CT10_DOCKER=1 go test -v -count=1 -run TestCT10 ./test/contract/...
```

面板直接调用 [`render.Render`](gateway/pkg/render/)，容器内 `policygate-render` 指向同一二进制；渲染输入和输出可能含凭据，请勿留存或上传真实配置。

</details>

---

## 路由器配置与文档

常见路由器均支持数据面组网；其中 **UniFi** 内置只读 API 联动（实时连接、流量统计、DNS 日志与设备中心同步设备名，并支持 DDNS 读取主路由 WAN IP），**爱快（iKuai）** 支持 3.x / 4.x 只读设备名同步，**OpenWrt** 支持纯 Go SSH 只读设备名自动同步（零插件通吃 OpenWrt / ImmortalWrt / iStoreOS），**华硕路由器** 支持纯 Go SSH 与 HTTP(S) WebUI 双模式只读设备名及 AiMesh / 在线状态同步（通吃 ASUSWRT / Merlin / KoolShare）。

| 分类 | 文档与组件 |
| :--- | :--- |
| **组网与排障** | [**图文组网、双容器分离与断网自救手册**](docs/NETWORKING-GUIDE.md)（3 种组网模式 SVG 图解、控制面独立升级、AIO 迁移与离线排障指南） |
| **路由器配置** | [UniFi](docs/routers/unifi.md) · [爱快 iKuai](docs/routers/ikuai.md) · [OpenWrt](docs/routers/openwrt.md) · [MikroTik RouterOS v7](docs/routers/routeros.md) · [OPNsense / pfSense](docs/routers/opnsense.md) · [普通家用硬路由](docs/routers/consumer-router.md) |
| **安装与运维** | [Linux 原生 systemd 手册](docs/SYSTEMD-INSTALL.md) · [手动安装指南](docs/INSTALL-MANUAL.md) · [AI 助手辅助安装手册](docs/INSTALL-BY-AGENT.md) · [双网关高可用运维手册](docs/HA-BY-AGENT.md) · [`policygate-ops` 运维 Skill](skills/policygate-ops/SKILL.md) |
| **架构与订阅** | [原生 `sing-box` 网关栈指南](docs/NATIVE-GATEWAY-STACK.md) · [UniFi PBR 同拓扑指南](docs/UNIFI-PBR-TOPOLOGY.md) · [外部订阅与策略组图标指南](docs/EXTERNAL-SUBSCRIPTIONS.md) |
| **脚本与测试沙箱** | [`scripts/upgrade-gateway.sh`](scripts/upgrade-gateway.sh) · [`extras/pbr-return/`](extras/pbr-return/README.md) · [`extras/conn-agent/`](extras/conn-agent/README.md) · [`sandbox/`](sandbox/README.md) · [`examples/`](examples/) |

---

## 致谢与开源协议

- 代理内核基于 [`sing-box`](https://github.com/SagerNet/sing-box)（`1.14.9` 静态 musl 构建）。
- 感谢 [`NextTrace（nxtrace/NTrace-core）`](https://github.com/nxtrace/NTrace-core/tree/v1.7.7) 项目：AIO 与网关镜像默认包含经官方 SHA256 校验的 `nexttrace-tiny` v1.7.7（约 5 MB，[GPL-3.0](https://github.com/nxtrace/NTrace-core/blob/v1.7.7/LICENSE)），独立面板不含该程序，构建时可通过 `--build-arg INCLUDE_NEXTTRACE=0` 裁剪。
- 欢迎提交 Issue 或 PR，参与贡献请参阅 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

本项目以 [`GNU AGPL-3.0`](LICENSE) 协议开源。
