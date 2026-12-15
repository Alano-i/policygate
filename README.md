# PolicyGate

![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)
![Version](https://img.shields.io/badge/Release-v0.2-emerald.svg)
![Targets](https://img.shields.io/badge/Targets-sing--box%201.12%20%7C%20Mihomo%20%7C%20Surge%205-indigo.svg)

PolicyGate 是面向私有网络的代理控制面与原生 `sing-box` 网关栈，通过单一可读的 `policy.yaml` 统一管理自建节点与外部订阅。支持以 3+1 容器栈直接运行原生 `sing-box` 透明网关（免 SSH、控制面与数据面解耦、重启控制面不断网/不断 DNS、支持 `sing-box` 内核预检升级与自动 LKG 回滚），同时完整保留对接已有 OpenWrt `momo` / 通用 Linux 网关的兼容模式。

## 快速开始

### 方式一：3+1 原生 `sing-box` 网关全栈（推荐，免 SSH）

使用 [`docker-compose.stack.yml`](docker-compose.stack.yml) 一键部署 `gateway`（`sing-box` + `gateway-ctl` + `nftables`）+ `dns`（AdGuard Home）+ `panel`（零网络特权控制面）+ 可选 `conn-agent`：

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
cp .env.stack.example .env.stack
mkdir -p ./data ./secrets && chmod 700 ./secrets
openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token
# 按局域网拓扑编辑 .env.stack（支持 pbr_return 与 side_router 双模式）
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
```

默认在宿主机访问 `http://127.0.0.1:8080`。远程管理请通过 HTTPS 反向代理，或在 `.env.stack` 设置 `ADMIN_TOKEN` 并将 `PANEL_BIND_IP` 限定到管理地址，使用加密连接。登录后，在初始化向导中选择「内置原生 `sing-box` 网关」即可免 SSH 自动匹配内核版本与端口。完整架构、双模式参数、内核升级与独立 LXC 旁挂验收见 [3+1 原生网关栈指南 (`docs/NATIVE-GATEWAY-STACK.md`)](docs/NATIVE-GATEWAY-STACK.md)。

### 方式二：对接已有 OpenWrt `momo` / 通用 Linux 网关或纯客户端模式（兼容模式）

若网络中已有 OpenWrt `momo` / `sing-box` 网关，或仅需多端订阅整合，可继续使用根目录 [`docker-compose.yml`](docker-compose.yml) 单容器启动控制面：

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
docker compose up -d --build
```

启动后访问 `http://<宿主机IP>:8080`，按 4 步初始化向导完成配置即可；驱动类型（`native_agent` / `legacy_ssh`）与运行模式均可在「系统设置」中免重启热切换（无头部署见 [`.env.example`](.env.example)）。

## 安装文档

- [3+1 原生 `sing-box` 网关栈指南 (`docs/NATIVE-GATEWAY-STACK.md`)](docs/NATIVE-GATEWAY-STACK.md)：3+1 最小权限隔离、`pbr_return` / `side_router` 双模式、UDS/HTTP 双模鉴权、`sing-box` 内核安全升级与 LXC 旁挂验收。
- [AI Agent 辅助安装手册 (`docs/INSTALL-BY-AGENT.md`)](docs/INSTALL-BY-AGENT.md)：面向具备终端与文件读写能力的通用 AI Agent / AI 编程助手的分阶段预检、部署与验收 Runbook：
  ```text
  请阅读 docs/INSTALL-BY-AGENT.md，按其中的 [AUTO] 与 [NEED_HUMAN] 步骤协助我完成 PolicyGate 的预检、部署、初始化与链路验收。
  ```
- [手动安装指南 (`docs/INSTALL-MANUAL.md`)](docs/INSTALL-MANUAL.md)：涵盖 3+1 原生网关全栈与对接已有网关的完整手动安装步骤。

## 支持拓扑

| 级别 | 拓扑与架构 | 说明 |
| :--- | :--- | :--- |
| 推荐 | **3+1 原生 `sing-box` 网关栈**（`pbr_return` 或 `side_router`，RealIP + TProxy + AdGuard Home） | 免 SSH 本地 UDS 控制面、控制面与数据面解耦（重启 `panel` 零断网/零断 DNS）、LKG 配置自动回滚与自主内核升级。 |
| 兼容 | 已有 UniFi / 其他 PBR 主路由 + OpenWrt `momo` 或通用 Linux `sing-box 1.12.x`（`legacy_ssh`）、纯客户端多端订阅模式 | 完整保留 SSH 探测重载与 `extras/pbr-return` 支持；所有驱动与模式支持在「系统设置」免重启热切换。 |
| 暂不支持 | FakeIP 方案（如 MosDNS FakeIP 静态路由）、纯 Mihomo 透明代理主网关 | 链路体检会主动告警 FakeIP 网段污染；当前网关数据面与模板面向 `sing-box 1.12.x`。 |

## 架构

```mermaid
flowchart TB
    subgraph Sources["节点来源"]
        AS["外部订阅 (YAML / JSON / URI)"]
        MN["自建节点 (VLESS / Hysteria2 / Trojan / TUIC / SS / AnyTLS)"]
    end
    subgraph Control["panel 控制面 (零网络特权 · 可随时重启)"]
        UI["Web 控制台 (总览 / 路由 / DNS / 设置)"]
        ENG["三端编译校验引擎 (sing-box / Mihomo / Surge)"]
        STAT["流量归因与链路体检 (SQLite WAL / 实时日志)"]
    end
    subgraph DataPlane["数据面（独立运行 · RealIP）"]
        GW["gateway (sing-box + gateway-ctl + nftables)\n或已有 OpenWrt / Linux sing-box 网关"]
        AGH["dns (AdGuard Home RealIP 乐观缓存)"]
        CLI["终端客户端 (Mihomo / Surge)"]
        CA["conn-agent (可选 Docker 容器探针)"]
    end
    AS --> ENG
    MN --> ENG
    UI <--> ENG
    ENG -->|"UDS / HTTP /v1/apply (免SSH)\n或 /sub 原子发布"| GW
    ENG -->|"/sub 原子发布"| CLI
    STAT <-->|"Clash API / WS"| GW
    STAT <-->|"AdGuard Home API"| AGH
    STAT <-->|"容器归因"| CA
```

## 主要功能

- **3+1 原生 `sing-box` 网关栈**：数据面与控制面权限隔离（`panel` 保持 `cap_drop: [ALL]`），支持 `pbr_return` 与 `side_router` 双模式透明代理（TProxy 主引擎 + TUN 旁路由备选），重启或升级 `panel` 期间网络与 DNS 零中断。
- **免 SSH 控制面与 LKG 自愈**：基于 Go 零依赖 `gateway-ctl` 提供 UDS/HTTP + Bearer Token 双模控制口，发布前在目标内核执行 `sing-box check`，运行期启动异常自动回滚至上一可用版本（`config.json.lkg`）。
- **自主内核安全升级**：`gateway/Dockerfile` 构建期强制校验官方 `sing-box` SHA256，`scripts/upgrade-gateway.sh` 在切换前只读预检生产配置，异常自动回退旧镜像标签。
- **外部订阅与自建节点融合**：支持 Clash YAML、`sing-box` JSON 与 Base64/明文 URI，支持信息节点过滤、代理拉取、定时刷新、去重及多跳代理链（detour / dialer-proxy）。
- **三端编译、路由工作台与热切换设置**：从单一 `policy.yaml` 编译输出 `sing-box`、`Mihomo`、`Surge` 及设备 WireGuard 变体；支持 `geosite.dat` 倒排索引查询与冲突检测；设置与驱动类型保存后免重启生效。
- **实时观测、流量归因与 AdGuard Home 集成**：聚合 Clash API 连接与日志流、5 环非破坏性链路体检、SQLite WAL 设备/容器流量统计及 AdGuard Home 管理；敏感凭据严格隔离在 `0600` 目录且接口不回显。

## 文档与组件

- [3+1 原生 `sing-box` 网关栈指南](docs/NATIVE-GATEWAY-STACK.md)：原生栈部署、双模式、内核升级、从 `momo` 迁移与 LXC 旁挂验收 Runbook。
- [AI Agent 辅助安装手册](docs/INSTALL-BY-AGENT.md)：面向通用 AI Agent 的分阶段预检、部署与验收 Runbook。
- [手动安装指南](docs/INSTALL-MANUAL.md)：覆盖 3+1 原生栈、网页引导接入与从零搭建完整 RealIP 拓扑。
- [UniFi PBR 同拓扑指南](docs/UNIFI-PBR-TOPOLOGY.md)：Exclude NAT、对称回程、RealIP DNS 与故障回滚说明。
- [外部订阅指南](docs/EXTERNAL-SUBSCRIPTIONS.md)：订阅格式、协议兼容性、正则过滤与代理拉取说明。
- [`scripts/upgrade-gateway.sh`](scripts/upgrade-gateway.sh)：原生 `gateway` 镜像只读预检升级与一键回滚脚本。
- [`extras/pbr-return/`](extras/pbr-return/README.md)：OpenWrt/ImmortalWrt 对称 PBR 回程与 UDP/53 DNAT 部署脚本（兼容模式）。
- [`extras/conn-agent/`](extras/conn-agent/README.md)：无 eBPF 纯用户态 Docker 容器流量归因探针（可选）。
- [`sandbox/`](sandbox/README.md)：四矩阵全栈隔离测试沙箱（`lite` / `full` / `side-router` × `native_agent` / `legacy_ssh`）。
- [`examples/`](examples/)：策略文件、Overlay、环境变量与扩展配置示例模板。

## 本地渲染与测试

面板通过 `policygate-render` 生成三端配置。容器已内置静态二进制，Node.js 只用于前端构建。后端默认使用 `/usr/local/bin/policygate-render`，可用 `RENDER_BIN` 指定其他路径。在源码目录中，若默认文件不存在，后端会查找 `gateway/policygate-render`、`gateway/bin/policygate-render` 和 PATH，仍未找到时用 Go 1.23 或更高版本编译至进程专用临时目录。

```sh
(cd gateway && go vet ./... && go test -race -count=1 ./...)
(cd backend && uv run --no-project --with-requirements requirements.txt pytest -q)
```

Go 调用方可直接导入 [`policygate/gateway/pkg/render`](gateway/pkg/render/) 并调用 `render.Render(request)`。输入和返回值均为 JSON 字节，与 CLI 的标准输入和标准输出一致。[单任务样例](gateway/pkg/render/testdata/single.json) 和 [批量样例](gateway/pkg/render/testdata/policy.json) 使用合成数据。真实配置可能包含凭据，请勿记录渲染输入或输出。

## 开源协议

基于 [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) 开源，详见 [LICENSE](LICENSE)。
