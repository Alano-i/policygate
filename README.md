# PolicyGate v2.0

PolicyGate 用一份 `policy.yaml` 管理路由、节点和订阅，生成 sing-box、Mihomo 和 Surge 配置。Web 面板提供发布预演、历史回滚、DNS 管理和流量统计。

## 选择部署方式

三个镜像共用一个 Go 程序 `policygate`。下表大小为默认镜像解压后的近似值，随架构变化。

| 入口 | 运行方式 | 适用场景 |
| --- | --- | --- |
| [AIO](docker-compose.aio.yml) | `--role=aio`，约 120 MB。一个容器常驻两个进程，PolicyGate 和 sing-box 1.14.9。内置 Go DNS 监听 TCP/UDP `:53`。 | 单机部署。面板进程内调用网关，无需网关控制令牌。重启容器会中断转发和 DNS。 |
| [分离栈](docker-compose.stack.yml) | `--role=panel`（约 24 MB）与 `--role=gateway` 权限分离，通过 Unix 套接字和令牌通信。另有 AdGuard Home 和可选的 `conn-agent`。 | 要求面板升级期间转发和 DNS 不中断。支持 `pbr_return` 和 `side_router`。 |
| [独立面板](docker-compose.yml) | 仅 `--role=panel`。通过纯 Go SSH 驱动 `legacy_ssh` 对接 OpenWrt / Linux，也可只供客户端订阅。 | 已有外部网关，或仅管理客户端配置。 |

发布后可用 `docker pull ghcr.io/jsl9208/policygate:2.0.0` 拉取 AIO（版本号按 Release 替换，去掉前缀 `v`）。面板和网关分别使用同一命名空间下的 `policygate-panel` 和 `policygate-gateway`。三个镜像均支持 `linux/amd64` 和 `linux/arm64`。下文的 Compose 命令仍从源码构建。

默认运行镜像不含 Python、Node.js、Git、Perl、OpenSSH 客户端、OpenSSL 命令、curl 或 Mihomo。前端在构建阶段编译。需要本地 Mihomo 校验时，在对应环境文件中设置 `INCLUDE_MIHOMO=1` 并重建面板或 AIO。AIO 与独立网关默认使用经 SHA256 校验的官方 sing-box 1.14.9 静态 musl 构建。

## 启动 AIO

在 Linux 宿主机上确认 TCP/UDP 53 未占用，并用防火墙将 DNS 限于可信客户端。AIO 使用宿主网络，默认仅在回环地址开放面板，`GATEWAY_NETWORK_MODE=none` 保持宿主路由不变。

```sh
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets
cp -n .env.aio.example .env.aio
# 编辑 .env.aio，设置 ADMIN_TOKEN 和客户端可达的 SUB_BASE_URL
docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --build --wait
curl -fsS 'http://127.0.0.1:8080/health?ready=1'
```

打开 `http://127.0.0.1:8080`，在系统设置中保存原生网关 Overlay，添加节点后预演并发布。远程访问请使用 HTTPS，限制管理地址。启用透明转发前按[手动安装指南](docs/INSTALL-MANUAL.md)核对网卡、路由和防火墙。

## 从 v1.x 原地升级

1. 停止旧面板写入，完整备份 `./data`（包括 `.git` 和 SQLite WAL）、`./secrets`、环境文件和已有命名卷。保留原挂载路径、管理员令牌和项目名。
2. 更新源码后，外部网关沿用 `docker-compose.yml` 并执行 `docker compose up -d --build`。自定义 Compose 的 `build` 下必须显式指定 `target: panel`，省略目标会构建 AIO。分离栈只更新面板的命令见[升级步骤](docs/INSTALL-MANUAL.md#原地升级)。
3. 首次启动自动从 `/data/.git` 导入 `/data/history/`，原提交 SHA 可查阅和回滚。已有 `/secrets/singbox-momo-overlay.json` 继续使用，无需改名。先检查版本、统计和原订阅，不必重新发布。

## 主动异常通知与 VPS 配额护航

在「系统设置 → 主动异常通知」中启用 Telegram、飞书、Bark 或通用 Webhook，保存后发送测试通知。Telegram 和通用 Webhook 可复用订阅代理。相同对象的同类异常默认冷却 30 分钟，近期推送记录最多保留 100 条，面板重启后清空。凭据单独存放在 `SECRETS_DIR/notifications.json`。编辑时留空保留原值，清空必填密钥会停用该渠道。

在「节点与订阅 → 自建节点」添加 VPS 监控，再为可手动选择的策略组创建护航规则。默认在用量达到 80% 时预警，达到 90% 时降级，回落至 20% 或以下时恢复。巡检间隔为 5 分钟，试运行只读取缓存和网关状态。用量过期时先刷新监控。手动恢复后若用量仍高，下次巡检会再次降级。若要停止护航并保留原出口，请先停用规则再恢复。

请同时持久化 `DATA_DIR/quota_guard.json` 和 `DATA_DIR/quota_guard_state.json`。后者保存各策略组切换前的出口，面板重启后仍可恢复。删除规则会丢弃该记录，当前出口保持不变。

## 文档与组件

- [3+1 原生 `sing-box` 网关栈指南](docs/NATIVE-GATEWAY-STACK.md)：原生栈部署、双模式、内核升级、从 `momo` 迁移与 LXC 旁挂验收 Runbook。
- [AI Agent 辅助安装手册](docs/INSTALL-BY-AGENT.md)：面向通用 AI Agent 的分阶段预检、部署与验收 Runbook。
- [手动安装指南](docs/INSTALL-MANUAL.md)：AIO、分离栈、外部网关和升级步骤。
- [UniFi PBR 同拓扑指南](docs/UNIFI-PBR-TOPOLOGY.md)：Exclude NAT、对称回程、RealIP DNS 与故障回滚说明。
- [外部订阅指南](docs/EXTERNAL-SUBSCRIPTIONS.md)：订阅格式、协议兼容性、正则过滤与代理拉取说明。
- [`scripts/upgrade-gateway.sh`](scripts/upgrade-gateway.sh)：原生 `gateway` 镜像只读预检升级与一键回滚脚本。
- [`extras/pbr-return/`](extras/pbr-return/README.md)：OpenWrt/ImmortalWrt 对称 PBR 回程与 UDP/53 DNAT 部署脚本（兼容模式）。
- [`extras/conn-agent/`](extras/conn-agent/README.md)：无 eBPF 纯用户态 Docker 容器流量归因探针（可选）。
- [`sandbox/`](sandbox/README.md)：四矩阵全栈隔离测试沙箱（`lite` / `full` / `side-router` × `native_agent` / `legacy_ssh`）。
- [`examples/`](examples/)：策略文件、Overlay、环境变量与扩展配置示例模板。

## 本地渲染与测试

使用 Go 1.23+。迁移测试用本机 Git 在临时目录中创建 v1 历史。CT-10 另需 Docker。

```sh
cd gateway
go run ./cmd/policygate render < pkg/render/testdata/single.json
go vet ./...
go test -race -count=1 ./...
go test -v -count=1 ./test/contract/...
CT10_DOCKER=1 go test -v -count=1 -run TestCT10 ./test/contract/...
```

面板直接调用 [render.Render](gateway/pkg/render/)。容器内 `policygate-render` 指向同一程序。渲染输入和输出可能含凭据，请勿记录真实配置。

[GNU AGPL-3.0](LICENSE)
