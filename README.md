# PolicyGate v2.1

PolicyGate 是统一网关控制与策略中心，用一份 `policy.yaml` 管理路由、节点和订阅，生成 sing-box、Mihomo 和 Surge 配置。Web 面板提供发布预演、历史回滚、DNS 管理和流量统计。

**态势大屏**（`/dashboard`）用离线地球展示节点分布，汇总实时吞吐、DNS、VPS 配额和每 15 分钟采集的延迟趋势。浏览器不请求外部地图或定位服务。链路巡检按需运行。

缺少本地网关起点时，支持 NextTrace 的原生网关会自动追踪前 6 跳，使用首个有坐标的公网跳点估算起点。NextTrace 可能联网解析跳点归属地，面板的地理缓存不保存 IP 地址。自动起点缓存 30 天，失败后 30 分钟内不重试。也可在「核心网关 → 本地网关起点」离线选择城市。手动起点会一直保留，直到选择「恢复自动校准」。

**设备中心**（`/devices`）汇总 UniFi / 爱快设备、容器、实时连接与固定策略。管理员可按 IP 或网段临时切换网关出口（5 分钟至 24 小时），随时续期或恢复，到期自动还原。临时加速仅作用于已同步的网关，不改写 `policy.yaml` 或 Mihomo、Surge 订阅。仅客户端模式可查看设备。切换与恢复会重载网关，可能短暂中断其他连接，续期无需重载。

在 AIO 或原生双容器部署中，打开「节点与订阅」，点击自建节点或订阅节点旁的「出口体检」。隔离探针沿节点的中转路径检查公网 IP、地区、ASN 和流媒体及 AI 服务可达性，不切换在线策略组。中转指向分组时取首个可用节点。结果在面板内存中保留 30 分钟，单节点下载测速需手动启动，每次约消耗 10 MB 流量。

在「出口体检 → 去程路由」可从网关直连追踪节点（结果缓存 5 分钟），也可在「实时总览」输入公网 IP 或域名。追踪绕过本机代理，不含回程，支持一键导出横/竖双版高清分享图（纯本地离线渲染）。骨干标签按 IP 和 ASN 推测，不能证明线路等级。默认向 NextTrace API 查询沿途 IP 的归属地，可勾选跳过或在服务不可用时自动降级。

- **Tailscale 无公网接入**。在「系统设置」为原生网关填写 Auth Key 和家庭网段，预演发布后在控制台批准路由。需要 sing-box 1.12+ 和 `with_tailscale`，出口节点默认关闭。可选填 Headscale 控制地址。
- **规则集冷启动**。在网关持久卷的 `/var/lib/policygate-gateway/rulesets/` 放入与规则集标签同名的二进制文件（如 `geosite-cn.srs`），刷新内核探测并发布。1.14+ 可通过 `initial_path` 先加载本地种子，再在线更新。
- **[策略组图标与场景管理](docs/EXTERNAL-SUBSCRIPTIONS.md#策略组图标surge-icon-url-与-clash-icon)**。在「场景与地区」统一管理 Surge 与 Clash 策略组图标：内置 106 项跨端 `preset:<id>` 标准预设、`Qure Color`（PNG）与 `Clash Verge`（极简 SVG）双图标包、Surge 原生偏好切换（`surge_mode`）、`EMOJI::` 到 Twemoji PNG 自动桥接、可选 `{ surge, clash }` 分端覆写与显式在线图标检索（默认 0 外链，sing-box 自动忽略）；同时支持场景组策略类型切换（`selector` / `urltest` / `fallback`）、直选已启用自建节点、地区组统一卡片管理匹配规则及策略组原子级联重命名。
- **配置快照**。管理员可在「系统设置」导出 JSON、校验并预览恢复内容。敏感凭据需单独勾选，含密钥的文件请离线保管。恢复保留当前登录口令和订阅令牌，需另行预演发布。网关独立管理的 DNS 重写、缓存和临时加速不随面板迁移。
- **移动端 PWA**。通过 HTTPS 打开面板并添加到主屏幕，首次在线加载后可在离线时从首页查阅组网排障手册。

## 选择部署方式

三个镜像共用一个 Go 程序 `policygate`。下表大小为默认镜像解压后的近似值，随架构变化。

| 部署模式 | 安装入口 | 运行方式与权限 | 适用场景与升级体验 |
| :--- | :--- | :--- | :--- |
| **Linux 原生二进制 + systemd** | [一键部署与运维](docs/SYSTEMD-INSTALL.md) | Debian / Ubuntu VM 或 LXC，amd64 / arm64。校验 Release 后运行 `sudo bash policygate-systemd.sh install`，默认双服务，支持 AIO。 | 无需 Docker。用 `sudo policygate-manage` 打开菜单，分离模式用 `sudo policygate-manage upgrade --panel-only` 保持网关与 DNS 在线。 |
| **仅客户端订阅 / 外部面板** | [`docker-compose.yml`](docker-compose.yml) | 仅 `--role=panel`（约 24 MB），通过纯 Go SSH 对接外部 OpenWrt / Linux，或纯 `client_only` 托管订阅。 | 零改动主路由，仅管理多端订阅；或已有外部网关。 |
| **AIO 单容器** | [`docker-compose.aio.yml`](docker-compose.aio.yml) | `--role=aio`（约 120 MB），单容器双进程（PolicyGate + sing-box 1.14.9），内置 Go DNS 监听 TCP/UDP `:53`。 | 单机最简体验，进程内控制无需网关令牌；重启容器会短暂中断转发和 DNS。 |
| **推荐：双容器分离部署（stack）** | [`docker-compose.stack.yml`](docker-compose.stack.yml) | 默认仅启动 `gateway`（内置 `:53` DNS + TProxy）与 `panel`（约 24 MB，`cap_drop: [ALL]`），UDS + 令牌通信；外接 AdGuard Home（`--profile agh`）与 `conn-agent`（`--profile conn-agent`）按需开启。 | 生产推荐；支持 `pbr_return` 与 `side_router`，**单独升级 `panel` 期间全屋转发与 DNS 零中断**。 |

> 新手与进阶组网选型、6 大主流路由器（UniFi / 爱快 / OpenWrt / RouterOS / OPNsense / 家用硬路由）分步图解及断网 3 分钟离线自救，请参阅 [**图文组网与排障手册**](docs/NETWORKING-GUIDE.md)。六大路由器均完整支持数据面组网，其中 **UniFi** 额外内置只读 API 联动（实时连接 / 流量大盘 / DNS 查询日志 / 设备中心 4 页自动同步设备名 + DDNS 直读主路由 WAN 口 IP，可在面板「系统设置」热配生效，详见 [UniFi 配置指南](docs/routers/unifi.md)），**爱快（iKuai）**亦支持 3.x / 4.x 只读设备名同步（详见 [爱快配置指南](docs/routers/ikuai.md)）。

发布后可用 `docker pull ghcr.io/jsl9208/policygate:2.1.0` 拉取 AIO（版本号按 Release 替换，去掉前缀 `v`）。面板和网关分别使用同一命名空间下的 `policygate-panel` 和 `policygate-gateway`。三个镜像均支持 `linux/amd64` 和 `linux/arm64`。Compose 默认使用这些预构建镜像。用 `POLICYGATE_VERSION` 统一选版本，或用 `GATEWAY_IMAGE`、`PANEL_IMAGE`、`AIO_IMAGE` 指定含标签的完整镜像引用。旧版分开填写仓库和标签的用户请合并为 `GATEWAY_IMAGE=仓库:标签`，该变量优先于 `GATEWAY_IMAGE_TAG`。

默认运行镜像不含 Python、Node.js、Git、Perl、OpenSSH 客户端、OpenSSL 命令、curl 或 Mihomo。前端在构建阶段编译。需要本地 Mihomo 校验时，在对应环境文件中设置 `INCLUDE_MIHOMO=1` 并重建面板或 AIO。AIO 与独立网关默认使用经 SHA256 校验的官方 sing-box 1.14.9 静态 musl 构建。

感谢 [NextTrace（nxtrace/NTrace-core）](https://github.com/nxtrace/NTrace-core/tree/v1.7.7) 项目。AIO 与网关镜像默认包含经官方 SHA256 校验的 `nexttrace-tiny` v1.7.7（约 5 MB，[GPL-3.0](https://github.com/nxtrace/NTrace-core/blob/v1.7.7/LICENSE)）。构建时可用 `--build-arg INCLUDE_NEXTTRACE=0` 裁剪。独立面板不包含该程序。

## 启动 AIO

在 Linux 宿主机上确认 TCP/UDP 53 未占用，并用防火墙将 DNS 限于可信客户端。AIO 使用宿主网络，默认仅在回环地址开放面板，`GATEWAY_NETWORK_MODE=none` 保持宿主路由不变。

```sh
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
umask 077
mkdir -p data secrets
cp -n .env.aio.example .env.aio
# 编辑 .env.aio，设置 ADMIN_TOKEN 和客户端可达的 SUB_BASE_URL
# 默认用 GHCR 2.1.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --wait
# 如需本地源码构建，改用：docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --build --wait
curl -fsS 'http://127.0.0.1:8080/health?ready=1'
```

打开 `http://127.0.0.1:8080`，在系统设置中保存原生网关 Overlay，添加节点后预演并发布。远程访问请使用 HTTPS，限制管理地址。启用透明转发前按[手动安装指南](docs/INSTALL-MANUAL.md)核对网卡、路由和防火墙。

## 双容器分离部署：无断流升级与 AIO 无损迁移

1. **控制面零断流升级**（数据面 `gateway` 转发与内置 `:53` DNS 零中断；**务必保留 `--env-file .env.stack` 及部署时的全部 `-f` 覆盖文件**，避免丢失 `ADMIN_TOKEN`、端口绑定与镜像标签）：
   ```sh
   # 方式 A：拉取 GHCR 预构建镜像并无断流重建控制面（也可直接将 PANEL_IMAGE 写入 .env.stack）：
   PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
     docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
   PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
     docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel

   # 方式 B：本地源码构建并无断流重建控制面：
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel
   ```
   > 存量 3+1（带外接 AdGuard Home）用户升级新版 `docker-compose.stack.yml` 时，继续沿用 AGH 请追加 `--profile agh`；若改用内置 `:53` DNS 精简为 2 容器，请按 [图文组网手册·存量 3+1 切换](docs/NETWORKING-GUIDE.md#33-存量-31外接-adguard-home升级路径二选一) 先停旧 `dns` 容器并切换配置。
2. **AIO 单容器无损迁移至双容器分离部署**（完整保留 `./data` 与 `./secrets`）：
   ```sh
   tar -czf policygate-aio-backup-$(date +%Y%m%d).tar.gz ./data ./secrets .env.aio
   cp -n .env.stack.example .env.stack
   openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token
   # 将 .env.aio 中的网络模式、网卡与 ADMIN_TOKEN 对齐写入 .env.stack 后切换容器：
   # 默认用 GHCR 2.1.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
   docker compose -f docker-compose.stack.yml --env-file .env.stack pull &&
   docker compose -f docker-compose.aio.yml --env-file .env.aio down &&
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
   # 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
   ```
   详细步骤（含 Clash API 可达监听核对与验证清单）见 [图文组网手册·双容器迁移](docs/NETWORKING-GUIDE.md#34-单容器-aio-无损迁移至双容器分离部署) 与 [手动安装指南](docs/INSTALL-MANUAL.md)。

## 从 v1.x 原地升级

1. 停止旧面板写入，完整备份 `./data`（包括 `.git` 和 SQLite WAL）、`./secrets`、环境文件和已有命名卷。保留原挂载路径、管理员令牌和项目名。
2. 更新源码后，外部网关沿用 `docker-compose.yml` 并执行 `docker compose pull && docker compose up -d`（本地源码构建用 `docker compose up -d --build`）。自定义 Compose 的 `build` 下必须显式指定 `target: panel`，省略目标会构建 AIO。分离栈只更新面板的命令见[升级步骤](docs/INSTALL-MANUAL.md#原地升级)。
3. 首次启动自动从 `/data/.git` 导入 `/data/history/`，原提交 SHA 可查阅和回滚。已有 `/secrets/singbox-momo-overlay.json` 继续使用，无需改名。先检查版本、统计和原订阅，不必重新发布。

## 主动异常通知与 VPS 配额护航

在「系统设置 → 主动异常通知」中启用 Telegram、飞书、Bark 或通用 Webhook，保存后发送测试通知。Telegram 和通用 Webhook 可复用订阅代理。相同对象的同类异常默认冷却 30 分钟，近期推送记录最多保留 100 条，面板重启后清空。凭据单独存放在 `SECRETS_DIR/notifications.json`。编辑时留空保留原值，清空必填密钥会停用该渠道。

在「节点与订阅 → 自建节点」添加 VPS 监控，再为可手动选择的策略组创建护航规则。默认在用量达到 80% 时预警，达到 90% 时降级，回落至 20% 或以下时恢复。巡检间隔为 5 分钟，试运行只读取缓存和网关状态。用量过期时先刷新监控。手动恢复后若用量仍高，下次巡检会再次降级。若要停止护航并保留原出口，请先停用规则再恢复。

### 哪吒探针流量监控

商家没有提供 API 的 VPS，可以用哪吒 v2 面板的周期流量数据。先在哪吒为服务器添加周期流量告警规则，再在 VPS 监控里选择「哪吒探针」，填写面板域名和服务器 ID；面板公开时不需要 API Token。同一服务器有多条规则时，取额度最大的一条。统计的是网卡流量，可能与商家账单略有出入。

### 阿里云 CDT 流量监控与熔断

VPS 监控支持阿里云 CDT，按账号统计所选区域（中国内地 / 非中国内地）的公网出站流量，月额度默认 20 / 200 GB，可修改。只看用量时，RAM 子账号授予 CDT 只读权限即可。

「超额自动熔断」默认关闭。开启后，用量达到阈值（默认 95%）时，面板会向实例的安全组添加最高优先级的拒绝规则，阻断外部 IPv4 访问，仅保留 SSH 22 端口；月度重置后自动删除，不改动已有规则。熔断另需 `ecs:DescribeInstanceAttribute`、`ecs:DescribeSecurityGroupAttribute`、`ecs:AuthorizeSecurityGroup`、`ecs:RevokeSecurityGroup` 权限。可用「演练」验证权限，演练规则只针对测试地址。

熔断不拦截 IPv6 入站和实例主动发出的流量，也会影响同一安全组内的其他实例。面板停机时不会触发。

若熔断后密钥或实例已失效，请先在阿里云控制台手动清理安全组规则，再点击监控卡片上的「强制清除」，清除本地熔断状态并关闭自动熔断开关。

请同时持久化 `DATA_DIR/cdt_fuse_state.json`、`DATA_DIR/quota_guard.json` 和 `DATA_DIR/quota_guard_state.json`。最后一个文件保存各策略组切换前的出口，面板重启后仍可恢复。删除规则会丢弃该记录，当前出口保持不变。

## 文档与组件

- [**图文组网、双容器分离与断网自救手册**](docs/NETWORKING-GUIDE.md)：3 种组网模式 SVG 图解、零断流升级、AIO 无损迁移与离线 3 分钟自救清单。
- **六大路由器分步配置手册**：[UniFi](docs/routers/unifi.md) · [爱快 iKuai](docs/routers/ikuai.md) · [OpenWrt](docs/routers/openwrt.md) · [MikroTik RouterOS v7](docs/routers/routeros.md) · [OPNsense / pfSense](docs/routers/opnsense.md) · [普通家用硬路由](docs/routers/consumer-router.md)。
- [**运维 Agent 标准化技能 (`policygate-ops`)**](skills/policygate-ops/SKILL.md)：面向 AI 助手的可复用部署、升级、路由器联调与非破坏性排障 Skill。
- [AI 助手辅助安装手册](docs/INSTALL-BY-AGENT.md)：面向通用运维 Agent 的分阶段预检、部署与验收 Runbook。
- [手动安装指南](docs/INSTALL-MANUAL.md)：双容器分离栈、AIO、外部网关和升级步骤。
- [原生 `sing-box` 网关栈指南](docs/NATIVE-GATEWAY-STACK.md)：原生栈权限矩阵、双模式、内核升级、从 `momo` 迁移与 LXC 旁挂验收 Runbook。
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

欢迎提交 Issue 与 PR，参与贡献请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。

[GNU AGPL-3.0](LICENSE)
