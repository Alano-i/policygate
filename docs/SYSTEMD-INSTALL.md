# Linux 原生二进制与 systemd

适用于以 systemd 为 PID 1 的 Debian / Ubuntu VM 或 LXC，支持 amd64、arm64。安装机无需 Docker、Go 或 Node.js。默认 `stack` 由两个服务共享本地 Unix 套接字（UDS），网关托管 sing-box 和 DNS。仅升级面板时这两个进程继续运行。选择 `--mode aio` 后由一个服务承载两个角色，每次升级都会中断转发和 DNS。

## 下载、校验和安装

先在宿主机限制 TCP/UDP 53、1053 和代理端口的来源，只向可信客户端开放。面板初始仅监听回环。安装会持久化 IPv4 转发、关闭反向路径过滤和 ICMP 重定向。已有主机网络策略时，先核对这些变更，或用 `--skip-sysctl` 自行配置。

从 [GitHub Releases](https://github.com/jsl9208/policygate/releases) 选择包含原生包的版本。以下命令在空目录执行，先核对脚本，再由脚本获取并核对本机架构的包。可将 `latest/download` 换为 `download/vX.Y.Z`，同时为安装命令加 `--version vX.Y.Z`。

```bash
sudo apt-get install -y bash curl ca-certificates tar gzip coreutils util-linux binutils iproute2 nftables procps
base=https://github.com/jsl9208/policygate/releases/latest/download
curl -fLsS "$base/SHA256SUMS" -o SHA256SUMS &&
curl -fLsS "$base/policygate-systemd.sh" -o policygate-systemd.sh &&
grep '  policygate-systemd.sh$' SHA256SUMS | sha256sum --strict -c - &&
sudo bash policygate-systemd.sh install
```

安装前可先运行 `sudo bash policygate-systemd.sh preflight`，仅检查系统、架构、网络工具、内核权限和端口。安装会自动预检。默认使用 `--mode stack --gateway-network-mode none --panel-port 8080`。此时不接管透明流量，内置 DNS 仍占用 TCP/UDP 53。按需传 `--disable-dns`。安装后执行：

```bash
sudo policygate-manage status
curl -fsS 'http://127.0.0.1:8080/health?ready=1'
sudo policygate-manage
```

最后一条在终端打开交互菜单，可查看状态、预检、安装、升级、回滚或卸载。未安装时可在校验后用 `sudo bash policygate-systemd.sh` 打开相同菜单。自动化使用子命令，支持 `--yes`。通过 SSH 端口转发访问面板，例如 `ssh -L 8080:127.0.0.1:8080 user@host`。在安全终端本地查看 `/etc/policygate/panel.env` 中的管理员令牌，切勿贴入工单或日志。完成初始化并在「系统设置」测试原生网关连接。

## 本地包与离线依赖

将同一 Release 的 `policygate-vX.Y.Z-linux-amd64.tar.gz` 或 `policygate-vX.Y.Z-linux-arm64.tar.gz` 和官方 `SHA256SUMS` 放到空目录。用发布页的摘要核对来源，校验失败就停止。下面以 arm64 为例，替换版本号：

```bash
pkg=policygate-vX.Y.Z-linux-arm64.tar.gz
awk -v name="$pkg" '$2 == name' SHA256SUMS | sha256sum --strict -c - &&
tar -xzf "$pkg" &&
cat checksums/versions
```

本地包和在线安装都会再次验包。仅传 `--package "$pkg"` 时仍联网取依赖。完全离线时，从 [sing-box 发布页](https://github.com/SagerNet/sing-box/releases) 下载对应版本、架构的原始压缩包（优先 `-musl.tar.gz`），从 [NextTrace 发布页](https://github.com/nxtrace/NTrace-core/releases) 下载对应的 `nexttrace-tiny_linux_<arch>`。保留原文件内容：

```bash
sudo bash scripts/policygate-systemd.sh install --mode stack --package "$pkg" \
  --singbox-archive ./sing-box-1.14.9-linux-arm64-musl.tar.gz \
  --nexttrace-bin ./nexttrace-tiny_linux_arm64 --yes
```

版本以包内 `checksums/versions` 为准。依赖复用容器构建的下载器和校验表。sing-box 按官方压缩包摘要校验，再提取并检查静态链接，不能用裸可执行文件替换。无需去程追踪时用 `--skip-nexttrace` 代替 `--nexttrace-bin`。

## 配置、网络与权限

| 路径 | 用途 |
| --- | --- |
| `/opt/policygate/current` | 当前程序、前端、数据面脚本和 unit 模板。由管理命令原子切换 |
| `/etc/policygate/policygate.env` | 服务共用配置。每行一个不加引号的 `KEY=value`，升级保留 |
| `/etc/policygate/panel.env`、`/etc/policygate/gateway-ctl.token` | 独立随机管理员令牌与控制令牌，root 所有、0600。服务启动前校验 |
| `/var/lib/policygate/data`、`/var/lib/policygate/secrets` | 面板策略与私密文件，私密目录 0700、文件 0600 |
| `/var/lib/policygate-gateway` | 运行配置、缓存与网关状态 |
| `/run/policygate/gateway-ctl.sock` | 受 Bearer 令牌保护的控制通道。就绪接口允许本地访问，管理脚本还会验证受保护的 `/v1/info` |

- **端口冲突**。用 `sudo ss -Hlntup 'sport = :53'` 查进程。保留现有解析器时用 `install --disable-dns`，暂不调整终端 DNS。需要内置 DNS 时先安排上游解析，按[宿主机前置条件](NATIVE-GATEWAY-STACK.md#21-宿主机前置条件)处理 systemd-resolved，释放端口后将 `GATEWAY_BUILTIN_DNS_ENABLED=1` 并重启网关。脚本不会停掉其他服务。
- **透明转发**。先按[组网指南](NETWORKING-GUIDE.md)核实网卡与回程。首次安装可选 `--gateway-network-mode side-router` 或 `--gateway-network-mode pbr-return --pbr-gw <中转网关IPv4>`，自动推断网卡。多网卡建议先用 `none`，再在环境文件指定 `GATEWAY_NETWORK_MODE=side_router` 或 `pbr_return`、`GATEWAY_LAN_IFACE`、`GATEWAY_LAN_IP`、`GATEWAY_LAN_SUBNET`，PBR 另设 `GATEWAY_TRANSIT_IFACE` 与 `GATEWAY_PBR_GW`。托管的 `policygate-gateway.service` 与 `policygate-aio.service` 默认按 `After=network-online.target networking.service systemd-networkd-wait-online.service` 排序启动；`pbr_return` 模式启动时自动重试瞬态中转网卡/路由就绪，并在运行期通过无损 `reconcile` 自动自愈 `table 90` 路由漂移（默认每 5 秒检测一次，可在 `/etc/policygate/policygate.env` 中通过 `GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC` 调整或设为 `0` 关闭）。变更前先撤回上游引流，停止网关以旧参数清理规则，再编辑文件并启动。只放行一台测试终端验证。
- **LXC**。在宿主机确认 `nf_tables`、`nft_tproxy`、`nf_tproxy_ipv4`、`nf_conntrack` 可用，内建模块可能不显示在列表里。来宾需要网络管理、原始套接字和低端口绑定能力。只读 `/proc/sys` 可在宿主机为来宾预设参数。无法委派必要权限时改用 VM。安装器只维护自己创建的 `/etc/sysctl.d/99-policygate.conf`，卸载不重设运行中共享的内核参数。
- **排查**。使用 `sudo journalctl -u policygate-gateway -u policygate-panel -n 80 --no-pager` 或 `sudo journalctl -eu policygate-aio`。使用 `systemctl edit` 创建覆盖项，保持托管 unit 原样。单独改面板配置后只需 `sudo systemctl restart policygate-panel`。

## 升级、回滚与卸载

```bash
sudo policygate-manage upgrade --panel-only --version latest
sudo policygate-manage upgrade --full --package "$pkg"
sudo policygate-manage upgrade --full --singbox-version 1.14.9
sudo ls /var/lib/policygate/backups
sudo policygate-manage rollback
# 或指定上面列出的目录名
sudo policygate-manage rollback --to "$backup"
```

- `--panel-only` 仅限分离模式。只替换面板程序和前端、重启面板，保留原网关程序与依赖，下次开机也沿用原版本。面板和网关的版本可以不同。
- 默认 `--full`，重启整个栈，安排维护窗口。默认保留已安装的 sing-box 与 nexttrace。显式升级内核只接受校验表已有版本。离线升级可同时指定本地包和依赖。新包校验和 `sing-box check` 在切换前完成，失败时原服务继续运行。
- 切换前将程序、前端、依赖、unit 和版本信息保存到 `/var/lib/policygate/backups/<UTC时间戳>`。若重启或健康检查失败，脚本切回原版本，按本次范围重启并再次探活。手动回滚校验快照后恢复全栈，默认选最近一次快照。程序回滚保留当前策略、令牌和运行配置，操作前另行备份业务数据并确认磁盘空间。
- **Web 面板在线更新与自动更新**：安装或执行 `policygate-manage upgrade --full` 后，会安装并自动启用按需触发的 `policygate-updater.path`，独立的 `policygate-updater.service` 由该 path 按需启动（零常驻内存，与 `policygate-panel` / `policygate-gateway` 进程组隔离）。`v2.1.0` 存量 systemd 实例首次升级至 `v2.2.0` 时，建议使用新版 `policygate-systemd.sh` 执行 `upgrade --full`，或升级后再执行一次新版 `policygate-manage upgrade --full --version v2.2.0` 以安装并启用 `policygate-updater.path`。管理员可在 Web 面板「系统设置」页右上角打开「系统更新」抽屉，查看上游稳定版更新日志、手动一键原子升级（`upgrade --full`，面板与网关会平滑重启数秒）、一键回退至上一完好快照，或开启「每天凌晨 04:00 同主版本稳定版自动更新」（升级前自动归档轻量策略配置备份，未显式配置 `sub_fetch_proxy` 时面板更新检查与发行包下载会自动复用可达的本地网关 HTTP/Mixed 入站并在瞬态故障时有界重试或回退直连，root 侧独立向官方 Releases 拉取 `SHA256SUMS` 校验更新包，异常自动回退并跳过故障版本）。对应受管理员鉴权与同源/CSRF 保护的接口为 `GET /api/system/update`、`POST /api/system/update/check`、`PUT /api/system/update/settings`、`POST /api/system/update/apply` 与 `POST /api/system/update/rollback`。
- 卸载前撤回路由器上的 PBR、默认网关和 DHCP DNS 引流。执行 `sudo policygate-manage uninstall --keep-data`（默认）停用服务（含 `policygate-updater.path` / `.service`）、清理数据面规则、移除程序及管理命令，保留配置、状态和快照。重新安装会复用原模式和环境。若提示规则残留，恢复原网络参数和权限后重试，切勿清空整张路由表或防火墙。
- 确定永久删除时改用 `sudo policygate-manage uninstall --purge`，在终端输入 `PURGE`。无人值守删除须显式传 `--purge --yes`。此操作会删除 `/var/lib/policygate`、`/var/lib/policygate-gateway` 和 `/etc/policygate`，包含密钥与备份。
