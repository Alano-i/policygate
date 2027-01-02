# Linux 原生二进制与 systemd

适用于以 systemd 为 PID 1 的 Debian / Ubuntu VM 或 LXC，支持 amd64、arm64。安装机无需 Docker、Go 或 Node.js。默认 `stack` 由两个服务共享本地 Unix 套接字（UDS），网关托管 sing-box 和 DNS。仅升级面板时这两个进程继续运行。选择 `--mode aio` 后由一个服务承载两个角色，每次升级都会中断转发和 DNS。双机高可用场景的备用宿主机可使用 `--mode gateway` 仅安装纯备网关服务。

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
| `/opt/policygate/current` | 当前程序、前端、数据面脚本和 unit 模板。由管理命令原子切换；`bin/sing-box` 为薄 exec 包装脚本，转发至独立内核目录 |
| `/opt/policygate/kernel` | 独立存放 `sing-box` 历史版本目录 `v<X.Y.Z>/`（含 `sing-box` 与 `meta.json`）及原子软链 `current`，与 PolicyGate 主程序解耦，最多保留去重后的最近 5 个版本 |
| `/etc/policygate/policygate.env` | 服务共用配置。每行一个不加引号的 `KEY=value`，升级保留 |
| `/etc/policygate/panel.env`、`/etc/policygate/gateway-ctl.token` | 独立随机管理员令牌与控制令牌，root 所有、0600。服务启动前校验 |
| `/var/lib/policygate/data`、`/var/lib/policygate/secrets` | 面板策略与私密文件，私密目录 0700、文件 0600 |
| `/var/lib/policygate-gateway` | 运行配置、缓存与网关状态 |
| `/run/policygate/gateway-ctl.sock` | 受 Bearer 令牌保护的控制通道。就绪接口允许本地访问，管理脚本还会验证受保护的 `/v1/info` |

- **端口冲突**。用 `sudo ss -Hlntup 'sport = :53'` 查进程。保留现有解析器时用 `install --disable-dns`，暂不调整终端 DNS。需要内置 DNS 时先安排上游解析，按[宿主机前置条件](NATIVE-GATEWAY-STACK.md#21-宿主机前置条件)处理 systemd-resolved，释放端口后将 `GATEWAY_BUILTIN_DNS_ENABLED=1` 并重启网关。脚本不会停掉其他服务。
- **透明转发**。先按[组网指南](NETWORKING-GUIDE.md)核实网卡与回程。首次安装可选 `--gateway-network-mode side-router` 或 `--gateway-network-mode pbr-return --pbr-gw <中转网关IPv4>`，自动推断网卡。多网卡建议先用 `none`，再在环境文件指定 `GATEWAY_NETWORK_MODE=side_router` 或 `pbr_return`、`GATEWAY_LAN_IFACE`、`GATEWAY_LAN_IP`、`GATEWAY_LAN_SUBNET`，PBR 另设 `GATEWAY_TRANSIT_IFACE` 与 `GATEWAY_PBR_GW`。托管的 `policygate-gateway.service` 与 `policygate-aio.service` 默认按 `After=network-online.target networking.service systemd-networkd-wait-online.service` 排序启动；`pbr_return` 模式启动时自动重试瞬态中转网卡/路由就绪，并在运行期通过无损 `reconcile` 自动自愈 `table 90` 路由漂移（默认每 5 秒检测一次，可在 `/etc/policygate/policygate.env` 中通过 `GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC` 调整或设为 `0` 关闭）。变更前先撤回上游引流，停止网关以旧参数清理规则，再编辑文件并启动。只放行一台测试终端验证。
- **LXC**。在宿主机确认 `nf_tables`、`nft_tproxy`、`nf_tproxy_ipv4`、`nf_conntrack` 可用，内建模块可能不显示在列表里。来宾需要网络管理、原始套接字和低端口绑定能力。只读 `/proc/sys` 可在宿主机为来宾预设参数。无法委派必要权限时改用 VM。安装器只维护自己创建的 `/etc/sysctl.d/99-policygate.conf`，卸载不重设运行中共享的内核参数。
- **排查**。使用 `sudo journalctl -u policygate-gateway -u policygate-panel -n 80 --no-pager` 或 `sudo journalctl -eu policygate-aio`。使用 `systemctl edit` 创建覆盖项，保持托管 unit 原样。单独改面板配置后只需 `sudo systemctl restart policygate-panel`。

## 纯备网关安装与入群（`--mode gateway`，双机高可用）

第二台同网段 Linux 机器作为双机高可用备用节点时，无需部署 `panel`，使用 `--mode gateway` 仅安装并托管 `policygate-gateway.service`。该模式会自动在 `/etc/policygate/policygate.env` 写入 `GATEWAY_CTL_LISTEN=0.0.0.0:9096`，跳过面板服务和 `/etc/policygate/panel.env`，并在预检阶段检查 `9096` 控制端口。

1. **只读预检与安装**（`install` 默认 `--gateway-network-mode none`，装备机时务必指定与主网关一致的网络模式：双网卡中转口用 `pbr-return`，单网卡旁路由用 `side-router`）：
   ```bash
   # 先跑预检（单网卡旁路由把 pbr-return 改为 side-router）：
   sudo bash policygate-systemd.sh preflight --mode gateway \
     --gateway-network-mode pbr-return --pbr-gw 10.0.0.1

   # 双网卡中转口（主路由 PBR）模式安装：
   sudo bash policygate-systemd.sh install --mode gateway \
     --gateway-network-mode pbr-return --pbr-gw 10.0.0.1

   # 单网卡旁路由模式安装：
   sudo bash policygate-systemd.sh install --mode gateway \
     --gateway-network-mode side-router
   ```
2. **核对配置与运行状态**：确认 `/etc/policygate/policygate.env` 中的 `GATEWAY_LAN_IFACE`、`GATEWAY_LAN_IP`（如 `192.168.1.3`）以及 `pbr_return` 的 `GATEWAY_TRANSIT_IFACE`、`GATEWAY_PBR_GW` 与主网关规划一致，可按需把 `GATEWAY_CTL_LISTEN` 收紧为 `192.168.1.3:9096` 后重启 `policygate-gateway`；防火墙放行主备间单播 UDP `5394`，并仅对主面板放行 TCP `9096` 与 `9095`：
   ```bash
   sudo policygate-manage check-credentials gateway
   sudo policygate-manage status
   ```
3. **加入主面板网关池**：在主面板 **「系统设置 → 2. 代理网关与模板 → 多网关池 → 添加备用网关」** 生成一次性接入令牌。由于默认仅将 `policygate-manage` 软链到 `/usr/local/bin/`，执行入群命令需调用 `/opt/policygate/current/bin/policygate` 并传入 `GATEWAY_CTL_TOKEN_FILE`：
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
4. 后续在主面板配置浮动 VIP、执行 13 项预检、启用高可用与切换演练的完整步骤见 [**双网关高可用（浮动 VIP）运维手册**](HA-BY-AGENT.md)。

## 升级、回滚与卸载

```bash
sudo policygate-manage upgrade --panel-only --version latest
sudo policygate-manage upgrade --full --package "$pkg"
sudo policygate-manage upgrade --full --singbox-version 1.14.9
sudo policygate-manage kernel-list
sudo policygate-manage kernel-rollback --version 1.14.9
sudo ls /var/lib/policygate/backups
sudo policygate-manage rollback
# 或指定上面列出的目录名
sudo policygate-manage rollback --to "$backup"
```

- `--panel-only` 仅限分离模式。只替换面板程序和前端、重启面板，保留原网关程序与依赖，下次开机也沿用原版本。面板和网关的版本可以不同。
- 默认 `--full`，重启整个栈，安排维护窗口。默认保留已安装的 sing-box 与 nexttrace，且不会覆写 `/opt/policygate/kernel/current`；存量实例升级时若 `/opt/policygate/current/bin/sing-box` 仍为真实二进制，脚本会自动迁移至 `/opt/policygate/kernel/v<ver>/` 并保留薄 exec 包装脚本兼容旧版 `SINGBOX_BIN`。显式升级内核可传 `--singbox-version` 或 `--singbox-archive`。离线升级可同时指定本地包和依赖。新包校验和 `sing-box check` 在切换前完成，失败时原服务继续运行。
- 切换前将程序、前端、依赖、unit 和版本信息保存到 `/var/lib/policygate/backups/<UTC时间戳>`。若重启或健康检查失败，脚本切回原版本，按本次范围重启并再次探活。手动回滚校验快照后恢复全栈，默认选最近一次快照，且不会静默降级已单独升级的 `/opt/policygate/kernel/current`。程序回滚保留当前策略、令牌和运行配置，操作前另行备份业务数据并确认磁盘空间。
- **sing-box 独立内核一键更新与 5 版本回滚（仅限原生 systemd）**：新安装默认在 `/etc/policygate/policygate.env` 中使用 `SINGBOX_BIN=/opt/policygate/kernel/current/sing-box`，并可通过 `SYSUPDATE_KERNEL_ENABLED=0` 禁用在线内核检测与更新。存量实例若仅执行过 `--panel-only` 升级，旧版执行器尚未包含独立内核更新能力标记，面板将保持内核只读并提示先执行 `sudo policygate-manage upgrade --full` 启用。管理员可在 Web 面板「系统设置 → 系统更新」抽屉的「sing-box 内核」分区手动检查 `SagerNet/sing-box` 官方稳定版、查看语义化跨度（补丁 / 次版本 / 大版本）、经二次确认后一键原地更新，或在保留的最近 5 个去重历史版本中任选版本回滚（也可通过 `policygate-manage kernel-list` / `kernel-install` / `kernel-rollback` 执行；宿主机须安装 `binutils` 以提供 `readelf`，缺失时 `kernel-install` / `kernel-rollback` 将按 fail-closed 原则拒绝切换）。内核更新**始终仅支持手动触发**，不会随凌晨 04:00 的 PolicyGate 自动更新执行。切换前，面板与 root 侧独立守护进程 `policygate-updater.sh` 会在 `/opt/policygate` 同卷私有临时目录中强制完成官方 `asset.digest`（SHA256）校验、归档安全解包、静态 musl ELF 与架构校验、版本与 7 个必需构建标签校验，以及 `sing-box check` 现网配置预检；历史槽位回滚在执行二进制前同样校验文件属主与 `meta.json` 记录的 SHA256，并在验活成功后再刷新 `last_used_at`。`stack` 模式下仅重启 `policygate-gateway.service`（面板保持在线），`aio` 一体化模式下会重启 `policygate-aio.service`（面板将短暂断连数秒后自动恢复），就绪探活失败时自动回滚至原内核。对应受管理员鉴权与 CSRF 保护的接口为 `POST /api/system/kernel/check`、`POST /api/system/kernel/apply` 与 `POST /api/system/kernel/rollback`。Docker 容器与远端分离网关模式对内核严格保持只读边界，仅在抽屉内提供版本检测与宿主机镜像升级指引（不在按钮上显示内核红绿点打扰，且支持在 `.env` 通过 `SYSUPDATE_KERNEL_ENABLED=0` 透传关闭联网检测）。
- **Web 面板在线更新与自动更新**：安装或执行 `policygate-manage upgrade --full` 后，会安装并自动启用按需触发的 `policygate-updater.path`，独立的 `policygate-updater.service` 由该 path 按需启动（零常驻内存，与 `policygate-panel` / `policygate-gateway` 进程组隔离）。`v2.1.0` 存量 systemd 实例首次升级至 `v2.2.0` 时，建议使用新版 `policygate-systemd.sh` 执行 `upgrade --full`，或升级后再执行一次新版 `policygate-manage upgrade --full --version v2.2.0` 以安装并启用 `policygate-updater.path`。管理员可在 Web 面板「系统设置」页右上角打开「系统更新」抽屉，查看上游稳定版更新日志、手动一键原子升级（`upgrade --full`，面板与网关会平滑重启数秒）、一键回退至上一完好快照，或开启「每天凌晨 04:00 同主版本稳定版自动更新」（升级前自动归档轻量策略配置备份，未显式配置 `sub_fetch_proxy` 时面板更新检查与发行包下载会自动复用可达的本地网关 HTTP/Mixed 入站并在瞬态故障时有界重试或回退直连；root 侧独立执行器 `policygate-updater.sh` 按 `SUB_FETCH_PROXY` / `runtime_settings.json` 的 `sub_fetch_proxy` → `GATEWAY_PROXY_URL` → 受控本地回环网关 `mixed`/`http` 入站（依次读取现行已发布产物 `DATA_DIR/live/rendered/singbox.json`、`SECRETS_DIR` 策略 overlay 及 `GATEWAY_CONFIG_PATH` 有效网关配置）的顺序解析代理，经代理失败后回退直连，并始终向官方 HTTPS 源独立核验 `SHA256SUMS` 或 `asset.digest` 与完整 TLS 证书，异常自动回退并跳过故障版本）。对应受管理员鉴权与同源/CSRF 保护的接口为 `GET /api/system/update`、`POST /api/system/update/check`、`PUT /api/system/update/settings`、`POST /api/system/update/apply` 与 `POST /api/system/update/rollback`。
- 卸载前撤回路由器上的 PBR、默认网关和 DHCP DNS 引流。执行 `sudo policygate-manage uninstall --keep-data`（默认）停用服务（含 `policygate-updater.path` / `.service`）、清理数据面规则、移除程序及管理命令，保留配置、状态和快照。重新安装会复用原模式和环境。若提示规则残留，恢复原网络参数和权限后重试，切勿清空整张路由表或防火墙。
- 确定永久删除时改用 `sudo policygate-manage uninstall --purge`，在终端输入 `PURGE`。无人值守删除须显式传 `--purge --yes`。此操作会删除 `/var/lib/policygate`、`/var/lib/policygate-gateway` 和 `/etc/policygate`，包含密钥与备份。
