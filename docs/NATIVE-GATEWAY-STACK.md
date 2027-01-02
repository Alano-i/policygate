# PolicyGate 双容器分离原生 `sing-box` 网关栈指南

无 Docker 的 Debian / Ubuntu 主机可直接使用 [Linux 原生二进制 + systemd](SYSTEMD-INSTALL.md)。`sudo bash policygate-systemd.sh install --mode stack` 安装独立 gateway 与 panel 服务，复用本指南的 UDS 鉴权、网络模式和数据面脚本。环境文件改为 `/etc/policygate/policygate.env`。用 `sudo policygate-manage status` 检查服务与控制通道，`sudo policygate-manage upgrade --panel-only` 只重启面板。原生全栈升级用 `upgrade --full`，手动恢复用 `rollback`。以下 Compose 命令和镜像升级脚本仅适用于容器栈。

本文档说明 PolicyGate 原生 `sing-box` 分离网关栈（`docker-compose.stack.yml`，默认仅启动 `gateway` + `panel` 两个容器，外接 AdGuard Home `--profile agh` 与容器探针 `--profile conn-agent` 按需开启）的架构边界、双网络模式配置、免 SSH 本地控制面鉴权、`sing-box` 内核升级与回滚、从 OpenWrt `momo` 平滑迁移步骤，以及独立非特权 LXC 旁挂验收流程。

> 下文示例统一使用 RFC1918 地址：`192.168.1.1`（主路由）、`192.168.1.2`（原生网关宿主机/LXC）、`192.168.1.3`（AdGuard Home 若独立部署）、`192.168.1.88`（测试终端）、`10.0.0.1` / `10.0.0.2`（Transit VLAN，接口示例 `eth0.90`）。实际部署时请替换为你的局域网参数，并确保 LAN 与中转网段互不重叠。

---

## 1. 双容器分离架构与最小权限矩阵

v2.0 的分离栈从根 Dockerfile 构建同一 Go 程序的 `panel` 和 `gateway` 目标，分别运行 `--role=panel` 和 `--role=gateway`。`gateway-ctl` 是指向 `policygate` 的兼容入口。默认 `docker compose -f docker-compose.stack.yml --env-file .env.stack up -d` 仅启动 **`gateway`**（含内置 TCP/UDP `:53` Go DNS）与 **`panel`** 两个容器；外接 AdGuard Home（`dns`）归属可选 `--profile agh`。单容器 AIO 和 v1.x 原地升级见[手动安装指南](INSTALL-MANUAL.md)。

```mermaid
flowchart TB
    subgraph LAN["私有网络 LAN (192.168.1.0/24)"]
        DEV["局域网终端 (192.168.1.88)"]
        MR["主路由 (192.168.1.1 / Transit 10.0.0.1)"]
    end

    subgraph Stack["PolicyGate 双容器分离栈 (docker-compose.stack.yml)"]
        subgraph DataPlane["数据面（独立运行 · 不依赖控制面）"]
            GW["1. gateway (policygate-gateway)\n内置 Go DNS :53 + sing-box + gateway-ctl + nftables\nTProxy :7895 | DNS :1053 | Mixed :7890 | Clash API :9095"]
            DNS["[可选 --profile agh] dns (AdGuard Home)\n外接 RealIP DNS :53 · 广告过滤"]
        end

        subgraph ControlPlane["控制面（无网络特权 · 可随时重启）"]
            PANEL["2. panel (policygate-panel)\nWeb UI + 策略编译 + /sub + SQLite 统计"]
        end

        SOCK[("共享卷 gateway-ctl-run\n/run/policygate/gateway-ctl.sock")]
        STATE[("持久化卷 gateway-state\nconfig.json / config.json.lkg / cache.db")]
    end

    CA["[可选 --profile conn-agent] conn-agent\nDocker 容器流量归因探针"]

    DEV -->|"UDP/TCP :53"| GW
    DEV -.->|"启用 --profile agh 时"| DNS
    DNS -.->|"上游 :1053"| GW
    DEV -->|"PBR Transit 或旁路由直连"| MR
    MR --> GW
    GW <--> STATE
    PANEL <-->|"UDS + Bearer Token"| SOCK
    SOCK <--> GW
    PANEL <-->|"Clash HTTP/WS :9095"| GW
    PANEL -.->|"启用 --profile agh 时"| DNS
    PANEL -.->|"可选 /resolve"| CA
```

### 容器职责与最小权限矩阵

| 容器 | 镜像 | 网络模式 | Capabilities / 权限 | 持久化与运行时卷 | 安全边界 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`gateway`** *(默认)* | `ghcr.io/jsl9208/policygate-gateway:<ver>`（`target: gateway`，默认 `sing-box 1.14.9`） | `network_mode: host` | `cap_drop: [ALL]` + `cap_add: [NET_ADMIN, NET_RAW, NET_BIND_SERVICE]`（仅 TUN 备选模式追加 `/dev/net/tun`） | `gateway-state:/var/lib/policygate-gateway`、`gateway-ctl-run:/run/policygate`、`./secrets/gateway-ctl.token:/run/secrets/gateway-ctl/token:ro` | 禁止 `privileged: true`；不含 SSH / Python / Node.js；默认内置 Go DNS 监听 `:53`；轮换期间可同时读取新旧令牌 |
| **`panel`** *(默认)* | `ghcr.io/jsl9208/policygate-panel:<ver>`（`target: panel`，约 24 MB） | 独立桥接 `policygate_mgmt`（仅映射 `8080`） | `cap_drop: [ALL]` + `no-new-privileges:true` | `./data:/data`、`./secrets:/secrets`、`gateway-ctl-run:/run/policygate` | 无网络特权、无 `host` 网络、无 Docker Socket |
| **`dns`** *(可选 `--profile agh`)* | `adguard/adguardhome:v0.107.61`（固定版本） | `network_mode: host` | `cap_drop: [ALL]` + `cap_add: [NET_BIND_SERVICE, DAC_OVERRIDE]`（`DAC_OVERRIDE` 仅用于首次创建 `nobody:nogroup` 卷下的 `work/data` 目录） | `dns-conf:/opt/adguardhome/conf`、`dns-work:/opt/adguardhome/work` | 无 `NET_ADMIN` / `NET_RAW`；启用时须设 `GATEWAY_BUILTIN_DNS_ENABLED=0` |
| **`conn-agent`** *(可选 `--profile conn-agent`)* | `policygate-conn-agent:<ver>` | `network_mode: host` + `pid: host` | `read_only: true` + `cap_drop: [ALL]` + `cap_add: [NET_ADMIN, SYS_PTRACE]` + `no-new-privileges:true` + `apparmor:${CONN_AGENT_APPARMOR_PROFILE:-unconfined}` | `/var/run/docker.sock:ro` | 仅按需部署在需要容器粒度归因的 Docker 宿主机上；支持加载 `extras/conn-agent/apparmor.profile` 收敛至仅 `ptrace (read)` |

### 重启/升级 `panel` 不断网、不断 DNS 机制

1. **无反向依赖**：`gateway`（及可选 `dns`）均不声明 `depends_on: panel`。更新控制面时保留 `--env-file .env.stack`（及任何自定义 `-f` 覆盖文件）执行：
   ```bash
   # 拉取 GHCR 预构建镜像并无断流重建（或将 PANEL_IMAGE 写入 .env.stack）：
   PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
     docker compose -f docker-compose.stack.yml --env-file .env.stack pull panel && \
   PANEL_IMAGE=ghcr.io/jsl9208/policygate-panel:<tag> \
     docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --no-deps --force-recreate panel

   # 本地源码构建重建：
   docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build --no-deps --force-recreate panel
   ```
   数据面容器、进程、内置 `:53` DNS 与 `nftables` 规则完全不受影响。
2. **本地持久化 + 推送制**：`gateway` 启动直接加载持久化卷中的 `/var/lib/policygate-gateway/config.json`（空白首次启动回退内置 `bootstrap-config.json`），不再反向拉取 `panel` 的 `/sub`。
3. **原子落盘 + LKG 自动回滚**：`gateway-ctl` 写入新配置严格执行 `sing-box check` → 备份 `config.json.lkg` → 临时文件 `fsync` + `os.Rename` → 重启并探活 Clash API；运行期启动失败自动恢复至 `config.json.lkg`。
4. **DNS 防抖**：内置 `:53` DNS 支持配置国内备用上游（`GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS=223.5.5.5,119.29.29.29`）；若启用 `--profile agh`，在 AdGuard Home 配置上游 `127.0.0.1:1053`（或 `<网关IP>:1053`）、国内后备 `fallback_dns: ["223.5.5.5", "119.29.29.29"]` 与 `cache_optimistic: true`。

### 存量 3+1（带外接 AdGuard Home）升级路径二选一

新版 `docker-compose.stack.yml` 将 `dns` 移入 `profiles: ["agh"]` 并将内置 DNS 默认设为启用。存量 3+1 用户（旧 `.env.stack` 中 `GATEWAY_BUILTIN_DNS_ENABLED=0`）升级后请二选一：
- **路径 A（继续沿用外接 AGH）**：启动命令统一追加 `--profile agh`：
  ```bash
  docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh up -d
  ```
- **路径 B（迁移至内置 `:53` DNS，精简为 2 容器）**：
  1. 停止并移除旧 `dns` 容器释放 `:53`：`docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh stop dns && docker compose -f docker-compose.stack.yml --env-file .env.stack --profile agh rm -f dns`；
  2. 修改 `.env.stack`：`GATEWAY_BUILTIN_DNS_ENABLED=1`、`AGH_URL=`，移除显式 `GATEWAY_DNS_PORT=1053`；
  3. 用默认命令启动 2 容器：`docker compose -f docker-compose.stack.yml --env-file .env.stack up -d`；
  4. 打开面板「DNS 管理 / 系统设置」核对并切换已保存的 DNS 提供商为「内置 DNS 服务」（必要时移除旧 AGH 连接配置），执行 `dig +short +time=2 @127.0.0.1 www.baidu.com` 验收。

---

## 2. 快速部署与双网络模式配置

### 2.1 宿主机前置条件

| 宿主机类型 | 必须满足的前置条件 | 检查命令 |
| :--- | :--- | :--- |
| **物理 Linux / VM（Debian / Ubuntu）** | 内核 ≥ 5.10；加载 `nf_tables`、`nft_tproxy`、`nf_tproxy_ipv4`、`nf_conntrack`；宿主机开启 `net.ipv4.ip_forward=1` 与 `rp_filter=0`（旁路由模式额外设置 `send_redirects=0`）；释放宿主机 `:53`（关闭 `systemd-resolved` stub listener）。 | `lsmod \| grep -E 'nf_tables\|nft_tproxy\|nf_conntrack'`<br>`ss -lunpt \| grep ':53 '` |
| **Proxmox 非特权 LXC（推荐）** | 宿主机（PVE）已加载上述内核模块；LXC 开启 `features: nesting=1,keyctl=1`；默认 TProxy 模式**无需**透传 `/dev/net/tun`。仅启用 `TUN` 备选模式时，在 PVE `/etc/pve/lxc/<id>.conf` 追加：<br>`lxc.cgroup2.devices.allow: c 10:200 rwm`<br>`lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file` | LXC 内运行：<br>`nft list tables && ip rule show` |

> 由于 `gateway` 采用 `network_mode: host` 且禁止 `privileged: true`，容器内 `/proc/sys` 为只读，请在宿主机或 LXC 的 `/etc/sysctl.d/99-policygate-gateway.conf` 持久化内核参数：
> ```ini
> net.ipv4.ip_forward = 1
> net.ipv4.conf.all.rp_filter = 0
> net.ipv4.conf.default.rp_filter = 0
> net.ipv4.conf.all.send_redirects = 0
> net.ipv4.conf.default.send_redirects = 0
> ```
> - **物理机 / VM**：执行 `sysctl --system` 使其立即生效。
> - **Proxmox 非特权 LXC**：**切勿**直接执行 `sysctl --system`（遍历宿主机只读参数 `kernel.pid_max`、`fs.protected_*` 会返回权限报错），应仅加载本配置文件：
>   ```bash
>   sysctl -p /etc/sysctl.d/99-policygate-gateway.conf
>   ```

#### Proxmox 非特权 LXC 兼容与排障要点

- **Docker 29 / `runc 1.3+` 非特权 LXC 桥接网络兼容**：在较新的内核（如 6.14+）与 Docker 29 环境下，非特权 LXC 内启用桥接网络的容器可能因 AppArmor 拦截 `open sysctl net.ipv4.ip_unprivileged_port_start: permission denied` 而无法启动。若遇到此报错，可新建未追踪的 `docker-compose.lxc-override.yml` 将 `panel` 切换为 `network_mode: host`，同时**保留 `cap_drop: [ALL]` 与 `no-new-privileges:true` 无网络特权约束**：
  ```yaml
  # docker-compose.lxc-override.yml
  services:
    panel:
      network_mode: host
      networks: !reset []
      ports: !reset []
      extra_hosts: !reset []
      environment:
        GATEWAY_API_URL: http://127.0.0.1:9095
        # 仅在显式启用 `--profile agh` 外接同机 AdGuard Home 时取消下行注释：
        # AGH_URL: http://127.0.0.1:3000
  ```
  使用覆盖文件时，`panel` 将直接监听宿主 `:8080`，端口映射中的回环限制不再生效。启动前设置 `ADMIN_TOKEN` 并限制防火墙访问。
  ```bash
  docker compose -f docker-compose.stack.yml -f docker-compose.lxc-override.yml --env-file .env.stack config -q
  # 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
  docker compose -f docker-compose.stack.yml -f docker-compose.lxc-override.yml --env-file .env.stack up -d
  # 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml -f docker-compose.lxc-override.yml --env-file .env.stack up -d --build
  ```

### 2.2 初始化并启动

```bash
git clone https://github.com/jsl9208/policygate.git policygate
cd policygate
cp .env.stack.example .env.stack
mkdir -p ./data ./secrets && chmod 700 ./secrets
openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token
```

首次启动保留 `GATEWAY_NETWORK_MODE=none`，在 `.env.stack` 核对局域网参数（详见下方双模式配置表），然后启动：

```bash
docker compose -f docker-compose.stack.yml --env-file .env.stack config -q
# 默认用 GHCR 2.7.0 预构建镜像，免编译（ARM64 实测约 17 秒）。
docker compose -f docker-compose.stack.yml --env-file .env.stack up -d
# 如需本地源码构建，改用：docker compose -f docker-compose.stack.yml --env-file .env.stack up -d --build
```

如需在同一台宿主机启用 `+1` 容器流量归因探针：

```bash
docker compose -f docker-compose.stack.yml --env-file .env.stack --profile conn-agent up -d --build
```

默认仅在宿主机开放 `http://127.0.0.1:8080`。可用 `PANEL_PORT` 调整端口。若同时设置旧变量 `POLICYGATE_PORT`，则优先使用旧变量。远程访问建议通过 HTTPS 反向代理，保留原始 Host 并设置 X-Forwarded-Proto。修改 `PANEL_BIND_IP` 对外监听前，请设置 `ADMIN_TOKEN` 或通过认证代理限制访问，并按实际可达地址配置 `SUB_BASE_URL`。网页使用 30 天滑动可撤销同源会话（状态持久化于 `SECRETS_DIR/session_state.json`，可通过 `PANEL_SESSION_TTL` 调整，范围 300 秒至 365 天，管理员可在「系统设置」点击「使所有已登录设备下线」全局撤销），API 仍可使用 Bearer 令牌。

Mixed 与 Clash API 默认仅监听网关回环地址。桥接网络中的面板如需访问 Clash API，请将其监听地址改为面板可达的管理地址，设置非空密钥并同步 `GATEWAY_API_URL`。外部 Mixed 代理需配置 `users`。

要在 1.14 及以上版本按主机名分流，可在 Compose 覆盖文件的 `services.gateway.volumes` 添加只读挂载 `/var/lib/misc/dnsmasq.leases:/run/dnsmasq.leases:ro`，并在策略中设置 `route.dhcp_lease_files: ["/run/dnsmasq.leases"]`。同一条规则内 IP、MAC 和主机名必须同时命中，跨三层 PBR 建议仅按 IP 分流。

启动后，在初始化向导第 2 步选择 **「内置原生 `sing-box` 网关（推荐，免 SSH）」**，系统自动经由 UDS 读取 `sing-box` 版本、能力集与端口，全程无需配置 SSH。

### 2.3 双网络模式与引擎选型

`gateway/scripts/policygate-dataplane.sh` 由 `gateway-ctl` 在启动时幂等执行 `apply`，并在容器收到 `SIGTERM` / `SIGINT` 优雅退出时执行 `clear`，仅管理 PolicyGate 自建的命名 `nftables` 表与固定优先级策略路由，不改动宿主机其他防火墙规则。`pbr_return` 启动阶段会对瞬态网卡/路由就绪自动重试（默认 `GATEWAY_PBR_READY_RETRIES=8`、`GATEWAY_PBR_READY_INTERVAL=1`）；运行期在独立 `gateway` 与嵌入式 `aio` 模式下均启用数据面路由巡检（默认 `GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC=5`，设为 `0` 关闭），通过无损幂等的 `reconcile` 子命令自动修补缺失或 `linkdown` 的 `table 90` / `table 100` 路由与策略规则，不清空现有 `nftables` 表也不重启 `sing-box`（systemd 可在 `/etc/policygate/policygate.env` 调整，Docker 可在 `docker-compose.override.yml` 覆盖）。

#### 正交 Fwmark 与路由表规划（互不冲突）

| 用途 | Mark（十六进制 / 十进制） | 路由表 | `ip rule` 优先级 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| TProxy 本地投递 | `0x0001` / `1` | `100` | `1000` | 命中 `policygate_tproxy` 的 TCP/UDP 交由 `lo` 进入 `sing-box` `:7895` |
| TUN 旁路由备选 | `0x0002` / `2` | `101` | `1100` | 仅 `side_router` + `tun` 备选模式启用 |
| `sing-box` 出向防环 | `0x0200` / `512` | `main` | — | 对应 `route.default_mark: 512`，拦截链首行放行 `meta mark & 0x0200 == 0x0200` |
| PBR 对称回程 | `0x1000` / `4096` | `90` | `2000` | 仅 `pbr_return` 模式启用，保证中转回包原路返回主路由 |
| 远程接入内网直连 | `0x4200` / `16896` | `main` | — | 受管远程接入 `ra-lan` 出站标记，供可选 `policygate_ra_acl` 复核 |
| 远程接入公网直出 | `0x8200` / `33280` | `main` | — | 受管远程接入 `ra-exit` 出站标记，供可选 `policygate_ra_acl` 复核 |

#### 可选：受管远程接入内核层二次 ACL（`policygate_ra_acl`）与宿主机管理端口同步

`policygate-dataplane.sh` 内置默认关闭的 `table inet policygate_ra_acl`（通过 `GATEWAY_RA_ACL_ENABLED=1` 或子命令 `ra-acl-apply` 启用），用于对 `0x4200`（`ra-lan`）和 `0x8200`（`ra-exit`）出向报文执行内核级二次防线；默认拒绝一切 `fib daddr type { local, broadcast, anycast, multicast }` 及受保护网段。

若在面板受管远程接入端点中显式配置了宿主机管理端口白名单（`allowed_gateway_ports`，例如 `8080, 22`），且宿主机同时启用了 `policygate_ra_acl`，需在网关环境变量中同步配置：

- `GATEWAY_RA_GATEWAY_MGMT_PORTS`：与端点一致的宿主机 TCP 管理端口白名单（逗号分隔，默认留空不放行；多个端点启用 `allowed_gateway_ports` 时填各端点去重并集）。硬性禁止 `53`、`1053`、`7890`、`7895`、`9095`、`GATEWAY_DNS_PORT`、`GATEWAY_TPROXY_PORT`，命中即 Fail-Closed 拒绝加载。
- `GATEWAY_RA_GATEWAY_HOSTS_V4` / `GATEWAY_RA_GATEWAY_HOSTS_V6`：可选的受控宿主机单播 `/32` 或 `/128` 列表；均留空时默认回退到 `GATEWAY_LAN_IP/32`，若端点 `bind_address` 与 `GATEWAY_LAN_IP` 不同，需将对应单播地址一并填入 `GATEWAY_RA_GATEWAY_HOSTS_V4` / `GATEWAY_RA_GATEWAY_HOSTS_V6`。拒绝回环、未指定、链路本地、多播、FakeIP、metadata、4-in-6 与非单主机前缀；无合法单播地址时 Fail-Closed。

宿主机本地管理端口放行规则仅匹配 `meta mark & 0x4200 == 0x4200` + `fib daddr type local` + `meta l4proto tcp` + 白名单宿主机地址与端口，宿主机地址仍保留在后续 `protected` 拒绝集合中；针对宿主机本地访问，未列入白名单的其余端口、UDP 协议及 `ra-exit`（`0x8200`）仍全部拦截（不影响后续独立的 `ra-lan` / `ra-exit` 规则对局域网与公网出向流量的判定）。

> **部署提示**：在 3+1 栈（`docker-compose.stack.yml`）中，若 `panel` 运行在桥接网络并通过宿主机端口映射暴露（如 `PANEL_BIND_IP` 绑定局域网 IP 映射 `8080`），且同时启用了可选内核层 `policygate_ra_acl`（`GATEWAY_RA_ACL_ENABLED=1`），Docker 的 `nat OUTPUT`（优先级 `-100`）会在 `policygate_ra_acl`（优先级 `5`）之前将流量 DNAT 到容器桥接 IP，因此 `fib daddr type local` 仅适用于 `aio` 宿主机网络模式或宿主机本机服务（如 SSH `:22`），不匹配桥接端口映射的容器服务（默认 `sing-box` 应用层 ACL 不受此影响）。

#### 可选：公网出口域名目标解析（`allow_domain_targets`，默认关闭）

当受管远程接入端点作用域为 `lan_direct_exit` 时，可按端点显式勾选 `allow_domain_targets`（默认关闭），允许授权客户端经网关公网宽带直接访问 **TCP 域名目标**：

- **版本与 DNS 强校验（Fail-Closed）**：要求目标网关实测内核为 `sing-box >= 1.12.0`（版本未知或仅回退基线时一律拒绝），且策略中必须存在直连、非 FakeIP、非受保护网段的强类型远程 DNS 服务器（`udp` / `tcp` / `tls` / `https` / `quic` / `h3`，不含代理 `detour`）。
- **严格 ACL 顺序与防 SSRF / 防 Rebinding**：
  1. 未开启该开关的端点继续在规则首部拒绝全部域名目标；已开启的端点先拒绝所有 **UDP 域名目标**。
  2. 宿主机管理端口白名单（`allowed_gateway_ports`）、受保护地址拒绝规则与全部 `ra-lan` 内网直连规则均位于 `action: "resolve"` 之前，因此解析到宿主机或内网地址的域名绝不会命中 `ra-lan` 或宿主机管理端口。
  3. 仅对开启该开关的端点注入单条 `action: "resolve"`（`network: "tcp"`、`strategy: "ipv4_only"`、`disable_cache: true`），随后在 `ra-exit` 放行前强制叠加 `ip_cidr`（`protected ∪ nonPublic ∪ lan_cidrs ∪ ::/0`）与 `ip_is_private: true` 拒绝规则，且 `ra-exit` 允许列表为上述禁止集合的精确公网 IPv4 补集。
- **客户端分流与 `policygate_ra_acl` 提示**：客户端受管订阅默认仍仅生成 `lan_cidrs` 分流规则（不会自动接管公网域名），如需让特定公网域名走家庭宽带出口，请在客户端额外配置域名规则；若宿主机启用了可选 `policygate_ra_acl`，请确认公网出口与本机直连 DNS 放行规则兼容。

#### 模式一：`pbr_return`（主路由策略路由 + Exclude NAT，推荐）

适用拓扑：主路由通过 Transit VLAN 以 Exclude NAT（不改写源 IP）把目标流量转发至本网关，保留局域网终端真实源 IP，主路由控制面可随时 10 秒停用 PBR 切回直连。

`.env.stack` 关键参数：

```env
GATEWAY_NETWORK_MODE=pbr_return
GATEWAY_PROXY_ENGINE=tproxy
GATEWAY_LAN_IFACE=eth0
GATEWAY_LAN_SUBNET=192.168.1.0/24
GATEWAY_LAN_IP=192.168.1.2
GATEWAY_TRANSIT_IFACE=eth0.90
GATEWAY_PBR_GW=10.0.0.1
GATEWAY_BUILTIN_DNS_ENABLED=1
GATEWAY_INTERCEPT_EXT_DNS=1
# 仅在独立主机运行 AdGuard Home 时填入其 IP：
GATEWAY_DNS_BYPASS_IPS=
```

> `pbr_return` 模式下强制使用 `tproxy`（设置 `GATEWAY_PROXY_ENGINE=tun` 会触发 Fail-Closed 拒绝启动，避免对称回程 conntrack 失配）。主路由 PBR 与 Exclude NAT 配置细节见 [UniFi PBR 同拓扑指南](UNIFI-PBR-TOPOLOGY.md)。

#### 模式二：`side_router`（单网卡标准旁路由）

适用拓扑：局域网终端（全部或指定设备）将默认网关与 DNS 指向本机 `192.168.1.2`（默认由内置 `:53` DNS 接管，可选 `--profile agh`）。无需 Transit VLAN，自动跳过 `policygate_pbr` 与 table `90`。

`.env.stack` 关键参数（默认 TProxy）：

```env
GATEWAY_NETWORK_MODE=side_router
GATEWAY_PROXY_ENGINE=tproxy
GATEWAY_LAN_IFACE=eth0
GATEWAY_LAN_SUBNET=192.168.1.0/24
GATEWAY_LAN_IP=192.168.1.2
GATEWAY_TRANSIT_IFACE=
GATEWAY_PBR_GW=
GATEWAY_INTERCEPT_EXT_DNS=1
# 若 AdGuard Home 部署在独立 IP，将其填入以防外部 :53 劫持回环
GATEWAY_DNS_BYPASS_IPS=192.168.1.3
```

**旁路由关键防坑项**：
- 必须在宿主机关闭 `send_redirects`（`net.ipv4.conf.all.send_redirects=0` 及对应网卡 `send_redirects=0`），否则同网段转发会触发 ICMP Redirect 把客户端流量弹回主路由；`gateway-ctl` 体检会自动检查该项。
- 若宿主机精简内核缺少 `nft_tproxy` 模块，可在 `side_router` 模式下将 `GATEWAY_PROXY_ENGINE=tun`，取消 `docker-compose.stack.yml` 中 `/dev/net/tun` 设备映射注释（或写在未追踪的 `docker-compose.override.yml` 中）并在 `singbox-overlay.json` 配置 `tun` 入站（`auto_route: false`）。首次启动会为引导配置生成 TUN 入站，接口名取自 `GATEWAY_TUN_IFACE`，默认 `tun0`。发布的入站也须使用同名接口。每次子进程启动后，网关最多等待 8 秒，安装并核对表 101 中指向该接口的默认路由。

---

## 3. `NativeAgentDriver` 本地控制面与双模鉴权

`gateway-ctl` 是 `gateway` 容器内的 Go 静态 PID 1 守护进程，负责托管 `sing-box`、执行数据面钩子与提供 `/v1/*` 控制 API，替代 SSH 与 `logread`。

### 两种通信与鉴权形态

1. **同机双容器分离栈（默认，不暴露监听端口）**：
   - 通道：共享卷内 Unix Domain Socket `/run/policygate/gateway-ctl.sock`（`0660`）。
   - 鉴权：除文件系统权限隔离外，仍强制校验 `Authorization: Bearer <token>`（`subtle.ConstantTimeCompare` 常量时间比对），令牌存放于 `./secrets/gateway-ctl.token`（`0600`），可用 `GATEWAY_CTL_TOKEN_HOST_PATH` 指定其他宿主路径。`gateway` 和 `panel` 只读挂载同一文件至 `/run/secrets/gateway-ctl/token`。
2. **跨机独立网关与远端 `panel`**：
   - 在网关侧配置 `GATEWAY_CTL_LISTEN=192.168.1.2:9099`（建议仅监听内网管理段或经 TLS/WireGuard 隧道访问），在 `panel` 侧「系统设置」填写 `GATEWAY_CTL_URL=http://192.168.1.2:9099` 与同一 Bearer Token。
   - **Fail-Closed 护栏**：若 `GATEWAY_CTL_LISTEN` 绑定非回环地址且未提供令牌，`gateway-ctl` 拒绝启动。

### 轮换与撤销控制令牌

面板镜像不含 curl。以下命令在运行 Docker Engine 的 Linux 宿主机上使用本机 curl，需有读取共享卷和访问套接字的权限。网关只在启动时读取令牌。重建网关会短暂中断转发。以下示例在项目根目录执行，使用默认文件和同机 UDS。先确认面板没有单独保存的令牌覆盖文件设置，清空内联变量 `GATEWAY_CTL_TOKEN` 和 `GATEWAY_CTL_TOKEN_PREV`。若使用内联值，它们分别优先于对应文件。标准栈的 `GATEWAY_CTL_TOKEN_PREV_FILE` 填宿主文件路径，Compose 将其只读映射到网关容器内的 `/run/secrets/gateway-ctl/previous`。单独运行程序时该变量指向进程可读的路径。

1. 保留旧文件，用新文件生成令牌。在 `.env.stack` 设置 `GATEWAY_CTL_TOKEN_HOST_PATH=./secrets/gateway-ctl.next` 和 `GATEWAY_CTL_TOKEN_PREV_FILE=./secrets/gateway-ctl.token`。下面的命令假设新文件尚不存在。

```bash
(umask 077; set -C; openssl rand -hex 32 > ./secrets/gateway-ctl.next)
stack() { docker compose -f docker-compose.stack.yml --env-file .env.stack "$@"; }
check_info() {
  local socket_dir
  socket_dir=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/run/policygate"}}{{.Source}}{{end}}{{end}}' "$(stack ps -q gateway)") || return 1
  test -n "$socket_dir" || return 1
  { printf 'Authorization: Bearer '; cat "$1"; } |
    curl -q -sS --unix-socket "$socket_dir/gateway-ctl.sock" \
      -H @- -o /dev/null -w '%{http_code}\n' http://localhost/v1/info
}
stack up -d --no-deps --force-recreate --wait gateway
check_info ./secrets/gateway-ctl.next   # 200
check_info ./secrets/gateway-ctl.token  # 200
```

2. 两次均返回 200 后重建面板，从容器实际挂载的文件验证受保护的接口。

```bash
stack up -d --no-deps --force-recreate panel
stack exec -T panel sh -c 'cat "$GATEWAY_CTL_TOKEN_FILE"' | check_info -  # 200
```

3. 确认返回网关信息后，在 `.env.stack` 清空 `GATEWAY_CTL_TOKEN_PREV_FILE` 和 `GATEWAY_CTL_TOKEN_PREV`，保留新文件路径。重新创建网关并核对响应码。仅在新令牌返回 200、旧令牌返回 401 后删除旧文件，清理包含旧凭据的升级快照。

```bash
stack up -d --no-deps --force-recreate --wait gateway
check_info ./secrets/gateway-ctl.next   # 200
check_info ./secrets/gateway-ctl.token  # 401
```

### 控制面核心端点

| 端点 | 方法 | 作用 |
| :--- | :--- | :--- |
| `/v1/healthz` | `GET` | 进程存活探针。子进程仍在运行时，即使状态为 `degraded` 也可返回 200 |
| `/v1/readyz` | `GET` | 容器和升级脚本的就绪探针。检查进程稳定时间、已配置的 Clash API 和所需策略路由。未就绪返回 503。`none` 模式跳过数据面 |
| `/v1/info` | `GET` | `sing-box` 版本、编译标签（`with_quic`/`with_utls` 等）、能力矩阵与当前端口/缓存路径（替代 SSH 探测） |
| `/v1/validate` | `POST` | 在 `0700` 临时目录执行目标容器真实 `sing-box check`（不触碰线上进程） |
| `/v1/apply` | `POST` | 互斥原子生效（并发返回 `409`）：校验（失败返回 `422`）→ 备份 LKG → `fsync` 落盘 → 重启探活 → 失败自动回滚 LKG（返回 `rolled_back: true`）；支持可选 `fallback_spec` 同步下发并随 LKG 备份和恢复，按配置摘要校验 |
| `/v1/reload` / `/v1/rollback` | `POST` | 重载当前磁盘配置 / 手动恢复至 `config.json.lkg` |
| `/v1/fallback/status` | `GET` | 查询 `sing-box` 故障转移控制器运行状态（模式 `auto`/`failover`/`degraded`/`manual_override`、主备节点、探测延迟与最近切换原因）；未配置 `clash_api` 时安全降级为 `enabled: false` |
| `/v1/fallback/resume` | `POST` | 将指定策略组（或全部处于 `manual_override` 的策略组）退出手动接管并立即恢复自动故障转移 |
| `/v1/logs` | `GET` | 内存 2000 行脱敏环形日志，支持快照与 `?stream=sse` 实时流（含启动崩溃 stderr 与 `source=failover` 故障转移事件） |
| `/v1/diagnostics` | `GET` | 只读采集 `sysctl`、`nftables` 包计数、`ip rule` 与 DNS 端口监听状态 |

---

## 4. 自主升级 `sing-box` 内核与镜像回滚

`policygate-gateway` 与 `policygate-panel` 镜像完全解耦，面板和网关可分别更新：

1. **构建期强制官方 SHA256 校验与双轨兼容**：原生栈默认构建 `sing-box 1.14.9`（根 `Dockerfile`、`docker-compose.stack.yml`、`.env.stack.example` 默认值均为 `1.14.9`），同时在 `gateway/singbox-checksums.txt` 完整保留 `1.12.25` 与 `1.14.9` 官方 SHA256 校验和，支持按 `SINGBOX_VERSION=1.12.25` 构建或双轨回滚。未收录版本需传入 `--build-arg SINGBOX_SHA256=<hex>`（1.14 起使用对应架构的 `-musl.tar.gz` 摘要，不能覆盖仓库固定值），从官方 `SagerNet/sing-box` Release 下载后强制校验，不匹配立即终止构建。
2. **目标内核优先校验 + 能力协商**：`panel` 在预演与发布时优先以目标 `gateway` 的 `/v1/validate` 为权威结果，并根据 `/v1/info` 上报的 `capabilities` 与编译标签给出版本差异或缺失标签告警。
3. **升级前只读预检**：使用 `scripts/upgrade-gateway.sh` 在不停止运行中 `gateway` 的前提下，以 `--network none` + 只读挂载 `gateway-state` 对当前生产 `config.json` 实跑新版本 `sing-box check`。
4. **双层回滚**：配置回滚同时恢复 `config.json.lkg` 和对应提交号。升级脚本校验 Compose 合并后的镜像引用，以本地镜像 ID 预检，禁止重建和重新拉取镜像。切换后若镜像 ID 不符或默认 45 秒内未通过 Docker 健康检查和即时就绪检查，自动恢复旧镜像并再次验收。回滚本身失败时返回 2。

请沿用部署时的全部 `-f` 文件和顺序。脚本把运行中容器的完整镜像引用、ID、项目名、环境文件和有序 Compose 文件备份到 `${XDG_STATE_HOME:-$HOME/.local/state}/policygate` 下的私有目录，`.gateway-upgrade.prev` 指向最近一次快照。保留本地 `policygate-rollback` 标签和快照以备恢复。手动回滚会覆盖这些文件后续的修改，也可能恢复旧凭据设置，执行前请检查并另存改动。不要提交或分享快照。

### 常用升级与回滚命令

GHCR 用 PolicyGate 发布标签（示例 `2.7.0`，升级时换成目标版本）。`--target-tag` 沿用 `GATEWAY_IMAGE` 的仓库，未设置时使用 `ghcr.io/jsl9208/policygate-gateway`。也可用 `--image ghcr.io/jsl9208/policygate-gateway:2.7.0` 指定完整引用。`singbox-*` 是下方自定义构建的本地标签，需配合 `--skip-pull`。

```bash
# 1. 仅做升级前只读预检（不改容器、不中断转发）
./scripts/upgrade-gateway.sh \
  --compose-file docker-compose.stack.yml \
  --env-file .env.stack \
  --target-tag 2.7.0 \
  --dry-run

# 2. 执行网关内核安全升级（仅重建 gateway，不触碰 panel 与 dns）
./scripts/upgrade-gateway.sh \
  --compose-file docker-compose.stack.yml \
  --env-file .env.stack \
  --target-tag 2.7.0

# 3. 手动回退使用快照中记录的路径和顺序
./scripts/upgrade-gateway.sh \
  --compose-file docker-compose.stack.yml \
  --env-file .env.stack \
  --rollback
```

若非特权 LXC 启用了覆盖文件（如 `docker-compose.lxc-override.yml`），可重复追加 `--override-file`（或 `-f`）一并完成升级与回滚；预检默认 `--preflight-network auto` 在遇到 Docker 29 非特权 LXC `ip_unprivileged_port_start` 限制时会自动以无特权 `--network host` 重试只读校验：

```bash
./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --override-file docker-compose.lxc-override.yml --env-file .env.stack --target-tag 2.7.0
```

如需在本地构建自定义版本的 `sing-box` 网关镜像（例如跟进官方最新 Release）：

```bash
docker build --target gateway \
  --build-arg SINGBOX_VERSION=1.14.10 \
  --build-arg SINGBOX_SHA256="<官方发布的 linux-<arch>-musl.tar.gz SHA256>" \
  -t policygate-gateway:singbox-1.14.10 .

# 使用本地构建镜像执行预检并升级
./scripts/upgrade-gateway.sh \
  --compose-file docker-compose.stack.yml \
  --env-file .env.stack \
  --image policygate-gateway:singbox-1.14.10 \
  --skip-pull
```

---

## 5. 从外部 OpenWrt `momo`（`LegacySSHDriver`）平滑迁移

PolicyGate 支持运行时切换驱动，无需推倒重建 `policy.yaml` 或重新录入订阅与节点：

1. **备份现有数据**：保留原 `./data`（含 `policy.yaml`、历史索引和旧版 `.git`）和 `./secrets`（含外部订阅、节点与 AGH 凭据）。
2. **旁挂拉起原生 `gateway` 与 `panel`**：在新 Linux 宿主机或独立 LXC 使用 `docker-compose.stack.yml` 启动双容器分离栈（需保留外接 AGH 时追加 `--profile agh`），并将原 `./data` 与 `./secrets` 迁移至新实例（额外生成 `./secrets/gateway-ctl.token`）。
3. **面板热切换驱动**：打开「系统设置 → 2. 代理网关与模板」，将网关驱动切换为 **「内置原生 `sing-box` 网关（`native_agent`）」**（支持与 `legacy_ssh` 免重启互切），点击 **「从网关自动探测」** 自动匹配 `/var/lib/policygate-gateway/cache.db` 与 `default_mark: 512` 并保存。
4. **首次预演并原子推送**：在「预演与发布」完成校验与发布，此时配置通过 UDS `/v1/apply` 直接落盘至原生 `gateway`，旧 OpenWrt 网关仍保持在线不受影响。
5. **单机金丝雀验证后切流**：按第 6 节完成单机验证，再在主路由将 PBR 下一跳（或 DHCP 网关/DNS）指向新原生网关，保留旧 OpenWrt 网关待机 7 天作为 10 秒回退备份。

---

## 6. 独立非特权 LXC 旁挂四阶段零风险验收 Runbook

在不改动现网主路由默认规则与 DHCP 的前提下，按以下 4 阶段完成生产级旁挂验收：

### 阶段 A：宿主机与 LXC 环境预检（不改动现网）

- [ ] 宿主机内核 ≥ 5.10，已加载 `nf_tables`、`nft_tproxy`、`nf_tproxy_ipv4`、`nf_conntrack`。
- [ ] 新建独立非特权 LXC（开启 `nesting=1,keyctl=1`），分配独立静态 LAN IP（如 `192.168.1.2`）；若测试 `pbr_return`，额外配置独立 Transit VLAN 网卡 IP（如 `10.0.0.2`）。
- [ ] 在 LXC 内确认 `:53` 未被 `systemd-resolved` 占用，且 `ip_forward=1`、`rp_filter=0`、`send_redirects=0` 已配置生效。

### 阶段 B：双容器分离栈旁挂启动与控制面自检（尚未切入流量）

- [ ] 使用 `docker-compose.stack.yml` 默认启动 `gateway` 与 `panel`（如需外接 AdGuard Home 则追加 `--profile agh` 并设 `GATEWAY_BUILTIN_DNS_ENABLED=0`），确认 `docker compose ps` 状态健康。
- [ ] 核验权限边界：
  ```bash
  docker inspect --format 'panel: Privileged={{.HostConfig.Privileged}} CapDrop={{.HostConfig.CapDrop}} CapAdd={{.HostConfig.CapAdd}}' policygate-panel
  docker inspect --format 'gateway: Privileged={{.HostConfig.Privileged}} CapDrop={{.HostConfig.CapDrop}} CapAdd={{.HostConfig.CapAdd}}' policygate-gateway
  ```
  预期：`panel` 为 `Privileged=false CapDrop=[ALL] CapAdd=[]`；`gateway` 为 `Privileged=false CapAdd=[NET_ADMIN NET_RAW NET_BIND_SERVICE]`。
- [ ] 访问 Web UI 完成初始化向导（选择「内置原生 `sing-box` 网关」），全程免 SSH 自动探测端口与版本，导入节点并完成首次预演与发布。
- [ ] 运行「实时总览 → 链路体检」（`POST /api/diagnostics/run`），确认 `agh`、`dns_realip`、`gateway_proxy`、`pbr_return`（`side_router` 自动显示跳过并附带 TProxy + `send_redirects=0` 状态）按预期通过。

### 阶段 C：单测试终端金丝雀验证（仅 1 台测试设备）

- [ ] 仅将 **1 台测试终端**（示例 `192.168.1.88`）指向新 LXC（灰度期保持 DNS 变更仅作用于该测试终端）：
  - `pbr_return` 模式：主路由仅对该单机 IP 建一条高优先级 PBR 指向新 LXC Transit IP（`10.0.0.2`）并启用 Exclude NAT，仅在该测试终端手设 DNS 指向 `192.168.1.2`。
  - `side_router` 模式：仅在该单机手动配置静态网关为 `192.168.1.2`、DNS 为 `192.168.1.2`。
- [ ] **RealIP 与真实源 IP 验证**：测试机解析国内与海外域名均无 FakeIP（`198.18.0.0/15` / `28.0.0.0/8`）；新 `panel` 实时连接页面准确显示 `192.168.1.88`。
- [ ] **硬编码外部 DNS 兜底验证**：在测试机执行 `dig @8.8.8.8 example.com`，确认正常返回且无 `unexpected source` 告警。
- [ ] **控制面重启不断网演练**：测试机持续拉流/下载或持续发起请求期间，在 LXC 执行：
  ```bash
  docker compose -f docker-compose.stack.yml --env-file .env.stack restart panel
  ```
  确认测试机业务连接未中断、DNS 解析无失败，且 `policygate-gateway` 未重启。
- [ ] **内核升级只读预检演练**：执行 `./scripts/upgrade-gateway.sh --compose-file docker-compose.stack.yml --env-file .env.stack --target-tag 2.7.0 --dry-run`，确认返回码 `0`。
- [ ] **24 小时稳定性观察**：检查 `docker stats policygate-gateway` 内存稳定、`gateway-ctl` `/v1/healthz` 中 `singbox.restarts == 0`。

### 阶段 D：切流与 10 秒紧急回退预案

- [ ] 阶段 C 全项通过后，逐步扩大主路由 PBR 生效范围（或切换 DHCP 网关与 DNS）。
- [ ] **完整紧急回退**：保留原网关待机 7 天；若出现异常，在主路由禁用 PBR 规则或恢复 DHCP 网关；若全屋 DHCP Option 6 已唯一指向已停机的 PolicyGate，同步恢复主路由可用 DNS、刷新终端租约并以 `dig +short www.baidu.com` 验收恢复。

---

## 7. 独立纯备网关部署模式（`docker-compose.gateway.yml`）

如需把单机双容器分离栈扩展为双机高可用（浮动 VIP）集群，第二台同网段 Linux 宿主机无需部署 `panel` 或外接 `dns`，直接使用专用编排文件 **`docker-compose.gateway.yml`** 运行纯数据面 `gateway` 容器即可：

- **最小容器与权限边界**：`docker-compose.gateway.yml` 仅包含单个 `gateway` 服务，沿用 `network_mode: host` 与 `cap_drop: [ALL]` + `[NET_ADMIN, NET_RAW, NET_BIND_SERVICE]` 非特权边界，默认开启内置 `:53` DNS，并将 `GATEWAY_CTL_LISTEN` 默认设为 `0.0.0.0:9096`（建议在未追踪的 `.env.gateway` 中显式收紧为备机固定 LAN IP，如 `192.168.1.3:9096`，且仅对主面板放行 TCP `9096` / `9095`，主备之间放行单播 UDP `5394`）。
- **配置与版本对齐**：不要直接修改受追踪的 `docker-compose.gateway.yml`；在未追踪的 `.env.gateway` 中显式指定 `v2.8.0+` 的 `GATEWAY_IMAGE`（或本地加 `--build` 构建），确保 `GATEWAY_NETWORK_MODE`、`GATEWAY_PROXY_ENGINE`、`GATEWAY_LAN_IFACE` 以及双网卡中转口（主路由 PBR）的 `GATEWAY_TRANSIT_IFACE` / `GATEWAY_PBR_GW` 与主网关一致，并把 `GATEWAY_LAN_IP` 设为备机固定 IP（如 `192.168.1.3`）。
- **启动与令牌入群**：
  ```bash
  umask 077
  mkdir -p ./secrets && chmod 700 ./secrets
  openssl rand -hex 32 > ./secrets/gateway-ctl.token && chmod 600 ./secrets/gateway-ctl.token

  docker compose -f docker-compose.gateway.yml --env-file .env.gateway config -q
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
- **运行时高可用与完整手册**：高可用启用后，主备两台 `gateway` 各自在本地持久化集群配置并直接经 UDP `5394` 心跳与主路由 ARP 仲裁维护浮动 VIP，运行时切换不依赖 `panel`。完整的 2 机/3 机选型、13 项预检、单机灰度、切换演练与回滚步骤见 [**双网关高可用（浮动 VIP）运维手册**](HA-BY-AGENT.md)。
