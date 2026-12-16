# PolicyGate 四矩阵全栈隔离沙箱 (`sandbox/`)

沙箱使用 v2.0 的 Go 面板（`target: panel`）。冒烟脚本在宿主机运行，需要 Python 3。UDS 检查借用模拟服务镜像，面板镜像不含 Python。

## 四矩阵编排说明

| 矩阵组合 | 运行命令 | Compose 叠加文件 | 核心验证目标 |
| :--- | :--- | :--- | :--- |
| **`lite` + `native_agent`**（默认） | `./sandbox.sh smoke --mode lite --driver native_agent` | `docker-compose.sandbox.yml` + `docker-compose.native.yml` | 免 `NET_ADMIN` 快速回归：`gateway-ctl` UDS + Bearer 鉴权、`/v1/info` 免 SSH 探测、`/v1/apply` 原子生效、`/v1/logs` 快照与 SSE、422 预检拦截、运行期异常自动回滚 LKG、免重启驱动热切换、升级只读预检 |
| **`full` + `native_agent`** | `./sandbox.sh smoke --mode full --driver native_agent` | 上述 + `docker-compose.full.yml` | 完整 `pbr_return` 数据面回归：根 Dockerfile 的 `gateway` 目标、`nftables` `policygate_pbr` + `policygate_tproxy`、Exclude NAT 真实客户端 IP 还原、5/5 全绿链路体检、**停止/重启 `panel` 6 秒期间 HTTP 与 DNS 100% 零中断压测** |
| **`side-router` + `native_agent`** | `./sandbox.sh smoke --mode side-router --driver native_agent` | `docker-compose.sandbox.yml` + `docker-compose.native.yml` + `docker-compose.side-router.yml` | 单网卡标准旁路由回归：无 `sandbox-router` 与 `sandbox_transit`，客户端默认路由直指 `sandbox-gateway (172.28.10.2)`，验证仅加载 `policygate_tproxy`（无 `policygate_pbr`）、`send_redirects=0`、`pbr_return` 自动跳过及停机 `panel` 零中断压测 |
| **`full` + `legacy_ssh`** | `./sandbox.sh smoke --mode full --driver legacy_ssh` | `docker-compose.sandbox.yml` + `docker-compose.full.yml` | 存量 OpenWrt `momo` / `LegacySSHDriver` 向后兼容零回归验证 |

> `sandbox.sh` 默认使用 `docker compose`，若宿主机未安装 Compose 插件则自动回退至原生 `docker` 命令编排。直接执行 `./sandbox.sh smoke ...` 时，如对应矩阵未运行会自动先启动沙箱。

## 隔离拓扑与安全边界

- **独立隔离网段**：仅使用私有桥接网段 `172.28.10.0/24`（`policygate_sandbox_lan`）与 `172.28.90.0/24`（`policygate_sandbox_transit`，仅 `full` 模式），模拟公网目标使用 RFC5737 `198.51.100.0/24` 与 `203.0.113.0/24`，绝不触碰宿主机局域网。
- **仅本机回环暴露**：Web 控制台仅绑定 `127.0.0.1:18080`（可通过 `SANDBOX_PORT` 覆盖）。
- **权限与凭据隔离**：
  - `native_agent` 模式下，`sandbox-policygate` 强制启用 `cap_drop: [ALL]` + `no-new-privileges:true`，`sandbox-gateway` 与 `sandbox-agh` 均不依赖 `sandbox-policygate`；每次 `up` 生成临时 32 字节 Bearer Token 与临时 TLS CA。
  - `legacy_ssh` 模式下生成临时 `ed25519` SSH 密钥对。
  - 执行 `./sandbox.sh down` 彻底清除全部容器、隔离网络、命名卷（`-v --remove-orphans`）与 `.runtime/` 目录。

### 容器地址规划

| 容器名称 | `sandbox_lan` (`172.28.10.0/24`) | `sandbox_transit` (`172.28.90.0/24`) | 角色 |
| :--- | :--- | :--- | :--- |
| `sandbox-gateway` | `172.28.10.2` | `172.28.90.2` (`full`) | `native_agent` 使用根 Dockerfile 的 `gateway` 目标（`sing-box 1.14.9` + `gateway-ctl` + `policygate-dataplane.sh`）；`legacy_ssh` 使用 `sandbox/gateway/`（含 OpenSSH） |
| `sandbox-agh` | `172.28.10.3` | — | `adguard/adguardhome:v0.107.75`（上游 `172.28.10.2:1053`，后备 `172.28.10.60:5353`，账密 `admin` / `sandbox-pass`） |
| `sandbox-policygate` | `172.28.10.50` | — | 当前仓库构建的 PolicyGate 控制面（宿主机 `127.0.0.1:18080`，订阅令牌 `sandbox-local-sub-token`） |
| `sandbox-mock-services` | `172.28.10.60` | — | 纯 Python 3.12 标准库模拟服务：外部订阅（`:8090`）、`generate_204`/`echo`（`:80`/`:443`/`:8090`）、UDP DNS（`:5353`）、模拟 `conn-agent`（`:9105`） |
| `sandbox-mock-proxy` | `172.28.10.61` | — | `sing-box 1.12.25` 多协议代理服务端（Trojan `:10443` / Shadowsocks `:10838` / VMess `:10086`） |
| `sandbox-router` (`full`) | `172.28.10.254` | `172.28.90.254` | PBR Exclude NAT 模拟主路由（无 SNAT/MASQUERADE） |
| `sandbox-client` (`full` / `side-router`) | `172.28.10.88` | — | 测试终端（`full` 默认路由指向 `172.28.10.254`；`side-router` 直指 `172.28.10.2`；DNS 指向 `172.28.10.3`） |

## 常用命令

```bash
cd sandbox

# 分别运行四组完整回归并在每轮结束后彻底清理
./sandbox.sh smoke --mode lite --driver native_agent && ./sandbox.sh down
./sandbox.sh smoke --mode full --driver native_agent && ./sandbox.sh down
./sandbox.sh smoke --mode side-router --driver native_agent && ./sandbox.sh down
./sandbox.sh smoke --mode full --driver legacy_ssh && ./sandbox.sh down

# 分步启动调试
./sandbox.sh up --mode full --driver native_agent
./sandbox.sh status
./sandbox.sh logs sandbox-gateway
./sandbox.sh down
```

## 自动化冒烟测试覆盖项 (`smoke_test.py`)

- **用例 1–5（通用控制面与链路体检）**：基础端点、AdGuard Home 在线配置与重写 CRUD、外部订阅同步与三端编译发布（含零凭证泄露及 Surge 无 `= direct` 降级断言）、WebSocket 实时日志、一键 5 环链路体检。
- **用例 6a–6d（`full` 与 `side-router` 数据面证明）**：AdGuard Home 重写与 RealIP 解析、硬编码外部 UDP/53 经 `dstnat` 劫持且零源地址不匹配、TProxy + 加密隧道端到端流量与真实客户端源 IP `172.28.10.88` 归因、网关停止期间 AdGuard Home `fallback_dns` 解析与重启恢复。
- **用例 7（`native_agent` 全链路控制面）**：校验 `/api/status` 驱动字段（`ssh_available=False`、`control_available=True`）、免 SSH 调用 `/api/settings/gateway/overlay/detect`、UDS 错误/缺失 Token 返回 `401` 与正确 Token 放行、`/v1/logs` 快照与 SSE 流。
- **用例 8（预检拦截 + LKG 自动回滚）**：非法 JSON 推送至 `/v1/apply` 返回 `422` 且运行中 `sing-box` PID 不变；语法合法但端口冲突的运行期故障配置触发自动回滚（`ok=False, rolled_back=True`），5 秒内恢复 `config.json.lkg` 并重新在 Clash API 呈现全部节点。
- **用例 9（停机/重启 `panel` 零断网零断 DNS 压测，`full` 与 `side-router`）**：后台每 ~200ms 并发经 TProxy 隧道请求 `echo.sandbox.test:8090/echo` 并经 AdGuard Home 解析随机未缓存子域；主线程停止 `sandbox-policygate` 6 秒后重启，严格断言 HTTP 与 DNS 100% 成功（0 失败、0 FakeIP）且 `sandbox-gateway` PID 零重启。
- **用例 10（免重启热切换驱动）**：运行期通过 `PUT /api/settings` 切换 `native_agent` ↔ `legacy_ssh` 及 `deployment_mode`，断言 `panel` 零重启且 `/api/status` 实时生效。
- **用例 11（内核升级预检、数据面规则与优雅退出）**：调用 `scripts/upgrade-gateway.sh --dry-run --skip-pull` 验证只读预检退出码 `0`；核验 `panel` 保持 `cap_drop: [ALL]`；按模式检查 `nft list tables`、`ip rule` 与 `send_redirects=0`；向 `sandbox-gateway` 发送 `SIGTERM` 确认优雅退出码 `0` 且清理 UDS Socket。
