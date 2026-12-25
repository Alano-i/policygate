# 贡献指南

欢迎为 PolicyGate 提交 Bug 修复、协议与监控适配及文档改进。请先阅读以下约定，以减少返工并确保顺利通过 CI 门禁。

## 1. 协作原则

- **先讨论大改动**：涉及架构调整、新增外部依赖、核心配置结构变更或较大功能前，建议先开 Issue 对齐设计边界。
- **聚焦单一主题**：单个 PR 尽量只解决一个明确问题或完成一项独立特性，避免混入无关格式化或重构改动。
- **提交信息规范**：推荐使用 Conventional Commits，例如 `feat(render): ...`、`fix(gateway): ...`、`docs(routers): ...`、`test(panel): ...`。

## 2. 仓库目录速览

| 路径 | 职责 |
| :--- | :--- |
| `gateway/cmd/policygate/` | v2.0 统一单二进制入口，支持 `--role=aio\|panel\|gateway` |
| `gateway/internal/panel/` | WebUI API、策略编译、发布、监控与认证 |
| `gateway/internal/gateway/` | 原生网关进程托管、内置 `:53` DNS、数据面与 UDS 控制口 |
| `gateway/pkg/render/` | `sing-box` / Clash / Surge 三端渲染器与 `testdata/*.golden` 黄金基线 |
| `frontend/` | React + TypeScript + Vite 前端与 `frontend/tests/*.test.mjs` 单测 |
| `sandbox/` | Linux Docker 多模式（`lite` / `full` / `side-router`）端到端隔离沙箱 |

## 3. 提交前本地自检

本地建议准备 Go 1.23+（见 `gateway/go.mod`）、Node.js 22 与 Python 3。以下命令与 `.github/workflows/ci.yml` 保持一致，提交 PR 前请按改动范围完整执行：

### Go 校验（在 `gateway/` 目录）

```sh
cd gateway
go mod edit -json | jq -r '.Require[].Path' | LC_ALL=C sort | diff -u ../.github/go-modules.txt -
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...
GOOS=linux GOARCH=arm64 go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go test -count=1 ./...
```

### 前端校验（在仓库根目录）

```sh
npm --prefix frontend ci          # 首次运行或依赖变化时执行
npm --prefix frontend run build   # 内含 tsc --noEmit && vite build
node --test frontend/tests/*.test.mjs
```

### 仓库自动化门禁（在仓库根目录）

```sh
python3 .github/hygiene.py
python3 .github/docs_sync_check.py
git diff --check
```

改动 `docker-compose*.yml` 或 `gateway/`、`scripts/` 下的 Shell 脚本时，请同步补跑语法校验：

```sh
docker compose --env-file .env.aio.example -f docker-compose.aio.yml config -q
docker compose --env-file .env.stack.example -f docker-compose.stack.yml --profile agh config -q
docker compose -f docker-compose.yml config -q
find gateway scripts -type f -name '*.sh' -exec sh -ec '
  for f do
    case "$(head -n 1 "$f")" in *bash*) bash -n "$f" ;; *) sh -n "$f" ;; esac
  done
' sh {} +
```

### 全栈隔离沙箱（可选，需 Linux Docker）

改动数据面脚本、发布流水线、订阅渲染或网关控制面时，建议补跑沙箱回归并在结束后清理：

```sh
cd sandbox
./sandbox.sh smoke --mode lite --driver native_agent && ./sandbox.sh down
# 涉及数据面转发、防火墙规则或停机零中断压测时，追加 full 模式：
./sandbox.sh smoke --mode full --driver native_agent && ./sandbox.sh down
```

## 4. 测试夹具与仓库卫生规范

- **测试域名**：单测、示例与文档中的测试域名统一使用 RFC 2606 保留域名（如 `*.example.test`、`example.com`），禁止写真实线上业务域名。
- **测试地址**：测试 IP 统一使用 RFC 5737 文档网段（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`）或 RFC 3849 IPv6（`2001:db8::/32`），避免硬编码未放行的内网私有 IP。
- **中性措辞与自检**：文档、注释与代码保持中性专业表述，避免出现网络敏感口语词或第三方商业品牌名；提及内核时始终写全称 `sing-box`，不要使用两字母简称。提交前务必运行 `python3 .github/hygiene.py` 确认 0 告警（该脚本仅扫描 `git ls-files` 已跟踪文件，新增文件请在 `git add` 后再执行一次自检）。

## 5. 依赖锁定、渲染器与文档联动

- **依赖锁定**：Go 依赖（含间接依赖）由 `.github/go-modules.txt` 严格锁定，优先复用标准库与现有依赖，非必要不引入第三方 Go 或 npm 新包。确需新增依赖时，请先在 Issue 说明理由，并在同一 PR 中同步更新 `.github/go-modules.txt`。
- **渲染器与策略基线**：修改 `gateway/pkg/render/`、协议兼容矩阵或默认策略时，务必同步核对并更新黄金测试（`gateway/pkg/render/testdata/*.golden`）与 `sandbox/smoke_test.py` 中的协议断言。
- **文档 1:1 同步**：修改 Compose 服务定义、环境变量、核心页面入口或路由器指南（`docs/routers/*.md` 与 `frontend/src/utils/networkingGuideData.ts` 须严格 1:1 同步）时，请在同一 PR 内补齐对应文档与前端离线手册数据，并跑通 `python3 .github/docs_sync_check.py`。

## 6. 前端与安全设计边界

- **离线零外链**：WebUI 在默认状态下须保持零外部网络请求（不引入外部 CDN 字体、外部脚本或默认图床外链），沿用既有深/浅色视觉体系与移动端适配。
- **凭据隔离与脱敏**：敏感凭据统一隔离存放于 `SECRETS_DIR`（`0600` 权限原子写入），并纳入 `gateway/internal/panel/config/redact.go` 脱敏清单；严禁在日志、诊断输出或报错中打印明文密钥，也不要原样回显未经校验的用户输入。
- **配置渲染防注入**：所有面向外部客户端的配置渲染（尤其是 Surge 行参数与字段值）须做严格字符校验，拒绝换行符、控制字符及破坏行结构的非法输入。

## 7. 开源协议

本项目采用 **GNU AGPL-3.0** 协议（详见 [`LICENSE`](LICENSE)）。向本仓库提交 Pull Request 即视为同意按该协议贡献代码。
