## 改动说明

<!-- 一句话说明本次解决的问题或新增的能力，并关联对应 Issue（如 Closes #123） -->

## 验证方式

<!-- 列出本地执行的测试命令或沙箱回归结果；涉及 UI 改动可附深/浅色截图 -->

## 提交前自检

- [ ] Go 校验（`go vet` / `go test -race`）与前端构建/单测（`npm --prefix frontend run build` / `node --test`）均已通过
- [ ] 已运行 `python3 .github/hygiene.py` 且 0 告警
- [ ] 已运行 `python3 .github/docs_sync_check.py` 与 `git diff --check` 且通过
- [ ] 未引入未经讨论的新外部依赖（Go 依赖与 `.github/go-modules.txt` 一致）；如改动渲染器或默认策略，已同步黄金测试与沙箱断言
- [ ] 测试夹具仅使用保留测试域名与文档网段，不含私人内网 IP 或真实敏感凭据
