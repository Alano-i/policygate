# conn-agent：零 eBPF Docker 容器流量归属探针（可选组件）

当你的局域网中有 Docker 宿主机运行多个容器并通过代理网关上网时，代理网关通常只能看到宿主机的局域网 IP（无法区分具体是哪个容器产生的流量）。

`conn-agent` 是一个纯 Python 标准库编写的轻量级用户态探针（无第三方依赖、内存占用约 20–35 MB、无需 eBPF 内核要求），通过以下机制实现高精度容器归属：

1. **Docker Unix Socket（只读）**：索引容器名称、Bridge IP、`macvlan`/`br0` IP 与挂载命名空间（`mnt_ns`）。
2. **Linux `ctnetlink` 实时事件 + 定期快照**（自动回退 `/proc/net/nf_conntrack`）：精确追踪 Bridge 模式容器的 NAT 映射。
3. **按需限流 `ss -tunapH` + `/proc/<pid>/ns/mnt`**：精准归属 `network_mode: host` 模式容器。

## 部署方式

在每个需要统计容器流量的 Docker 宿主机上运行：

```bash
export HOST_LABEL="docker-host-1"
export HOST_IP="192.168.1.50"
docker compose up -d --build
```

验证探针运行状态：

```bash
curl -s http://192.168.1.50:9105/health
```

然后在 PolicyGate 的 `.env` 中配置 `CONN_AGENTS`（支持逗号分隔多个宿主机）：

```env
CONN_AGENTS=192.168.1.50=http://192.168.1.50:9105
```

> 若无需按 Docker 容器粒度归因，直接将 `CONN_AGENTS=` 留空即可，PolicyGate 会自动隐藏容器探针状态条。
>
> **AppArmor / SELinux 宿主机注意**：Compose 文件默认已包含 `security_opt: [apparmor:unconfined]`，用于允许容器内 `ss -tunapH` 读取 Debian / Ubuntu / TrueNAS 等 AppArmor 宿主机上 `unconfined` 进程的 `/proc/<pid>/fd`，避免触发 `docker-default` 策略拒绝并高频刷写内核 `AVC apparmor="DENIED"` 审计日志（未启用 AppArmor 的宿主机将自动忽略该选项）；若宿主机启用了 SELinux Enforcing（如 RHEL / Fedora），可按需在 `docker-compose.override.yml` 中追加 `label:disable`。
