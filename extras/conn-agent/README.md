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
> **AppArmor / SELinux 宿主机注意**：
> - Compose 默认配置 `read_only: true`、`cap_drop: [ALL]`、`no-new-privileges:true` 与 `apparmor:${CONN_AGENT_APPARMOR_PROFILE:-unconfined}`，以保证在 TrueNAS SCALE（只读系统分区无法预装自定义宿主机策略）及未启用 AppArmor 的宿主机上均可开箱启动，同时避免 Debian / Ubuntu / TrueNAS 默认 `docker-default` 策略拦截 `ss -tunapH` 读取宿主机 `unconfined` 进程 `/proc/<pid>/fd` 并高频刷写内核 `AVC apparmor="DENIED"` 审计日志。
> - **可选最小权限 AppArmor 收敛**：在支持持久化宿主机策略的常规 Debian / Ubuntu 服务器上，建议加载随附的只读 `ptrace (read)` 策略文件以进一步限制容器无法 `ptrace (trace)` 修改宿主机进程：
>   ```bash
>   sudo cp extras/conn-agent/apparmor.profile /etc/apparmor.d/policygate-conn-agent
>   sudo apparmor_parser -r -W /etc/apparmor.d/policygate-conn-agent
>   export CONN_AGENT_APPARMOR_PROFILE=policygate-conn-agent
>   ```
> - **SELinux Enforcing 宿主机**（如 RHEL / Fedora）：请优先配置仅放行所需 `/proc/<pid>/fd` 与 `docker.sock` 只读访问的最小范围 SELinux 策略；`label:disable` 会关闭该容器的 SELinux 标签隔离，仅应在明确评估安全风险后作为最后手段在本地 `docker-compose.override.yml` 中使用。
