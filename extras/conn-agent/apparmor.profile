#include <tunables/global>

# PolicyGate conn-agent 最小权限 AppArmor 策略（可选加固，适用于可持久化加载宿主机策略的 Debian / Ubuntu 主机）。
# 在保持容器文件与挂载隔离的同时，仅授予 ss -tunapH 读取宿主机进程 /proc/<pid>/fd 与 ns/mnt 所需的只读 ptrace 权限，
# 显式禁止 ptrace (trace) 调试或修改宿主机进程。
#
# 加载方式：
#   sudo cp extras/conn-agent/apparmor.profile /etc/apparmor.d/policygate-conn-agent
#   sudo apparmor_parser -r -W /etc/apparmor.d/policygate-conn-agent
# 然后在环境变量或 .env 中设置：
#   CONN_AGENT_APPARMOR_PROFILE=policygate-conn-agent

profile policygate-conn-agent flags=(attach_disconnected,mediate_deleted) {
  #include <abstractions/base>

  network,
  capability net_admin,
  capability sys_ptrace,

  # 仅允许只读检查（ss 读取 /proc/<pid>/fd），禁止 ptrace trace 注入或修改宿主机进程
  ptrace (read) peer=**,
  deny ptrace (trace) peer=**,

  # 只读运行环境与探针脚本
  /app/** r,
  /bin/** rix,
  /sbin/** rix,
  /usr/bin/** rix,
  /usr/sbin/** rix,
  /usr/local/bin/** rix,
  /usr/local/lib/** mr,
  /lib/** mr,
  /usr/lib/** mr,
  /etc/** r,

  # 访问 Docker Unix Socket（UDS 请求写入与响应读取均需 rw；AppArmor 路径规则不过滤 HTTP 方法，
  # 如需 API 级只读隔离，建议前置仅开放 containers/networks 查询的只读 Docker Socket Proxy）
  /var/run/docker.sock rw,
  /run/docker.sock rw,
  # 只读访问 /proc 网络与命名空间元数据
  @{PROC}/ r,
  @{PROC}/** r,

  # 显式禁止挂载与内核参数改写
  deny mount,
  deny remount,
  deny umount,
  deny @{PROC}/sys/** wklx,
  deny /sys/** wklx,
}
