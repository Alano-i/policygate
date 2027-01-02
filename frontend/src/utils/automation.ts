import type { VPSMonitor } from "../types";

export const channelNames = {
  telegram: "Telegram", feishu: "飞书", bark: "Bark", webhook: "通用 Webhook",
};
export type Channel = keyof typeof channelNames;
export const channels = Object.keys(channelNames) as Channel[];
export const eventOrder = [
  "vps_quota_warn", "vps_quota_offload", "vps_quota_restore",
  "vps_fuse_trip", "vps_fuse_release", "vps_fuse_failed",
  "sub_sync_failed", "cert_expiring", "gateway_health",
  "sysupdate_succeeded", "sysupdate_rolled_back",
  "ha_failover", "ha_flapping", "ha_standby_offline",
] as const;

export const eventNames: Record<string, string> = {
  vps_quota_warn: "VPS 配额预警", vps_quota_offload: "配额护航降级", vps_quota_restore: "原出口恢复",
  vps_fuse_trip: "阿里云流量熔断", vps_fuse_release: "阿里云熔断解除", vps_fuse_failed: "阿里云熔断异常",
  sub_sync_failed: "订阅同步或发布失败", cert_expiring: "证书到期或续签异常", gateway_health: "网关健康异常",
  sysupdate_succeeded: "系统自动更新完成", sysupdate_rolled_back: "系统更新异常回退",
  ha_failover: "高可用主备切换", ha_flapping: "高可用切换防抖", ha_standby_offline: "备用网关离线",
  test: "测试通知",
};

type Fields = Record<string, string | boolean>;
export type NotificationConfig = Record<Channel, Fields> & {
  events: Record<string, boolean>;
  cooldown_minutes: number;
};
export interface Delivery {
  channel: Channel;
  ok: boolean;
  error?: string;
  duration_ms: number;
}
export interface HistoryItem extends Delivery {
  event: string;
  timestamp: string;
}

export const inputs: Record<Channel, { key: string; label: string; secret?: boolean }[]> = {
  telegram: [
    { key: "bot_token", label: "Bot Token", secret: true }, { key: "chat_id", label: "Chat ID" },
    { key: "api_base", label: "API 地址" },
  ],
  feishu: [
    { key: "webhook_url", label: "飞书 Webhook 地址", secret: true },
    { key: "secret", label: "加签密钥（可选）", secret: true },
  ],
  bark: [
    { key: "device_key", label: "设备密钥", secret: true }, { key: "group", label: "分组" },
    { key: "server_url", label: "服务地址" },
  ],
  webhook: [
    { key: "url", label: "Webhook 地址", secret: true },
    { key: "auth_header", label: "Authorization（可选）", secret: true },
  ],
};

export function notificationPayload(config: NotificationConfig) {
  const payload: Record<string, unknown> = { events: config.events, cooldown_minutes: config.cooldown_minutes };
  for (const channel of channels) {
    const source = config[channel];
    const data: Fields = { enabled: !!source.enabled };
    if ("use_proxy" in source) data.use_proxy = !!source.use_proxy;
    for (const { key, secret } of inputs[channel]) {
      const value = String(source[key] ?? "").trim();
      if (secret && source[`clear_${key}`]) data[`clear_${key}`] = true;
      else if (!secret || value) data[key] = value;
    }
    payload[channel] = data;
  }
  return payload;
}

export interface GuardAction {
  group: string;
  offload_to: string;
  restore_to?: string;
}

export interface GuardForm {
  id?: string;
  name: string;
  enabled: boolean;
  vps_id: string;
  warn_percent: number;
  offload_percent: number;
  restore_percent: number;
  actions: GuardAction[];
}
export interface GuardRule extends GuardForm {
  id: string;
  state: "normal" | "offloaded";
  pending: boolean;
  vps?: Pick<VPSMonitor, "name" | "usage" | "enabled" | "stale" | "last_error">;
  warning?: string;
  previous_selections: Record<string, string>;
  log: { timestamp: string; message: string; ok: boolean }[];
}
export interface GuardSnapshot {
  rules: GuardRule[];
  gateway_online: boolean;
  groups: Record<string, { now: string; all: string[] }>;
}
export interface Evaluation {
  ok: boolean;
  message: string;
  notification: boolean;
  event: string;
  dry_run: boolean;
  steps: { group: string; from: string; to: string; skipped: boolean; applied?: boolean }[];
}

export function validateGuard(rule: GuardForm, groups?: GuardSnapshot["groups"]) {
  if (!rule.name.trim() || !rule.vps_id) return "请填写规则名称并选择 VPS 监控项";
  const { warn_percent: warn, restore_percent: restore, offload_percent: limit } = rule;
  if (![warn, restore, limit].every(Number.isInteger) || warn < 1 || restore < 0 || limit < 1 || limit > 100)
    return "阈值须为整数，预警和降级从 1% 起，恢复从 0% 起，最高 100%";
  if (warn >= limit || restore >= limit) return "预警和恢复阈值必须低于降级阈值";
  if (!rule.actions.length) return "请添加至少一个动作";
  const selected = new Set<string>();
  for (const { group, offload_to, restore_to } of rule.actions) {
    if (!group.trim() || !offload_to.trim()) return "请选择策略组及降级出口";
    if (selected.has(group)) return "同一策略组只能添加一个动作";
    selected.add(group);
    if (groups && (!groups[group]?.all?.includes(offload_to) || (restore_to && !groups[group]?.all?.includes(restore_to))))
      return "请选择当前策略组的有效候选项";
  }
  return "";
}

export function guardBadge(rule: Pick<GuardRule, "enabled" | "state" | "pending">) {
  if (rule.pending) return { label: "切换未完成", tone: "warning" };
  if (!rule.enabled) return { label: "已停用", tone: "muted" };
  if (rule.state === "offloaded") return { label: "已降级护航", tone: "warning" };
  return { label: "监控中", tone: "good" };
}
