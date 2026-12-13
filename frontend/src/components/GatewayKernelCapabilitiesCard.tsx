import { capabilityState } from "../utils/requestState";
import { useState } from "react";
import { Cpu, RefreshCw } from "lucide-react";
import type {
  GatewayCapabilitiesResponse,
  KernelCapabilityItem,
  TargetSingBoxVersion,
} from "../types";

export interface GatewayKernelCapabilitiesCardProps {
  snapshot: GatewayCapabilitiesResponse | null;
  loading?: boolean;
  refreshing?: boolean;
  savingOverride?: boolean;
  savingToggleId?: string | null;
  targetVersion: TargetSingBoxVersion;
  featureToggles: Record<string, boolean>;
  onRefresh: () => void | Promise<void>;
  onChangeTargetVersion: (next: TargetSingBoxVersion) => void | Promise<void>;
  onToggleFeature: (featureId: string, enabled: boolean) => void | Promise<void>;
}

const TARGET_VERSION_OPTIONS: { value: TargetSingBoxVersion; label: string }[] = [
  { value: "auto", label: "自动探测（推荐）" },
  { value: "1.12", label: "锁定 1.12 兼容基线" },
  { value: "1.13", label: "锁定 1.13" },
  { value: "1.14", label: "锁定 1.14+" },
];

export function formatKernelSourceBadge(
  source: string,
  stale = false
): { label: string; bg: string; fg: string } {
  if (stale) {
    return { label: "缓存已过期", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
  }
  switch (source) {
    case "native_agent_live":
      return { label: "原生控制口实时", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    case "legacy_ssh_live":
      return { label: "SSH 探测", bg: "var(--good-soft)", fg: "var(--good-ink)" };
    case "clash_api_version":
      return { label: "Clash API", bg: "var(--accent-soft)", fg: "var(--accent)" };
    case "manual_override":
      return { label: "手动指定", bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
    case "safe_baseline_112":
      return { label: "1.12 安全基线", bg: "var(--chip)", fg: "var(--text-secondary)" };
    default:
      return { label: "来源未知", bg: "var(--chip)", fg: "var(--text-secondary)" };
  }
}

function compactRequirePill(cap: KernelCapabilityItem): string {
  const raw = (cap.requires_label || "").trim();
  if (!raw) return `>= ${cap.min_version}`;
  return raw.replace(/^sing-box\s+/i, "");
}

export function GatewayKernelCapabilitiesCard({
  snapshot,
  loading = false,
  refreshing = false,
  savingOverride = false,
  savingToggleId = null,
  targetVersion,
  featureToggles,
  onRefresh,
  onChangeTargetVersion,
  onToggleFeature,
}: GatewayKernelCapabilitiesCardProps) {
  const [expanded, setExpanded] = useState(false);

  if (!snapshot || !Array.isArray(snapshot.capabilities)) return <div role="status" className="pp-notice">
    {loading || refreshing ? "正在读取内核能力…" : <>内核能力未知。<button type="button" className="pp-btn" onClick={onRefresh}>重试</button></>}
  </div>;
  const busy = refreshing || loading || savingOverride || savingToggleId !== null;
  const source = formatKernelSourceBadge(snapshot.source);
  const checkedFor = (item: KernelCapabilityItem) => Boolean(featureToggles[item.id] ?? item.user_enabled);
  const rank = (item: KernelCapabilityItem) => item.supported ? 1 : item.version_supported || checkedFor(item) ? 0 : 2;
  const items = snapshot.capabilities.filter(item => item.mode === "auto_optimize" || item.mode === "user_feature")
    .sort((a, b) => rank(a) - rank(b));
  const time = snapshot.probed_at ? new Date(snapshot.probed_at).toLocaleString("zh-CN", { hour12: false }) : "暂无探测时间";

  return <section className="rounded-xl p-3 space-y-3 text-xs" style={{ border: "1px solid var(--border)" }}>
    <div className="pp-toolbar">
      <Cpu size={15} />
      <strong>目标 sing-box {snapshot.effective_version}</strong>
      <span className="pp-chip" style={{ background: source.bg, color: source.fg }}>{source.label}</span>
      <span className="pp-subtle">{snapshot.stale && "已过期 · "}{time}</span>
      <span className="pp-chip">受限 {items.filter(item => !item.supported).length} 项</span>
      {snapshot.deployment_mode !== "client_only" && <button type="button" className="pp-btn pp-btn-sm sm:ml-auto"
        disabled={busy} onClick={onRefresh}><RefreshCw size={12} className={refreshing ? "animate-spin" : ""} />重新探测</button>}
    </div>
    {snapshot.probe_error && <p role="alert" className="pp-notice">{snapshot.probe_error}</p>}
    {snapshot.version_mismatch_with_local && <p className="pp-notice">本地校验版本 {snapshot.local_panel_version} 与编译目标不同。</p>}
    <div className="pp-toolbar">
      <label className="pp-toolbar">目标版本
        <select aria-label="目标内核版本" className="pp-input" disabled={busy} value={targetVersion}
          onChange={e => onChangeTargetVersion(e.target.value as TargetSingBoxVersion)}>
          {TARGET_VERSION_OPTIONS.map(opt => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
        </select>
      </label>
      <span className="pp-subtle">{savingOverride || savingToggleId ? "保存中…" : "版本与开关自动保存，下次发布生效"}</span>
      <button type="button" className="pp-btn pp-btn-sm sm:ml-auto" aria-expanded={expanded}
        onClick={() => setExpanded(v => !v)}>{expanded ? "收起" : "展开"}能力矩阵</button>
    </div>
    {expanded && <>
      <div className="pp-subtle">检测 {snapshot.detected_version || "—"} · {snapshot.effective_profile} 自动适配 {snapshot.summary?.tier_a_active ?? 0} 项 · 仅影响 sing-box 输出</div>
      {items.map(item => {
        const checked = checkedFor(item);
        const state = capabilityState(item.supported, checked);
        const priority = rank(item);
        const pending = priority === 0;
        return <div key={item.id} className="flex items-start gap-2 p-2.5 rounded-lg"
          style={{ background: pending ? "var(--warning-soft)" : "var(--surface-2)",
            color: pending ? "var(--warning-ink)" : priority === 2 ? "var(--text-muted)" : "var(--text-primary)" }}>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="pp-toolbar">
              <strong>{item.title}</strong>
              <span>{["需处理", "可用", "版本不足"][priority]}</span>
              {!item.supported && <span className="pp-chip">{compactRequirePill(item)}</span>}
              {item.recommended_label && <span>{item.recommended_label}</span>}
              {state === "configured" && <span>已配置，本次不生效</span>}
            </div>
            <details className="group">
              <summary className="truncate group-open:whitespace-normal">{item.reason || item.description || "查看条件"}</summary>
              {item.description !== item.reason && item.reason && <p>{item.description}</p>}
              <p>要求 {compactRequirePill(item)} {[...(item.required_tags || []), ...(item.required_runtime || [])].join(" · ")}</p>
            </details>
          </div>
          {item.mode === "auto_optimize" && <label className="pp-toolbar shrink-0">
            <input type="checkbox" aria-label={item.title} checked={checked}
              disabled={busy || state === "locked" || state === "unknown"}
              onChange={e => onToggleFeature(item.id, e.target.checked)} />
            {checked ? "已开启" : "关闭"}
          </label>}
        </div>;
      })}
      <details>
        <summary>编译标签与运行时信息</summary>
        <p className="mono break-all">{snapshot.tags_known ? snapshot.tags?.join(" · ") || "无标签" : "标签未知"}</p>
        <pre className="whitespace-pre-wrap break-all">{JSON.stringify(snapshot.runtime_hints || {}, null, 2)}</pre>
      </details>
    </>}
  </section>;
}
