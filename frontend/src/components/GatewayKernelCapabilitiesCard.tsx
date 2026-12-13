import { capabilityState } from "../utils/requestState";
import { useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Cpu,
  Loader2,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Tag,
} from "lucide-react";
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
    default:
      return { label: "1.12 安全基线", bg: "var(--chip)", fg: "var(--text-secondary)" };
  }
}

function compactRequirePill(cap: KernelCapabilityItem): string {
  const raw = (cap.requires_label || "").trim();
  if (!raw) return `>= ${cap.min_version}`;
  return raw.replace(/^sing-box\s+/i, "");
}

function tierCStatusDotColor(cap: KernelCapabilityItem): string {
  if (cap.supported) return "var(--good)";
  if (cap.version_supported) return "var(--warning)";
  return "var(--text-muted)";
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
  const [showTags, setShowTags] = useState(false);

  if (!snapshot) return <div role="status" className="pp-notice">
    {loading || refreshing ? "正在读取内核能力…" : <>内核能力未知。<button type="button" className="pp-btn" onClick={onRefresh}>重试</button></>}
  </div>;
  const isClientOnly = snapshot?.deployment_mode === "client_only";
  const effectiveVersion = snapshot?.effective_version || "未知";
  const effectiveProfile = snapshot?.effective_profile || "";
  const sourceMeta = formatKernelSourceBadge(
    snapshot?.source || "safe_baseline_112",
    Boolean(snapshot?.stale)
  );
  const summary = snapshot?.summary;
  const capabilities = snapshot?.capabilities || [];

  const tierBItems = capabilities.filter((c) => c.mode === "auto_optimize");
  const tierCItems = capabilities.filter((c) => c.mode === "user_feature");
  const tags = snapshot?.tags || [];
  const runtimeHints = snapshot?.runtime_hints;

  const showTopVersionSelector = isClientOnly || targetVersion !== "auto";

  return (
    <div
      className="rounded-xl p-3.5 space-y-3 text-xs"
      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
    >
      {/* Compact 1-line Header Bar */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-2 flex-wrap min-w-0">
          <span
            className="inline-flex items-center gap-1.5 font-semibold px-2 py-0.5 rounded-md mono"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            <Cpu size={13} />
            <span>
              sing-box {loading && !snapshot ? "..." : effectiveVersion} · {effectiveProfile}
            </span>
          </span>

          <span
            className="px-2 py-0.5 rounded-md text-[11px] font-medium"
            style={{ background: sourceMeta.bg, color: sourceMeta.fg }}
            title={snapshot?.probed_at ? `上次探测时间：${snapshot.probed_at}` : undefined}
          >
            {sourceMeta.label}
          </span>

          {snapshot?.version_mismatch_with_local && snapshot.local_panel_version && (
            <span
              className="px-1.5 py-0.5 rounded text-[10px] font-medium"
              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
              title={`面板内置本地校验二进制为 ${snapshot.local_panel_version}，渲染与校验以目标内核 ${effectiveVersion} 为准`}
            >
              本地 {snapshot.local_panel_version}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {summary && (
            <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
              已解锁 {summary.tier_c_supported}/{summary.tier_c_total} 项高阶特性
            </span>
          )}

          {!isClientOnly && (
            <button
              type="button"
              className="pp-btn !py-1 !px-2 text-[11px]"
              disabled={refreshing || loading}
              onClick={() => void onRefresh()}
              title="强制重新探测目标网关 sing-box 版本与编译标签"
            >
              {refreshing ? (
                <Loader2 size={12} className="animate-spin" />
              ) : (
                <RefreshCw size={12} />
              )}
              <span>刷新探测</span>
            </button>
          )}

          <button
            type="button"
            className="pp-btn !py-1 !px-2 text-[11px]"
            aria-expanded={expanded}
            onClick={() => setExpanded((v) => !v)}
          >
            {expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            <span>{expanded ? "收起能力矩阵" : "展开能力矩阵"}</span>
          </button>
        </div>
      </div>

      {/* Probe error banner (non-blocking) */}
      {snapshot?.probe_error && !isClientOnly && targetVersion === "auto" && (
        <div
          className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
          style={{
            background: "var(--warning-soft)",
            color: "var(--warning-ink)",
            border: "1px solid var(--warning)",
          }}
        >
          <AlertTriangle size={12} className="shrink-0" />
          <span>
            最近一次探测未成功（{snapshot.probe_error}），当前已安全回退至{" "}
            {snapshot.stale ? "上次缓存快照" : "1.12 兼容基线"}。
          </span>
        </div>
      )}

      {/* Direct version override selector for client_only or active manual override */}
      {showTopVersionSelector && (
        <div
          className="rounded-lg px-3 py-2 flex items-center justify-between gap-3 flex-wrap"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div className="space-y-0.5">
            <div className="font-medium text-xs" style={{ color: "var(--text-primary)" }}>
              目标 sing-box 渲染版本策略
            </div>
            <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              {isClientOnly
                ? "纯客户端模式下默认使用 1.12 安全基线以保证旧客户端兼容，可按需手动锁定目标版本。"
                : snapshot?.detected_version
                ? `已手动锁定渲染目标（当前网关实测为 sing-box ${snapshot.detected_version}）。`
                : "已手动锁定 sing-box 渲染版本档位。"}
            </div>
          </div>
          <div className="flex items-center gap-2">
            {savingOverride && (
              <Loader2 size={13} className="animate-spin" style={{ color: "var(--accent)" }} />
            )}
            <select aria-label="目标内核版本"
              className="pp-input text-xs !py-1"
              value={targetVersion}
              disabled={savingOverride}
              onChange={(e) => void onChangeTargetVersion(e.target.value as TargetSingBoxVersion)}
            >
              {TARGET_VERSION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {/* Expanded Unified Capability Matrix */}
      {expanded && (
        <div className="pt-2.5 space-y-3.5" style={{ borderTop: "1px solid var(--grid)" }}>
          {/* Target Version Strategy Row (when not already displayed above) */}
          {!showTopVersionSelector && (
            <div
              className="rounded-lg px-3 py-2 flex items-center justify-between gap-3 flex-wrap"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <div className="flex items-center gap-2 min-w-0">
                <SlidersHorizontal size={13} style={{ color: "var(--text-secondary)" }} />
                <div>
                  <span className="font-medium" style={{ color: "var(--text-primary)" }}>
                    目标版本策略
                  </span>
                  <span className="ml-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {snapshot?.detected_version
                      ? `实时探测：sing-box ${snapshot.detected_version}`
                      : "未探测到远端版本，默认采用 1.12 兼容基线"}
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {savingOverride && (
                  <Loader2 size={13} className="animate-spin" style={{ color: "var(--accent)" }} />
                )}
                <select aria-label="目标内核版本"
                  className="pp-input text-xs !py-1"
                  value={targetVersion}
                  disabled={savingOverride}
                  onChange={(e) =>
                    void onChangeTargetVersion(e.target.value as TargetSingBoxVersion)
                  }
                >
                  {TARGET_VERSION_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}

          {/* Tier A: Single-line Auto-Compat Summary */}
          <div
            className="rounded-lg px-3 py-2 flex items-center justify-between gap-2 flex-wrap text-[11px]"
            style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
          >
            <span className="inline-flex items-center gap-1.5 font-medium">
              <ShieldCheck size={13} />
              已自动适配 {effectiveProfile} 语法兼容（{summary?.tier_a_active ?? 0} 项 Tier A 迁移规则自动生效）
            </span>
            <span className="mono opacity-80">
              {snapshot?.driver || "legacy_ssh"} · {snapshot?.network_mode || "pbr_return"} ·{" "}
              {snapshot?.proxy_engine || "tproxy"}
            </span>
          </div>

          {/* Tier B: Opt-In Optimizations (Default OFF) */}
          {tierBItems.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                  版本门控优化项（默认关闭，按需开启）
                </span>
                <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  仅作用于 sing-box 渲染输出，不影响 Clash / Surge
                </span>
              </div>
              <div className="space-y-1.5">
                {tierBItems.map((item) => {
                  const checked = Boolean(featureToggles[item.id] ?? item.user_enabled);
                  const configured = checked;
                  const state = capabilityState(item.supported, configured);
                  const disabled = state === "locked" || state === "unknown" || refreshing || loading || savingToggleId !== null;
                  return (
                    <div
                      key={item.id}
                      className="rounded-lg px-3 py-2 flex items-center justify-between gap-3"
                      style={{
                        background: "var(--surface-2)",
                        border: "1px solid var(--border)",
                        opacity: item.supported || configured ? 1 : 0.72,
                      }}
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="font-medium text-xs" style={{ color: "var(--text-primary)" }}>
                            {item.title}
                          </span>
                          {item.recommended_label && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                              style={{
                                background: item.supported ? "var(--accent-soft)" : "var(--chip)",
                                color: item.supported ? "var(--accent)" : "var(--text-muted)",
                              }}
                            >
                              {item.recommended_label}
                            </span>
                          )}
                          {!item.supported && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] mono"
                              style={{
                                background: item.version_supported
                                  ? "var(--warning-soft)"
                                  : "var(--chip)",
                                color: item.version_supported
                                  ? "var(--warning-ink)"
                                  : "var(--text-muted)",
                              }}
                            >
                              需 {compactRequirePill(item)}
                            </span>
                          )}
                        </div>
                        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          {item.supported ? item.description : item.reason}
                          {state === "configured" && <p className="pp-notice">已配置，本次不生效</p>}
                        </div>
                      </div>
                      <label className="inline-flex items-center gap-1.5 shrink-0 cursor-pointer select-none">
                        {savingToggleId === item.id && (
                          <Loader2
                            size={12}
                            className="animate-spin"
                            style={{ color: "var(--accent)" }}
                          />
                        )}
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={disabled}
                          onChange={(e) => void onToggleFeature(item.id, e.target.checked)}
                        />
                        <span
                          className="text-[11px]"
                          style={{ color: item.supported ? "var(--text-primary)" : "var(--text-muted)" }}
                        >
                          {checked ? "已开启" : "关闭"}
                        </span>
                      </label>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Tier C: High-Value Capabilities Compact 2-Column Grid */}
          {tierCItems.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                  高阶版本特性清单
                </span>
                <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  绿=可用 · 琥珀=标签或拓扑条件未满足 · 灰=版本不足
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {tierCItems.map((item) => (
                  <div
                    key={item.id}
                    className="rounded-lg px-2.5 py-2 space-y-1"
                    style={{
                      background: "var(--surface-2)",
                      border: "1px solid var(--border)",
                      opacity: item.supported ? 1 : 0.78,
                    }}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span
                          className="w-2 h-2 rounded-full shrink-0"
                          style={{ background: tierCStatusDotColor(item) }}
                        />
                        <span
                          className="font-medium text-xs truncate"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {item.title}
                        </span>
                      </div>
                      <span
                        className="px-1.5 py-0.5 rounded text-[10px] mono shrink-0"
                        style={{
                          background: item.supported
                            ? "var(--good-soft)"
                            : item.version_supported
                            ? "var(--warning-soft)"
                            : "var(--chip)",
                          color: item.supported
                            ? "var(--good-ink)"
                            : item.version_supported
                            ? "var(--warning-ink)"
                            : "var(--text-muted)",
                        }}
                      >
                        {compactRequirePill(item)}
                      </span>
                    </div>
                    <div
                      className="text-[11px] leading-snug"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {item.reason}
                      {item.recommended_label && <div>{item.recommended_label}</div>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Collapsible Raw Build Tags & Runtime Hints */}
          <div className="pt-1.5" style={{ borderTop: "1px solid var(--grid)" }}>
            <button
              type="button"
              className="inline-flex items-center gap-1.5 text-[11px] font-medium cursor-pointer py-0.5 px-0 bg-transparent border-0"
              style={{ color: "var(--text-secondary)" }}
              aria-expanded={showTags}
              onClick={() => setShowTags((v) => !v)}
            >
              {showTags ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
              <Tag size={11} />
              <span>
                编译标签与运行时信息（
                {snapshot?.tags_known ? `${tags.length} 个标签` : "标签未知"}）
              </span>
            </button>

            {showTags && (
              <div className="mt-2 space-y-2">
                {tags.length > 0 ? (
                  <div className="flex flex-wrap gap-1">
                    {tags.map((tag) => (
                      <span
                        key={tag}
                        className="px-1.5 py-0.5 rounded text-[10px] mono"
                        style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                ) : (
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {snapshot?.tags_known
                      ? "未上报任何编译标签。"
                      : "当前数据源不包含 sing-box 编译标签，配置 SSH 或使用原生网关控制口可获取完整标签。"}
                  </div>
                )}

                {runtimeHints &&
                  (runtimeHints.os_kernel ||
                    typeof runtimeHints.has_libcronet === "boolean" ||
                    typeof runtimeHints.kernel_tls_module === "boolean") && (
                    <div
                      className="text-[11px] mono flex flex-wrap gap-3 pt-1"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {runtimeHints.os_kernel && <span>内核：{runtimeHints.os_kernel}</span>}
                      {typeof runtimeHints.has_libcronet === "boolean" && (
                        <span>
                          libcronet.so：{runtimeHints.has_libcronet ? "已就绪" : "未检测到"}
                        </span>
                      )}
                      {typeof runtimeHints.kernel_tls_module === "boolean" && (
                        <span>
                          kTLS 模块：{runtimeHints.kernel_tls_module ? "已加载" : "未加载"}
                        </span>
                      )}
                    </div>
                  )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
