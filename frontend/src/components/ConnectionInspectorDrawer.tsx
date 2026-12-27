import React, { useEffect, useRef } from "react";
import { createPortal } from "react-dom";
import {
  ArrowDown,
  ArrowUp,
  Box,
  Clock,
  Copy,
  GitBranch,
  Info,
  Loader2,
  Monitor,
  Network,
  Plus,
  Route,
  X,
} from "lucide-react";
import {
  classifyDrawerOutsideTarget,
  formatClockTime,
  formatConnectionDuration,
  formatDeviceSourceLabel,
  formatExactTimestamp,
  formatFiveTuple,
  type EnrichedConn,
  type ExitKind,
} from "../utils/connectionHelpers";
import { formatBytes, formatSpeed } from "../utils/format";
import { DeviceIcon } from "./DeviceIcon";

export interface ConnectionInspectorDrawerProps {
  conn: EnrichedConn | null;
  isLive: boolean;
  closedAt: number | null;
  streamPaused: boolean;
  closing: boolean;
  modalOpen?: boolean;
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
  onAddRule: (target: string) => void;
  onDisconnect: (id: string) => void;
}

function exitPillStyle(kind: ExitKind): React.CSSProperties {
  if (kind === "direct") {
    return {
      background: "var(--good-soft)",
      color: "var(--good-ink)",
      border: "1px solid color-mix(in srgb, var(--good) 26%, transparent)",
    };
  }
  if (kind === "reject") {
    return {
      background: "var(--critical-soft)",
      color: "var(--critical-ink)",
      border: "1px solid color-mix(in srgb, var(--critical) 28%, transparent)",
    };
  }
  return {
    background: "var(--accent-soft)",
    color: "var(--accent)",
    border: "1px solid color-mix(in srgb, var(--accent) 26%, transparent)",
  };
}

function exitKindLabel(kind: ExitKind): string {
  if (kind === "direct") return "直连出口";
  if (kind === "reject") return "拦截出口";
  return "代理出口";
}

function InspectorCard({
  icon,
  title,
  extra,
  children,
}: {
  icon: React.ReactNode;
  title: string;
  extra?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section
      className="rounded-xl p-3 space-y-2.5"
      style={{
        background: "var(--surface-1)",
        border: "1px solid var(--border)",
        boxShadow: "var(--card-shadow)",
      }}
    >
      <div className="flex items-center justify-between gap-2">
        <div
          className="inline-flex items-center gap-1.5 text-[11px] font-semibold"
          style={{ color: "var(--text-secondary)" }}
        >
          <span className="inline-flex shrink-0" style={{ color: "var(--text-muted)" }}>
            {icon}
          </span>
          <span>{title}</span>
        </div>
        {extra}
      </div>
      {children}
    </section>
  );
}

export function ConnectionInspectorDrawer({
  conn,
  isLive,
  closedAt,
  streamPaused,
  closing,
  modalOpen = false,
  onClose,
  onCopy,
  onAddRule,
  onDisconnect,
}: ConnectionInspectorDrawerProps) {
  const drawerRef = useRef<HTMLElement | null>(null);
  const isOpen = Boolean(conn);

  // Close drawer when clicking outside, except inside the drawer itself,
  // inside any open modal/ConfirmDialog, or on another connection row/card
  useEffect(() => {
    if (!isOpen) return;

    const onPointerDown = (e: PointerEvent) => {
      const rawTarget = e.target;
      const targetEl =
        rawTarget instanceof Element
          ? rawTarget
          : rawTarget instanceof Node
          ? rawTarget.parentElement
          : null;

      // Mobile backdrop handles its own click dismissal without touch bleed-through
      if (targetEl?.closest?.('[data-pg-drawer-backdrop="true"]')) {
        return;
      }

      const insideDrawerRef = Boolean(
        drawerRef.current &&
          rawTarget instanceof Node &&
          drawerRef.current.contains(rawTarget)
      );
      const domModalOpen = Boolean(
        document.querySelector('[role="dialog"], [aria-modal="true"]')
      );
      const isPrimaryButton = e.pointerType !== "mouse" || e.button === 0;

      if (
        classifyDrawerOutsideTarget(targetEl, {
          insideDrawerRef,
          modalOpen: Boolean(modalOpen) || domModalOpen,
          primaryButton: isPrimaryButton,
        })
      ) {
        onClose();
      }
    };

    document.addEventListener("pointerdown", onPointerDown, true);
    return () => document.removeEventListener("pointerdown", onPointerDown, true);
  }, [isOpen, modalOpen, onClose]);

  if (!conn) return null;

  const addTarget = (conn.metadata?.host || conn.metadata?.destinationIP || "").trim();
  const fiveTuple = formatFiveTuple(conn.metadata);
  const srcTag = formatDeviceSourceLabel(conn.deviceSource);
  const closedClock = !isLive ? formatClockTime(closedAt) : "";
  const durationLabel = formatConnectionDuration(conn.start, isLive ? null : closedAt);

  const drawer = (
    <>
      {/* Mobile & Tablet (< lg) subtle dismiss backdrop; desktop lg+ stays non-blocking */}
      <div
        data-pg-drawer-backdrop="true"
        className="lg:hidden fixed inset-0 z-40 pg-modal-backdrop"
        aria-hidden="true"
        onPointerDown={(e) => e.stopPropagation()}
        onClick={onClose}
      />

      <aside
        ref={drawerRef}
        data-pg-conn-drawer="true"
        role="complementary"
        aria-label="连接详情抽屉"
        className="fixed top-0 bottom-0 right-0 lg:top-14 z-[41] w-full sm:w-[440px] max-w-[92vw] flex flex-col pg-conn-drawer"
      >
        {/* Sticky Drawer Header */}
        <div className="shrink-0 pg-conn-drawer-header px-4 pt-3.5 pb-3 space-y-2.5">
          {/* Status Pill + Protocol + Close */}
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 flex-wrap min-w-0">
              <span className={`pg-proto-badge pg-proto-${conn.protocol.kind}`}>
                {conn.protocol.label}
              </span>

              {isLive ? (
                <span
                  className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium"
                  style={{
                    background: "var(--good-soft)",
                    color: "var(--good-ink)",
                    border: "1px solid color-mix(in srgb, var(--good) 24%, transparent)",
                  }}
                  title={streamPaused ? "连接活跃（列表已手动暂停）" : "连接活跃，实时同步中"}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${!streamPaused ? "pg-sonar-dot" : ""}`}
                    style={{ background: "var(--good)" }}
                  />
                  <span>活跃中</span>
                </span>
              ) : (
                <span
                  className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium"
                  style={{
                    background: "var(--surface-2)",
                    color: "var(--text-secondary)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ background: "var(--text-muted)" }}
                  />
                  <span>已断开 · 保留快照</span>
                </span>
              )}
            </div>

            <button
              type="button"
              className="pp-btn !p-1.5 shrink-0"
              onClick={onClose}
              aria-label="关闭详情抽屉"
              title="关闭 (Esc)"
            >
              <X size={15} />
            </button>
          </div>

          {/* Full untruncated target host + port */}
          <div className="space-y-0.5 min-w-0">
            <div
              className="mono font-semibold text-[13.5px] leading-snug break-all"
              style={{ color: "var(--text-primary)" }}
            >
              {conn.targetHost}
              {conn.metadata?.destinationPort && (
                <span
                  className="font-normal text-xs tabular-nums"
                  style={{ color: "var(--text-muted)" }}
                >
                  :{conn.metadata.destinationPort}
                </span>
              )}
            </div>
            {conn.metadata?.host && conn.metadata?.destinationIP && (
              <div
                className="mono text-[11px] tabular-nums break-all"
                style={{ color: "var(--text-muted)" }}
              >
                解析目标 IP：{conn.metadata.destinationIP}
              </div>
            )}
          </div>

          {/* Sticky Quick Actions Row */}
          <div className="flex items-center gap-1.5 flex-wrap pt-0.5">
            <button
              type="button"
              className="pp-btn !py-1.5 !px-2.5 text-xs"
              disabled={!addTarget}
              onClick={() => onCopy(addTarget, conn.metadata?.host ? "域名" : "目标地址")}
            >
              <Copy size={12} />
              <span>{conn.metadata?.host ? "复制域名" : "复制目标"}</span>
            </button>

            <button
              type="button"
              className="pp-btn pp-btn-primary !py-1.5 !px-2.5 text-xs flex-1 min-w-[116px]"
              disabled={!addTarget}
              onClick={() => onAddRule(addTarget)}
            >
              <Plus size={12} />
              <span>加入分流规则</span>
            </button>

            {isLive && (
              <button
                type="button"
                className="pp-btn pp-btn-danger !py-1.5 !px-2.5 text-xs"
                disabled={closing}
                title="断开此连接"
                onClick={() => onDisconnect(conn.id)}
              >
                {closing ? <Loader2 size={12} className="animate-spin" /> : <X size={12} />}
                <span>断开连接</span>
              </button>
            )}
          </div>
        </div>

        {/* Scrollable Inspector Cards */}
        <div className="flex-1 min-h-0 overflow-y-auto px-4 py-3.5 space-y-3 text-xs">
          {!isLive && (
            <div
              className="rounded-xl px-3 py-2 flex items-start gap-2 text-[11px] leading-relaxed"
              style={{
                background: "var(--surface-1)",
                border: "1px solid var(--border)",
                color: "var(--text-secondary)",
              }}
            >
              <Info
                size={13}
                className="shrink-0 mt-0.5"
                style={{ color: "var(--text-muted)" }}
              />
              <span>
                该连接已关闭{closedClock ? `（${closedClock}）` : ""}，已保留断开前的最后快照；你仍可复制域名或将其加入分流规则。
              </span>
            </div>
          )}

          {/* 1. Live Speed, Cumulative Traffic & Timing */}
          <InspectorCard
            icon={<Clock size={12} />}
            title={isLive ? "实时速率与累计流量" : "累计流量"}
            extra={
              <span
                className="mono tabular-nums text-[10.5px] px-1.5 py-0.5 rounded"
                style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
              >
                时长 {durationLabel}
              </span>
            }
          >
            {!isLive ? (
              <div className="flex items-center justify-between mono tabular-nums">
                <span style={{ color: "var(--good-ink)" }}>↓ {formatBytes(conn.download)}</span>
                <span style={{ color: "var(--accent)" }}>↑ {formatBytes(conn.upload)}</span>
              </div>
            ) : <div className="grid grid-cols-2 gap-2">
              <div
                className="rounded-lg p-2.5 space-y-1"
                style={{
                  background:
                    isLive && conn.downSpeed > 0 ? "var(--good-soft)" : "var(--surface-2)",
                  border:
                    isLive && conn.downSpeed > 0
                      ? "1px solid color-mix(in srgb, var(--good) 24%, transparent)"
                      : "1px solid var(--border)",
                }}
              >
                <div
                  className="inline-flex items-center gap-1 text-[10.5px]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  <ArrowDown size={11} style={{ color: "var(--good-ink)" }} />
                  <span>下载速率</span>
                </div>
                <div
                  className="mono font-semibold text-[13px] tabular-nums"
                  style={{
                    color:
                      isLive && conn.downSpeed > 0 ? "var(--good-ink)" : "var(--text-primary)",
                  }}
                >
                  {formatSpeed(conn.downSpeed)}
                </div>
                <div
                  className="mono text-[10.5px] tabular-nums"
                  style={{ color: "var(--text-muted)" }}
                >
                  累计 {formatBytes(conn.download)}
                </div>
              </div>

              <div
                className="rounded-lg p-2.5 space-y-1"
                style={{
                  background:
                    isLive && conn.upSpeed > 0 ? "var(--accent-soft)" : "var(--surface-2)",
                  border:
                    isLive && conn.upSpeed > 0
                      ? "1px solid color-mix(in srgb, var(--accent) 24%, transparent)"
                      : "1px solid var(--border)",
                }}
              >
                <div
                  className="inline-flex items-center gap-1 text-[10.5px]"
                  style={{ color: "var(--text-secondary)" }}
                >
                  <ArrowUp size={11} style={{ color: "var(--accent)" }} />
                  <span>上传速率</span>
                </div>
                <div
                  className="mono font-semibold text-[13px] tabular-nums"
                  style={{
                    color: isLive && conn.upSpeed > 0 ? "var(--accent)" : "var(--text-primary)",
                  }}
                >
                  {formatSpeed(conn.upSpeed)}
                </div>
                <div
                  className="mono text-[10.5px] tabular-nums"
                  style={{ color: "var(--text-muted)" }}
                >
                  累计 {formatBytes(conn.upload)}
                </div>
              </div>
            </div>}

            <div
              className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 pt-2 text-[11px] mono tabular-nums"
              style={{ borderTop: "1px solid var(--grid)", color: "var(--text-secondary)" }}
            >
              <span>建连：{formatExactTimestamp(conn.start)}</span>
              {closedClock && (
                <span style={{ color: "var(--text-muted)" }}>断开：{closedClock}</span>
              )}
            </div>
          </InspectorCard>

          {/* 2. Source Device / Container */}
          <InspectorCard
            icon={<Monitor size={12} />}
            title="源设备 / 容器"
            extra={
              srcTag ? (
                <span
                  className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                  style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                >
                  {srcTag}
                </span>
              ) : undefined
            }
          >
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 flex-wrap">
                {conn.isContainer ? (
                  <span
                    className="inline-flex items-center gap-1.5 font-semibold text-xs break-all"
                    style={{ color: "var(--text-primary)" }}
                  >
                    <DeviceIcon
                      iconUrl={conn.containerIconUrl}
                      alt=""
                      size={24}
                      fallback={<Box size={13} className="shrink-0" style={{ color: "var(--accent)" }} />}
                    />
                    <span>
                      {conn.containerHost} · {conn.containerName}
                    </span>
                  </span>
                ) : (
                  <span
                    className="inline-flex items-center gap-1.5 font-semibold text-xs break-all"
                    style={{ color: "var(--text-primary)" }}
                  >
                    <DeviceIcon iconUrl={conn.deviceIconUrl} alt="" size={24} />
                    <span>{conn.deviceName}</span>
                  </span>
                )}

                {conn.isContainer && conn.containerMode && (
                  <span
                    className="px-1.5 py-0 rounded text-[10px] mono"
                    style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                  >
                    {conn.containerMode}
                  </span>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="mono tabular-nums break-all" style={{ color: "var(--text-secondary)" }}>
                  源 IP：{conn.sourceIp || "-"}
                  {conn.isContainer && conn.deviceName && conn.deviceName !== conn.sourceIp
                    ? ` · 宿主机 ${conn.deviceName}`
                    : ""}
                </span>
                {conn.sourceIp && (
                  <button
                    type="button"
                    className="pg-conn-action-btn pg-conn-action-copy !w-6 !h-6 !rounded-md"
                    onClick={() => onCopy(conn.sourceIp, "源 IP")}
                    title={`复制源 IP ${conn.sourceIp}`}
                    aria-label="复制源 IP"
                  >
                    <Copy size={11} />
                  </button>
                )}
              </div>
            </div>
          </InspectorCard>

          {/* 3. Full Routing Chain */}
          <InspectorCard
            icon={<GitBranch size={12} />}
            title="完整代理链路"
            extra={
              conn.chainSplit.fullPath.length > 0 ? (
                <div className="flex items-center gap-1.5">
                  <span
                    className="mono text-[10px] px-1.5 py-0.5 rounded"
                    style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
                  >
                    {conn.chainSplit.fullPath.length} 跳
                  </span>
                  <span
                    className="text-[10px] font-semibold px-1.5 py-0.5 rounded"
                    style={exitPillStyle(conn.chainSplit.exitKind)}
                  >
                    {exitKindLabel(conn.chainSplit.exitKind)}
                  </span>
                </div>
              ) : undefined
            }
          >
            {conn.chainSplit.fullPath.length > 0 ? (
              <ol className="m-0 p-0 list-none space-y-1.5">
                {conn.chainSplit.fullPath.map((hop, idx) => {
                  const isExit = idx === conn.chainSplit.fullPath.length - 1;
                  return (
                    <li key={`${hop}-${idx}`} className="flex items-center gap-2 min-w-0">
                      <span
                        className="w-5 h-5 rounded-full inline-flex items-center justify-center mono text-[10px] font-semibold shrink-0"
                        style={
                          isExit
                            ? exitPillStyle(conn.chainSplit.exitKind)
                            : {
                                background: "var(--surface-2)",
                                color: "var(--text-muted)",
                                border: "1px solid var(--border)",
                              }
                        }
                      >
                        {idx + 1}
                      </span>
                      <div
                        className={`flex-1 min-w-0 px-2.5 py-1.5 rounded-lg text-[11.5px] leading-snug break-all flex items-center justify-between gap-2 ${
                          isExit ? "font-semibold" : "font-medium"
                        }`}
                        style={
                          isExit
                            ? exitPillStyle(conn.chainSplit.exitKind)
                            : {
                                background: "var(--surface-2)",
                                color: "var(--text-secondary)",
                                border: "1px solid var(--border)",
                              }
                        }
                      >
                        <span className="min-w-0 break-all">{hop}</span>
                        {isExit && (
                          <span className="text-[10px] opacity-85 shrink-0">最终出口</span>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ol>
            ) : (
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                无链路信息
              </div>
            )}
          </InspectorCard>

          {/* 4. Matched Rule & Full Payload */}
          <InspectorCard
            icon={<Route size={12} />}
            title="命中规则与完整载荷"
            extra={
              conn.rawRuleTitle ? (
                <button
                  type="button"
                  className="pg-conn-action-btn pg-conn-action-copy !w-6 !h-6 !rounded-md"
                  onClick={() => onCopy(conn.rawRuleTitle, "命中规则")}
                  title="复制命中规则"
                  aria-label="复制命中规则"
                >
                  <Copy size={11} />
                </button>
              ) : undefined
            }
          >
            <div className="space-y-2">
              <div className="flex items-start gap-1.5 flex-wrap">
                {conn.parsedRule.isFinal ? (
                  <span
                    className="inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold mono"
                    style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                  >
                    FINAL
                  </span>
                ) : (
                  conn.parsedRule.kind && (
                    <span
                      className="inline-block px-1.5 py-0.5 rounded text-[10px] uppercase mono shrink-0"
                      style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                    >
                      {conn.parsedRule.kind}
                    </span>
                  )
                )}
                <span
                  className="mono text-[11.5px] font-medium leading-snug break-all"
                  style={{ color: "var(--text-primary)" }}
                >
                  {conn.rawRuleTitle}
                </span>
              </div>

              {conn.rulePayload && (
                <div
                  className="rounded-lg px-2.5 py-1.5 text-[11px] mono break-all space-y-0.5"
                  style={{
                    background: "var(--surface-2)",
                    border: "1px solid var(--border)",
                    color: "var(--text-secondary)",
                  }}
                >
                  <div>规则：{conn.rule || "final"}</div>
                  <div>载荷：{conn.rulePayload}</div>
                </div>
              )}
            </div>
          </InspectorCard>

          {/* 5. Five-Tuple & Inbound / DNS Metadata */}
          <InspectorCard
            icon={<Network size={12} />}
            title="五元组与连接元数据"
            extra={
              <button
                type="button"
                className="pg-conn-action-btn pg-conn-action-copy !w-6 !h-6 !rounded-md"
                onClick={() => onCopy(fiveTuple, "五元组")}
                title="复制五元组"
                aria-label="复制五元组"
              >
                <Copy size={11} />
              </button>
            }
          >
            <div
              className="rounded-lg px-2.5 py-2 mono text-[11px] tabular-nums break-all"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
                color: "var(--text-primary)",
              }}
            >
              {fiveTuple}
            </div>

            <dl className="m-0 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px]">
              <div className="min-w-0">
                <dt className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  入站类型
                </dt>
                <dd className="m-0 mono break-all" style={{ color: "var(--text-primary)" }}>
                  {conn.metadata?.type || "-"}
                </dd>
              </div>
              <div className="min-w-0">
                <dt className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  DNS 模式
                </dt>
                <dd className="m-0 mono break-all" style={{ color: "var(--text-primary)" }}>
                  {conn.metadata?.dnsMode || "-"}
                </dd>
              </div>
              {conn.metadata?.processPath && (
                <div className="col-span-2 min-w-0">
                  <dt className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                    进程路径
                  </dt>
                  <dd className="m-0 mono break-all" style={{ color: "var(--text-primary)" }}>
                    {conn.metadata.processPath}
                  </dd>
                </div>
              )}
              <div className="col-span-2 min-w-0 pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
                <dt className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                  连接 ID
                </dt>
                <dd className="m-0 mono text-[10.5px] break-all" style={{ color: "var(--text-muted)" }}>
                  {conn.id}
                </dd>
              </div>
            </dl>
          </InspectorCard>
        </div>
      </aside>
    </>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(drawer, document.body);
  }
  return drawer;
}
