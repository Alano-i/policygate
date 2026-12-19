import { useEffect, useId, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import {
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  LifeBuoy,
  Network,
  RotateCcw,
  Router,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import type { DeploymentMode, DnsProvider } from "../types";
import { copyToClipboard } from "../utils/settingsMeta";
import {
  AIO_TO_SPLIT_MIGRATION_STEPS,
  OFFLINE_TRIAGE_CARDS,
  ROUTER_GUIDES,
  TOPOLOGY_MODES,
  ZERO_DROP_PANEL_BUILD_UPGRADE_CMD,
  ZERO_DROP_PANEL_UPGRADE_CMD,
  deriveGuideNetworkInfo,
  formatDnsSummary,
  mapDeploymentToGuideMode,
  renderGuideTemplate,
  type GuideNetworkMode,
  type RouterPlatformId,
} from "../utils/networkingGuideData";
import { NetworkingTopologySvg, RouterMiniDiagramSvg } from "./NetworkingTopologySvg";

export interface NetworkingGuideModalProps {
  open: boolean;
  onClose: () => void;
  deploymentMode?: DeploymentMode | string | null;
  embeddedGateway?: boolean | null;
  subBaseUrl?: string | null;
  dnsProvider?: DnsProvider | string | null;
  aghConfigured?: boolean;
  initialTab?: GuideTabId;
}

export type GuideTabId = "topology" | "routers" | "rescue";

function CopyCommandBlock({
  label,
  code,
  copiedKey,
  itemKey,
  onCopy,
}: {
  label?: string;
  code: string;
  copiedKey: string | null;
  itemKey: string;
  onCopy: (key: string, text: string) => void;
}) {
  const isCopied = copiedKey === itemKey;
  return (
    <div
      className="rounded-lg overflow-hidden"
      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
    >
      <div
        className="flex items-center justify-between gap-2 px-3 py-1.5 text-[11px]"
        style={{ background: "var(--surface-2)", borderBottom: "1px solid var(--border)" }}
      >
        <span className="inline-flex items-center gap-1.5 font-medium truncate" style={{ color: "var(--text-secondary)" }}>
          <Terminal size={12} className="shrink-0" />
          <span className="truncate">{label || "命令"}</span>
        </span>
        <button
          type="button"
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium cursor-pointer shrink-0 transition"
          style={{
            background: isCopied ? "var(--good-soft)" : "var(--surface-1)",
            color: isCopied ? "var(--good-ink)" : "var(--text-secondary)",
            border: `1px solid ${isCopied ? "var(--good)" : "var(--border)"}`,
          }}
          onClick={() => onCopy(itemKey, code)}
        >
          {isCopied ? <Check size={11} /> : <Copy size={11} />}
          {isCopied ? "已复制" : "复制"}
        </button>
      </div>
      <pre
        className="m-0 p-3 text-[11.5px] leading-relaxed mono overflow-x-auto whitespace-pre"
        style={{ color: "var(--text-primary)" }}
      >
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function NetworkingGuideModal({
  open,
  onClose,
  deploymentMode,
  embeddedGateway,
  subBaseUrl,
  dnsProvider,
  aghConfigured,
  initialTab = "topology",
}: NetworkingGuideModalProps) {
  const titleId = useId();
  const activeRuntimeMode = useMemo(
    () => mapDeploymentToGuideMode(deploymentMode),
    [deploymentMode]
  );

  const [tab, setTab] = useState<GuideTabId>(initialTab);
  const [selectedMode, setSelectedMode] = useState<GuideNetworkMode>(
    activeRuntimeMode || "pbr_return"
  );
  const [selectedRouterId, setSelectedRouterId] = useState<RouterPlatformId>("unifi");
  const [variantByRouter, setVariantByRouter] = useState<Record<string, number>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setTab(initialTab);
    if (activeRuntimeMode) {
      setSelectedMode(activeRuntimeMode);
    }
  }, [open, initialTab, activeRuntimeMode]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
    };
  }, [open, onClose]);

  const net = useMemo(() => {
    const windowHostname =
      typeof window !== "undefined" ? window.location.hostname : "";
    return deriveGuideNetworkInfo({ windowHostname, subBaseUrl });
  }, [subBaseUrl]);

  const dnsSummary = useMemo(
    () => formatDnsSummary({ dnsProvider, aghConfigured }),
    [dnsProvider, aghConfigured]
  );

  const selectedModeSpec = useMemo(
    () => TOPOLOGY_MODES.find((m) => m.id === selectedMode) || TOPOLOGY_MODES[2],
    [selectedMode]
  );

  const selectedRouter = useMemo(
    () => ROUTER_GUIDES.find((r) => r.id === selectedRouterId) || ROUTER_GUIDES[0],
    [selectedRouterId]
  );

  const variantIndex = Math.min(
    variantByRouter[selectedRouter.id] ?? (activeRuntimeMode === "pbr_return" && selectedRouter.variants.length > 1 && selectedRouter.variants[1].id === "pbr_return" ? 1 : 0),
    selectedRouter.variants.length - 1
  );
  const selectedVariant = selectedRouter.variants[variantIndex] || selectedRouter.variants[0];

  const handleCopy = (key: string, text: string) => {
    void copyToClipboard(text).then(() => {
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    });
  };

  if (!open) return null;

  const dialog = (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-2.5 sm:p-4 pg-modal-backdrop"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="pp-card pg-modal-panel w-full max-w-4xl max-h-[92vh] flex flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div
          className="flex items-start sm:items-center justify-between gap-3 px-4 sm:px-5 py-3.5 shrink-0"
          style={{ borderBottom: "1px solid var(--border)" }}
        >
          <div className="min-w-0 space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <BookOpen size={17} style={{ color: "var(--accent)" }} className="shrink-0" />
              <h2 id={titleId} className="font-semibold text-[15px] sm:text-base m-0">
                组网与排障手册
              </h2>
              <span
                className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
              >
                纯离线内置
              </span>
              {typeof embeddedGateway === "boolean" && (
                <span
                  className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                  style={{
                    background: embeddedGateway ? "var(--chip)" : "var(--accent-soft)",
                    color: embeddedGateway ? "var(--text-secondary)" : "var(--accent)",
                  }}
                >
                  {embeddedGateway ? "AIO" : "分离部署"}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2 flex-wrap text-[11px]" style={{ color: "var(--text-muted)" }}>
              <span>
                目标网关 IP：<span className="mono font-medium" style={{ color: "var(--text-secondary)" }}>{net.gatewayIp}</span>
                {net.detectedFromHost
                  ? "（识别自当前地址；主路由与网段为推断示例）"
                  : net.transitOverlapFallback
                  ? "（示例值，避免与中转网段 10.0.0.0/24 冲突）"
                  : "（示例）"}
              </span>
              <span>·</span>
              <span>DNS：{dnsSummary}</span>
            </div>
          </div>

          <button
            type="button"
            className="pp-btn !p-1.5 shrink-0"
            onClick={onClose}
            aria-label="关闭组网手册"
          >
            <X size={16} />
          </button>
        </div>

        {/* Top Tabs */}
        <div
          className="flex items-center gap-1.5 px-4 sm:px-5 py-2.5 overflow-x-auto shrink-0"
          style={{ background: "var(--surface-2)", borderBottom: "1px solid var(--border)" }}
          role="tablist"
          aria-label="手册章节"
        >
          {(
            [
              { id: "topology", label: "拓扑与模式", icon: <Network size={14} /> },
              { id: "routers", label: "路由器配置", icon: <Router size={14} /> },
              { id: "rescue", label: "断网自救与升级", icon: <LifeBuoy size={14} /> },
            ] as const
          ).map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setTab(item.id)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer whitespace-nowrap transition shrink-0"
                style={{
                  background: active ? "var(--accent)" : "var(--surface-1)",
                  color: active ? "#ffffff" : "var(--text-secondary)",
                  border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                }}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>

        {/* Scrollable Body */}
        <div className="p-4 sm:p-5 overflow-y-auto space-y-4 min-h-0">
          {/* ==================== TAB 1: TOPOLOGY & MODES ==================== */}
          {tab === "topology" && (
            <div className="space-y-4">
              {/* Runtime summary strip */}
              <div
                className="rounded-xl p-3 flex flex-wrap items-center justify-between gap-2 text-xs"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <div className="flex items-center gap-2 flex-wrap">
                  <span style={{ color: "var(--text-secondary)" }}>当前运行态：</span>
                  <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                    {activeRuntimeMode
                      ? TOPOLOGY_MODES.find((m) => m.id === activeRuntimeMode)?.shortTitle
                      : "未连接 / 离线预览"}
                  </span>
                  {typeof embeddedGateway === "boolean" && (
                    <span
                      className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{
                        background: embeddedGateway ? "var(--chip)" : "var(--accent-soft)",
                        color: embeddedGateway ? "var(--text-secondary)" : "var(--accent)",
                      }}
                    >
                      {embeddedGateway ? "AIO" : "分离部署"}
                    </span>
                  )}
                </div>
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  DNS 引擎：{dnsSummary}
                </span>
              </div>

              {/* 3 Mode Selector Cards */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                {TOPOLOGY_MODES.map((m) => {
                  const selected = selectedMode === m.id;
                  const isLive = activeRuntimeMode === m.id;
                  return (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => setSelectedMode(m.id)}
                      className="rounded-xl p-3 text-left cursor-pointer transition space-y-1.5"
                      style={{
                        background: selected ? "var(--accent-soft)" : "var(--surface-1)",
                        border: `1.5px solid ${selected ? "var(--accent)" : "var(--border)"}`,
                      }}
                    >
                      <div className="flex items-center justify-between gap-1.5 flex-wrap">
                        <span
                          className="text-xs font-semibold"
                          style={{ color: selected ? "var(--accent)" : "var(--text-primary)" }}
                        >
                          {m.shortTitle}
                        </span>
                        <div className="flex items-center gap-1">
                          {isLive && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                              style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                            >
                              当前运行中
                            </span>
                          )}
                          <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                            style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                          >
                            {m.badge}
                          </span>
                        </div>
                      </div>
                      <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                        {renderGuideTemplate(m.summary, net)}
                      </p>
                    </button>
                  );
                })}
              </div>

              {/* Interactive SVG Topology Diagram */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2 flex-wrap text-xs">
                  <span className="font-semibold">{selectedModeSpec.title}</span>
                  <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    影响面：{selectedModeSpec.blastRadius}
                  </span>
                </div>
                <NetworkingTopologySvg mode={selectedModeSpec.id} net={net} />
                <div className="text-[11px] px-1" style={{ color: "var(--text-secondary)" }}>
                  流量路径：{renderGuideTemplate(selectedModeSpec.trafficPath, net)}
                </div>
              </div>

              {/* Pros / Cons & Env Hint */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div
                  className="rounded-xl p-3.5 space-y-2"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <div className="font-semibold flex items-center gap-1.5" style={{ color: "var(--good-ink)" }}>
                    <CheckCircle2 size={14} /> 优势
                  </div>
                  <ul className="m-0 pl-4 space-y-1 text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
                    {selectedModeSpec.pros.map((item, idx) => (
                      <li key={idx}>{renderGuideTemplate(item, net)}</li>
                    ))}
                  </ul>
                </div>

                <div
                  className="rounded-xl p-3.5 space-y-2"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                >
                  <div className="font-semibold flex items-center gap-1.5" style={{ color: "var(--warning-ink)" }}>
                    <AlertTriangle size={14} /> 注意事项
                  </div>
                  <ul className="m-0 pl-4 space-y-1 text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
                    {selectedModeSpec.cons.map((item, idx) => (
                      <li key={idx}>{renderGuideTemplate(item, net)}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div
                className="rounded-xl p-3 text-xs flex flex-wrap items-center justify-between gap-2"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    适用场景：{selectedModeSpec.bestFor}
                  </div>
                  <div className="mono text-[11px] break-all" style={{ color: "var(--text-primary)" }}>
                    {renderGuideTemplate(selectedModeSpec.envHint, net)}
                  </div>
                </div>
                {selectedModeSpec.id !== "client_only" && (
                  <button
                    type="button"
                    className="pp-btn text-xs shrink-0"
                    onClick={() => setTab("routers")}
                  >
                    <Router size={13} /> 查看对应路由器步骤
                  </button>
                )}
              </div>
            </div>
          )}

          {/* ==================== TAB 2: PER-ROUTER CONFIG ==================== */}
          {tab === "routers" && (
            <div className="space-y-4">
              {/* 6-Router Segmented Selector */}
              <div className="flex flex-wrap gap-1.5" role="group" aria-label="选择路由器平台">
                {ROUTER_GUIDES.map((r) => {
                  const active = r.id === selectedRouter.id;
                  return (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() => setSelectedRouterId(r.id)}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer transition"
                      style={{
                        background: active ? "var(--accent-soft)" : "var(--surface-1)",
                        color: active ? "var(--accent)" : "var(--text-secondary)",
                        border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
                      }}
                    >
                      {r.shortName}
                    </button>
                  );
                })}
              </div>

              {/* Router header + sub-mode toggle */}
              <div
                className="rounded-xl p-3.5 space-y-3"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold m-0">{selectedRouter.name}</h3>
                    <p className="text-[11.5px] m-0 mt-0.5" style={{ color: "var(--text-secondary)" }}>
                      {selectedRouter.tagline}
                    </p>
                  </div>
                  {selectedRouter.variants.length > 1 && (
                    <div
                      className="inline-flex items-center p-0.5 rounded-lg gap-0.5 shrink-0"
                      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                    >
                      {selectedRouter.variants.map((v, idx) => {
                        const active = idx === variantIndex;
                        return (
                          <button
                            key={v.id}
                            type="button"
                            onClick={() =>
                              setVariantByRouter((prev) => ({ ...prev, [selectedRouter.id]: idx }))
                            }
                            className="px-2.5 py-1 rounded-md text-[11px] font-medium cursor-pointer transition"
                            style={{
                              background: active ? "var(--accent)" : "transparent",
                              color: active ? "#ffffff" : "var(--text-secondary)",
                              border: "none",
                            }}
                          >
                            {v.label}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Mini Diagram */}
                <RouterMiniDiagramSvg kind={selectedVariant.diagramKind} net={net} />

                <p className="text-xs m-0" style={{ color: "var(--text-secondary)" }}>
                  {renderGuideTemplate(selectedVariant.summary, net)}
                </p>
              </div>

              {/* PolicyGate-side .env parameters */}
              <CopyCommandBlock
                label="PolicyGate 宿主机匹配参数（.env.stack / .env.aio）"
                code={renderGuideTemplate(selectedVariant.envSnippet, net)}
                copiedKey={copiedKey}
                itemKey={`env-${selectedRouter.id}-${selectedVariant.id}`}
                onCopy={handleCopy}
              />

              {/* Numbered Steps */}
              <div className="space-y-2">
                <div className="text-xs font-semibold">路由器端配置步骤</div>
                <ol className="m-0 pl-0 list-none space-y-2">
                  {selectedVariant.steps.map((step, i) => (
                    <li
                      key={i}
                      className="rounded-xl p-3 flex items-start gap-2.5"
                      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                    >
                      <span
                        className="w-5 h-5 rounded-full inline-flex items-center justify-center text-[11px] font-semibold shrink-0 mt-0.5"
                        style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                      >
                        {i + 1}
                      </span>
                      <div className="min-w-0 space-y-1">
                        <div className="text-xs font-semibold">{step.title}</div>
                        {step.menuPath && (
                          <div
                            className="inline-block px-2 py-0.5 rounded text-[10.5px] mono break-all"
                            style={{ background: "var(--surface-2)", color: "var(--accent)" }}
                          >
                            {step.menuPath}
                          </div>
                        )}
                        <p className="text-[11.5px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                          {renderGuideTemplate(step.detail, net)}
                        </p>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>

              {/* Optional Router CLI Commands */}
              {selectedVariant.commands && selectedVariant.commands.length > 0 && (
                <div className="space-y-2.5">
                  {selectedVariant.commands.map((c, idx) => (
                    <CopyCommandBlock
                      key={idx}
                      label={c.label}
                      code={renderGuideTemplate(c.code, net)}
                      copiedKey={copiedKey}
                      itemKey={`cli-${selectedRouter.id}-${selectedVariant.id}-${idx}`}
                      onCopy={handleCopy}
                    />
                  ))}
                </div>
              )}

              {/* Verification Checklist */}
              <CopyCommandBlock
                label="3 步快速验收命令"
                code={renderGuideTemplate(selectedVariant.verifyCommands, net)}
                copiedKey={copiedKey}
                itemKey={`verify-${selectedRouter.id}-${selectedVariant.id}`}
                onCopy={handleCopy}
              />

              {/* Pitfall & 1-Step Rollback */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div
                  className="rounded-xl p-3.5 space-y-1.5"
                  style={{
                    background: "var(--warning-soft)",
                    border: "1px solid var(--warning)",
                    color: "var(--warning-ink)",
                  }}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <AlertTriangle size={14} className="shrink-0" /> 常见避坑提示
                  </div>
                  <p className="m-0 text-[11.5px] leading-relaxed">
                    {renderGuideTemplate(selectedVariant.pitfall, net)}
                  </p>
                </div>

                <div
                  className="rounded-xl p-3.5 space-y-1.5"
                  style={{
                    background: "var(--good-soft)",
                    border: "1px solid var(--good)",
                    color: "var(--good-ink)",
                  }}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <RotateCcw size={14} className="shrink-0" /> 一步紧急回滚
                  </div>
                  <p className="m-0 text-[11.5px] leading-relaxed">
                    {renderGuideTemplate(selectedVariant.rollback, net)}
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* ==================== TAB 3: OFFLINE RESCUE & UPGRADE ==================== */}
          {tab === "rescue" && (
            <div className="space-y-4">
              {/* 4 Offline Triage Cards */}
              <div className="space-y-2.5">
                <div className="text-xs font-semibold flex items-center gap-1.5">
                  <ShieldAlert size={14} style={{ color: "var(--critical-ink)" }} />
                  断网 3 分钟离线自救清单（无需外网与 AI）
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {OFFLINE_TRIAGE_CARDS.map((card) => {
                    const accentBg =
                      card.severity === "critical"
                        ? "var(--critical-soft)"
                        : card.severity === "warning"
                        ? "var(--warning-soft)"
                        : "var(--accent-soft)";
                    const accentFg =
                      card.severity === "critical"
                        ? "var(--critical-ink)"
                        : card.severity === "warning"
                        ? "var(--warning-ink)"
                        : "var(--accent)";
                    return (
                      <div
                        key={card.id}
                        className="rounded-xl p-3.5 space-y-2.5 flex flex-col"
                        style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold">{card.title}</span>
                          <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                            style={{ background: accentBg, color: accentFg }}
                          >
                            {card.severity === "critical"
                              ? "紧急"
                              : card.severity === "warning"
                              ? "排障"
                              : "控制面"}
                          </span>
                        </div>
                        <p className="text-[11px] m-0" style={{ color: "var(--text-secondary)" }}>
                          现象：{card.symptom}
                        </p>
                        <div className="space-y-1.5">
                          {card.checks.map((chk, idx) => (
                            <CopyCommandBlock
                              key={idx}
                              label={chk.label}
                              code={renderGuideTemplate(chk.cmd, net)}
                              copiedKey={copiedKey}
                              itemKey={`triage-${card.id}-${idx}`}
                              onCopy={handleCopy}
                            />
                          ))}
                        </div>
                        <div className="text-[11px] space-y-1" style={{ color: "var(--text-secondary)" }}>
                          <div className="font-semibold" style={{ color: "var(--text-primary)" }}>
                            常见根因：
                          </div>
                          <ul className="m-0 pl-4 space-y-0.5">
                            {card.causes.map((c, idx) => (
                              <li key={idx}>{renderGuideTemplate(c, net)}</li>
                            ))}
                          </ul>
                        </div>
                        <div
                          className="rounded-lg p-2.5 text-[11px] leading-relaxed mt-auto"
                          style={{
                            background: "var(--surface-1)",
                            border: "1px solid var(--border)",
                            color: "var(--text-primary)",
                          }}
                        >
                          <span className="font-semibold" style={{ color: "var(--good-ink)" }}>
                            恢复措施：
                          </span>
                          {renderGuideTemplate(card.recovery, net)}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Zero-Drop Panel-Only Upgrade */}
              <div
                className="rounded-xl p-4 space-y-3"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="text-xs font-semibold">
                    双容器分离部署：无断流仅升级控制面（panel）
                  </div>
                  <span
                    className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    分离部署
                  </span>
                </div>
                <p className="text-[11.5px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  数据面 <code className="mono">gateway</code>（含内置 <code className="mono">:53</code> DNS）不依赖 <code className="mono">panel</code>。升级控制面时<strong>务必保留</strong> <code className="mono">--env-file .env.stack</code> 及原有自定义 <code className="mono">-f</code> 覆盖文件（避免丢失 <code className="mono">ADMIN_TOKEN</code>、端口绑定与镜像版本），全屋连接与 DNS 零中断：
                </p>
                <CopyCommandBlock
                  label="拉取 GHCR 预构建镜像并无断流重建 panel（若 .env.stack 已设 PANEL_IMAGE 可省去前缀）"
                  code={ZERO_DROP_PANEL_UPGRADE_CMD}
                  copiedKey={copiedKey}
                  itemKey="upgrade-panel-only"
                  onCopy={handleCopy}
                />
                <CopyCommandBlock
                  label="本地源码构建并无断流重建 panel（带 .env.stack）"
                  code={ZERO_DROP_PANEL_BUILD_UPGRADE_CMD}
                  copiedKey={copiedKey}
                  itemKey="upgrade-panel-build"
                  onCopy={handleCopy}
                />
                <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                  存量 3+1（带外接 AdGuard Home）用户升级新版 stack 时二选一：继续使用 AGH 请在启动命令追加 <code className="mono">--profile agh</code>；精简为双容器内置 DNS 请先停止旧 <code className="mono">dns</code> 容器释放 :53，设 <code className="mono">GATEWAY_BUILTIN_DNS_ENABLED=1</code> 并清空 <code className="mono">AGH_URL</code> 与面板 AGH 配置。
                </div>
              </div>

              {/* AIO -> 2-Container Split Lossless Migration */}
              <div
                className="rounded-xl p-4 space-y-3"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              >
                <div className="text-xs font-semibold">
                  单容器 AIO 无损迁移至双容器分离部署（保留 ./data 与 ./secrets）
                </div>
                <div className="space-y-2.5">
                  {AIO_TO_SPLIT_MIGRATION_STEPS.map((step, idx) => (
                    <div
                      key={idx}
                      className="rounded-lg p-3 space-y-2"
                      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                    >
                      <div className="text-xs font-semibold">{step.title}</div>
                      <p className="text-[11.5px] m-0" style={{ color: "var(--text-secondary)" }}>
                        {step.detail}
                      </p>
                      {step.cmd && (
                        <CopyCommandBlock
                          label="执行命令"
                          code={step.cmd}
                          copiedKey={copiedKey}
                          itemKey={`migrate-${idx}`}
                          onCopy={handleCopy}
                        />
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(dialog, document.body);
  }
  return dialog;
}
