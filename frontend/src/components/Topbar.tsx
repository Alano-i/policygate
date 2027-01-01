import React, { useEffect, useRef, useState } from "react";
import { AlertTriangle, Code2, Globe, HelpCircle, Moon, Route, Search, Settings, Sun, ArrowRight, Plus } from "lucide-react";
import { api } from "../api/client";
import type { DomainTestResponse } from "../types";
import {
  areClientsConsistent,
  formatPrecedingSummary,
  getClientsMap,
  getDecisionMeta,
  getDisplayChain,
  getGuardedSourceGuidance,
  normalizeMatchDetailText,
} from "../utils/domainTest";
import { normalizeTraceTarget } from "../utils/traceTarget";
import type { TopbarHaIndicator } from "../utils/haCluster";
import { BrandLogo } from "./BrandLogo";
import { Modal } from "./Modal";
import { ModeSwitch, type ModeControl } from "./ModeSwitch";
import { RouteTraceForm } from "./RouteTraceCard";

type TopbarSearchMode = "domain" | "route";

interface TopbarProps {
  modeControl: ModeControl;
  dirty: boolean;
  hasLive: boolean;
  liveShortSha?: string;
  haIndicator?: TopbarHaIndicator | null;
  dark: boolean;
  hideQuickSearch?: boolean;
  routeTraceEnabled?: boolean;
  mobileActionsInBottomNav?: boolean;
  externalTraceOpenKey?: number;
  onToggleTheme: () => void;
  onJumpQuickAdd: (domain: string) => void;
  onGoDashboard: () => void;
  onGoPublish: () => void;
  onLogout?: () => void;
  onGoSettings?: () => void;
  onOpenGuide?: () => void;
}

export function Topbar({
  modeControl,
  dirty,
  hasLive,
  liveShortSha,
  haIndicator,
  dark,
  hideQuickSearch = false,
  routeTraceEnabled = false,
  mobileActionsInBottomNav = false,
  externalTraceOpenKey = 0,
  onToggleTheme,
  onJumpQuickAdd,
  onGoDashboard,
  onGoPublish,
  onLogout,
  onGoSettings,
  onOpenGuide,
}: TopbarProps) {
  const [barMode, setBarMode] = useState<TopbarSearchMode>("domain");
  const [focused, setFocused] = useState(false);
  const [query, setQuery] = useState("");
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<DomainTestResponse | null>(null);
  const [err, setErr] = useState("");
  const [traceModalOpen, setTraceModalOpen] = useState(false);
  const [traceTarget, setTraceTarget] = useState("");
  const [traceRunKey, setTraceRunKey] = useState(0);

  const searchBoxRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const lastExternalTraceKeyRef = useRef(externalTraceOpenKey);

  const effectiveMode: TopbarSearchMode = routeTraceEnabled ? barMode : "domain";
  const trimmedQuery = query.trim();
  const normalizedTarget = normalizeTraceTarget(trimmedQuery);
  const popoverOpen = (routeTraceEnabled && focused) || Boolean(result) || Boolean(err);

  const closePopover = () => {
    setFocused(false);
    setResult(null);
    setErr("");
    inputRef.current?.blur();
  };

  useEffect(() => {
    if (!routeTraceEnabled) {
      setBarMode("domain");
      setFocused(false);
      setTraceModalOpen(false);
    }
  }, [routeTraceEnabled]);

  // Close unified spotlight / domain-hit popover on Escape, outside click, or focus leaving searchBox
  useEffect(() => {
    if (!popoverOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (searchBoxRef.current && !searchBoxRef.current.contains(event.target as Node)) {
        closePopover();
      }
    };
    const handleFocusIn = (event: FocusEvent) => {
      if (searchBoxRef.current && !searchBoxRef.current.contains(event.target as Node)) {
        setFocused(false);
        setResult(null);
        setErr("");
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closePopover();
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("focusin", handleFocusIn);
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("focusin", handleFocusIn);
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [popoverOpen]);

  // Close trace modal on Escape when no top-layer <dialog> (e.g. share modal) is open above it
  useEffect(() => {
    if (!traceModalOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      if (document.querySelector("dialog[open]")) return;
      setTraceModalOpen(false);
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [traceModalOpen]);

  const openTraceModal = (rawTarget: string) => {
    const cleaned = normalizeTraceTarget(rawTarget);
    closePopover();
    setTraceTarget(cleaned);
    setTraceRunKey((prev) => (cleaned ? prev + 1 : 0));
    setTraceModalOpen(true);
  };

  useEffect(() => {
    if (externalTraceOpenKey === lastExternalTraceKeyRef.current) return;
    lastExternalTraceKeyRef.current = externalTraceOpenKey;
    if (routeTraceEnabled && externalTraceOpenKey > 0) {
      openTraceModal("");
    }
  }, [externalTraceOpenKey, routeTraceEnabled]);

  const switchBarMode = (nextMode: TopbarSearchMode) => {
    setBarMode(nextMode);
    setErr("");
    if (nextMode === "route") {
      setResult(null);
    }
    setFocused(true);
    inputRef.current?.focus();
  };

  const runDomainTest = async (rawQuery: string) => {
    const target = rawQuery.trim();
    if (!target || testing) return;
    if (routeTraceEnabled && barMode !== "domain") {
      setBarMode("domain");
    }
    setTesting(true);
    setErr("");
    try {
      const res = await api.testDomain(target);
      setResult(res);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
      setResult(null);
    } finally {
      setTesting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (effectiveMode === "route") {
      const cleaned = normalizeTraceTarget(query);
      if (!cleaned) return;
      setQuery(cleaned);
      openTraceModal(cleaned);
      return;
    }

    await runDomainTest(query);
  };

  const canSubmit =
    effectiveMode === "route" ? Boolean(normalizedTarget) : Boolean(trimmedQuery) && !testing;

  const placeholder = !routeTraceEnabled
    ? "快速测域名 / 粘贴 URL 回车..."
    : effectiveMode === "route"
      ? "输入公网 IP 或域名，回车追踪去程..."
      : "测域名分流或追踪去程...";

  const inputAriaLabel = !routeTraceEnabled
    ? "快速测域名或粘贴 URL"
    : effectiveMode === "route"
      ? "输入公网 IP 或域名追踪去程"
      : "测域名分流或追踪去程";

  const mobileHiddenBtnClass = mobileActionsInBottomNav ? "!hidden md:!inline-flex" : "";

  return (
    <>
      <header
        className="sticky top-0 z-30 flex items-center justify-between gap-2 sm:gap-3 px-3 sm:px-4 md:px-5 w-full max-w-full pg-topbar pg-glass-bar"
        style={{ borderBottom: "1px solid var(--border)" }}
      >
        <div className="flex items-center gap-2 min-w-0 shrink-0">
          <BrandLogo size={22} />
          <span className="font-semibold text-[15px] tracking-tight whitespace-nowrap">PolicyGate</span>
          <span className="hidden xl:inline text-xs whitespace-nowrap" style={{ color: "var(--text-muted)" }}>
            统一网关控制与策略中心
          </span>
        </div>

        {/* Desktop quick tester: clean single pp-input at rest; spotlight mode popover on focus */}
        {!hideQuickSearch && (
          <div
            ref={searchBoxRef}
            className="hidden md:flex min-w-0 relative flex-1 max-w-md xl:max-w-lg 2xl:max-w-2xl mx-auto"
          >
            <form
              onSubmit={handleSubmit}
              data-testid="topbar-search-form"
              className="flex items-center w-full"
            >
              {effectiveMode === "route" ? (
                <Route
                  size={14}
                  className="absolute left-2.5 pointer-events-none"
                  style={{ color: "var(--accent)" }}
                />
              ) : (
                <Search
                  size={14}
                  className="absolute left-2.5 pointer-events-none"
                  style={{ color: "var(--text-muted)" }}
                />
              )}
              <input
                ref={inputRef}
                type="text"
                data-testid="topbar-omni-input"
                className="pp-input w-full !pl-8 !pr-16 !py-1.5 text-xs"
                placeholder={placeholder}
                aria-label={inputAriaLabel}
                value={query}
                onFocus={() => setFocused(true)}
                onClick={() => setFocused(true)}
                onChange={(e) => {
                  setQuery(e.target.value);
                  if (result) setResult(null);
                  if (err) setErr("");
                }}
                autoComplete="off"
                spellCheck={false}
              />
              <button
                type="submit"
                data-testid="topbar-omni-submit"
                disabled={!canSubmit}
                onMouseDown={(e) => e.preventDefault()}
                className="absolute right-1 px-2 py-0.5 rounded text-xs font-medium cursor-pointer disabled:cursor-not-allowed"
                style={{
                  background: canSubmit ? "var(--accent-soft)" : "var(--surface-2)",
                  color: canSubmit ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                {effectiveMode === "route" ? "追踪" : testing ? "..." : "测试"}
              </button>
            </form>

            {popoverOpen && (
              <div
                data-testid={result || err ? "topbar-domain-popover" : "topbar-focus-popover"}
                className="pp-card pg-modal-panel absolute left-0 lg:left-1/2 lg:-translate-x-1/2 w-full md:min-w-[min(34rem,calc(100vw-2rem))] max-w-[calc(100vw-2rem)] top-[calc(100%+8px)] z-40 text-xs overflow-hidden"
                style={{
                  background: "var(--surface-1)",
                  borderColor:
                    result || err
                      ? "var(--accent)"
                      : "color-mix(in srgb, var(--accent) 26%, var(--border))",
                }}
              >
                {routeTraceEnabled && (
                  <div
                    className="flex items-center justify-between gap-2 px-2.5 py-2"
                    style={{ borderBottom: "1px solid var(--grid)" }}
                  >
                    <div
                      role="group"
                      aria-label="快捷测试模式"
                      className="inline-flex items-center p-0.5 rounded-lg"
                      style={{
                        background: "var(--surface-2)",
                        border: "1px solid color-mix(in srgb, var(--border) 78%, transparent)",
                      }}
                    >
                      {(
                        [
                          { id: "domain", label: "分流测试", Icon: Search },
                          { id: "route", label: "去程路由", Icon: Route },
                        ] as const
                      ).map(({ id, label, Icon }) => {
                        const active = effectiveMode === id;
                        return (
                          <button
                            key={id}
                            type="button"
                            aria-pressed={active}
                            data-testid={`topbar-mode-${id}`}
                            onMouseDown={(e) => e.preventDefault()}
                            onClick={() => switchBarMode(id)}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[6px] text-[11px] leading-tight whitespace-nowrap cursor-pointer transition"
                            style={
                              active
                                ? {
                                    background: "var(--accent-soft)",
                                    color: "var(--accent)",
                                    fontWeight: 600,
                                    boxShadow:
                                      "inset 0 0 0 1px color-mix(in srgb, var(--accent) 26%, transparent)",
                                  }
                                : {
                                    background: "transparent",
                                    color: "var(--text-secondary)",
                                    fontWeight: 500,
                                  }
                            }
                          >
                            <Icon size={12} />
                            <span>{label}</span>
                          </button>
                        );
                      })}
                    </div>

                    <span
                      className="mono text-[10px] px-1.5 py-0.5 rounded shrink-0 select-none"
                      style={{
                        background: "var(--surface-2)",
                        color: "var(--text-muted)",
                        border: "1px solid var(--border)",
                      }}
                    >
                      ESC
                    </span>
                  </div>
                )}

                {err ? (
                  <div
                    className="flex items-center justify-between gap-2 p-3"
                    style={{ color: "var(--critical-ink)" }}
                  >
                    <span className="min-w-0 break-words">{err}</span>
                    <button
                      type="button"
                      className="pp-btn !py-0.5 !px-2 text-xs shrink-0"
                      onClick={closePopover}
                    >
                      关闭
                    </button>
                  </div>
                ) : result ? (
                  (() => {
                    const meta = getDecisionMeta(result);
                    const displayChain = getDisplayChain(result);
                    const precedingSummary = formatPrecedingSummary(result);
                    const clients = getClientsMap(result);
                    const showClients =
                      Boolean(clients) &&
                      (!areClientsConsistent(result) ||
                        meta.source === "native" ||
                        meta.isConditional ||
                        meta.isUncertain);
                    const badgeStyle =
                      meta.tone === "good"
                        ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                        : { background: "var(--warning-soft)", color: "var(--warning-ink)" };
                    return (
                      <div className="p-3 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                            <span className="mono font-semibold truncate">{result.domain}</span>
                            <span
                              className="px-1.5 py-0.5 rounded-full text-[10px] font-medium shrink-0"
                              style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                            >
                              草稿静态模拟 · 规则模式
                            </span>
                            <span
                              className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
                              style={badgeStyle}
                            >
                              {meta.label}
                            </span>
                          </div>
                          <button
                            type="button"
                            className="pg-inline-action pg-inline-action-muted text-xs cursor-pointer shrink-0"
                            style={{ color: "var(--text-muted)" }}
                            onClick={closePopover}
                          >
                            收起
                          </button>
                        </div>

                        {meta.isUncertain ? (
                          <div className="space-y-1.5">
                            <div
                              className="rounded-lg px-2.5 py-1.5 flex items-start gap-1.5 text-[11px]"
                              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                            >
                              <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                              <span className="min-w-0 break-words">{precedingSummary}</span>
                            </div>
                            {meta.possibleFinal && (
                              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                若前置条件均未命中，预计兜底走{" "}
                                <span className="mono font-semibold" style={{ color: "var(--text-primary)" }}>
                                  {meta.possibleFinalChain.length > 0
                                    ? meta.possibleFinalChain.join(" → ")
                                    : meta.possibleFinal}
                                </span>
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="space-y-1.5">
                            <div className="flex flex-wrap items-center gap-1">
                              {meta.sourceBadge && (
                                <span
                                  className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                                  style={{
                                    background:
                                      meta.source === "native" ? "var(--accent-soft)" : "var(--surface-2)",
                                    color:
                                      meta.source === "native" ? "var(--accent)" : "var(--text-secondary)",
                                  }}
                                >
                                  {meta.sourceBadge}
                                </span>
                              )}
                              <span className="pp-chip">
                                {result.matched_rule?.ident || "兜底 FINAL"}
                              </span>
                              <ArrowRight size={12} style={{ color: "var(--text-muted)" }} />
                              <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                预计出口
                              </span>
                              {displayChain.map((c, i) => (
                                <React.Fragment key={`${c}-${i}`}>
                                  {i > 0 && <ArrowRight size={11} style={{ color: "var(--text-muted)" }} />}
                                  <span
                                    className={`pp-chip ${i === displayChain.length - 1 ? "pp-chip-scene" : ""}`}
                                  >
                                    {c}
                                  </span>
                                </React.Fragment>
                              ))}
                            </div>
                            {meta.isConditional && precedingSummary && (
                              <div
                                className="rounded-lg px-2.5 py-1.5 flex items-start gap-1.5 text-[11px]"
                                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                              >
                                <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                                <span className="min-w-0 break-words">{precedingSummary}</span>
                              </div>
                            )}
                          </div>
                        )}

                        {showClients && clients && (
                          <div className="grid grid-cols-3 gap-1.5">
                            {(
                              [
                                { key: "singbox", label: "sing-box" },
                                { key: "clash", label: "Clash" },
                                { key: "surge", label: "Surge" },
                              ] as const
                            ).map(({ key, label }) => {
                              const item = clients[key];
                              const exitText =
                                item.exit ||
                                item.target ||
                                (key === "singbox" && meta.isUncertain ? "无法确定" : "—");
                              const color =
                                item.status === "error"
                                  ? "var(--critical-ink)"
                                  : item.status === "warn"
                                    ? "var(--warning-ink)"
                                    : "var(--text-primary)";
                              return (
                                <div
                                  key={key}
                                  className="rounded-md px-2 py-1 min-w-0"
                                  style={{ background: "var(--surface-2)" }}
                                  title={item.note || (key === "singbox" ? clients.singbox.warn : "") || exitText}
                                >
                                  <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                    {label}
                                  </div>
                                  <div className="mono text-[11px] font-medium truncate" style={{ color }}>
                                    {exitText}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}

                        <div
                          className="flex flex-wrap items-center justify-between gap-2 pt-1.5"
                          style={{ borderTop: "1px solid var(--grid)" }}
                        >
                          {(() => {
                            const guidance = getGuardedSourceGuidance(result);
                            return (
                              <>
                                <span className="min-w-0 truncate" style={{ color: "var(--text-secondary)" }}>
                                  {meta.isNonPanelMatch && guidance.shortHint
                                    ? guidance.shortHint
                                    : normalizeMatchDetailText(result.match_detail)}
                                </span>
                                <div className="flex items-center gap-1.5 shrink-0 ml-auto">
                                  {routeTraceEnabled && (
                                    <button
                                      type="button"
                                      className="pp-btn !py-1 !px-2 text-xs"
                                      data-testid="topbar-dropdown-trace-btn"
                                      onClick={() => openTraceModal(result.domain)}
                                    >
                                      <Route size={12} /> 追踪去程
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className={
                                      meta.canAdjustPanel
                                        ? "pp-btn pp-btn-primary !py-1 !px-2.5 text-xs"
                                        : "pp-btn !py-1 !px-2.5 text-xs"
                                    }
                                    onClick={() => {
                                      onJumpQuickAdd(result.domain);
                                      closePopover();
                                    }}
                                  >
                                    {meta.canAdjustPanel ? (
                                      <>
                                        <Plus size={12} /> 加规则
                                      </>
                                    ) : (
                                      <>
                                        <Code2 size={12} /> {guidance.topbarActionLabel}
                                      </>
                                    )}
                                  </button>
                                </div>
                              </>
                            );
                          })()}
                        </div>
                      </div>
                    );
                  })()
                ) : !trimmedQuery ? (
                  <div className="px-3 py-2.5 flex items-center justify-between gap-2">
                    <span className="min-w-0 truncate" style={{ color: "var(--text-secondary)" }}>
                      {effectiveMode === "route"
                        ? "输入公网 IP 或域名，查看去程跳点与 3D 航线"
                        : "输入域名或粘贴 URL，回车查看命中的分流规则链"}
                    </span>
                    {effectiveMode === "route" && (
                      <button
                        type="button"
                        data-testid="topbar-open-trace-empty"
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => openTraceModal("")}
                        className="pg-inline-action inline-flex items-center gap-1 shrink-0 font-medium cursor-pointer"
                        style={{ color: "var(--accent)" }}
                      >
                        <span>打开追踪窗口</span>
                        <ArrowRight size={12} />
                      </button>
                    )}
                  </div>
                ) : (
                  <div className="p-1.5 space-y-1">
                    <button
                      type="button"
                      data-testid="topbar-action-domain"
                      data-primary={effectiveMode === "domain" ? "true" : "false"}
                      disabled={testing}
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => runDomainTest(trimmedQuery)}
                      className="pg-topbar-action-row"
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-6 h-6 rounded-md inline-flex items-center justify-center shrink-0"
                          style={{
                            background:
                              effectiveMode === "domain" ? "var(--accent-soft)" : "var(--surface-2)",
                            color:
                              effectiveMode === "domain" ? "var(--accent)" : "var(--text-secondary)",
                          }}
                        >
                          <Search size={13} />
                        </span>
                        <span className="min-w-0 truncate">
                          <span className="font-medium">测试分流规则</span>
                          <span className="mx-1.5" style={{ color: "var(--text-muted)" }}>·</span>
                          <span className="mono" style={{ color: "var(--text-secondary)" }}>
                            {trimmedQuery}
                          </span>
                        </span>
                      </span>
                      {effectiveMode === "domain" ? (
                        <span
                          className="mono text-[10px] px-1.5 py-0.5 rounded shrink-0"
                          style={{
                            background: "var(--surface-1)",
                            color: "var(--accent)",
                            border: "1px solid color-mix(in srgb, var(--accent) 28%, var(--border))",
                          }}
                        >
                          Enter
                        </span>
                      ) : (
                        <ArrowRight size={12} className="shrink-0" style={{ color: "var(--text-muted)" }} />
                      )}
                    </button>

                    <button
                      type="button"
                      data-testid="topbar-action-route"
                      data-primary={effectiveMode === "route" ? "true" : "false"}
                      disabled={!normalizedTarget}
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => {
                        if (!normalizedTarget) return;
                        setQuery(normalizedTarget);
                        openTraceModal(normalizedTarget);
                      }}
                      className="pg-topbar-action-row"
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className="w-6 h-6 rounded-md inline-flex items-center justify-center shrink-0"
                          style={{
                            background:
                              effectiveMode === "route" ? "var(--accent-soft)" : "var(--surface-2)",
                            color:
                              effectiveMode === "route" ? "var(--accent)" : "var(--text-secondary)",
                          }}
                        >
                          <Route size={13} />
                        </span>
                        <span className="min-w-0 truncate">
                          <span className="font-medium">追踪去程路由</span>
                          <span className="mx-1.5" style={{ color: "var(--text-muted)" }}>·</span>
                          <span className="mono" style={{ color: "var(--text-secondary)" }}>
                            {normalizedTarget || trimmedQuery}
                          </span>
                        </span>
                      </span>
                      {effectiveMode === "route" ? (
                        <span
                          className="mono text-[10px] px-1.5 py-0.5 rounded shrink-0"
                          style={{
                            background: "var(--surface-1)",
                            color: "var(--accent)",
                            border: "1px solid color-mix(in srgb, var(--accent) 28%, var(--border))",
                          }}
                        >
                          Enter
                        </span>
                      ) : (
                        <ArrowRight size={12} className="shrink-0" style={{ color: "var(--text-muted)" }} />
                      )}
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Status pill & utility buttons */}
        <div className="flex items-center gap-1.5 sm:gap-2 min-w-0 shrink-0 ml-auto md:ml-0">
          <ModeSwitch control={modeControl} className="hidden lg:inline-flex" />
          {haIndicator?.visible && onGoSettings && (
            <button
              type="button"
              data-testid="topbar-ha-indicator"
              onClick={onGoSettings}
              className="inline-flex items-center gap-1.5 px-2 2xl:px-2.5 py-1 rounded-full text-xs font-medium cursor-pointer transition whitespace-nowrap"
              style={
                haIndicator.tone === "critical"
                  ? {
                      background: "var(--critical-soft)",
                      border: "1px solid var(--critical)",
                      color: "var(--critical-ink)",
                    }
                  : {
                      background: "var(--warning-soft)",
                      border: "1px solid var(--warning)",
                      color: "var(--warning-ink)",
                    }
              }
              title={haIndicator.title}
            >
              <span
                className="w-2 h-2 rounded-full inline-block shrink-0"
                style={{
                  background:
                    haIndicator.tone === "critical" ? "var(--critical)" : "var(--warning)",
                }}
              />
              <span>{haIndicator.label}</span>
            </button>
          )}
          <button
            type="button"
            onClick={onGoPublish}
            className="inline-flex items-center gap-1.5 px-2 2xl:px-2.5 py-1 rounded-full text-xs cursor-pointer transition whitespace-nowrap"
            style={{
              background: "var(--surface-2)",
              border: "1px solid var(--border)",
              color: "var(--text-secondary)",
            }}
            title="点击前往预演与发布"
          >
            <span
              className={`w-2 h-2 rounded-full inline-block shrink-0 ${hasLive && !dirty ? "pg-sonar-dot" : ""}`}
              style={{ background: !hasLive ? "var(--warning)" : dirty ? "var(--warning)" : "var(--good)" }}
            />
            <span className="hidden sm:inline">
              {!hasLive ? "尚未发布" : dirty ? "草稿有未发布改动" : `线上一致 ${liveShortSha ? `(${liveShortSha})` : ""}`}
            </span>
            <span className="sm:hidden max-[360px]:sr-only">{!hasLive ? "未发布" : dirty ? "未发布" : "线上一致"}</span>
          </button>

          {routeTraceEnabled && !mobileActionsInBottomNav && (
            <button
              type="button"
              className="md:!hidden pp-btn !p-1.5"
              onClick={() => openTraceModal("")}
              title="去程路由追踪"
              aria-label="去程路由追踪"
              data-testid="topbar-mobile-trace-btn"
            >
              <Route size={15} />
            </button>
          )}

          <button
            type="button"
            className={`${mobileHiddenBtnClass} pp-btn !px-1.5 sm:!px-2 2xl:!px-2.5 !py-1 text-xs`.trim()}
            onClick={onGoDashboard}
            data-testid="topbar-dashboard-btn"
            title="打开态势大屏 (/dashboard)"
            aria-label="态势大屏"
          >
            <Globe size={14} />
            <span className="hidden sm:inline">态势大屏</span>
          </button>
          {onLogout && (
            <button
              type="button"
              className={`${mobileHiddenBtnClass} pp-btn !px-2 sm:!px-2.5 2xl:!px-3 text-xs`.trim()}
              onClick={onLogout}
            >
              退出
            </button>
          )}
          {onOpenGuide && (
            <button
              type="button"
              className={`${mobileHiddenBtnClass} pp-btn !p-1.5`.trim()}
              onClick={onOpenGuide}
              title="组网与排障手册"
              aria-label="组网与排障手册"
              data-testid="topbar-guide-btn"
            >
              <HelpCircle size={15} />
            </button>
          )}
          {onGoSettings && (
            <button
              type="button"
              className={`${mobileHiddenBtnClass} pp-btn !p-1.5`.trim()}
              onClick={onGoSettings}
              title="系统设置"
              aria-label="系统设置"
            >
              <Settings size={15} />
            </button>
          )}

          <button
            type="button"
            className="pp-btn !p-1.5"
            onClick={onToggleTheme}
            title={dark ? "切换到浅色模式" : "切换到深色模式"}
            aria-label="切换深浅色"
          >
            {dark ? <Sun size={15} /> : <Moon size={15} />}
          </button>
        </div>
      </header>

      {routeTraceEnabled && (
        <Modal
          open={traceModalOpen}
          title={
            <span className="inline-flex items-center gap-2">
              <Route size={16} color="var(--accent)" />
              <span>去程路由追踪</span>
            </span>
          }
          onClose={() => setTraceModalOpen(false)}
          maxWidth="max-w-4xl"
        >
          <RouteTraceForm
            initialTarget={traceTarget}
            autoRunKey={traceRunKey}
            inModal
          />
        </Modal>
      )}
    </>
  );
}
