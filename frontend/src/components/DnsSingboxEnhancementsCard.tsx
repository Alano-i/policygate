import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronRight,
  Cpu,
  Loader2,
  SlidersHorizontal,
} from "lucide-react";
import {
  compileError,
  draftWarning,
  evaluateDnsEnhancementsCardState,
  evaluateEvalFallbackWarning,
  formatEvalFallbackDefaultOption,
  needsEvaluationRepair,
  readDnsForm,
  saveDnsForm,
  type OptimisticMode,
} from "../utils/policyForms";
import { api } from "../api/client";
import { SmoothCollapse } from "./SmoothCollapse";
import { useToast } from "./ToastProvider";
import type {
  EffectiveDnsProvider,
  GatewayCapabilitiesResponse,
  PolicyDocument,
  PolicyResponse,
} from "../types";
import { DRAFT_STALE_BLOCK_MESSAGE, POLICY_BUSY_BLOCK_MESSAGE, type RunPolicyMutation } from "../utils/rulesetDownload";

export interface DnsSingboxEnhancementsCardProps {
  policyData: PolicyResponse | null;
  onPolicyUpdated?: (next: PolicyResponse) => void;
  policyBusy?: boolean;
  runPolicyMutation?: RunPolicyMutation;
  aghConfigured?: boolean;
  aghTimeoutSeconds?: number | null;
  effectiveProvider?: EffectiveDnsProvider;
}

const POSITIVE_DURATION_RE = /^(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h|d))+$/;

function isValidPositiveDuration(raw: string): boolean {
  const s = raw.trim();
  if (!s || !POSITIVE_DURATION_RE.test(s)) return false;
  const nums = s.match(/\d+(?:\.\d+)?/g) || [];
  return nums.some((n) => Number(n) > 0);
}

export function DnsSingboxEnhancementsCard({
  policyData,
  onPolicyUpdated,
  policyBusy = false,
  runPolicyMutation,
  aghConfigured,
  aghTimeoutSeconds = null,
  effectiveProvider,
}: DnsSingboxEnhancementsCardProps) {
  const { flash } = useToast();
  const [caps, setCaps] = useState<GatewayCapabilitiesResponse | null>(null);
  const [loadingCaps, setLoadingCaps] = useState(true);
  const [localSaving, setLocalSaving] = useState(false);
  const saving = Boolean(policyBusy || localSaving);
  const [evalDetailsOpen, setEvalDetailsOpen] = useState(false);
  const [cardOpenOverride, setCardOpenOverride] = useState<boolean | null>(null);
  const [advancedOpenOverride, setAdvancedOpenOverride] = useState<boolean | null>(null);

  const policy = policyData?.policy;
  const dns = policy?.dns || {};
  const dnsServerTags = useMemo(() => {
    const map = dns.servers && typeof dns.servers === "object" ? dns.servers : {};
    return Object.keys(map);
  }, [dns.servers]);

  const saved = useMemo(() => readDnsForm(policy?.dns || {}), [policy?.dns]);
  const savedKey = useMemo(() => JSON.stringify(saved), [saved]);
  const prevSavedKeyRef = useRef(savedKey);
  const [mode, setMode] = useState(saved.mode);
  const optEnabled = mode === "on";
  const [optTimeout, setOptTimeout] = useState(saved.optTimeout);
  const [dnsTimeout, setDnsTimeout] = useState(saved.timeout);
  const [evalEnabled, setEvalEnabled] = useState(saved.evalEnabled);
  const [evalServer, setEvalServer] = useState(saved.server);
  const [evalFallbackServer, setEvalFallbackServer] = useState(saved.fallback);

  const handleReset = () => {
    setMode(saved.mode);
    setOptTimeout(saved.optTimeout);
    setDnsTimeout(saved.timeout);
    setEvalEnabled(saved.evalEnabled);
    setEvalServer(saved.server);
    setEvalFallbackServer(saved.fallback);
  };

  useEffect(() => {
    if (prevSavedKeyRef.current === savedKey) return;
    prevSavedKeyRef.current = savedKey;
    handleReset();
  }, [savedKey]);

  useEffect(() => {
    let active = true;
    setLoadingCaps(true);
    api
      .getGatewayCapabilities(false)
      .then((res) => {
        if (active) setCaps(res);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoadingCaps(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const capById = useMemo(() => {
    const out: Record<string, GatewayCapabilitiesResponse["capabilities"][number]> = {};
    for (const item of caps?.capabilities || []) {
      out[item.id] = item;
    }
    return out;
  }, [caps]);

  const effectiveVersion = caps?.effective_version || "1.12.0";
  const effectiveProfile = caps?.effective_profile || "v1.12";
  const optSupported = Boolean(capById.dns_optimistic?.version_supported);
  const timeoutSupported = Boolean(capById.dns_timeout?.version_supported);
  const evalSupported = Boolean(capById.dns_evaluate?.version_supported);
  const tierBOptToggleOn = Boolean(capById.dns_optimistic?.user_enabled);

  const hasCacheConflict = Boolean(dns.disable_cache === true || dns.disable_expire === true);

  const optConfiguredInPolicy = saved.mode !== "inherit";
  const timeoutConfiguredInPolicy = saved.timeout.length > 0;
  const evalConfiguredInPolicy = saved.evalEnabled;

  const optLockedAndUnconfigured = !loadingCaps && !optSupported && !optConfiguredInPolicy && !optEnabled;
  const timeoutLockedAndUnconfigured =
    !loadingCaps && !timeoutSupported && !timeoutConfiguredInPolicy && !dnsTimeout.trim();
  const evalLockedAndUnconfigured = !loadingCaps && !evalSupported && !evalConfiguredInPolicy && !evalEnabled;

  const hasUnsavedChanges = mode !== saved.mode || (optEnabled && optTimeout.trim() !== saved.optTimeout)
    || dnsTimeout.trim() !== saved.timeout || evalEnabled !== saved.evalEnabled
    || needsEvaluationRepair(dns, evalEnabled, evalServer)
    || (evalEnabled && (evalServer !== saved.server || evalFallbackServer !== saved.fallback));

  const evalFallbackWarning = useMemo(
    () => evaluateEvalFallbackWarning(evalEnabled, evalServer, evalFallbackServer, dns, policy?.route),
    [dns, evalEnabled, evalFallbackServer, evalServer, policy?.route]
  );

  const errors = policyData ? compileError(policyData) : "";
  const optInheritedEnabled = mode === "inherit" && tierBOptToggleOn && optSupported;
  const optActiveOrConfigured = optConfiguredInPolicy || mode !== "inherit" || optInheritedEnabled;
  const timeoutActiveOrConfigured = timeoutConfiguredInPolicy || Boolean(dnsTimeout.trim());
  const {
    hasAdvancedWarning,
    hasAdvancedAlert,
    defaultCardOpen,
    collapsedSummaryText,
    collapsedSummaryWarning,
  } = evaluateDnsEnhancementsCardState({
    loadingCaps,
    evalSupported,
    evalConfiguredInPolicy,
    evalEnabled,
    optSupported,
    optConfiguredInPolicy,
    optEnabled,
    timeoutSupported,
    timeoutConfiguredInPolicy,
    dnsTimeout,
    hasCacheConflict,
    hasUnsavedChanges,
    hasErrors: Boolean(errors),
  });
  const cardOpen = cardOpenOverride ?? defaultCardOpen;
  const isBuiltinMode = effectiveProvider === "builtin";
  const defaultAdvancedOpen =
    (!isBuiltinMode && aghConfigured === false) || optActiveOrConfigured || timeoutActiveOrConfigured || hasAdvancedAlert;
  const advancedOpen = advancedOpenOverride ?? defaultAdvancedOpen;

  const collapsedSummaryPill = useMemo(() => {
    const activeParts: string[] = [];
    if (mode === "on") {
      activeParts.push(`乐观缓存已开${optTimeout.trim() ? ` (${optTimeout.trim()})` : ""}`);
    } else if (mode === "off") {
      activeParts.push("乐观缓存已关");
    } else if (optInheritedEnabled) {
      activeParts.push("乐观缓存继承开启");
    }
    if (dnsTimeout.trim()) {
      activeParts.push(`超时 ${dnsTimeout.trim()}`);
    }
    if (activeParts.length > 0) return activeParts.join(" · ");
    if (isBuiltinMode) return "已启用内置 DNS 服务 · 保持默认即可";
    if (aghConfigured === true) return "已接入 AdGuard Home · 保持默认即可";
    if (aghConfigured === undefined) return "正在检测 DNS 状态...";
    return "默认配置（按需展开）";
  }, [aghConfigured, dnsTimeout, isBuiltinMode, mode, optInheritedEnabled, optTimeout]);

  const hasKnownAghTimeout =
    typeof aghTimeoutSeconds === "number" && Number.isFinite(aghTimeoutSeconds) && aghTimeoutSeconds > 0;

  if (!policy) return null;

  const handleSave = async () => {
    const cleanOptTimeout = optTimeout.trim();
    if (optEnabled && cleanOptTimeout && !isValidPositiveDuration(cleanOptTimeout)) {
      flash("error", "乐观缓存宽限时长格式无效（示例：3d、24h、30m）");
      return;
    }
    const cleanDnsTimeout = dnsTimeout.trim();
    if (cleanDnsTimeout && !isValidPositiveDuration(cleanDnsTimeout)) {
      flash("error", "DNS 查询超时格式无效（示例：3s、5s、1500ms）");
      return;
    }

    if (evalEnabled && !evalServer) {
      flash("error", "请先配置 DNS 服务器");
      return;
    }
    const nextDns = saveDnsForm(dns, {
      mode, optTimeout: cleanOptTimeout, timeout: cleanDnsTimeout,
      evalEnabled, server: evalServer, fallback: evalFallbackServer,
    });

    const nextPolicy: PolicyDocument = {
      ...policy,
      dns: nextDns,
    };

    if (saving) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }

    setLocalSaving(true);
    try {
      const exec = runPolicyMutation
        ? await runPolicyMutation(() => api.savePolicy(nextPolicy), (res) => onPolicyUpdated?.(res))
        : { started: true as const, value: await api.savePolicy(nextPolicy), needsDeferredRefresh: false };
      if (!exec.started) {
        flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
        return;
      }
      const res = exec.value;
      if (!runPolicyMutation) {
        onPolicyUpdated?.(res);
      }
      if (compileError(res)) {
        setAdvancedOpenOverride(null);
        flash("warn", draftWarning);
        return;
      }
      flash("ok", "已保存 sing-box DNS 增强策略（草稿），请前往「预演与发布」生效");
    } catch (ex) {
      flash("error", `保存失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setLocalSaving(false);
    }
  };

  return (
    <div className="pp-card p-4 sm:p-5 text-xs">
      {errors && <p role="alert" className="mb-3" style={{ color: "var(--critical-ink)" }}>{errors}</p>}
      {/* Section Header */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <button
          type="button"
          className="flex items-center gap-2 flex-wrap text-left cursor-pointer bg-transparent border-0 p-0"
          aria-expanded={cardOpen}
          onClick={() => setCardOpenOverride(!cardOpen)}
        >
          <ChevronRight
            size={14}
            className={`transition-transform duration-200 ${cardOpen ? "rotate-90" : ""}`}
            style={{ color: "var(--text-muted)" }}
          />
          <SlidersHorizontal size={15} style={{ color: "var(--accent)" }} />
          <h3 className="text-sm font-semibold m-0">sing-box 1.14+ 高级 DNS 增强</h3>
          <span
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium mono"
            style={{
              background: optSupported ? "var(--good-soft)" : "var(--chip)",
              color: optSupported ? "var(--good-ink)" : "var(--text-secondary)",
            }}
          >
            <Cpu size={11} />
            {loadingCaps ? "探测中..." : `${effectiveVersion} · ${effectiveProfile}`}
          </span>
          {!cardOpen && (
            <span
              className="text-[11px]"
              style={{ color: collapsedSummaryWarning ? "var(--warning-ink)" : "var(--text-muted)" }}
            >
              {collapsedSummaryText}
            </span>
          )}
        </button>

        {cardOpen && (
          <div className="flex items-center gap-2">
            {hasUnsavedChanges && (
              <button
                type="button"
                className="pp-btn !py-1 !px-2.5 text-xs"
                disabled={saving}
                onClick={handleReset}
              >
                还原
              </button>
            )}
            <button
              type="button"
              className="pp-btn pp-btn-primary !py-1 !px-3 text-xs"
              disabled={saving || !hasUnsavedChanges}
              onClick={() => void handleSave()}
            >
              {saving ? <Loader2 size={12} className="animate-spin" /> : <Check size={12} />}
              <span>{saving ? "保存中..." : "保存 DNS 策略"}</span>
            </button>
          </div>
        )}
      </div>

      <SmoothCollapse open={cardOpen}>
      <div className="pt-3.5 space-y-3.5">
      <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
        用于 sing-box 1.14+ 网关上游分流解析，不影响 Clash / Surge，低版本发布时自动回退。
      </p>

      <div className="space-y-2.5">
        {/* 1. Primary: RealIP CN Priority Anti-Pollution (dns.evaluate_cn_fallback) */}
        <div
          className={`rounded-xl p-3 space-y-2 transition ${evalLockedAndUnconfigured ? "opacity-60" : ""}`}
          style={{
            background: "var(--surface-2)",
            boxShadow:
              !evalSupported && (evalConfiguredInPolicy || evalEnabled)
                ? "inset 0 0 0 1px var(--warning)"
                : undefined,
          }}
        >
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-0.5 min-w-0">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                  RealIP 国内优先防污染
                </span>
                <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                  dns.evaluate_cn_fallback
                </span>
                {evalSupported ? (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    1.14+
                  </span>
                ) : (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                    title={`当前目标内核 ${effectiveVersion}，升级至 sing-box >= 1.14.0 即可启用`}
                  >
                    需 &gt;= 1.14.0
                  </span>
                )}
              </div>
              <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                未命中 geosite-cn 的域名先试查国内 DNS，返回境内 IP 直接就近直连，否则自动回退海外上游，保持纯 RealIP 无 FakeIP
                {aghConfigured === true ? "；AdGuard Home 无法替代" : ""}。
              </div>
            </div>

            <label className="inline-flex items-center gap-1.5 shrink-0 cursor-pointer select-none">
              <input
                type="checkbox"
                className="accent-[var(--accent)] w-4 h-4 cursor-pointer"
                checked={evalEnabled}
                disabled={evalLockedAndUnconfigured}
                onChange={(e) => setEvalEnabled(e.target.checked)}
              />
              <span className="text-[11px] font-medium">
                {evalEnabled ? "已开启" : "关闭"}
              </span>
            </label>
          </div>

          {!evalSupported && (evalConfiguredInPolicy || evalEnabled) && (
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
                当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0）· 发布时将回退为静态 DNS 规则，已填选项会保留
              </span>
            </div>
          )}

          {evalEnabled && (
            <div className="pt-1 space-y-2">
              {evalFallbackWarning.kind && (
                <div
                  role="alert"
                  className="rounded-lg px-2.5 py-1.5 text-[11px] flex items-center gap-1.5"
                  style={{
                    background: "var(--warning-soft)",
                    color: "var(--warning-ink)",
                    border: "1px solid var(--warning)",
                  }}
                >
                  <AlertTriangle size={12} className="shrink-0" />
                  <span>{evalFallbackWarning.message}</span>
                </div>
              )}

              <button
                type="button"
                className="inline-flex items-center gap-1 text-[11px] cursor-pointer"
                style={{ color: "var(--text-secondary)" }}
                aria-expanded={evalDetailsOpen}
                onClick={() => setEvalDetailsOpen((v) => !v)}
              >
                <ChevronRight
                  size={12}
                  className={`transition-transform duration-200 ${evalDetailsOpen ? "rotate-90" : ""}`}
                />
                <span>
                  评估与回退服务器（当前评估服务器：{evalServer || "未配置"}）
                </span>
              </button>

              <SmoothCollapse open={evalDetailsOpen} lazy>
                <div
                  className="rounded-lg p-2.5 grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px]"
                  style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                >
                  <div>
                    <label className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                      国内评估 DNS 服务器 (server)
                    </label>
                    <select
                      className="pp-input w-full text-xs !py-1 mono"
                      value={evalServer}
                      onChange={(e) => setEvalServer(e.target.value)}
                    >
                      {dnsServerTags.map((tag) => (
                        <option key={tag} value={tag}>
                          {tag}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
                    <label className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                      非国内回退 DNS（可选）
                    </label>
                    <select
                      className="pp-input w-full text-xs !py-1 mono"
                      value={evalFallbackServer}
                      onChange={(e) => setEvalFallbackServer(e.target.value)}
                    >
                      <option value="">{formatEvalFallbackDefaultOption(dns.final)}</option>
                      {evalFallbackServer && !dnsServerTags.includes(evalFallbackServer) && (
                        <option value={evalFallbackServer}>{evalFallbackServer}（服务器已不存在，请重新选择）</option>
                      )}
                      {dnsServerTags.map((tag) => (
                        <option key={tag} value={tag}>
                          {tag}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </SmoothCollapse>
            </div>
          )}
        </div>

        {/* 2. Secondary Collapsible Section: Optimistic Cache & Query Timeout */}
        <div
          className="pt-2 transition"
          style={{
            borderTop: `1px solid ${hasAdvancedWarning ? "var(--warning)" : "var(--grid)"}`,
          }}
        >
          <button
            type="button"
            className="w-full flex items-center justify-between gap-2 flex-wrap py-1.5 text-left cursor-pointer bg-transparent border-0"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpenOverride(!advancedOpen)}
          >
            <span
              className="inline-flex items-center gap-1.5 font-medium text-xs"
              style={{ color: "var(--text-primary)" }}
            >
              <ChevronRight
                size={13}
                className={`transition-transform duration-200 ${advancedOpen ? "rotate-90" : ""}`}
              />
              <span>高级解析调优：乐观缓存与查询超时</span>
            </span>

            {!advancedOpen && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {collapsedSummaryPill}
              </span>
            )}
          </button>

          <SmoothCollapse open={advancedOpen} lazy>
            <div className="pt-2 space-y-2.5">
              {/* 2a. DNS Optimistic Cache */}
              <div
                className={`rounded-xl p-3 space-y-2 transition ${optLockedAndUnconfigured ? "opacity-60" : ""}`}
                style={{
                  background: "var(--surface-2)",
                  boxShadow:
                    !optSupported && (optConfiguredInPolicy || optEnabled)
                      ? "inset 0 0 0 1px var(--warning)"
                      : undefined,
                }}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                        DNS 乐观缓存
                      </span>
                      <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                        dns.optimistic
                      </span>
                      {optSupported ? (
                        aghConfigured === false ? (
                          <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                          >
                            1.14+ 推荐开启
                          </span>
                        ) : (
                          <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                            style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                          >
                            1.14+
                          </span>
                        )
                      ) : (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                          title={`当前目标内核 ${effectiveVersion}，升级至 sing-box >= 1.14.0 即可启用`}
                        >
                          需 &gt;= 1.14.0
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                      {aghConfigured === true
                        ? "已接入 AdGuard Home 一级缓存；此处仅对绕过 AGH 的强制劫持流量与节点域名解析生效，通常保持关闭以避免双层缓存。"
                        : aghConfigured === false
                        ? "未部署 AdGuard Home 时推荐开启，缓存过期宽限期内直接返回旧记录并在后台刷新。"
                        : "缓存过期宽限期内直接返回旧记录并在后台刷新；若已接入 AdGuard Home 通常保持关闭。"}
                    </div>
                  </div>

                  <select
                    aria-label="乐观缓存策略"
                    className="pp-input text-xs"
                    value={mode}
                    disabled={optLockedAndUnconfigured}
                    onChange={(e) => setMode(e.target.value as OptimisticMode)}
                  >
                    <option value="inherit">跟随系统设置（继承）</option>
                    <option value="on">显式开启</option>
                    <option value="off">显式关闭</option>
                  </select>
                </div>

                {!optSupported && (optConfiguredInPolicy || optEnabled) && (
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
                      当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0）· 发布时将跳过此项，已填选项会保留
                    </span>
                  </div>
                )}

                {optEnabled && hasCacheConflict && (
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
                      当前策略已开启 dns.disable_cache 或 dns.disable_expire，与乐观缓存冲突，发布时将自动安全省略 dns.optimistic。
                    </span>
                  </div>
                )}

                {mode === "inherit" && tierBOptToggleOn && optSupported && (
                  <div className="text-[11px]" style={{ color: "var(--good-ink)" }}>
                    系统设置中的乐观缓存优化已开启，当前策略未显式覆盖，发布时将自动启用。
                  </div>
                )}

                {optEnabled && (
                  <div className="flex items-center gap-2 flex-wrap pt-1">
                    <label className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      宽限时长（可选）：
                    </label>
                    <input
                      type="text"
                      className="pp-input mono text-xs w-28 !py-1"
                      placeholder="默认 3d"
                      value={optTimeout}
                      onChange={(e) => setOptTimeout(e.target.value)}
                    />
                    <div className="flex items-center gap-1">
                      {["1d", "3d", "7d"].map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          className="px-1.5 py-0.5 rounded text-[10px] mono cursor-pointer"
                          style={{
                            background: optTimeout.trim() === preset ? "var(--accent-soft)" : "var(--chip)",
                            color: optTimeout.trim() === preset ? "var(--accent)" : "var(--text-secondary)",
                          }}
                          onClick={() => setOptTimeout(preset)}
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* 2b. DNS Query Timeout */}
              <div
                className={`rounded-xl p-3 space-y-2 transition ${timeoutLockedAndUnconfigured ? "opacity-60" : ""}`}
                style={{
                  background: "var(--surface-2)",
                  boxShadow:
                    !timeoutSupported && (timeoutConfiguredInPolicy || Boolean(dnsTimeout.trim()))
                      ? "inset 0 0 0 1px var(--warning)"
                      : undefined,
                }}
              >
                <div className="flex items-start justify-between gap-3 flex-wrap">
                  <div className="space-y-0.5 min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                        DNS 查询超时
                      </span>
                      <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                        dns.timeout
                      </span>
                      {timeoutSupported ? (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                          style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                        >
                          1.14+
                        </span>
                      ) : (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                          title={`当前目标内核 ${effectiveVersion}，升级至 sing-box >= 1.14.0 即可启用`}
                        >
                          需 &gt;= 1.14.0
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                      {aghConfigured === true
                        ? hasKnownAghTimeout
                          ? `建议略小于 AdGuard Home 上游超时（当前 AGH ${aghTimeoutSeconds}s），避免海外 DoH 慢查询拖超时前级。`
                          : "建议略小于 AdGuard Home 上游超时（如 3s–4s，AGH 默认 5s），避免海外 DoH 慢查询拖超时前级。"
                        : aghConfigured === false
                        ? "留空采用内核默认 10s；弱网环境可设为 5s 防解析卡死。"
                        : "全局 DNS 查询超时上限，留空采用内核默认 10s。"}
                    </div>
                  </div>

                  {!timeoutLockedAndUnconfigured && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <input
                        type="text"
                        className="pp-input mono text-xs w-24 !py-1"
                        placeholder="默认 10s"
                        value={dnsTimeout}
                        onChange={(e) => setDnsTimeout(e.target.value)}
                      />
                      {["3s", "5s", "10s"].map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          className="px-1.5 py-0.5 rounded text-[10px] mono cursor-pointer"
                          style={{
                            background: dnsTimeout.trim() === preset ? "var(--accent-soft)" : "var(--chip)",
                            color: dnsTimeout.trim() === preset ? "var(--accent)" : "var(--text-secondary)",
                          }}
                          onClick={() => setDnsTimeout(preset)}
                        >
                          {preset}
                        </button>
                      ))}
                      {dnsTimeout.trim() && (
                        <button
                          type="button"
                          className="px-1.5 py-0.5 rounded text-[10px] cursor-pointer"
                          style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                          onClick={() => setDnsTimeout("")}
                        >
                          清空
                        </button>
                      )}
                    </div>
                  )}
                </div>

                {!timeoutSupported && (timeoutConfiguredInPolicy || Boolean(dnsTimeout.trim())) && (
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
                      当前目标内核 {effectiveVersion} 暂不生效（需 &gt;= 1.14.0）· 发布时将跳过此项，已填选项会保留
                    </span>
                  </div>
                )}
              </div>
            </div>
          </SmoothCollapse>
        </div>
      </div>
      </div>
      </SmoothCollapse>
    </div>
  );
}
