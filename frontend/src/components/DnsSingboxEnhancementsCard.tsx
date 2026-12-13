import { useCapabilities } from "./Capabilities";
import { capabilityState } from "../utils/requestState";
import { useUnsaved } from "./Guards";
import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Loader2,
  SlidersHorizontal,
} from "lucide-react";
import { compileError, draftWarning, needsEvaluationRepair, readDnsForm, saveDnsForm, type OptimisticMode } from "../utils/policyForms";
import { api } from "../api/client";
import { useToast } from "./ToastProvider";
import type {
  GatewayCapabilitiesResponse,
  PolicyDocument,
  PolicyResponse,
} from "../types";

export interface DnsSingboxEnhancementsCardProps {
  policyData: PolicyResponse | null;
  onPolicyUpdated?: (next: PolicyResponse) => void;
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
}: DnsSingboxEnhancementsCardProps) {
  const { flash } = useToast();
  const { caps, loadingCaps, capabilityNotice } = useCapabilities();
  const [saving, setSaving] = useState(false);
  const [evalDetailsOpen, setEvalDetailsOpen] = useState(false);

  const policy = policyData?.policy;
  const dns = policy?.dns || {};
  const dnsServerTags = useMemo(() => {
    const map = dns.servers && typeof dns.servers === "object" ? dns.servers : {};
    return Object.keys(map);
  }, [dns.servers]);

  const saved = useMemo(() => readDnsForm(policy?.dns || {}), [policy?.dns]);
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

  useEffect(handleReset, [saved]);


  const capById = useMemo(() => {
    const out: Record<string, GatewayCapabilitiesResponse["capabilities"][number]> = {};
    for (const item of caps?.capabilities || []) {
      out[item.id] = item;
    }
    return out;
  }, [caps]);

  const effectiveVersion = caps?.effective_version || "未知";
  const effectiveProfile = caps?.effective_profile || "";
  const optSupported = Boolean(capById.dns_optimistic?.version_supported);
  const timeoutSupported = Boolean(capById.dns_timeout?.version_supported);
  const evalSupported = Boolean(capById.dns_evaluate?.version_supported);
  const tierBOptToggleOn = Boolean(capById.dns_optimistic?.user_enabled);

  const hasCacheConflict = Boolean(dns.disable_cache === true || dns.disable_expire === true);

  const wantsOptimistic = mode === "inherit" ? tierBOptToggleOn : optEnabled;
  const effectiveOptimistic = !capById.dns_optimistic ? "未知" :
    !optSupported ? "版本不足" : hasCacheConflict && wantsOptimistic ? "缓存冲突，已省略" : wantsOptimistic ? "开启" : "关闭";
  const optConfiguredInPolicy = saved.mode !== "inherit";
  const timeoutConfiguredInPolicy = saved.timeout.length > 0;
  const evalConfiguredInPolicy = Boolean(dns.evaluate_cn_fallback);

  const locked = (supported: boolean | undefined, configured: boolean) => {
    const state = capabilityState(supported, configured);
    return state === "unknown" || state === "locked";
  };
  const optLockedAndUnconfigured = locked(capById.dns_optimistic?.version_supported, optConfiguredInPolicy);
  const timeoutLockedAndUnconfigured = locked(capById.dns_timeout?.version_supported, timeoutConfiguredInPolicy);
  const evalLockedAndUnconfigured = locked(capById.dns_evaluate?.version_supported, evalConfiguredInPolicy);
  const revealEvaluation = evalConfiguredInPolicy && !evalSupported;
  const notice = caps ? "已配置，本次不生效。原配置完整保留" : "能力未知，已保存的参数仍可编辑";

  const hasUnsavedChanges = mode !== saved.mode || (optEnabled && optTimeout.trim() !== saved.optTimeout)
    || dnsTimeout.trim() !== saved.timeout || evalEnabled !== saved.evalEnabled
    || needsEvaluationRepair(dns, evalEnabled, evalServer)
    || ((evalEnabled || evalConfiguredInPolicy) && (evalServer !== saved.server || evalFallbackServer !== saved.fallback));

  useUnsaved(hasUnsavedChanges, saving);
  if (!policy) return null;
  const errors = policyData && compileError(policyData);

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

    setSaving(true);
    try {
      const res = await api.savePolicy(nextPolicy);
      onPolicyUpdated?.(res);
      if (compileError(res)) {
        flash("warn", draftWarning);
        return;
      }
      flash("ok", "已保存 sing-box DNS 增强策略（草稿），请前往「预演与发布」生效");
    } catch (ex) {
      flash("error", `保存失败：${ex instanceof Error ? ex.message : String(ex)}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <fieldset disabled={saving} className="min-w-0 pt-3 space-y-3.5 text-xs">
      {capabilityNotice}
      {errors && <p role="alert" style={{ color: "var(--critical-ink)" }}>{errors}</p>}
      {/* Section Header */}
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-2 flex-wrap">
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
            {loadingCaps ? "探测中..." : `目标 ${effectiveVersion} · ${effectiveProfile}`}
          </span>
        </div>

        <div className="flex items-center gap-2">
          {hasUnsavedChanges && (
            <button
              type="button"
              className="pp-btn pp-btn-sm"
              disabled={saving}
              onClick={handleReset}
            >
              还原
            </button>
          )}
          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary"
            disabled={saving || !hasUnsavedChanges}
            onClick={() => void handleSave()}
          >
            {saving ? <Loader2 size={12} className="animate-spin" /> : <Check size={12} />}
            <span>{saving ? "保存中..." : "保存 DNS 策略"}</span>
          </button>
        </div>
      </div>

      <p className="text-[11px] m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
        仅作用于网关 <span className="mono">sing-box</span> DNS 渲染，不影响 Clash / Surge 订阅配置。若目标内核低于 1.14.0，已配置项将在发布时安全跳过或回退，源策略完整保留。
      </p>

      <div className="space-y-2.5">
        {/* 1. DNS Optimistic Cache */}
        <div
          className={`rounded-xl p-3 space-y-2 transition ${optLockedAndUnconfigured ? "opacity-60" : ""}`}
          style={{
            background: "var(--surface-2)",
            border: `1px solid ${
              !optSupported && (optConfiguredInPolicy || optEnabled)
                ? "var(--warning)"
                : "var(--border)"
            }`,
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
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                  >
                    1.14+ 推荐开启
                  </span>
                ) : (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium"
                    style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                    title={`当前目标内核 ${effectiveVersion}，升级至 sing-box >= 1.14.0 即可启用`}
                  >
                    1.14+
                  </span>
                )}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                缓存过期但在宽限期内立即返回旧记录并后台异步刷新，降低节点域名解析尾延迟。
              </div>
            </div>

            <select aria-label="乐观缓存策略" className="pp-input text-xs" value={mode}
              disabled={optLockedAndUnconfigured}
              onChange={(e) => setMode(e.target.value as OptimisticMode)}>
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
                {notice}
              </span>
            </div>
          )}

          {wantsOptimistic && hasCacheConflict && (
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

          <p className="pp-subtle">
            来源 {mode === "inherit" ? "系统设置（继承" + (!capById.dns_optimistic ? "未知" : tierBOptToggleOn ? "开启" : "关闭") + "）" : "策略草稿（显式设置）"}
            {" · "}发布后有效状态 {effectiveOptimistic}
          </p>

          {optEnabled && (
            <div className="flex items-center gap-2 flex-wrap pt-1">
              <label htmlFor="dns-singbox-enhancements-card-optTimeout" className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                宽限时长（可选）：
              </label>
              <input id="dns-singbox-enhancements-card-optTimeout"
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

        {/* 2. DNS Query Timeout */}
        <div
          className={`rounded-xl p-3 space-y-2 transition ${timeoutLockedAndUnconfigured ? "opacity-60" : ""}`}
          style={{
            background: "var(--surface-2)",
            border: `1px solid ${
              !timeoutSupported && (timeoutConfiguredInPolicy || Boolean(dnsTimeout.trim()))
                ? "var(--warning)"
                : "var(--border)"
            }`,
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
                    1.14+
                  </span>
                )}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                全局 DNS 查询超时上限（留空则沿用内核默认 10s，避免过短导致海外 DoH 冷启动偶发超时）。
              </div>
            </div>

            {!timeoutLockedAndUnconfigured && (
              <div className="flex items-center gap-1.5 shrink-0">
                <input aria-label="DNS 超时"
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
                {notice}
              </span>
            </div>
          )}
        </div>

        {/* 3. RealIP CN Response Evaluation Template */}
        <div
          className={`rounded-xl p-3 space-y-2 transition ${evalLockedAndUnconfigured ? "opacity-60" : ""}`}
          style={{
            background: "var(--surface-2)",
            border: `1px solid ${
              !evalSupported && (evalConfiguredInPolicy || evalEnabled)
                ? "var(--warning)"
                : "var(--border)"
            }`,
          }}
        >
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-0.5 min-w-0">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                  RealIP 国内响应评估模板
                </span>
                <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                  evaluate + match_response + geoip-cn
                </span>
                {evalSupported ? (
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
                    1.14+
                  </span>
                )}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                先评估国内 DNS 响应，命中 geoip-cn 即直接返回，否则回退海外上游。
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
                {notice}
              </span>
            </div>
          )}

          {(evalEnabled || revealEvaluation) && (
            <div className="pt-1 space-y-2">
              <button
                type="button"
                className="inline-flex items-center gap-1 text-[11px] cursor-pointer"
                style={{ color: "var(--text-secondary)" }}
                disabled={revealEvaluation}
                onClick={() => setEvalDetailsOpen((v) => !v)}
              >
                {evalDetailsOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                <span>
                  评估与回退服务器（当前评估服务器：{evalServer || "未配置"}）
                </span>
              </button>

              {(evalDetailsOpen || revealEvaluation) && (
                <div
                  className="rounded-lg p-2.5 grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px]"
                  style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                >
                  <div>
                    <label htmlFor="dns-singbox-enhancements-card-evalServer" className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                      国内评估 DNS 服务器 (server)
                    </label>
                    <select id="dns-singbox-enhancements-card-evalServer"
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
                    <label htmlFor="dns-singbox-enhancements-card-evalFallbackServer" className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                      非国内回退 DNS（可选）
                    </label>
                    <select id="dns-singbox-enhancements-card-evalFallbackServer"
                      className="pp-input w-full text-xs !py-1 mono"
                      value={evalFallbackServer}
                      onChange={(e) => setEvalFallbackServer(e.target.value)}
                    >
                      <option value="">默认沿用 dns.final ({String(dns.final || "public")})</option>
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
              )}
            </div>
          )}
        </div>
      </div>
    </fieldset>
  );
}
