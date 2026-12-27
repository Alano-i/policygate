import { useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  Database,
  Globe,
  Info,
  Radio,
  RefreshCw,
  Route,
} from "lucide-react";
import { SmoothCollapse } from "./SmoothCollapse";
import type {
  DownloadDetourOptions,
  PolicyDocument,
  RulesetEvent,
  RulesetIndexStatus,
} from "../types";
import {
  DETOUR_RECOMMENDATION_HINT,
  buildDownloadDetourOptions,
  formatDownloadDetourLabel,
  formatEventTimestamp,
  formatGatewayRulesetsSummary,
  formatRulesetIndexSummary,
  hasPendingDetourChange,
} from "../utils/rulesetDownload";

interface RulesetStatusCardProps {
  policy: PolicyDocument;
  downloadDetourOptions?: DownloadDetourOptions | null;
  hasLive: boolean;
  indexStatus: RulesetIndexStatus | null;
  statusError: string | null;
  recheckStalled?: boolean;
  recheckError?: string | null;
  refreshingIndex: boolean;
  refreshingStatus: boolean;
  policyBusy: boolean;
  draftStale?: boolean;
  detourOptionsStale?: boolean;
  syncingPolicy?: boolean;
  policySyncError?: string | null;
  yamlDirty: boolean;
  onRefreshIndex: () => void;
  onRefreshStatus: () => void;
  onRetryPolicySync?: () => void;
  onChangeDownloadDetour: (nextDetour: string) => void;
}

type LogTab = "updates" | "errors";

function indexBadgeStyle(state: ReturnType<typeof formatRulesetIndexSummary>["state"]) {
  switch (state) {
    case "ready":
      return { background: "var(--good-soft)", color: "var(--good-ink)" };
    case "refreshing":
      return { background: "var(--accent-soft)", color: "var(--accent)" };
    case "warn":
      return { background: "var(--warning-soft)", color: "var(--warning-ink)" };
    case "error":
      return { background: "var(--critical-soft)", color: "var(--critical-ink)" };
    default:
      return { background: "var(--chip)", color: "var(--text-secondary)" };
  }
}

function formatFullTooltipDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString("zh-CN", { hour12: false });
}

export function RulesetStatusCard({
  policy,
  downloadDetourOptions,
  hasLive,
  indexStatus,
  statusError,
  recheckStalled = false,
  recheckError = null,
  refreshingIndex,
  refreshingStatus,
  policyBusy,
  draftStale = false,
  detourOptionsStale = false,
  syncingPolicy = false,
  policySyncError = null,
  yamlDirty,
  onRefreshIndex,
  onRefreshStatus,
  onRetryPolicySync,
  onChangeDownloadDetour,
}: RulesetStatusCardProps) {
  const [panelOpen, setPanelOpen] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [activeLogTab, setActiveLogTab] = useState<LogTab>("updates");

  const indexSummary = useMemo(
    () => formatRulesetIndexSummary(indexStatus, statusError, { recheckStalled }),
    [indexStatus, statusError, recheckStalled]
  );
  const gatewaySummary = useMemo(
    () =>
      formatGatewayRulesetsSummary(indexStatus?.gateway_rulesets, {
        hasLive,
        loadError: statusError,
      }),
    [indexStatus?.gateway_rulesets, hasLive, statusError]
  );
  const detourOptions = useMemo(
    () => buildDownloadDetourOptions(policy, downloadDetourOptions),
    [policy, downloadDetourOptions]
  );
  const draftPending = useMemo(
    () =>
      hasPendingDetourChange(
        policy.settings?.ruleset_download_detour,
        indexStatus?.gateway_rulesets,
        hasLive
      ),
    [policy.settings?.ruleset_download_detour, indexStatus?.gateway_rulesets, hasLive]
  );

  const openDetails = (preferredTab?: LogTab) => {
    setPanelOpen(true);
    if (preferredTab) {
      setActiveLogTab(preferredTab);
      setDetailsOpen(true);
      return;
    }
    if (!detailsOpen) {
      if (gatewaySummary.errorCount > 0 && gatewaySummary.updateCount === 0) {
        setActiveLogTab("errors");
      } else {
        setActiveLogTab("updates");
      }
    }
    setDetailsOpen((prev) => !prev);
  };

  const activeEvents: RulesetEvent[] =
    activeLogTab === "errors" ? gatewaySummary.recentErrors : gatewaySummary.recentUpdates;

  const indexTooltip = [
    indexSummary.geositeUpdatedAt
      ? `Geosite 更新：${formatFullTooltipDate(indexSummary.geositeUpdatedAt)}`
      : "",
    indexSummary.surgeUpdatedAt
      ? `Surge 更新：${formatFullTooltipDate(indexSummary.surgeUpdatedAt)}`
      : "",
    indexSummary.nextAutoRefreshAt
      ? `下次自动刷新：${formatFullTooltipDate(indexSummary.nextAutoRefreshAt)}`
      : "",
  ]
    .filter(Boolean)
    .join("\n");

  const indexSpinning = refreshingIndex || (Boolean(indexStatus?.refreshing) && !recheckStalled);
  const indexDisabled = refreshingIndex || Boolean(indexStatus?.refreshing);
  const optionsBlocked = Boolean(detourOptionsStale || draftStale);

  const liveBadgeText = !hasLive
    ? "尚未发布"
    : gatewaySummary.loadFailed
    ? "读取失败"
    : !gatewaySummary.loaded
    ? "读取中..."
    : `线上：${gatewaySummary.liveDetourLabel}`;

  const liveBadgeStyle = !hasLive
    ? {
        background: "var(--chip)",
        border: "1px solid var(--border)",
        color: "var(--text-secondary)",
      }
    : gatewaySummary.loadFailed
    ? {
        background: "var(--warning-soft)",
        border: "1px solid var(--warning)",
        color: "var(--warning-ink)",
      }
    : {
        background: "var(--surface-1)",
        border: "1px solid var(--border)",
        color: "var(--text-primary)",
      };

  const hasAnyWarning = Boolean(
    gatewaySummary.hasErrors ||
      indexSummary.hasError ||
      indexSummary.loadFailed ||
      gatewaySummary.loadFailed ||
      indexSummary.recheckStalled
  );
  const compactDetourLabel = formatDownloadDetourLabel(policy.settings?.ruleset_download_detour);

  return (
    <div
      className="pp-card px-3.5 py-2.5 sm:px-4 sm:py-3"
      style={hasAnyWarning ? { borderColor: "var(--warning)" } : undefined}
    >
      {/* Compact Single-Line Summary Header Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 min-w-0 text-xs">
          <span
            className="inline-flex items-center justify-center w-6 h-6 rounded-lg shrink-0"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            <Database size={13} />
          </span>
          <h3 className="text-[13px] font-semibold m-0">规则集状态与下载出口</h3>
          <span
            className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
            style={indexBadgeStyle(indexSummary.state)}
            title={indexTooltip || undefined}
          >
            {indexSummary.badgeLabel}
          </span>
          {!panelOpen && (
            <span className="text-[11px] truncate" style={{ color: "var(--text-secondary)" }}>
              {hasLive && gatewaySummary.loaded && !gatewaySummary.loadFailed
                ? `远程 ${gatewaySummary.totalRemoteRulesets} 个 · `
                : ""}
              下载出口：{compactDetourLabel}
            </span>
          )}
          {!panelOpen && draftPending && (
            <span
              className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
            >
              草稿待发布
            </span>
          )}
          {gatewaySummary.hasErrors && (
            <button
              type="button"
              onClick={() => openDetails("errors")}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium cursor-pointer transition hover:opacity-90"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
              title="点击展开网关 .srs 规则集失败日志"
            >
              <AlertTriangle size={11} />
              <span>{gatewaySummary.errorCount} 条更新失败</span>
            </button>
          )}
          {!panelOpen && !gatewaySummary.hasErrors && (indexSummary.hasError || indexSummary.loadFailed || gatewaySummary.loadFailed) && (
            <button
              type="button"
              onClick={() => setPanelOpen(true)}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium cursor-pointer"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
            >
              <AlertTriangle size={11} />
              <span>存在异常 · 查看详情</span>
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {indexSummary.recheckStalled && (
            <button
              type="button"
              className="pp-btn !py-1 !px-2.5 text-xs"
              style={{
                background: "var(--warning-soft)",
                borderColor: "var(--warning)",
                color: "var(--warning-ink)",
                fontWeight: 600,
              }}
              disabled={refreshingStatus}
              onClick={onRefreshStatus}
              title="重新检查后台刷新状态并恢复自动同步"
            >
              <RefreshCw size={12} className={refreshingStatus ? "animate-spin" : ""} />
              <span>{refreshingStatus ? "检查中..." : "重试检查"}</span>
            </button>
          )}
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            disabled={indexDisabled}
            onClick={onRefreshIndex}
            title="从上游同步面板 Geosite 与 Surge 规则库索引，并刷新网关规则集状态"
          >
            <RefreshCw size={12} className={indexSpinning ? "animate-spin" : ""} />
            <span>
              {indexSpinning
                ? "刷新中..."
                : indexSummary.recheckStalled
                ? "后台刷新中"
                : "刷新索引"}
            </span>
          </button>
          {panelOpen && (
            <button
              type="button"
              className="pp-btn !py-1 !px-2.5 text-xs"
              style={
                detailsOpen
                  ? {
                      background: "var(--accent-soft)",
                      borderColor: "var(--accent)",
                      color: "var(--accent)",
                      fontWeight: 600,
                    }
                  : undefined
              }
              onClick={() => openDetails()}
              aria-expanded={detailsOpen}
            >
              <span>{detailsOpen ? "收起日志" : "网关日志"}</span>
              <ChevronDown
                size={13}
                className={`transition-transform duration-200 ${detailsOpen ? "rotate-180" : ""}`}
              />
            </button>
          )}
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            onClick={() => setPanelOpen((v) => !v)}
            aria-expanded={panelOpen}
          >
            <span>{panelOpen ? "收起" : "展开设置"}</span>
            <ChevronDown
              size={13}
              className={`transition-transform duration-200 ${panelOpen ? "rotate-180" : ""}`}
            />
          </button>
        </div>
      </div>

      {/* Compact 3-Column Overview Strip (shown when expanded) */}
      <SmoothCollapse open={panelOpen}>
      <div className="pt-3 space-y-3">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-2.5">
        {/* a) Panel Ruleset Index */}
        <div
          className="lg:col-span-4 rounded-xl px-3 py-2.5 space-y-1.5 min-w-0"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          title={indexTooltip || undefined}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className="inline-flex items-center gap-1 text-[11px] font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <Database size={11} />
              <span>面板规则库索引</span>
            </span>
            <span
              className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold shrink-0"
              style={indexBadgeStyle(indexSummary.state)}
            >
              {indexSummary.badgeLabel}
            </span>
          </div>

          <div className="text-xs font-medium leading-snug" style={{ color: "var(--text-primary)" }}>
            {indexSummary.countsText}
          </div>

          {indexSummary.loadFailed ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <span className="truncate" style={{ color: "var(--critical-ink)" }} title={indexSummary.errorMessage || undefined}>
                {indexSummary.errorMessage}
              </span>
              <button
                type="button"
                className="pg-inline-action inline-flex items-center gap-1 cursor-pointer shrink-0"
                style={{ color: "var(--accent)" }}
                disabled={refreshingStatus}
                onClick={onRefreshStatus}
              >
                <RefreshCw size={10} className={refreshingStatus ? "animate-spin" : ""} />
                <span>重试</span>
              </button>
            </div>
          ) : (
            <div
              className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px]"
              style={{ color: "var(--text-muted)" }}
            >
              <span>上次更新：{indexSummary.lastUpdatedText}</span>
              <span>·</span>
              <span>下次自动：{indexSummary.nextRefreshText}</span>
            </div>
          )}

          {indexSummary.recheckStalled && (
            <div
              className="flex flex-wrap items-center justify-between gap-2 text-[11px] px-2 py-1 rounded-lg"
              style={{
                background: "var(--warning-soft)",
                border: "1px solid var(--warning)",
                color: "var(--warning-ink)",
              }}
            >
              <span className="truncate" title={recheckError || undefined}>
                {recheckError ? `状态检查失败：${recheckError}` : "后台刷新状态同步超时，可点击重试检查"}
              </span>
              <button
                type="button"
                className="pg-inline-action inline-flex items-center gap-1 cursor-pointer shrink-0 font-semibold"
                style={{ color: "var(--warning-ink)" }}
                disabled={refreshingStatus}
                onClick={onRefreshStatus}
              >
                <RefreshCw size={10} className={refreshingStatus ? "animate-spin" : ""} />
                <span>重试检查</span>
              </button>
            </div>
          )}

          {indexSummary.proxyBadge && (
            <div className="pt-0.5">
              <span
                className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10px] font-medium"
                style={
                  indexSummary.proxyBadge.tone === "accent"
                    ? { background: "var(--accent-soft)", color: "var(--accent)" }
                    : { background: "var(--chip)", color: "var(--text-secondary)" }
                }
                title={indexSummary.proxyBadge.title}
              >
                <Globe size={10} />
                <span>{indexSummary.proxyBadge.label}</span>
              </span>
            </div>
          )}
        </div>

        {/* b) Gateway Remote .srs Rulesets */}
        <div
          className="lg:col-span-4 rounded-xl px-3 py-2.5 space-y-1.5 min-w-0"
          style={{
            background: "var(--surface-2)",
            border: `1px solid ${
              gatewaySummary.hasErrors || gatewaySummary.loadFailed ? "var(--warning)" : "var(--border)"
            }`,
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className="inline-flex items-center gap-1 text-[11px] font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <Radio size={11} />
              <span>网关远程 .srs 规则集</span>
            </span>
            <span
              className="inline-flex items-center px-1.5 py-0.5 rounded-md text-[10px] font-medium max-w-[160px] truncate"
              style={liveBadgeStyle}
              title={
                !hasLive
                  ? "当前策略尚未发布，发布后生效"
                  : gatewaySummary.loaded
                  ? `当前线上生效出口：${gatewaySummary.liveDetourLabel}`
                  : undefined
              }
            >
              {liveBadgeText}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="font-medium" style={{ color: "var(--text-primary)" }}>
              {gatewaySummary.loadFailed
                ? "规则集状态读取失败"
                : !gatewaySummary.loaded
                ? "正在读取网关规则集状态..."
                : !hasLive
                ? "尚未发布线上配置"
                : `共 ${gatewaySummary.totalRemoteRulesets} 个远程规则集`}
            </span>
            {gatewaySummary.available && (
              <>
                <span
                  className="px-1.5 py-0.5 rounded-md text-[10px] font-medium"
                  style={
                    gatewaySummary.updateCount > 0
                      ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                      : { background: "var(--chip)", color: "var(--text-muted)" }
                  }
                >
                  更新 {gatewaySummary.updateCount}
                </span>
                {gatewaySummary.errorCount > 0 ? (
                  <button
                    type="button"
                    onClick={() => openDetails("errors")}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[10px] font-semibold cursor-pointer"
                    style={{
                      background: "var(--warning-soft)",
                      color: "var(--warning-ink)",
                      border: "1px solid var(--warning)",
                    }}
                  >
                    <AlertTriangle size={10} />
                    <span>失败 {gatewaySummary.errorCount}</span>
                  </button>
                ) : (
                  <span
                    className="px-1.5 py-0.5 rounded-md text-[10px]"
                    style={{ background: "var(--chip)", color: "var(--text-muted)" }}
                  >
                    失败 0
                  </span>
                )}
              </>
            )}
          </div>

          {gatewaySummary.loadFailed ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <span style={{ color: "var(--text-muted)" }}>点击重试以同步网关日志与状态</span>
              <button
                type="button"
                className="pg-inline-action inline-flex items-center gap-1 cursor-pointer shrink-0"
                style={{ color: "var(--accent)" }}
                disabled={refreshingStatus}
                onClick={onRefreshStatus}
              >
                <RefreshCw size={10} className={refreshingStatus ? "animate-spin" : ""} />
                <span>重试</span>
              </button>
            </div>
          ) : gatewaySummary.loaded && !gatewaySummary.available && gatewaySummary.unavailableMessage ? (
            <div className="text-[11px] leading-snug" style={{ color: "var(--text-muted)" }}>
              {gatewaySummary.unavailableMessage}
            </div>
          ) : (
            <div
              className="flex flex-wrap items-center justify-between gap-1.5 text-[11px]"
              style={{ color: "var(--text-muted)" }}
            >
              <span>{gatewaySummary.activitySummaryText}</span>
              <button
                type="button"
                onClick={() => openDetails()}
                className="pg-inline-action inline-flex items-center gap-0.5 cursor-pointer"
                style={{ color: "var(--accent)" }}
              >
                <span>{detailsOpen ? "收起详情" : "查看详情"}</span>
                <ChevronDown
                  size={11}
                  className={`transition-transform duration-200 ${detailsOpen ? "rotate-180" : ""}`}
                />
              </button>
            </div>
          )}
        </div>

        {/* c) Ruleset Download Detour Selector */}
        <div
          className="lg:col-span-4 rounded-xl px-3 py-2.5 space-y-1.5 min-w-0"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="ruleset-download-detour-select"
              className="inline-flex items-center gap-1 text-[11px] font-medium"
              style={{ color: "var(--text-secondary)" }}
            >
              <Route size={11} />
              <span>规则集下载出口</span>
            </label>
            <div className="flex items-center gap-1.5 shrink-0">
              {policyBusy ? (
                <span className="text-[10px] font-medium" style={{ color: "var(--accent)" }}>
                  保存中...
                </span>
              ) : optionsBlocked ? (
                syncingPolicy ? (
                  <span className="text-[10px] font-medium" style={{ color: "var(--accent)" }}>
                    正在同步可选出口...
                  </span>
                ) : (
                  <span
                    className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                    style={{
                      background: "var(--warning-soft)",
                      color: "var(--warning-ink)",
                      border: "1px solid var(--warning)",
                    }}
                    title={policySyncError || "节点或策略已变动，请先重新同步可选出口"}
                  >
                    {policySyncError ? "同步失败" : "待同步出口"}
                  </span>
                )
              ) : yamlDirty ? (
                <span
                  className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                  style={{
                    background: "var(--warning-soft)",
                    color: "var(--warning-ink)",
                    border: "1px solid var(--warning)",
                  }}
                  title="YAML 编辑器存在未保存修改，请先保存或撤销后再切换出口"
                >
                  YAML 待保存
                </span>
              ) : !hasLive ? (
                <span
                  className="px-1.5 py-0.5 rounded-full text-[10px] font-medium"
                  style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                  title="当前策略尚未发布，发布后生效"
                >
                  尚未发布
                </span>
              ) : draftPending ? (
                <span
                  className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                  style={{
                    background: "var(--warning-soft)",
                    color: "var(--warning-ink)",
                    border: "1px solid var(--warning)",
                  }}
                  title={`草稿出口与当前线上出口（${gatewaySummary.liveDetourLabel}）不同，发布后生效`}
                >
                  草稿待发布
                </span>
              ) : null}
            </div>
          </div>

          <select
            id="ruleset-download-detour-select"
            className="pp-input w-full text-xs !py-1.5 disabled:opacity-60"
            value={detourOptions.selectedValue}
            disabled={policyBusy || optionsBlocked}
            onChange={(e) => onChangeDownloadDetour(e.target.value)}
          >
            <option value={detourOptions.directOption.value}>
              {detourOptions.directOption.label}
            </option>

            {detourOptions.groupOptions.length > 0 && (
              <optgroup label="策略组（推荐）">
                {detourOptions.groupOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </optgroup>
            )}

            {detourOptions.nodeOptions.length > 0 && (
              <optgroup label="单节点（仅高级用途）">
                {detourOptions.nodeOptions.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </optgroup>
            )}

            {detourOptions.unavailableDraftOption && (
              <optgroup label="当前草稿值（不可用）">
                <option value={detourOptions.unavailableDraftOption.value} disabled>
                  {detourOptions.unavailableDraftOption.label}
                </option>
              </optgroup>
            )}
          </select>

          {optionsBlocked && (
            <div
              className="flex flex-wrap items-center justify-between gap-2 text-[11px] px-2 py-1 rounded-lg"
              style={{
                background: syncingPolicy ? "var(--accent-soft)" : "var(--warning-soft)",
                border: `1px solid ${syncingPolicy ? "var(--accent)" : "var(--warning)"}`,
                color: syncingPolicy ? "var(--accent)" : "var(--warning-ink)",
              }}
            >
              <span className="truncate" title={policySyncError || undefined}>
                {syncingPolicy
                  ? "正在同步最新可选出口..."
                  : policySyncError
                  ? `可选出口同步失败：${policySyncError}`
                  : "节点或策略已变更，等待同步可选出口"}
              </span>
              {!syncingPolicy && onRetryPolicySync && (
                <button
                  type="button"
                  className="pg-inline-action inline-flex items-center gap-1 cursor-pointer shrink-0 font-semibold"
                  style={{ color: "var(--warning-ink)" }}
                  disabled={policyBusy}
                  onClick={onRetryPolicySync}
                >
                  <RefreshCw size={10} />
                  <span>重试同步</span>
                </button>
              )}
            </div>
          )}

          <p className="text-[11px] leading-snug m-0" style={{ color: "var(--text-muted)" }}>
            {DETOUR_RECOMMENDATION_HINT}
          </p>
        </div>
      </div>

      {/* Panel Index Error Alert (only when last_error exists on loaded status) */}
      {indexSummary.loaded && indexSummary.hasError && indexSummary.errorMessage && (
        <div
          className="rounded-lg px-3 py-2 text-xs flex items-start gap-2"
          style={{
            background: "var(--warning-soft)",
            border: "1px solid var(--warning)",
            color: "var(--warning-ink)",
          }}
        >
          <AlertTriangle size={13} className="shrink-0 mt-0.5" />
          <span className="leading-snug break-words">
            面板规则库索引上次刷新存在异常：{indexSummary.errorMessage}
          </span>
        </div>
      )}

      {/* Expandable Gateway .srs Update & Error Log Panel (Progressive Disclosure) */}
      <SmoothCollapse open={detailsOpen} lazy>
        <div
          className="rounded-xl overflow-hidden text-xs"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div
            className="px-3 py-2 flex flex-wrap items-center justify-between gap-2"
            style={{ borderBottom: "1px solid var(--border)", background: "var(--surface-1)" }}
          >
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setActiveLogTab("updates")}
                className="px-2.5 py-1 rounded-md text-xs cursor-pointer transition"
                style={{
                  background: activeLogTab === "updates" ? "var(--accent-soft)" : "var(--surface-2)",
                  color: activeLogTab === "updates" ? "var(--accent)" : "var(--text-secondary)",
                  fontWeight: activeLogTab === "updates" ? 600 : 400,
                }}
              >
                最近更新 ({gatewaySummary.updateCount})
              </button>
              <button
                type="button"
                onClick={() => setActiveLogTab("errors")}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs cursor-pointer transition"
                style={{
                  background:
                    activeLogTab === "errors"
                      ? gatewaySummary.errorCount > 0
                        ? "var(--warning-soft)"
                        : "var(--accent-soft)"
                      : "var(--surface-2)",
                  color:
                    activeLogTab === "errors"
                      ? gatewaySummary.errorCount > 0
                        ? "var(--warning-ink)"
                        : "var(--accent)"
                      : gatewaySummary.errorCount > 0
                      ? "var(--warning-ink)"
                      : "var(--text-secondary)",
                  fontWeight: activeLogTab === "errors" || gatewaySummary.errorCount > 0 ? 600 : 400,
                }}
              >
                {gatewaySummary.errorCount > 0 && <AlertTriangle size={11} />}
                <span>失败日志 ({gatewaySummary.errorCount})</span>
              </button>
            </div>

            <div className="flex items-center gap-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
              <span>
                {!hasLive
                  ? "尚未发布线上配置"
                  : gatewaySummary.loaded
                  ? `线上远程规则集：${gatewaySummary.totalRemoteRulesets} 个 · 出口：${gatewaySummary.liveDetourLabel}`
                  : gatewaySummary.loadFailed
                  ? "状态读取失败"
                  : "读取中..."}
              </span>
              <button
                type="button"
                className="pp-btn !py-0.5 !px-2 text-[11px]"
                disabled={refreshingStatus}
                onClick={onRefreshStatus}
                title="重新读取网关规则集更新与失败日志"
              >
                <RefreshCw size={11} className={refreshingStatus ? "animate-spin" : ""} />
                <span>{refreshingStatus ? "读取中..." : "刷新日志"}</span>
              </button>
            </div>
          </div>

          {gatewaySummary.loadFailed ? (
            <div
              className="px-3.5 py-4 flex flex-wrap items-center justify-between gap-2 text-xs"
              style={{ color: "var(--critical-ink)" }}
            >
              <div className="flex items-start gap-2">
                <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                <span>规则集状态读取失败：{statusError}</span>
              </div>
              <button
                type="button"
                className="pp-btn !py-1 !px-2.5 text-xs"
                disabled={refreshingStatus}
                onClick={onRefreshStatus}
              >
                重试
              </button>
            </div>
          ) : !gatewaySummary.loaded ? (
            <div className="px-3.5 py-4 text-center text-xs" style={{ color: "var(--text-muted)" }}>
              正在读取网关规则集日志...
            </div>
          ) : !gatewaySummary.available ? (
            <div
              className="px-3.5 py-4 flex items-start gap-2 text-xs"
              style={{ color: "var(--text-secondary)" }}
            >
              <Info size={14} className="shrink-0 mt-0.5" style={{ color: "var(--accent)" }} />
              <span>{gatewaySummary.unavailableMessage}</span>
            </div>
          ) : activeEvents.length === 0 ? (
            <div className="px-3.5 py-5 text-center text-xs" style={{ color: "var(--text-muted)" }}>
              {activeLogTab === "errors"
                ? "网关近期日志中未发现远程 .srs 规则集失败记录。"
                : gatewaySummary.emptyLogMessage || "网关近期日志中暂无远程 .srs 规则集更新记录。"}
            </div>
          ) : (
            <div className="max-h-56 overflow-y-auto divide-y" style={{ borderColor: "var(--grid)" }}>
              {activeEvents.map((ev, idx) => {
                const isErr = ev.status === "error";
                const timeText = formatEventTimestamp(ev.timestamp);
                return (
                  <div
                    key={`${ev.tag}-${ev.timestamp}-${idx}`}
                    className="px-3 py-2 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-2.5 text-[11px]"
                    style={{
                      borderColor: "var(--grid)",
                      background: isErr ? "var(--critical-soft)" : undefined,
                    }}
                  >
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span
                        className="w-1.5 h-1.5 rounded-full shrink-0"
                        style={{ background: isErr ? "var(--critical)" : "var(--good)" }}
                      />
                      <span className="pp-chip mono text-[10px] font-semibold">{ev.tag || "rule-set"}</span>
                      <span
                        className="mono text-[10px]"
                        style={{ color: "var(--text-muted)" }}
                        title={formatFullTooltipDate(ev.timestamp) || "日志未携带时间戳"}
                      >
                        {timeText}
                      </span>
                    </div>
                    <span
                      className="mono break-all leading-relaxed flex-1 min-w-0"
                      style={{ color: isErr ? "var(--critical-ink)" : "var(--text-secondary)" }}
                    >
                      {ev.message}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </SmoothCollapse>
      </div>
      </SmoothCollapse>
    </div>
  );
}
