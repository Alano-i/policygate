import { useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronUp,
  Loader2,
  Radar,
} from "lucide-react";
import { api } from "../api/client";
import { useToast } from "./ToastProvider";
import type { GatewayDriverKind, GatewayOverlayDetectResponse, OverlayPreset } from "../types";

export interface GatewayOverlayFieldsPatch {
  preset?: OverlayPreset;
  tproxyPort?: number;
  dnsPort?: number;
  mixedPort?: number;
  clashApiListen?: string;
  cacheFilePath?: string;
}

interface GatewayOverlayPanelProps {
  title?: string;
  gatewayDriver?: GatewayDriverKind;
  gatewayCtlSocket?: string;
  gatewayCtlUrl?: string;
  gatewayCtlToken?: string;
  clearGatewayCtlToken?: boolean;
  overlayPreset: OverlayPreset;
  tproxyPort: number;
  dnsPort: number;
  mixedPort: number;
  resetMixed: boolean | null;
  onResetMixed: (reset: boolean) => void;
  clashApiListen: string;
  cacheFilePath: string;
  routerSsh: string;
  savingOverlay: boolean;
  overlaySecretSet?: boolean;
  showSecretBadge?: boolean;
  monitorLinkActive?: boolean;
  onMonitorLinkHover?: (hovering: boolean) => void;
  onSelectPreset: (preset: Exclude<OverlayPreset, "custom">) => void;
  onFieldsChange: (patch: GatewayOverlayFieldsPatch) => void;
  onNativeDetected?: (res: GatewayOverlayDetectResponse) => void;
  onSaveOverlay: () => void | Promise<void>;
}

const PRESET_OPTIONS: {
  id: Exclude<OverlayPreset, "custom">;
  title: string;
  subtitle: string;
}[] = [
  {
    id: "native_gateway",
    title: "内置原生 sing-box",
    subtitle: "default_mark 512",
  },
  {
    id: "openwrt_momo",
    title: "OpenWrt momo",
    subtitle: "外部 OpenWrt 网关",
  },
  {
    id: "linux_singbox",
    title: "通用 Linux sing-box",
    subtitle: "systemd 或 Docker",
  },
];

export function MixedLoopbackReset({ checked, onChange }: {
  checked: boolean | null;
  onChange: (reset: boolean) => void;
}) {
  if (checked === null) return null;
  return (
    <label className="flex items-start gap-2 rounded-lg p-3 text-xs cursor-pointer"
      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}>
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
      <span>现有 Mixed 代理对外开放且未配置用户认证。勾选后保存模板，将未认证的监听地址改为 127.0.0.1，仅限网关本机访问。</span>
    </label>
  );
}

export function GatewayOverlayPanel({
  title = "网关本地端口模板",
  gatewayDriver = "legacy_ssh",
  gatewayCtlSocket = "",
  gatewayCtlUrl = "",
  gatewayCtlToken = "",
  clearGatewayCtlToken = false,
  overlayPreset,
  tproxyPort,
  dnsPort,
  mixedPort,
  resetMixed,
  onResetMixed,
  clashApiListen,
  cacheFilePath,
  routerSsh,
  savingOverlay,
  overlaySecretSet,
  showSecretBadge = false,
  monitorLinkActive = false,
  onMonitorLinkHover,
  onSelectPreset,
  onFieldsChange,
  onNativeDetected,
  onSaveOverlay,
}: GatewayOverlayPanelProps) {
  const { flash } = useToast();
  const [detecting, setDetecting] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [detectedPath, setDetectedPath] = useState<string | null>(null);

  const isNative = gatewayDriver === "native_agent";
  const hasSshTarget = Boolean(routerSsh.trim());
  const canDetect = isNative || hasSshTarget;

  const handlePresetClick = (preset: Exclude<OverlayPreset, "custom">) => {
    setDetectedPath(null);
    onSelectPreset(preset);
  };

  const handleDetect = async () => {
    if (!isNative && !routerSsh.trim()) {
      flash("warn", "请先配置网关 SSH 地址，即可自动读取真实端口");
      return;
    }
    setDetecting(true);
    try {
      const res: GatewayOverlayDetectResponse = isNative
        ? await api.detectGatewayOverlay({
            gateway_driver: "native_agent",
            gateway_ctl_socket: gatewayCtlSocket.trim(),
            gateway_ctl_url: gatewayCtlUrl.trim(),
            gateway_ctl_token: gatewayCtlToken || undefined,
            use_saved_ctl_token: !clearGatewayCtlToken && !gatewayCtlToken,
          })
        : await api.detectGatewayOverlay({
            gateway_driver: "legacy_ssh",
            router_ssh: routerSsh.trim(),
          });
      if (!res.ok) {
        flash("error", res.error || "从网关自动探测失败");
        return;
      }

      const patch: GatewayOverlayFieldsPatch = {
        preset: res.preset || (isNative ? "native_gateway" : "custom"),
      };
      if (typeof res.tproxy_port === "number") patch.tproxyPort = res.tproxy_port;
      if (typeof res.dns_port === "number") patch.dnsPort = res.dns_port;
      if (typeof res.mixed_port === "number") patch.mixedPort = res.mixed_port;
      if (res.clash_api_listen) patch.clashApiListen = res.clash_api_listen;
      if (res.cache_file_path) patch.cacheFilePath = res.cache_file_path;

      onFieldsChange(patch);
      onNativeDetected?.(res);
      setDetectedPath(res.config_path || "gateway");

      const portSummary = [
        res.tproxy_port ? `TProxy ${res.tproxy_port}` : null,
        res.dns_port ? `DNS ${res.dns_port}` : null,
        res.mixed_port ? `Mixed ${res.mixed_port}` : null,
      ]
        .filter(Boolean)
        .join(" / ");
      const verHint = res.singbox_version ? `sing-box ${res.singbox_version} · ` : "";
      const pathText = res.config_path || "网关配置";
      flash(
        "ok",
        portSummary
          ? `已从 ${pathText} 自动探测，${verHint}${portSummary}，请保存网关模板生效`
          : `已从 ${pathText} 读取网关参数，请保存网关模板生效`
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setDetecting(false);
    }
  };

  const mixedDisplay = resetMixed === true ? `127.0.0.1:${mixedPort}` : `${mixedPort}`;

  return (
    <div className="space-y-2">
      {/* Eyebrow Row */}
      <div className="pg-v3-eyebrow">
        <div className="flex items-center gap-2 flex-wrap min-w-0">
          <span>{title} · 随订阅与配置下发</span>
          {showSecretBadge && (
            <span className="text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>
              {overlaySecretSet ? "模板含鉴权密钥" : "模板无鉴权密钥"}
            </span>
          )}
          {(detectedPath || overlayPreset === "custom") && (
            <span
              className="pp-chip text-[10px] shrink-0"
              style={
                detectedPath
                  ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                  : { background: "var(--accent-soft)", color: "var(--accent)" }
              }
            >
              {detectedPath ? "已自动探测" : "已自定义"}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0 flex-wrap">
          <button
            type="button"
            className="pg-text-btn"
            disabled={detecting}
            title={
              isNative
                ? "通过内置原生控制口自动读取运行中端口、内核版本与能力标签"
                : hasSshTarget
                ? "通过 SSH 只读探测网关当前运行的 sing-box 端口与缓存路径"
                : "请先配置网关 SSH 地址以自动读取端口"
            }
            style={!canDetect ? { opacity: 0.65 } : undefined}
            onClick={() => void handleDetect()}
          >
            {detecting ? <Loader2 size={12} className="animate-spin" /> : <Radar size={12} />}
            从网关自动读取
          </button>
          <button
            type="button"
            className={`pg-text-btn${showAdvanced ? " active" : ""}`}
            aria-expanded={showAdvanced}
            onClick={() => setShowAdvanced((v) => !v)}
          >
            修改端口
            {showAdvanced ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
          </button>
        </div>
      </div>

      {/* Hairline-Divided 4-Cell Port Strip */}
      <div className="pg-ports-strip">
        <div className="pg-port-cell">
          <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
            <span>透明代理</span>
            <span className="mono">TProxy</span>
          </div>
          <div className="mono text-[15px] font-semibold leading-tight" style={{ color: "var(--text-primary)", letterSpacing: "-0.02em" }}>
            {tproxyPort}
          </div>
          <div className="text-[11px] min-h-[18px] flex items-center" style={{ color: "var(--text-secondary)" }}>
            {overlayPreset === "native_gateway" ? "fwmark 512" : "透明转发"}
          </div>
        </div>

        <div className="pg-port-cell">
          <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
            <span>内核 DNS</span>
            <span className="mono">UDP/TCP</span>
          </div>
          <div className="mono text-[15px] font-semibold leading-tight" style={{ color: "var(--text-primary)", letterSpacing: "-0.02em" }}>
            {dnsPort}
          </div>
          <div className="text-[11px] min-h-[18px] flex items-center" style={{ color: "var(--text-secondary)" }}>
            内置转发
          </div>
        </div>

        <div className="pg-port-cell">
          <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
            <span>混合代理</span>
            <span className="mono">Mixed</span>
          </div>
          <div
            className="mono text-[15px] font-semibold leading-tight truncate"
            style={{ color: "var(--text-primary)", letterSpacing: "-0.02em" }}
            title={mixedDisplay}
          >
            {mixedDisplay}
          </div>
          <div className="text-[11px] min-h-[18px] flex items-center justify-between gap-2">
            {resetMixed !== null ? (
              <>
                <span style={{ color: resetMixed ? "var(--good-ink)" : "var(--warning-ink)" }}>
                  {resetMixed ? "仅网关本机" : "局域网开放"}
                </span>
                <button
                  type="button"
                  className="border-0 bg-transparent p-0 text-[11px] font-semibold cursor-pointer hover:underline shrink-0"
                  style={{ color: "var(--accent)" }}
                  onClick={() => onResetMixed(!resetMixed)}
                >
                  {resetMixed ? "恢复开放" : "改为仅本机"}
                </button>
              </>
            ) : (
              <span style={{ color: "var(--text-secondary)" }}>受控监听</span>
            )}
          </div>
        </div>

        <div
          className={`pg-port-cell interactive-link${monitorLinkActive ? " linked-glow" : ""}`}
          onMouseEnter={() => onMonitorLinkHover?.(true)}
          onMouseLeave={() => onMonitorLinkHover?.(false)}
        >
          <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
            <span>监控管理口</span>
            <span>Clash 协议</span>
          </div>
          <div
            className="mono text-[15px] font-semibold leading-tight truncate"
            style={{ color: "var(--text-primary)", letterSpacing: "-0.02em" }}
            title={clashApiListen}
          >
            {clashApiListen || "未配置"}
          </div>
          <div className="text-[11px] min-h-[18px] flex items-center" style={{ color: "var(--text-secondary)" }}>
            对应上方监听端
          </div>
        </div>
      </div>

      {/* Inline security confirmation when unauthenticated public Mixed listener is pending reset */}
      {resetMixed === false && <MixedLoopbackReset checked={resetMixed} onChange={onResetMixed} />}

      {/* Collapsible Template & Advanced Port Drawer */}
      {showAdvanced && (
        <div
          className="rounded-xl p-4 space-y-3.5"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
              端口模板预设
            </div>
            <div className="pg-driver-strip" role="radiogroup" aria-label="端口模板预设">
              {PRESET_OPTIONS.map((opt) => {
                const active = overlayPreset === opt.id;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    className={`pg-driver-option${active ? " active" : ""}`}
                    onClick={() => handlePresetClick(opt.id)}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold truncate" style={{ color: "var(--text-primary)" }}>
                        {opt.title}
                      </div>
                      <div className="text-[11px] truncate mt-0.5" style={{ color: "var(--text-muted)" }}>
                        {opt.subtitle}
                      </div>
                    </div>
                    <span className="pg-radio-dot" aria-hidden="true" />
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1">
              <label className="block text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                TProxy 端口
              </label>
              <input
                type="number"
                className="pp-input w-full mono"
                value={tproxyPort}
                onChange={(e) => {
                  setDetectedPath(null);
                  onFieldsChange({ tproxyPort: Number(e.target.value), preset: "custom" });
                }}
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                DNS 端口
              </label>
              <input
                type="number"
                className="pp-input w-full mono"
                value={dnsPort}
                onChange={(e) => {
                  setDetectedPath(null);
                  onFieldsChange({ dnsPort: Number(e.target.value), preset: "custom" });
                }}
              />
            </div>
            <div className="space-y-1">
              <label className="block text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                Mixed 混合代理端口
              </label>
              <input
                type="number"
                className="pp-input w-full mono"
                value={mixedPort}
                onChange={(e) => {
                  setDetectedPath(null);
                  onFieldsChange({ mixedPort: Number(e.target.value), preset: "custom" });
                }}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                <label>网关侧监控监听地址</label>
                <span className="mono font-normal" style={{ color: "var(--text-muted)" }}>external_controller</span>
              </div>
              <input
                type="text"
                className="pp-input w-full mono"
                value={clashApiListen}
                onChange={(e) => {
                  setDetectedPath(null);
                  onFieldsChange({ clashApiListen: e.target.value, preset: "custom" });
                }}
              />
              <p className="text-[11px] m-0" style={{ color: "var(--text-muted)" }}>
                非本机回环地址须设置密钥；Mixed 默认仅本机，远程访问需配置 users。
              </p>
            </div>
            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2 text-[11.5px] font-semibold" style={{ color: "var(--text-secondary)" }}>
                <label>状态缓存路径</label>
                <span className="mono font-normal" style={{ color: "var(--text-muted)" }}>cache_file.path</span>
              </div>
              <input
                type="text"
                className="pp-input w-full mono"
                value={cacheFilePath}
                onChange={(e) => {
                  setDetectedPath(null);
                  onFieldsChange({ cacheFilePath: e.target.value, preset: "custom" });
                }}
              />
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={savingOverlay}
              onClick={() => void onSaveOverlay()}
            >
              {savingOverlay ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存网关模板
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
