import { useRequestGate } from "./Guards";
import { useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Loader2,
  Radar,
  SlidersHorizontal,
} from "lucide-react";
import { api } from "../api/client";
import { useToast } from "./ToastProvider";
import type { GatewayDriverKind, GatewayOverlayDetectResponse, OverlayPreset } from "../types";

export interface GatewayOverlayFieldsPatch {
  preset?: OverlayPreset;
  tproxyPort?: string;
  dnsPort?: string;
  mixedPort?: string;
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
  tproxyPort: string;
  dnsPort: string;
  mixedPort: string;
  resetMixed: boolean | null;
  onResetMixed: (reset: boolean) => void;
  clashApiListen: string;
  cacheFilePath: string;
  routerSsh: string;
  savingOverlay: boolean;
  overlaySecretSet?: boolean;
  showSecretBadge?: boolean;
  onSelectPreset: (preset: Exclude<OverlayPreset, "custom">) => void;
  onFieldsChange: (patch: GatewayOverlayFieldsPatch) => void;
  startNativeDetection?: () => (res: GatewayOverlayDetectResponse) => void;
  onSaveOverlay: () => void | Promise<void>;
}

const PRESET_CARDS: {
  id: Exclude<OverlayPreset, "custom">;
  title: string;
  subtitle: string;
}[] = [
  {
    id: "native_gateway",
    title: "内置原生 sing-box 网关",
    subtitle: "推荐 · 免 SSH · default_mark 512",
  },
  {
    id: "openwrt_momo",
    title: "OpenWrt momo",
    subtitle: "适配外部 OpenWrt momo 透明网关",
  },
  {
    id: "linux_singbox",
    title: "通用 Linux sing-box",
    subtitle: "适配外部标准 Linux / Docker 网关",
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
  title = "sing-box 网关模板",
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
  onSelectPreset,
  onFieldsChange,
  startNativeDetection,
  onSaveOverlay,
}: GatewayOverlayPanelProps) {
  const { flash } = useToast();
  const [detecting, setDetecting] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [detectedPath, setDetectedPath] = useState<string | null>(null);

  const detection = useRequestGate();
  useEffect(() => {
    detection.cancel();
    setDetecting(false);
  }, [detection, gatewayDriver, gatewayCtlSocket, gatewayCtlUrl, gatewayCtlToken, clearGatewayCtlToken, routerSsh,
    overlayPreset, tproxyPort, dnsPort, mixedPort, clashApiListen, cacheFilePath, savingOverlay]);

  const isNative = gatewayDriver === "native_agent";
  const hasSshTarget = Boolean(routerSsh.trim());
  const canDetect = isNative ? Boolean(gatewayCtlSocket.trim() || gatewayCtlUrl.trim()) : hasSshTarget;

  const handlePresetClick = (preset: Exclude<OverlayPreset, "custom">) => {
    setDetectedPath(null);
    onSelectPreset(preset);
  };

  const handleDetect = async () => {
    if (!isNative && !routerSsh.trim()) {
      flash("warn", "请先配置网关 SSH 地址，即可一键自动读取真实端口");
      return;
    }
    const ticket = detection.begin("overlay");
    const reportNative = isNative ? startNativeDetection?.() : undefined;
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
      if (!ticket.current()) return;
      if (!res.ok) {
        flash("error", res.error || "从网关自动探测失败");
        return;
      }

      const patch: GatewayOverlayFieldsPatch = {
        preset: res.preset || (isNative ? "native_gateway" : "custom"),
      };
      if (typeof res.tproxy_port === "number") patch.tproxyPort = String(res.tproxy_port);
      if (typeof res.dns_port === "number") patch.dnsPort = String(res.dns_port);
      if (typeof res.mixed_port === "number") patch.mixedPort = String(res.mixed_port);
      if (res.clash_api_listen) patch.clashApiListen = res.clash_api_listen;
      if (res.cache_file_path) patch.cacheFilePath = res.cache_file_path;

      reportNative?.(res);
      const before = { preset: overlayPreset, tproxyPort, dnsPort, mixedPort, clashApiListen, cacheFilePath };
      const changes = (Object.keys(patch) as (keyof GatewayOverlayFieldsPatch)[])
        .filter(key => patch[key] !== before[key])
        .map(key => {
          const labels = { preset: "预设", tproxyPort: "TProxy 端口", dnsPort: "DNS 端口", mixedPort: "Mixed 端口",
            clashApiListen: "Clash API", cacheFilePath: "缓存路径" };
          return labels[key] + "：" + before[key] + " → " + patch[key];
        });
      if (!changes.length) { flash("info", "模板参数一致"); return; }
      if (!window.confirm("将以下差异填入表单？保存后才会更新模板。\n" + changes.join("\n"))) return;
      onFieldsChange(patch);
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
          ? `已从 ${pathText} 自动探测（${verHint}${portSummary}），请点击「保存网关模板」生效`
          : `已从 ${pathText} 读取网关参数，请点击「保存网关模板」生效`
      );
    } catch (ex) {
      if (ticket.current()) flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      if (ticket.current()) setDetecting(false);
    }
  };

  return (
    <div
      className="rounded-xl p-4 space-y-3"
      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
    >
      {/* Header + Actions */}
      <div className="flex items-start justify-between gap-2 flex-wrap">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <SlidersHorizontal size={14} style={{ color: "var(--accent)" }} />
            <span className="text-sm font-semibold">{title}</span>
            {showSecretBadge && (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                {overlaySecretSet ? "模板含鉴权密钥" : "模板无鉴权密钥"}
              </span>
            )}
          </div>
          <p className="text-xs m-0" style={{ color: "var(--text-secondary)" }}>
            用于让生成的订阅匹配网关当前的代理端口与缓存路径；选择网关类型或点击自动探测即可，一般无需手动修改。
          </p>
        </div>

        <div className="flex items-center gap-2 min-w-0 flex-wrap">
          <button
            type="button"
            className="pp-btn pp-btn-sm"
            disabled={detecting || !canDetect}
            title={
              isNative
                ? "通过内置原生控制口（/v1/info）免 SSH 自动读取运行中的端口、内核版本与能力标签"
                : hasSshTarget
                ? "通过 SSH 只读探测网关当前运行的 sing-box 端口与缓存路径"
                : "请先配置网关 SSH 地址，即可一键自动读取真实端口"
            }
            style={!canDetect ? { opacity: 0.65 } : undefined}
            onClick={() => void handleDetect()}
          >
            {detecting ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
            读取模板
          </button>
          <button
            type="button"
            className="pp-btn pp-btn-sm pp-btn-primary"
            disabled={savingOverlay || detecting}
            onClick={() => void onSaveOverlay()}
          >
            {savingOverlay ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
            保存网关模板
          </button>
        </div>
      </div>

      {/* 3 Clean Gateway Type Preset Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
        {PRESET_CARDS.map((card) => {
          const active = overlayPreset === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => handlePresetClick(card.id)}
              className="rounded-lg px-3.5 py-2.5 text-left cursor-pointer transition flex items-center justify-between gap-2"
              style={{
                background: active ? "var(--accent-soft)" : "var(--surface-1)",
                border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
              }}
            >
              <div className="min-w-0">
                <div
                  className="text-xs font-semibold truncate"
                  style={{ color: active ? "var(--accent)" : "var(--text-primary)" }}
                >
                  {card.title}
                </div>
                <div className="text-[11px] truncate mt-0.5" style={{ color: "var(--text-secondary)" }}>
                  {card.subtitle}
                </div>
              </div>
              {active && (
                <span
                  className="w-5 h-5 rounded-full inline-flex items-center justify-center shrink-0"
                  style={{ background: "var(--primary-fill)", color: "#ffffff" }}
                >
                  <Check size={12} />
                </span>
              )}
            </button>
          );
        })}
      </div>

      <MixedLoopbackReset checked={resetMixed} onChange={onResetMixed} />

      {/* Compact Read-Only Parameter Summary Strip */}
      <div
        className="rounded-lg px-3 py-2 flex items-center justify-between gap-2 flex-wrap"
        style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
      >
        <div className="text-[11px] mono truncate" style={{ color: "var(--text-secondary)" }}>
          TProxy {tproxyPort} · DNS {dnsPort} · Mixed {mixedPort} · API {clashApiListen} · {cacheFilePath}
        </div>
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

      {/* Collapsible Advanced Drawer (100% Editable When Expanded) */}
      <div className="pt-0.5">
        <button
          type="button"
          className="inline-flex items-center gap-1.5 text-xs font-medium cursor-pointer py-1 px-0 bg-transparent border-0"
          style={{ color: "var(--text-secondary)" }}
          aria-expanded={showAdvanced}
          onClick={() => setShowAdvanced((v) => !v)}
        >
          {showAdvanced ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          高级端口与路径（一般无需修改）
        </button>

        {showAdvanced && (
          <div className="mt-2.5 space-y-3 pt-2.5" style={{ borderTop: "1px solid var(--grid)" }}>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label htmlFor="gateway-overlay-panel-tproxyPort" className="block text-xs font-medium">TProxy 端口</label>
                <input id="gateway-overlay-panel-tproxyPort"
                  type="number"
                  className="pp-input w-full mono"
                  value={tproxyPort}
                  onChange={(e) => {
                    setDetectedPath(null);
                    onFieldsChange({ tproxyPort: e.target.value, preset: "custom" });
                  }}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="gateway-overlay-panel-dnsPort" className="block text-xs font-medium">DNS 端口</label>
                <input id="gateway-overlay-panel-dnsPort"
                  type="number"
                  className="pp-input w-full mono"
                  value={dnsPort}
                  onChange={(e) => {
                    setDetectedPath(null);
                    onFieldsChange({ dnsPort: e.target.value, preset: "custom" });
                  }}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="gateway-overlay-panel-mixedPort" className="block text-xs font-medium">Mixed 混合代理端口</label>
                <input id="gateway-overlay-panel-mixedPort"
                  type="number"
                  className="pp-input w-full mono"
                  value={mixedPort}
                  onChange={(e) => {
                    setDetectedPath(null);
                    onFieldsChange({ mixedPort: e.target.value, preset: "custom" });
                  }}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label htmlFor="gateway-overlay-panel-clashApiListen" className="block text-xs font-medium">Clash API 监听地址（非回环必须设置密钥，Mixed 默认仅本机，远程需配置 users）</label>
                <input id="gateway-overlay-panel-clashApiListen"
                  type="text"
                  className="pp-input w-full mono"
                  value={clashApiListen}
                  onChange={(e) => {
                    setDetectedPath(null);
                    onFieldsChange({ clashApiListen: e.target.value, preset: "custom" });
                  }}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="gateway-overlay-panel-cacheFilePath" className="block text-xs font-medium">缓存文件路径（cache_file.path）</label>
                <input id="gateway-overlay-panel-cacheFilePath"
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
          </div>
        )}
      </div>
    </div>
  );
}
