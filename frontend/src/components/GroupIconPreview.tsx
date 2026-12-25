import { useState } from "react";
import { Image, ImageOff, Sparkles } from "lucide-react";
import {
  groupOverride,
  hasExplicitGroupIcon,
  isSplitGroupIcon,
  parseSurgeGroupIcon,
  resolveGroupIconDetailed,
  validateGroupIconUrl,
  type GroupKind,
  type ResolvedGroupIcon,
} from "../utils/groupIcons";
import { surgeB1PreviewUrl } from "../utils/surgeIconCatalog";
import type { GroupIconsConfig, GroupIconValue } from "../types";

interface PreviewProps {
  url: string;
  size: number;
  disabled?: boolean;
  fallbackEmoji?: string;
  fallbackBadge?: string;
  onFailure?: () => void;
}

function PreviewImage({ url, size, fallbackEmoji, fallbackBadge, onFailure }: PreviewProps) {
  const [failed, setFailed] = useState(false);
  if (failed) {
    if (fallbackEmoji) {
      return (
        <span
          className="inline-flex items-center justify-center leading-none select-none"
          style={{ width: size, height: size, fontSize: Math.round(size * 0.78) }}
          aria-hidden="true"
        >
          {fallbackEmoji}
        </span>
      );
    }
    if (fallbackBadge) {
      return (
        <span
          className="inline-flex items-center justify-center rounded font-semibold mono leading-none select-none"
          style={{
            width: size,
            height: size,
            fontSize: Math.max(9, Math.round(size * 0.42)),
            background: "var(--accent-soft)",
            color: "var(--accent)",
          }}
        >
          {fallbackBadge}
        </span>
      );
    }
    return <ImageOff size={size} aria-label="预览加载失败" />;
  }
  return (
    <img
      src={url}
      width={size}
      height={size}
      alt=""
      className="object-contain rounded"
      loading="lazy"
      decoding="async"
      referrerPolicy="no-referrer"
      onError={() => {
        setFailed(true);
        onFailure?.();
      }}
    />
  );
}

export function GroupIconPreview(props: PreviewProps) {
  const surgeBuiltin = parseSurgeGroupIcon(props.url);
  if (surgeBuiltin) {
    if (surgeBuiltin.kind === "emoji") {
      return (
        <span
          className="inline-flex items-center justify-center leading-none select-none"
          style={{ width: props.size, height: props.size, fontSize: Math.round(props.size * 0.82) }}
          aria-hidden="true"
        >
          {surgeBuiltin.emoji}
        </span>
      );
    }
    if (surgeBuiltin.kind === "b1") {
      const previewUrl = surgeB1PreviewUrl(surgeBuiltin.raw);
      if (previewUrl) {
        return <PreviewImage key={previewUrl} {...props} url={previewUrl} fallbackBadge={props.fallbackBadge || "B1"} />;
      }
      return <Sparkles size={props.size} style={{ color: "var(--accent)" }} />;
    }
    return (
      <span
        className="inline-flex items-center justify-center rounded font-semibold mono leading-none select-none"
        style={{
          width: props.size,
          height: props.size,
          fontSize: Math.max(9, Math.round(props.size * 0.42)),
          background: "var(--accent-soft)",
          color: "var(--accent)",
        }}
        title={surgeBuiltin.raw}
      >
        SF
      </span>
    );
  }
  if (!validateGroupIconUrl(props.url)) {
    const Placeholder = props.disabled ? ImageOff : Image;
    return <Placeholder size={props.size} />;
  }
  return <PreviewImage key={props.url} {...props} />;
}

export function iconSourceLabel(resolved: ResolvedGroupIcon, config?: GroupIconsConfig): string {
  switch (resolved.source) {
    case "preset-native":
      return "原生内置";
    case "preset-image":
      if (resolved.fallbackPack === "qure") return "Qure PNG（兼容）";
      return config?.preset === "clash-verge" ? "Clash Verge SVG" : "Qure PNG";
    case "surge-native":
      return "Surge 原生";
    case "emoji-twemoji":
      return "Twemoji PNG";
    case "emoji-qure":
      return resolved.fallbackPack === "qure" ? "Qure PNG（兼容）" : "Qure PNG";
    case "emoji-clash-verge":
      return "Clash Verge SVG";
    case "b1-icons8":
      return "Icons8 复用";
    case "custom-url":
      return "自定义外链";
    case "auto-native":
      return "自动 · 原生内置";
    case "auto-qure":
      return resolved.fallbackPack === "qure" ? "自动 · Qure 兼容" : "自动 · Qure PNG";
    case "auto-clash-verge":
      return "自动 · Clash Verge";
    case "disabled":
      return "已禁用";
    default:
      return "无图标";
  }
}

export interface IconTarget {
  name: string;
  kind: GroupKind;
  icon?: GroupIconValue;
  config?: GroupIconsConfig;
}

export function iconStatus({ name, kind, icon, config }: IconTarget) {
  const surge = resolveGroupIconDetailed("surge", name, kind, icon, config);
  const clash = resolveGroupIconDetailed("clash", name, kind, icon, config);
  const manual = hasExplicitGroupIcon(icon) ? icon : groupOverride(name, config);
  const isSplit = isSplitGroupIcon(manual);
  const disabled = surge.source === "disabled" && clash.source === "disabled";
  const onlyOneSide = Boolean(surge.value) !== Boolean(clash.value);
  const primaryUrl = surge.value || clash.value;
  const parsed = parseSurgeGroupIcon(surge.value);

  const surgeSummary = surge.value
    ? parsed
      ? surge.value
      : iconSourceLabel(surge, config)
    : surge.source === "disabled"
      ? "已禁用"
      : "未配置";
  const clashSummary = clash.value
    ? iconSourceLabel(clash, config)
    : clash.source === "disabled"
      ? "已禁用"
      : "未配置";

  const detail = `Surge: ${surgeSummary} · Clash: ${clashSummary}`;
  const label = disabled
    ? "已禁用"
    : !primaryUrl
      ? "未设置"
      : isSplit
        ? `分端覆写 · ${detail}`
        : detail;

  return {
    url: primaryUrl,
    surgeIcon: surge.value,
    clashIcon: clash.value,
    surge,
    clash,
    parsed,
    disabled,
    isSplit,
    onlyOneSide,
    label,
  };
}

export function GroupIconButton(
  props: IconTarget & { saving: boolean; variant?: "compact" | "card"; onClick: () => void }
) {
  const { url, disabled, isSplit, onlyOneSide, label } = iconStatus(props);
  const title = "设置策略组图标 (Surge / Clash)";
  const isCard = props.variant === "card";
  const showDot = isCard && (isSplit || onlyOneSide);
  return (
    <button
      type="button"
      title={url || disabled || isSplit ? title + " · " + label : title}
      aria-label={props.name + " · 设置策略组图标"}
      disabled={props.saving}
      onClick={props.onClick}
      className={
        isCard
          ? "relative inline-flex items-center justify-center shrink-0 size-[42px] rounded-[11px] border-0 bg-[var(--surface-2)] hover:bg-[var(--chip)] active:scale-95 transition cursor-pointer"
          : "relative inline-flex items-center justify-center shrink-0 size-6 rounded-md hover:bg-[var(--chip)] cursor-pointer"
      }
      style={{ color: "var(--text-muted)" }}
    >
      <GroupIconPreview url={url} size={isCard ? (url ? 24 : 18) : url ? 18 : 14} disabled={disabled} />
      {showDot && (
        <span
          aria-hidden="true"
          className="absolute bottom-1 right-1 size-1.5 rounded-full pointer-events-none"
          style={{ background: isSplit ? "var(--accent)" : "var(--warning)" }}
        />
      )}
    </button>
  );
}
