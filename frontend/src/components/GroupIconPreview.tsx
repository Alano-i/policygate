import { useState } from "react";
import { Image, ImageOff, Sparkles } from "lucide-react";
import {
  defaultSystemGroupIcon,
  groupOverride,
  iconDisabled,
  parseSurgeGroupIcon,
  resolveGroupIconForTarget,
  validateGroupIconUrl,
  type GroupKind,
} from "../utils/groupIcons";
import { surgeB1PreviewUrl } from "../utils/surgeIconCatalog";
import type { GroupIconsConfig } from "../types";

interface PreviewProps {
  url: string;
  size: number;
  disabled?: boolean;
  onFailure?: () => void;
}

function PreviewImage({ url, size, fallbackBadge, onFailure }: PreviewProps & { fallbackBadge?: string }) {
  const [failed, setFailed] = useState(false);
  if (failed) {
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
        return <PreviewImage key={previewUrl} {...props} url={previewUrl} fallbackBadge="B1" />;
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

export interface IconTarget {
  name: string;
  kind: GroupKind;
  icon?: string;
  config?: GroupIconsConfig;
}

export function iconStatus({ name, kind, icon, config }: IconTarget) {
  const surgeIcon = resolveGroupIconForTarget("surge", name, kind, icon, config);
  const clashIcon = resolveGroupIconForTarget("clash", name, kind, icon, config);
  const manual = icon || groupOverride(name, config);
  const disabled = iconDisabled(manual);
  const parsed = parseSurgeGroupIcon(surgeIcon);
  const sysDefault = defaultSystemGroupIcon(name);
  const isSystemDefault = !disabled && !manual && !config?.auto_match && Boolean(sysDefault && surgeIcon === sysDefault);
  const label = disabled
    ? "已禁用"
    : !surgeIcon
      ? "未设置"
      : isSystemDefault && parsed?.kind === "emoji"
        ? `默认 Emoji · ${parsed.emoji}`
        : parsed
          ? parsed.kind === "b1"
            ? `Surge 内置 · ${parsed.name}`
            : parsed.kind === "emoji"
              ? `Surge Emoji · ${parsed.emoji}`
              : `SF Symbol · ${parsed.symbol}`
          : manual
            ? "手动指定"
            : "Qure 自动匹配";
  return { url: surgeIcon, surgeIcon, clashIcon, parsed, disabled, isSystemDefault, label };
}

export function GroupIconButton(
  props: IconTarget & { saving: boolean; variant?: "compact" | "card"; onClick: () => void }
) {
  const { url, disabled, label } = iconStatus(props);
  const title = "设置策略组图标 (Surge / Clash)";
  const isCard = props.variant === "card";
  return (
    <button
      type="button"
      title={url || disabled ? title + " · " + label : title}
      aria-label={props.name + " · 设置策略组图标"}
      disabled={props.saving}
      onClick={props.onClick}
      className={
        isCard
          ? "inline-flex items-center justify-center shrink-0 size-[42px] rounded-[11px] border-0 bg-[var(--surface-2)] hover:bg-[var(--chip)] active:scale-95 transition cursor-pointer"
          : "inline-flex items-center justify-center shrink-0 size-6 rounded-md hover:bg-[var(--chip)] cursor-pointer"
      }
      style={{ color: "var(--text-muted)" }}
    >
      <GroupIconPreview url={url} size={isCard ? (url ? 24 : 18) : url ? 18 : 14} disabled={disabled} />
    </button>
  );
}
