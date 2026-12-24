import { useState } from "react";
import { Image, ImageOff } from "lucide-react";
import { groupOverride, iconDisabled, resolveGroupIcon, validateGroupIconUrl, type GroupKind } from "../utils/groupIcons";
import type { GroupIconsConfig } from "../types";

interface PreviewProps {
  url: string;
  size: number;
  disabled?: boolean;
  onFailure?: () => void;
}

function PreviewImage({ url, size, onFailure }: PreviewProps) {
  const [failed, setFailed] = useState(false);
  if (failed) return <ImageOff size={size} aria-label="预览加载失败" />;
  return (
    <img src={url} width={size} height={size} alt="" className="object-contain rounded"
      loading="lazy" decoding="async" referrerPolicy="no-referrer"
      onError={() => { setFailed(true); onFailure?.(); }} />
  );
}

export function GroupIconPreview(props: PreviewProps) {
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
  const url = resolveGroupIcon(name, kind, icon, config);
  const manual = icon || groupOverride(name, config);
  const disabled = iconDisabled(manual);
  const label = disabled ? "已禁用" : !url ? "未设置" : manual ? "手动指定" : "Qure 自动匹配";
  return { url, disabled, label };
}

export function GroupIconButton(props: IconTarget & { saving: boolean; onClick: () => void }) {
  const { url, disabled, label } = iconStatus(props);
  const title = "设置策略组图标 (Surge / Clash)";
  return (
    <button type="button" title={url || disabled ? title + " · " + label : title}
      aria-label={props.name + " · 设置策略组图标"} disabled={props.saving} onClick={props.onClick}
      className="inline-flex items-center justify-center shrink-0 size-6 rounded-md hover:bg-[var(--chip)] cursor-pointer"
      style={{ color: "var(--text-muted)" }}>
      <GroupIconPreview url={url} size={url ? 18 : 14} disabled={disabled} />
    </button>
  );
}
