import { useState } from "react";
import { groupOverride, iconDisabled, validateGroupIconValue } from "../utils/groupIcons";
import { GroupIconPreview, iconStatus, type IconTarget } from "./GroupIconPreview";
import { Modal } from "./Modal";

export function GroupIconField({ value = "", onChange, disabled }: {
  value?: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  const invalid = !validateGroupIconValue(value);
  return (
    <label className="block space-y-1.5">
      <span className="block font-medium">策略组图标 URL（可选）</span>
      <input className="pp-input w-full mono" value={value} disabled={disabled} spellCheck={false}
        aria-invalid={invalid} placeholder="https://cdn.example.test/icon.png"
        onChange={(e) => onChange(e.target.value)} />
      {invalid && <span className="block" role="alert" style={{ color: "var(--critical-ink)" }}>
        请填写有效的 HTTP(S) 地址，最多 512 字节，不能含逗号、空格、凭据或 #。
      </span>}
    </label>
  );
}

export function GroupIconModal(props: IconTarget & {
  saving: boolean;
  onClose: () => void;
  onSave: (icon: string) => Promise<boolean>;
}) {
  const [value, setValue] = useState(props.icon || "");
  const [failed, setFailed] = useState(false);
  const { url, disabled, label } = iconStatus({ ...props, icon: value });
  const off = iconDisabled(value);
  const change = (next: string) => { setValue(next); setFailed(false); };
  const close = () => { if (!props.saving) props.onClose(); };
  return (
    <Modal open title="策略组图标（Surge / Clash）" onClose={close} maxWidth="max-w-md">
      <div className="space-y-4 text-xs" onKeyDown={(e) => { if (e.key === "Escape") close(); }}>
        <div className="flex items-center gap-3">
          <span className="size-12 shrink-0 rounded-xl grid place-items-center"
            style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}>
            <GroupIconPreview url={url} disabled={disabled} size={32} onFailure={() => setFailed(true)} />
          </span>
          <strong className="text-sm truncate">{props.name}</strong>
          <span className="pp-chip">{label}</span>
        </div>
        {failed && <p style={{ color: "var(--text-secondary)" }}>预览图加载失败，可能受网络或图床限制，不影响保存。</p>}
        <GroupIconField value={off ? "" : value} onChange={change} disabled={props.saving || off} />
        <p style={{ color: "var(--text-secondary)" }}>留空继承图标配置。预览会向图床请求图片，sing-box 自动忽略。</p>
        {(props.config?.auto_match || off || groupOverride(props.name, props.config)) && (
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={off} disabled={props.saving} style={{ accentColor: "var(--accent)" }}
              onChange={(e) => change(e.target.checked ? "none" : "")} />
            不继承自动图标（显式禁用该组图标）
          </label>
        )}
        <div className="flex gap-2 pt-1">
          <button className="pp-btn mr-auto" disabled={props.saving} onClick={() => change("")}>清空</button>
          <button className="pp-btn" disabled={props.saving} onClick={close}>取消</button>
          <button className="pp-btn pp-btn-primary" disabled={props.saving || !validateGroupIconValue(value)}
            onClick={async () => { if (await props.onSave(value)) props.onClose(); }}>保存</button>
        </div>
      </div>
    </Modal>
  );
}
