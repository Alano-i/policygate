import { useState } from "react";
import { ChevronDown, Image } from "lucide-react";
import type { GroupIconsConfig, PolicyDocument } from "../types";
import {
  defaultQureBaseUrl, iconDisabled, resolveGroupIcon, systemGroups,
  validateGroupIconBaseUrl, validateGroupIconUrl, validateGroupIconValue,
} from "../utils/groupIcons";
import { GroupIconPreview } from "./GroupIconPreview";
import { SmoothCollapse } from "./SmoothCollapse";

const mirrors = [
  ["GitHub Raw（官方）", defaultQureBaseUrl],
  ["jsDelivr Fastly 镜像", "https://fastly.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color"],
  ["jsDelivr 标准镜像", "https://cdn.jsdelivr.net/gh/Koolson/Qure@master/IconSet/Color"],
];

function IconSummary({ policy }: { policy: PolicyDocument }) {
  const cfg = policy.group_icons;
  const manual = [
    ...policy.scenes.map((g) => g.icon),
    ...policy.regions.list.map((g) => g.icon),
    ...Object.values(cfg?.system_overrides || {}),
  ].filter((v) => v && (cfg?.auto_match ? validateGroupIconValue(v) : validateGroupIconUrl(v))).length;
  if (cfg?.auto_match) {
    return <span className="pp-chip !whitespace-normal" style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}>
      Qure 自动匹配已开{manual > 0 && " · " + manual + " 项手动覆写"}
    </span>;
  }
  return manual ? <span className="pp-chip pp-chip-scene">仅手动图标 · {manual} 项</span>
    : <span className="pp-chip" style={{ color: "var(--text-secondary)" }}>未启用 · 0 外链</span>;
}

export function GroupIconsCard({ policy, saving, onSave }: {
  policy: PolicyDocument;
  saving: boolean;
  onSave: (next: PolicyDocument) => Promise<boolean>;
}) {
  const [open, setOpen] = useState(false);
  const [systemsOpen, setSystemsOpen] = useState(false);
  const [draft, setDraft] = useState<GroupIconsConfig>();
  const cfg = draft ?? policy.group_icons ?? {};
  const overrides = cfg.system_overrides || {};
  const count = systemGroups.filter((name) => overrides[name]).length;
  const invalidBase = Boolean(cfg.base_url && !validateGroupIconBaseUrl(cfg.base_url));
  const invalid = invalidBase || Object.values(overrides).some((v) => !validateGroupIconValue(v));
  const setOverride = (name: string, value: string) =>
    setDraft({ ...cfg, system_overrides: { ...overrides, [name]: value } });
  const reset = () => {
    const remaining = Object.fromEntries(Object.entries(overrides).filter(([name]) => !systemGroups.includes(name)));
    setDraft({ system_overrides: remaining });
  };

  return (
    <section className="pp-card">
      <button type="button" className="w-full flex items-center text-left cursor-pointer gap-3 px-4 py-2.5"
        aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="size-7 shrink-0 rounded-lg grid place-items-center"
          style={{ color: "var(--accent)", background: "var(--accent-soft)" }}><Image size={16} /></span>
        <span className="flex flex-1 min-w-0 flex-wrap gap-x-3 gap-y-1 items-center">
          <span className="text-sm font-semibold">策略组图标（Surge / Clash）</span>
          <IconSummary policy={policy} />
          {draft && <span className="text-xs" style={{ color: "var(--warning-ink)" }}>未保存</span>}
          <span className="text-xs sm:ml-auto" style={{ color: "var(--text-muted)" }}>sing-box 自动忽略</span>
        </span>
        <ChevronDown size={16} className={open ? "rotate-180" : ""} />
      </button>
      <SmoothCollapse open={open} lazy>
        <fieldset disabled={saving} className="min-w-0 space-y-4 p-4 text-xs" style={{ borderTop: "1px solid var(--border)" }}>
          <div className="space-y-1.5">
            <label className="flex items-center gap-2 cursor-pointer font-medium text-[13px]">
              <input type="checkbox" checked={cfg.auto_match === true} style={{ accentColor: "var(--accent)" }}
                onChange={(e) => setDraft({ ...cfg, auto_match: e.target.checked })} />
              启用开源图标包自动匹配（Qure 风格）
            </label>
            <p className="leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              开启后，面板预览和 Surge、Clash 客户端会从图床加载彩色图标。关闭后仅加载手动指定的图标，单组设置优先。
            </p>
          </div>
          {(cfg.auto_match || cfg.base_url) && (
            <div className="space-y-2">
              <label className="block font-medium" htmlFor="group-icon-base">图标镜像前缀（Base URL）</label>
              <input id="group-icon-base" className="pp-input w-full mono" placeholder={defaultQureBaseUrl}
                spellCheck={false} value={cfg.base_url || ""} aria-invalid={invalidBase}
                onChange={(e) => setDraft({ ...cfg, base_url: e.target.value })} />
              {invalidBase && <p role="alert" style={{ color: "var(--critical-ink)" }}>
                请填写不带查询参数的 HTTP(S) 前缀，最多 440 字节。
              </p>}
              <div className="flex flex-wrap gap-1.5">
                {mirrors.map(([label, url]) => {
                  const active = (cfg.base_url || defaultQureBaseUrl) === url;
                  return <button type="button" key={url} aria-pressed={active}
                    className={"pp-chip cursor-pointer !rounded-full !px-3 !py-1 hover:opacity-80 " + (active ? "pp-chip-scene" : "")}
                    onClick={() => setDraft({ ...cfg, base_url: url })}>{label}</button>;
                })}
              </div>
            </div>
          )}
          <div className="rounded-lg px-3 py-2.5" style={{ background: "var(--surface-2)" }}>
            <button className="w-full flex items-center gap-2 text-left cursor-pointer font-medium"
              aria-expanded={systemsOpen} onClick={() => setSystemsOpen(!systemsOpen)}>
              <ChevronDown size={14} className={systemsOpen ? "" : "-rotate-90"} />
              内置系统策略组图标覆写（5 组）{count > 0 && <span className="pp-chip">{count} 项</span>}
            </button>
            <SmoothCollapse open={systemsOpen} lazy>
              <div className="space-y-2 pt-3">
                <p style={{ color: "var(--text-secondary)" }}>默认代理、漏网之鱼等场景组和地区组可在下方对应卡片中编辑。</p>
                {systemGroups.map((name, index) => {
                  const value = overrides[name] || "";
                  const off = iconDisabled(value);
                  const url = resolveGroupIcon(name, "service", value, cfg);
                  const bad = !validateGroupIconValue(value);
                  return (
                    <div key={name}>
                      <div className="flex items-center gap-2 flex-wrap">
                        <label htmlFor={"icon-" + index} className="w-36 flex items-center gap-2">
                          {url && <GroupIconPreview url={url} size={20} />}{name}
                        </label>
                        <input id={"icon-" + index} className="pp-input mono min-w-0 flex-1 basis-44"
                          spellCheck={false} placeholder={off ? "已禁用" : "留空继承"} disabled={off}
                          aria-invalid={bad} value={off ? "" : value} onChange={(e) => setOverride(name, e.target.value)} />
                        {(cfg.auto_match || off) && <label className="inline-flex gap-1 items-center cursor-pointer">
                          <input type="checkbox" checked={off} aria-label={"禁用 " + name + " 图标"}
                            style={{ accentColor: "var(--accent)" }} onChange={(e) => setOverride(name, e.target.checked ? "none" : "")} />
                          禁用
                        </label>}
                      </div>
                      {bad && <p role="alert" style={{ color: "var(--critical-ink)" }}>请输入有效的 HTTP(S) 图标地址。</p>}
                    </div>
                  );
                })}
              </div>
            </SmoothCollapse>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button className="pp-btn" title="关闭自动匹配，清空镜像和五个内置组的覆写，保留单组设置" onClick={reset}>恢复默认</button>
            <button className="pp-btn pp-btn-primary" disabled={!draft || invalid}
              onClick={async () => { if (await onSave({ ...policy, group_icons: cfg })) setDraft(undefined); }}>
              保存图标配置
            </button>
          </div>
        </fieldset>
      </SmoothCollapse>
    </section>
  );
}
