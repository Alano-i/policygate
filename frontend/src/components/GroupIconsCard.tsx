import { useState } from "react";
import { ChevronDown, Image, Sparkles } from "lucide-react";
import type { GroupIconsConfig, PolicyDocument } from "../types";
import {
  defaultQureBaseUrl, defaultSystemGroupIcon, groupOverride, iconDisabled, normalizeSystemGroupName, resolveGroupIconForTarget, systemGroups,
  validateGroupIconBaseUrl, validateGroupIconUrl, validateGroupIconValue, validateSurgeGroupIcon,
} from "../utils/groupIcons";
import { GroupIconModal } from "./GroupIconModal";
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
  ].filter((v) => v && (cfg?.auto_match || cfg?.clash_b1_icons ? validateGroupIconValue(v) : (validateGroupIconUrl(v) || validateSurgeGroupIcon(v)))).length;
  if (cfg?.auto_match || cfg?.clash_b1_icons) {
    const parts = [
      cfg?.auto_match ? "Qure 自动匹配" : "",
      cfg?.clash_b1_icons ? "Clash 复用 B1" : "",
    ].filter(Boolean);
    return <span className="pp-chip !whitespace-normal" style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}>
      {parts.join(" + ")}已开{manual > 0 && " · " + manual + " 项手动覆写"}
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
  const [pickerSystemGroup, setPickerSystemGroup] = useState<string | null>(null);
  const [draft, setDraft] = useState<GroupIconsConfig>();
  const cfg = draft ?? policy.group_icons ?? {};
  const overrides = cfg.system_overrides || {};
  const count = systemGroups.filter((name) => groupOverride(name, cfg)).length;
  const invalidBase = Boolean(cfg.base_url && !validateGroupIconBaseUrl(cfg.base_url));
  const invalid = invalidBase || Object.values(overrides).some((v) => !validateGroupIconValue(v));
  const setOverride = (name: string, value: string) => {
    const nextOverrides: Record<string, string> = {};
    for (const [k, v] of Object.entries(overrides)) {
      if (normalizeSystemGroupName(k) !== name) {
        nextOverrides[k] = v;
      }
    }
    nextOverrides[name] = value;
    setDraft({ ...cfg, system_overrides: nextOverrides });
  };
  const reset = () => {
    const remaining = Object.fromEntries(
      Object.entries(overrides).filter(([name]) => !systemGroups.includes(normalizeSystemGroupName(name)))
    );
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
        <fieldset disabled={saving} className="min-w-0 space-y-3.5 p-4 text-xs" style={{ borderTop: "1px solid var(--border)" }}>
          <div className="space-y-2">
            <label className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 cursor-pointer">
              <span className="inline-flex items-center gap-2 font-medium text-[13px]">
                <input type="checkbox" checked={cfg.auto_match === true} style={{ accentColor: "var(--accent)" }}
                  onChange={(e) => setDraft({ ...cfg, auto_match: e.target.checked })} />
                启用 Qure 图标自动匹配
              </span>
              <span style={{ color: "var(--text-muted)" }}>按组名自动匹配彩色图标，单组手动设置优先</span>
            </label>
            <label className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 cursor-pointer">
              <span className="inline-flex items-center gap-2 font-medium text-[13px]">
                <input type="checkbox" checked={cfg.clash_b1_icons === true} style={{ accentColor: "var(--accent)" }}
                  onChange={(e) => setDraft({ ...cfg, clash_b1_icons: e.target.checked })} />
                Clash 复用 Surge B1 图标
              </span>
              <span style={{ color: "var(--text-muted)" }}>在 Clash 订阅中将 B1:: 自动映射为同款 Icons8 图标</span>
            </label>
          </div>
          {(cfg.auto_match || cfg.base_url) && (
            <div className="space-y-2">
              <label className="block font-medium" htmlFor="group-icon-base">镜像前缀（Base URL）</label>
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
              <div className="space-y-2 pt-2.5">
                {systemGroups.map((name, index) => {
                  const value = groupOverride(name, cfg);
                  const off = iconDisabled(value);
                  const sysDefault = defaultSystemGroupIcon(name);
                  const url = resolveGroupIconForTarget("surge", name, "service", value, cfg);
                  const bad = !validateGroupIconValue(value);
                  const defaultHint = cfg.auto_match ? "留空继承 Qure" : sysDefault ? `默认 ${sysDefault}` : "留空无图标";
                  return (
                    <div key={name}>
                      <div className="flex items-center gap-2 flex-wrap">
                        <label htmlFor={"icon-" + index} className="w-28 flex items-center gap-2 font-medium">
                          {url && <GroupIconPreview url={url} size={20} />}{name}
                        </label>
                        <input id={"icon-" + index} className="pp-input mono min-w-0 flex-1 basis-44"
                          spellCheck={false} placeholder={off ? "已禁用" : defaultHint} disabled={off}
                          aria-invalid={bad} value={off ? "" : value} onChange={(e) => setOverride(name, e.target.value)} />
                        <button
                          type="button"
                          className="pp-btn shrink-0 !py-1 !px-2 text-xs"
                          disabled={saving || off}
                          title={`从可视化图标库选择 ${name} 的图标`}
                          onClick={() => setPickerSystemGroup(name)}
                        >
                          <Sparkles size={12} /> 图标库
                        </button>
                        <label
                          className="inline-flex shrink-0 gap-1 items-center cursor-pointer"
                          title="显式禁用该组图标（输出时不生成默认 Emoji 或自动匹配图标）"
                        >
                          <input type="checkbox" checked={off} aria-label={"禁用 " + name + " 图标"}
                            style={{ accentColor: "var(--accent)" }} onChange={(e) => setOverride(name, e.target.checked ? "none" : "")} />
                          禁用
                        </label>
                      </div>
                      {bad && <p role="alert" style={{ color: "var(--critical-ink)" }}>请输入有效的 HTTP(S) 地址或 Surge 内置图标（B1:: / EMOJI:: / SF::）。</p>}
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
      {pickerSystemGroup && (
        <GroupIconModal
          name={pickerSystemGroup}
          kind="service"
          icon={groupOverride(pickerSystemGroup, cfg)}
          config={cfg}
          saving={saving}
          onClose={() => setPickerSystemGroup(null)}
          onSave={async (nextIcon) => {
            setOverride(pickerSystemGroup, nextIcon);
            return true;
          }}
        />
      )}
    </section>
  );
}
