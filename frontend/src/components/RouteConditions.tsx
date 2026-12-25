import { SlidersHorizontal } from "lucide-react";
import type { PolicySettings } from "../types";
import { protocols, type ConditionDraft } from "../utils/routeConditions";

const shortcuts = [
  ["bittorrent_direct", "BT/PT 强制直连", "仅 sing-box", "识别下载流量后直连，节省代理流量。"],
  ["block_quic", "屏蔽 QUIC（UDP 443）", "三端", "拦截 UDP 443 回落 TCP，sing-box 同时拦截嗅探到的 QUIC。"],
] as const;

export function ProtocolShortcuts({ settings, disabled, onToggle }: {
  settings?: PolicySettings;
  disabled: boolean;
  onToggle: (key: typeof shortcuts[number][0]) => void;
}) {
  return (
    <section aria-label="协议防踩坑开关" className="pp-card grid sm:grid-cols-2 gap-x-5 gap-y-2.5 p-3 sm:px-4">
      <h3 className="flex gap-1.5 items-center text-[13px] font-semibold sm:col-span-2">
        <SlidersHorizontal size={14} style={{ color: "var(--accent)" }} /> 协议防踩坑开关
      </h3>
      {shortcuts.map(([key, title, scope, hint]) => {
        const enabled = Boolean(settings?.[key]);
        return (
          <button key={key} type="button" role="switch" aria-checked={enabled} aria-label={title}
            disabled={disabled} onClick={() => onToggle(key)}
            className="flex items-center justify-between text-left gap-2 min-w-0 cursor-pointer disabled:opacity-60 disabled:cursor-default">
            <span className="min-w-0">
              <span className="flex flex-wrap items-center gap-1.5 text-xs font-semibold">
                {title}<span className="pp-chip pp-chip-scene !text-[10px]">{scope}</span>
              </span>
              <span className="block text-[11px] mt-1" style={{ color: "var(--text-secondary)" }}>{hint}</span>
            </span>
            <span className="rounded-full shrink-0 w-9 h-5 p-0.5 transition-colors"
              style={{ background: enabled ? "var(--accent)" : "var(--text-muted)" }}>
              <span className="block w-4 h-4 rounded-full bg-white transition-transform" style={{ transform: enabled ? "translateX(100%)" : undefined }} />
            </span>
          </button>
        );
      })}
    </section>
  );
}

export function RouteConditions({ value, onChange }: {
  value: ConditionDraft;
  onChange: (value: ConditionDraft) => void;
}) {
  return (
    <fieldset className="grid min-w-0 gap-3 text-xs" aria-label="高级匹配条件">
      <label className="grid gap-1 min-w-0">
        目标 IP 段
        <input className="pp-input mono w-full min-w-0" placeholder="192.0.2.0/24, 2001:db8::/32"
          value={value.addresses} onChange={(e) => onChange({ ...value, addresses: e.target.value })} />
      </label>
      <div className="grid grid-cols-[minmax(0,1fr)_auto] gap-2">
        <label className="grid gap-1 min-w-0">
          目标端口与范围
          <input className="pp-input mono min-w-0 w-full" placeholder="443, 6881:6889"
            value={value.ports} onChange={(e) => onChange({ ...value, ports: e.target.value })} />
        </label>
        <label className="grid gap-1">
          传输层
          <select className="pp-input" value={value.network}
            onChange={(e) => onChange({ ...value, network: e.target.value as ConditionDraft["network"] })}>
            <option value="">不限</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
        </label>
      </div>
      <div>
        <div className="mb-1.5">嗅探协议 <span className="pp-chip pp-chip-scene !text-[10px]">仅 sing-box</span></div>
        <div className="flex flex-wrap gap-1.5">
          {protocols.map((p) => {
            const selected = value.protocols.includes(p);
            return (
              <button type="button" key={p} aria-pressed={selected}
                className={"pp-chip mono cursor-pointer !py-1 " + (selected ? "pp-chip-scene" : "")}
                onClick={() => onChange({ ...value, protocols: selected
                  ? value.protocols.filter((item) => item !== p) : [...value.protocols, p] })}>
                {p}
              </button>
            );
          })}
        </div>
      </div>
      <p className="m-0 text-[11px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
        同类条件任选其一，多个值用逗号分隔。选中嗅探协议后，整条规则仅在 sing-box 生效。
      </p>
    </fieldset>
  );
}
