import { useCallback, useEffect, useState } from "react";
import { Play, Plus, RefreshCw, RotateCcw, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { VPSMonitor } from "../types";
import {
  eventNames, guardBadge, validateGuard,
  type Evaluation, type GuardAction, type GuardForm, type GuardRule, type GuardSnapshot,
} from "../utils/automation";
import { ConfirmDialog } from "./ConfirmDialog";
import { Modal } from "./Modal";
import { useToast } from "./ToastProvider";

const muted = { color: "var(--text-muted)" };
const panel = { background: "var(--surface-2)", border: "1px solid var(--border)" };
const input = "pp-input w-full min-w-0 mt-1.5";
const newAction = (): GuardAction => ({ group: "", offload_to: "", restore_to: "" });
const thresholds = [
  ["warn_percent", "预警"], ["offload_percent", "降级"], ["restore_percent", "恢复"],
] as const;

function GuardEditor({ rule, monitors, groups, busy, close, save }: {
  rule?: GuardRule;
  monitors: VPSMonitor[];
  groups: GuardSnapshot["groups"];
  busy: boolean;
  close: () => void;
  save: (form: GuardForm) => Promise<void>;
}) {
  const locked = rule?.state === "offloaded" || rule?.pending;
  const [form, setForm] = useState<GuardForm>({
    id: rule?.id, name: rule?.name ?? "", enabled: rule?.enabled ?? true,
    vps_id: rule?.vps_id ?? monitors[0]?.id ?? "",
    warn_percent: rule?.warn_percent ?? 80, offload_percent: rule?.offload_percent ?? 90,
    restore_percent: rule?.restore_percent ?? 20, actions: rule?.actions ?? [newAction()],
  });
  const change = (index: number, action: GuardAction) => setForm({
    ...form, actions: form.actions.map((value, i) => i === index ? action : value),
  });
  const error = validateGuard(form, locked ? undefined : groups);
  return (
    <Modal open title={rule ? "编辑护航规则" : "新增护航规则"} onClose={close} maxWidth="max-w-2xl">
      <form className="space-y-4 text-xs" onSubmit={e => { e.preventDefault(); if (!error) void save(form); }}>
        <div className="grid gap-3 sm:grid-cols-2">
          <label>规则名称
            <input className={input} required maxLength={100} placeholder="例如：下载流量护航" value={form.name}
              onChange={e => setForm({ ...form, name: e.target.value })} />
          </label>
          <label>关联 VPS 监控
            <select className={input} value={form.vps_id} disabled={locked} required
              onChange={e => setForm({ ...form, vps_id: e.target.value })}>
              <option value="">请选择监控项</option>
              {monitors.map(m => <option key={m.id} value={m.id}>{m.name}{!m.enabled && "（已停用）"}</option>)}
            </select>
          </label>
        </div>
        <div className="grid grid-cols-3 gap-2">
          {thresholds.map(([key, label]) => (
            <label key={key}>{label}（%）
              <input className={input} type="number" step={1} min={key === "restore_percent" ? 0 : 1}
                max={key === "offload_percent" ? 100 : 99} required value={Number.isNaN(form[key]) ? "" : form[key]}
                onChange={e => setForm({ ...form, [key]: e.target.valueAsNumber })} />
            </label>
          ))}
        </div>
        <div className="flex items-center justify-between gap-2">
          <strong className="font-semibold">策略组动作</strong>
          {!locked && <button type="button" className="pp-btn" onClick={() => setForm({
            ...form, actions: [...form.actions, newAction()],
          })}><Plus size={13} /> 添加动作</button>}
        </div>
        {locked && <p style={muted}>护航期间可调整恢复出口。请先恢复原出口再更换监控项或策略组。</p>}
        {!Object.keys(groups).length && <p style={{ color: "var(--warning-ink)" }}>没有可切换的策略组，请检查网关连接。</p>}
        {form.actions.map((action, i) => {
          const candidates = groups[action.group]?.all ?? [];
          return (
            <div key={i} className="rounded-xl p-3 grid gap-3 sm:grid-cols-3 relative" style={panel}>
              <label className="min-w-0">策略组
                <select className={input} value={action.group} disabled={locked} required
                  onChange={e => change(i, { ...newAction(), group: e.target.value })}>
                  <option value="">选择策略组</option>
                  {action.group && !groups[action.group] && <option value={action.group}>{action.group}（不可用）</option>}
                  {Object.keys(groups).map(group => <option key={group} value={group}>{group}</option>)}
                </select>
              </label>
              {(["offload_to", "restore_to"] as const).map(key => (
                <label key={key} className="min-w-0">{key === "offload_to" ? "降级出口" : "恢复出口"}
                  <select className={input} value={action[key] ?? ""} required={key === "offload_to"}
                    disabled={!action.group || (locked && key === "offload_to")}
                    onChange={e => change(i, { ...action, [key]: e.target.value })}>
                    <option value="">{key === "offload_to" ? "选择出口" : "自动恢复原出口"}</option>
                    {action[key] && !candidates.includes(action[key]) && <option value={action[key]}>{action[key]}（不可用）</option>}
                    {candidates.map(item => <option key={item} value={item}>{item}</option>)}
                  </select>
                </label>
              ))}
              {!locked && form.actions.length > 1 && (
                <button type="button" aria-label={`删除动作 ${i + 1}`} className="absolute right-2 top-2 cursor-pointer"
                  onClick={() => setForm({ ...form, actions: form.actions.filter((_, n) => n !== i) })}>
                  <Trash2 size={14} />
                </button>
              )}
            </div>
          );
        })}
        <label className="flex gap-2 items-center cursor-pointer">
          <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
          启用自动巡检（每 5 分钟）
        </label>
        {error && <p style={{ color: "var(--warning-ink)" }}>{error}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="pp-btn" onClick={close} disabled={busy}>取消</button>
          <button type="submit" className="pp-btn pp-btn-primary" disabled={!!error || busy}>保存护航规则</button>
        </div>
      </form>
    </Modal>
  );
}

export function QuotaGuardCard({ monitors }: { monitors: VPSMonitor[] }) {
  const { flash } = useToast();
  const [snapshot, setSnapshot] = useState<GuardSnapshot>();
  const [edit, setEdit] = useState<{ rule?: GuardRule }>();
  const [remove, setRemove] = useState<GuardRule>();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ id: string; value: Evaluation }>();
  const [error, setError] = useState("");
  const refresh = useCallback(async () => {
    try {
      setSnapshot(await api.quotaGuard());
      setError("");
    } catch (err) { setError((err as Error).message); }
  }, []);
  useEffect(() => {
    void refresh();
    const timer = window.setInterval(refresh, 60_000);
    return () => window.clearInterval(timer);
  }, [monitors, refresh]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    try { await work(); }
    catch (err) { flash("error", (err as Error).message); }
    finally { setBusy(false); }
  };

  const evaluate = (id: string, mode: "preview" | "evaluate" | "restore") => run(async () => {
    const value = mode === "restore" ? await api.restoreGuard(id) : await api.evaluateGuard(id, mode === "preview");
    setResult({ id, value });
    if (!value.dry_run) {
      flash(value.ok ? "ok" : "warn", value.message);
      await refresh();
    }
  });

  return (
    <section className="pp-card p-4 space-y-3 text-xs min-w-0" data-testid="quota-guard-card">
      <div className="flex flex-wrap gap-2 items-center justify-between">
        <h3 className="text-sm font-semibold m-0 flex items-center gap-1.5">
          <ShieldCheck size={16} style={{ color: "var(--accent)" }} /> VPS 配额护航（自动降级）
        </h3>
        <div className="flex gap-2">
          <button type="button" className="pp-btn !p-2" aria-label="刷新护航状态" onClick={refresh} disabled={busy}>
            <RefreshCw size={13} />
          </button>
          <button type="button" className="pp-btn pp-btn-primary" onClick={() => setEdit({})}
            disabled={busy || !snapshot || !monitors.length}><Plus size={13} /> 新增护航规则</button>
        </div>
      </div>
      {error && <p style={{ color: "var(--critical-ink)" }}>{error}</p>}
      {snapshot && !snapshot.gateway_online && <p style={{ color: "var(--warning-ink)" }}>网关离线，暂时无法获取策略组。</p>}
      {snapshot && !snapshot.rules.length && (
        <p className="text-center rounded-lg p-5" style={{ ...muted, border: "1px dashed var(--border)" }}>
          {!monitors.length && "请先添加 VPS 监控。"}用量达到阈值时切换出口，配额重置后自动恢复。
        </p>
      )}
      {snapshot?.rules.map(rule => {
        const { label, tone } = guardBadge(rule);
        const pct = rule.vps?.usage?.used_pct;
        const issue = rule.warning || (rule.vps?.enabled === false ? "关联 VPS 监控已停用"
          : rule.vps?.last_error ? "用量刷新失败" : rule.vps?.stale ? "用量缓存已过期" : "");
        const value = result?.id === rule.id ? result.value : undefined;
        const latest = rule.log?.[0];
        return (
          <div key={rule.id} className="rounded-xl p-3 space-y-3 min-w-0 [overflow-wrap:anywhere]" style={panel}>
            <div className="flex items-center gap-2 flex-wrap">
              <strong className="text-[13px]">{rule.name}</strong>
              <span className="pp-chip text-[11px]" style={tone === "muted" ? muted : {
                background: `var(--${tone}-soft)`, color: `var(--${tone}-ink)`,
              }}>{label}</span>
              {issue && <span style={{ color: "var(--warning-ink)" }}>{issue}</span>}
              <span className="ml-auto">{rule.vps?.name} {pct != null && `· ${pct}%`}</span>
            </div>
            <div className="rounded-full h-1.5 overflow-hidden" style={{ background: "var(--border)" }}>
              <div className="h-full rounded-full" style={{
                width: `${Math.max(0, Math.min(100, pct ?? 0))}%`,
                background: (pct ?? 0) >= rule.warn_percent ? "var(--warning)" : "var(--accent)",
              }} />
            </div>
            <div className="flex flex-wrap gap-x-4 gap-y-1" style={muted}>
              {thresholds.map(([key, title]) => <span key={key}>{title} {rule[key]}%</span>)}
            </div>
            {rule.actions.map(action => (
              <div key={action.group} className="font-medium">{action.group} → {action.offload_to}
                <span style={muted}> · 恢复至 {action.restore_to || rule.previous_selections[action.group] || "原出口"}</span>
              </div>
            ))}
            <div className="flex flex-wrap gap-2">
              <button type="button" className="pp-btn" disabled={busy} onClick={() => evaluate(rule.id, "preview")}>
                <Play size={12} /> 试运行（Dry-Run）
              </button>
              <button type="button" className="pp-btn" disabled={busy || !rule.enabled}
                onClick={() => evaluate(rule.id, "evaluate")}>立即评估</button>
              {(rule.state === "offloaded" || rule.pending) && (
                <button type="button" className="pp-btn pp-btn-primary" disabled={busy}
                  onClick={() => evaluate(rule.id, "restore")}><RotateCcw size={13} /> 恢复原出口</button>
              )}
              <button type="button" className="pp-btn" disabled={busy} onClick={() => setEdit({ rule })}>编辑</button>
              <button type="button" className="pp-btn pp-btn-danger" disabled={busy} onClick={() => setRemove(rule)}>删除</button>
            </div>
            {rule.state === "offloaded" && rule.enabled && pct != null && pct >= rule.offload_percent &&
              <p style={muted}>手动恢复后，若用量仍达到降级阈值，下次巡检会再次降级。可先编辑规则停用巡检。</p>}
            {value ? (
              <div role="status" className="rounded-lg p-3 space-y-1.5" style={{ background: "var(--surface-1)" }}>
                <strong style={{ color: value.ok ? "var(--accent)" : "var(--warning-ink)" }}>
                  {value.dry_run ? "试运行结果（未执行）" : "执行结果"}
                </strong>
                <p>{value.message}</p>
                {value.steps.map(step => (
                  <div key={step.group}>{step.group} · {step.from} → {step.to}
                    {step.skipped ? "（跳过）" : step.applied ? "（已切换）" : ""}
                  </div>
                ))}
                <p style={muted}>{value.notification
                  ? `${value.dry_run ? "预计通知" : "已加入通知队列"} · ${eventNames[value.event]}` : "无通知"}</p>
              </div>
            ) : latest && <p style={muted}>{new Date(latest.timestamp).toLocaleString()} · {latest.message}</p>}
          </div>
        );
      })}
      {edit && snapshot && <GuardEditor rule={edit.rule} monitors={monitors} groups={snapshot.groups}
        busy={busy} close={() => { if (!busy) setEdit(undefined); }} save={form => run(async () => {
          await api.saveGuard(form);
          setEdit(undefined);
          setResult(undefined);
          flash("ok", "护航规则已保存");
          await refresh();
        })} />}
      <ConfirmDialog open={!!remove} title="确认删除护航规则" targetName={remove?.name}
        description="删除后将停止巡检并清除原出口记录，当前出口保持不变。如需恢复，请先恢复原出口。"
        busy={busy} onCancel={() => setRemove(undefined)} onConfirm={() => run(async () => {
          if (!remove) return;
          await api.deleteGuard(remove.id);
          setRemove(undefined);
          flash("ok", "护航规则已删除");
          await refresh();
        })} />
    </section>
  );
}
