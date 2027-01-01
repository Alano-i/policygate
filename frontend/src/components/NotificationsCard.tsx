import { useEffect, useRef, useState } from "react";
import { Bell, ChevronDown, ChevronRight, History, RefreshCw, Send } from "lucide-react";
import { api } from "../api/client";
import {
  channelNames, channels, eventNames, inputs, notificationPayload,
  type Channel, type HistoryItem, type NotificationConfig,
} from "../utils/automation";
import {
  HA_CHANGED_EVENT,
  getVisibleNotificationEvents,
  shouldShowHaNotificationEvents,
} from "../utils/haCluster";
import { useToast } from "./ToastProvider";

const eventOrder = [
  "vps_quota_warn", "vps_quota_offload", "vps_quota_restore",
  "vps_fuse_trip", "vps_fuse_release", "vps_fuse_failed",
  "sub_sync_failed", "cert_expiring", "gateway_health",
  "ha_failover", "ha_flapping", "ha_standby_offline",
];
const muted = { color: "var(--text-muted)" };
const panel = { background: "var(--surface-2)", border: "1px solid var(--border)" };

export function NotificationsCard({ admin = false }: { admin?: boolean }) {
  const { flash } = useToast();
  const [open, setOpen] = useState(false);
  const [config, setConfig] = useState<NotificationConfig>();
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState<Partial<Record<Channel, boolean>>>({});
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [channel, setChannel] = useState<Channel | "all">("all");
  const [showHistory, setShowHistory] = useState(false);
  const [history, setHistory] = useState<HistoryItem[]>();
  const [showHaEvents, setShowHaEvents] = useState(false);
  const haVisSeqRef = useRef(0);

  useEffect(() => {
    if (!open || config) return;
    let active = true;
    api.notificationConfig().then(value => {
      if (active) { setConfig(value); setError(""); }
    }).catch(err => { if (active) setError(err.message); });
    return () => { active = false; };
  }, [open, config]);

  useEffect(() => {
    if (!open || !admin) {
      haVisSeqRef.current += 1;
      if (!admin) setShowHaEvents(false);
      return;
    }
    let active = true;
    const refreshHaVisibility = () => {
      const seq = ++haVisSeqRef.current;
      void Promise.all([
        api.getGateways().catch(() => null),
        api.getHaStatus().catch(() => null),
      ]).then(([pool, ha]) => {
        if (!active || seq !== haVisSeqRef.current) return;
        setShowHaEvents(shouldShowHaNotificationEvents(pool, ha));
      });
    };
    refreshHaVisibility();
    window.addEventListener(HA_CHANGED_EVENT, refreshHaVisibility);
    return () => {
      active = false;
      haVisSeqRef.current += 1;
      window.removeEventListener(HA_CHANGED_EVENT, refreshHaVisibility);
    };
  }, [open, admin]);

  const update = (changes: Partial<NotificationConfig>) => {
    setConfig(current => current && { ...current, ...changes });
    setDirty(true);
  };

  const loadHistory = async () => {
    try {
      setHistory((await api.notificationHistory()).history);
    } catch (err) {
      flash("error", (err as Error).message);
    }
  };

  const save = async () => {
    if (!config) return;
    setBusy(true);
    try {
      setConfig(await api.saveNotifications(notificationPayload(config)));
      setChannel("all");
      setDirty(false);
      flash("ok", "通知设置已生效");
    } catch (err) {
      flash("error", (err as Error).message);
    } finally { setBusy(false); }
  };

  const test = async () => {
    setBusy(true);
    try {
      const { results } = await api.testNotifications(channel);
      flash(results.every(r => r.ok) ? "ok" : "error",
        results.map(r => `${channelNames[r.channel]} · ${r.ok ? "发送成功" : r.error}（${r.duration_ms} ms）`).join("  "));
      if (showHistory) await loadHistory();
    } catch (err) {
      flash("error", (err as Error).message);
    } finally { setBusy(false); }
  };

  const enabled = channels.filter(key => config?.[key].enabled);
  const visibleEvents = getVisibleNotificationEvents(eventOrder, showHaEvents);
  return (
    <section className="pp-card p-4 sm:p-5 space-y-4 min-w-0" data-testid="notifications-card">
      <button type="button" className="w-full flex items-center gap-2 cursor-pointer text-left"
        aria-expanded={open} onClick={() => setOpen(!open)}>
        <Bell size={16} style={{ color: "var(--accent)" }} />
        <span className="font-semibold text-sm">主动异常通知</span>
        <span className="ml-auto text-xs" style={muted}>{config ? `已启用 ${enabled.length} / 4` : "配置渠道"}</span>
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
      </button>
      {open && !config && <p className="text-xs" style={muted}>{error || "正在读取通知设置…"}</p>}
      {open && config && (
        <fieldset disabled={busy} className="space-y-4 min-w-0 text-xs">
          <div className="grid gap-3 md:grid-cols-2 items-start">
            {channels.map(key => {
              const row = config[key];
              const visible = expanded[key] ?? !!row.enabled;
              const change = (name: string, value: string | boolean) => update({ [key]: { ...row, [name]: value } });
              return (
                <div key={key} className="rounded-xl p-3 space-y-3 min-w-0" style={panel}>
                  <div className="flex items-center gap-2">
                    <button type="button" className="flex items-center gap-1.5 font-semibold text-[13px] cursor-pointer"
                      aria-expanded={visible} onClick={() => setExpanded({ ...expanded, [key]: !visible })}>
                      {visible ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                      {channelNames[key]}
                    </button>
                    <label className="ml-auto flex items-center gap-1.5 cursor-pointer">
                      <input type="checkbox" aria-label={`启用${channelNames[key]}`} checked={!!row.enabled}
                        onChange={e => {
                          change("enabled", e.target.checked);
                          setExpanded({ ...expanded, [key]: true });
                        }} /> 启用
                    </label>
                  </div>
                  {visible && inputs[key].map(({ key: field, label, secret }) => {
                    const saved = secret && row[field + "_set"];
                    const clear = "clear_" + field;
                    return (
                      <div key={field} className="space-y-1.5">
                        <label className="block space-y-1.5">
                          <span>{label}</span>
                          <input type={secret ? "password" : "text"} className="pp-input w-full" autoComplete="off"
                            value={String(row[field] ?? "")} disabled={!!row[clear]}
                            onChange={e => change(field, e.target.value)}
                            placeholder={saved ? "••••••••  留空保留" : field.endsWith("url") ? "https://" : ""} />
                        </label>
                        {saved && <label className="flex items-center gap-1.5 cursor-pointer" style={muted}>
                          <input type="checkbox" checked={!!row[clear]} aria-label={`清空${label}`}
                            onChange={e => change(clear, e.target.checked)} /> 清空已存密钥
                          {row[clear] && row.enabled && field !== "secret" && field !== "auth_header" && "（保存后停用此渠道）"}
                        </label>}
                      </div>
                    );
                  })}
                  {visible && "use_proxy" in row && (
                    <label className="flex items-center gap-1.5 cursor-pointer">
                      <input type="checkbox" checked={!!row.use_proxy}
                        onChange={e => change("use_proxy", e.target.checked)} /> 通过订阅代理发送
                    </label>
                  )}
                </div>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong className="text-[13px]">订阅事件</strong>
            <label className="flex items-center gap-2">冷却时间
              <input type="number" className="pp-input w-20" min={1} max={1440} step={1}
                value={config.cooldown_minutes || ""} onChange={e => update({ cooldown_minutes: Number(e.target.value) })} />
              分钟
            </label>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {visibleEvents.map(event => (
              <label key={event} className="flex gap-2 items-center cursor-pointer">
                <input type="checkbox" checked={!!config.events[event]}
                  onChange={e => update({ events: { ...config.events, [event]: e.target.checked } })} />
                {eventNames[event] ?? event}
              </label>
            ))}
          </div>
          <div className="flex flex-wrap gap-2 items-center">
            <button type="button" className="pp-btn pp-btn-primary" disabled={!dirty} onClick={save}>保存通知设置</button>
            <select className="pp-input" aria-label="测试渠道" value={channel}
              onChange={e => setChannel(e.target.value as Channel | "all")}>
              <option value="all">全部已启用渠道</option>
              {enabled.map(key => <option key={key} value={key}>{channelNames[key]}</option>)}
            </select>
            <button type="button" className="pp-btn" disabled={dirty || !enabled.length} onClick={test}>
              <Send size={13} /> 发送测试通知
            </button>
            {dirty && <span style={muted}>保存后即可测试</span>}
          </div>
          <div className="pt-3 space-y-2" style={{ borderTop: "1px solid var(--border)" }}>
            <div className="flex items-center justify-between">
              <button type="button" className="inline-flex items-center gap-1.5 font-medium cursor-pointer"
                aria-expanded={showHistory} onClick={() => {
                  if (!showHistory) void loadHistory();
                  setShowHistory(!showHistory);
                }}>
                <History size={14} /> 近期推送记录
                {showHistory ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              </button>
              {showHistory && <button type="button" className="pp-btn !p-1" aria-label="刷新推送记录"
                onClick={loadHistory}><RefreshCw size={13} /></button>}
            </div>
            {showHistory && (
              <div className="space-y-1.5 max-h-64 overflow-y-auto">
                {!history?.length && <p style={muted}>{history ? "暂无推送记录" : "正在读取…"}</p>}
                {history?.map((row, i) => (
                  <div key={i} className="rounded-lg px-3 py-2 flex flex-wrap items-center gap-x-3 gap-y-1" style={panel}>
                    <time style={muted}>{new Date(row.timestamp).toLocaleString()}</time>
                    <span>{eventNames[row.event] ?? row.event}</span><span>{channelNames[row.channel]}</span>
                    <span style={{ color: row.ok ? "var(--good-ink)" : "var(--critical-ink)" }}>
                      {row.ok ? "成功" : `失败 · ${row.error}`}
                    </span>
                    <span className="ml-auto" style={muted}>{row.duration_ms} ms</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </fieldset>
      )}
    </section>
  );
}
