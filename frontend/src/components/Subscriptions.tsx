import { copyToClipboard } from "../utils/settingsMeta";
import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { ExternalSubscription, SubscriptionLinksResponse } from "../types";
import { validLink } from "../utils/requestState";
import { useRequestGate, useUnsaved } from "./Guards";
import { useToast } from "./ToastProvider";

export function SubscriptionLinks() {
  const { flash } = useToast();
  const [masked, setMasked] = useState<SubscriptionLinksResponse>();
  const [shown, setShown] = useState<SubscriptionLinksResponse>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const gate = useRequestGate();
  const load = useCallback(async () => {
    const ticket = gate.begin("masked");
    try {
      const data = await api.getSubscriptionLinks(false, ticket.signal);
      if (ticket.current() && !data.revealed) { setMasked(data); setError(""); }
    } catch { if (ticket.current()) setError("无法获取订阅链接"); }
  }, [gate]);
  useEffect(() => { void load(); }, [load]);

  function hide() {
    gate.cancel();
    setShown(undefined);
    setPending(false);
  }

  async function reveal(copy?: { device: string; target: string } | "legacy") {
    const ticket = gate.begin(copy ? "copy" : "reveal");
    setPending(true);
    try {
      const data = shown ?? await api.getSubscriptionLinks(true, ticket.signal);
      if (!ticket.current()) return;
      if (!data.revealed) throw Error();
      if (!copy) {
        if (data.links.some(item => !validLink(item.url)) || (data.legacy_url && !validLink(data.legacy_url, true))) throw Error();
        setShown(data);
        return;
      }
      const url = copy === "legacy" ? data.legacy_url :
        data.links.find(item => item.target === copy.target && item.device === copy.device)?.url;
      if (!url || !validLink(url, copy === "legacy")) throw Error();
      await copyToClipboard(url);
      if (ticket.current()) flash("ok", "已复制完整链接");
    } catch {
      if (ticket.current()) flash("error", copy ? "复制失败，请检查令牌和剪贴板权限" : "无法显示完整链接，请检查令牌");
    } finally {
      if (ticket.current()) setPending(false);
    }
  }
  const data = shown ?? masked;
  const links = [...(data?.links ?? []), ...(data?.legacy_url ? [
    { label: "兼容链接", target: "legacy", device: "", url: data.legacy_url },
  ] : [])];
  return <section className="pp-card p-4 space-y-3 text-xs">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-sm font-semibold">客户端订阅链接</h3>
      {error ? <span role="alert">{error} <button className="pp-btn" onClick={load}>重试</button></span> :
        <button className="pp-btn" disabled={!data} onClick={pending || shown ? hide : () => reveal()}>
          {pending || shown ? "隐藏" : "显示"}
        </button>}
    </div>
    {links.map((item, index) => <div key={index} className="flex flex-wrap items-center gap-2">
      <div className="min-w-0 flex-1">{item.label}<div className="mono break-all">{item.url}</div></div>
      <button className="pp-btn" disabled={pending} onClick={() => reveal(item.target === "legacy" ? "legacy" : item)}>复制完整链接</button>
    </div>)}
  </section>;
}

export function persistSubscription(id: string | null, payload: Record<string, unknown>) {
  return id ? api.updateSubscription(id, payload) : api.createSubscription(payload);
}

const blank = { name: "", url: "", enabled: true, use_proxy: false };
export function SubscriptionEditor({ onState, refresh }: {
  onState: (next: { dirty: boolean; busy: boolean; saved: boolean }) => void;
  refresh: () => Promise<void> | void;
}) {
  const { flash } = useToast();
  const [rows, setRows] = useState<ExternalSubscription[]>([]);
  const [draft, setDraft] = useState(blank);
  const [editing, setEditing] = useState<ExternalSubscription>();
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  const gate = useRequestGate();
  const dirty = draft.name !== (editing?.name ?? "") || Boolean(draft.url) ||
    draft.enabled !== (editing?.enabled ?? true) || draft.use_proxy !== (editing?.use_proxy ?? false);
  useUnsaved(dirty, busy);
  useEffect(() => onState({ dirty, busy, saved }), [onState, dirty, busy, saved]);

  const load = useCallback(async () => {
    const ticket = gate.begin("subscriptions");
    setBusy(true);
    try {
      const result = await api.listSubscriptions(ticket.signal);
      if (ticket.current()) { setRows(result.subscriptions || []); setError(""); }
    } catch { if (ticket.current()) setError("读取订阅失败"); }
    finally { if (ticket.current()) setBusy(false); }
  }, [gate]);
  useEffect(() => { void load(); }, [load]);

  function edit(item?: ExternalSubscription) {
    setEditing(item);
    setDraft(item ? { name: item.name, url: "", enabled: item.enabled, use_proxy: item.use_proxy } : blank);
  }
  async function submit(action: "save" | "toggle" | "sync", item = editing) {
    setBusy(true);
    try {
      let failed = "";
      if (action === "sync" && item) {
        const result = await api.syncSubscription(item.id);
        setRows(result.subscriptions);
        if (!result.ok) failed = result.error || "同步失败";
        else if (result.auto_publish_error) failed = "自动发布失败 · " + result.auto_publish_error;
      } else {
        const result = await persistSubscription(item?.id ?? null, action === "toggle" ?
          { enabled: !item!.enabled, sync_now: false } : {
            ...draft, name: draft.name.trim(), url: draft.url.trim() || undefined, sync_now: draft.enabled,
          });
        setRows(result.subscriptions);
        if (result.sync_result && !result.sync_result.ok) failed = result.sync_result.error || "同步失败";
        else if (result.sync_result?.auto_publish_error) failed = "自动发布失败 · " + result.sync_result.auto_publish_error;
        edit(failed ? result.subscription : undefined);
      }
      setSaved(true);
      flash(failed ? "warn" : "ok", failed ? "订阅已保存，" + failed + "。可重试同步。" : "订阅已更新");
      try { await refresh(); } catch { flash("warn", "订阅已保存，但状态刷新失败"); }
    } catch (err) { flash("error", err instanceof Error ? err.message : "订阅操作失败"); }
    finally { setBusy(false); }
  }
  return <details className="pp-card p-4 text-xs">
    <summary className="text-sm font-semibold cursor-pointer">外部订阅 · {rows.length} {dirty && "待保存"}</summary>
    {error && <div role="alert">{error} <button className="pp-btn" onClick={load}>重试</button></div>}
    <fieldset disabled={busy || !!error} className="space-y-3 mt-3 min-w-0">
      {rows.map(row => <div key={row.id} className="flex items-center flex-wrap gap-2">
        <span className="break-all flex-1">{row.name} · {row.enabled ? "已启用" : "已停用"} · {row.enabled_count} 个节点</span>
        <button className="pp-btn" disabled={dirty} onClick={() => edit(row)}>编辑</button>
        <button className="pp-btn" disabled={dirty} onClick={() => submit("toggle", row)}>{row.enabled ? "停用" : "启用"}</button>
        <button className="pp-btn" disabled={dirty || !row.enabled} onClick={() => submit("sync", row)}>
          {row.last_status === "error" || editing?.id === row.id ? "重试同步" : "同步"}
        </button>
      </div>)}
      <label className="block">订阅名称<input className="pp-input w-full" value={draft.name} onChange={e => setDraft({ ...draft, name: e.target.value })}/></label>
      <label className="block">订阅地址{editing && "（留空保留原链接，输入新链接替换）"}
        <input type="password" className="pp-input w-full" value={draft.url} onChange={e => setDraft({ ...draft, url: e.target.value })} />
      </label>
      <div className="flex flex-wrap gap-3 items-center">
        <label><input type="checkbox" checked={draft.enabled} onChange={e => setDraft({ ...draft, enabled: e.target.checked })}/> 启用</label>
        <label><input type="checkbox" checked={draft.use_proxy} onChange={e => setDraft({ ...draft, use_proxy: e.target.checked })}/> 使用拉取代理</label>
        <button className="pp-btn pp-btn-primary" disabled={!dirty || !draft.name.trim() || (!editing && !draft.url.trim())}
          onClick={() => submit("save")}>{editing ? "保存订阅" : "添加订阅"}</button>
        {(dirty || editing) && <button className="pp-btn" onClick={() => edit()}>取消</button>}
      </div>
    </fieldset>
  </details>;
}
