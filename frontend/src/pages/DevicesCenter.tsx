import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, ArrowDown, ArrowUp, Box, Clock3, MonitorSmartphone, Pencil, Pin, Plus, RefreshCw, Search, Zap } from "lucide-react";
import { api } from "../api/client";
import { DeviceBoostModal } from "../components/DeviceBoostModal";
import { DeviceIcon, isSafeDeviceIconUrl } from "../components/DeviceIcon";
import { DeviceIconPickerModal } from "../components/DeviceIconPickerModal";
import { useToast } from "../components/ToastProvider";
import { EmptyState, StatusBanner } from "../components/ui";
import { countdown, routeBadge, visibleDevices, type BoostRequest, type Device,
  type DeviceFilter, type DeviceOverview, type DeviceSort } from "../utils/deviceCenter";
import { formatBytes } from "../utils/format";
import "./DevicesCenter.css";

const metrics = [
  ["all", "全部设备", "total", MonitorSmartphone, "--accent"],
  ["active", "当前活跃", "online_active", Activity, "--good-ink"],
  ["boost", "临时加速中", "boosted", Zap, "--warning-ink"],
  ["fixed", "固定策略", "permanent_ruled", Pin, "--text-secondary"],
] as const;
const filters = [["all", "全部"], ["active", "活跃中"], ["boost", "临时加速中"], ["fixed", "固定策略"], ["container", "容器"]] as const;

function Identity({ device: d, onEditIcon }: { device: Device; onEditIcon: (device: Device) => void }) {
  const [failedIconUrl, setFailedIconUrl] = useState<string | null>(null);
  const Icon = d.kind === "container" ? Box : MonitorSmartphone;
  const info = [d.mac, d.vendor, d.container_host, d.network, d.vlan && `VLAN ${d.vlan}`,
    d.wired === undefined ? "" : d.wired ? "有线" : "无线"].filter(Boolean).join(" · ");
  const candidateIconUrl = d.device_icon_url?.trim();
  const hasRealIcon = isSafeDeviceIconUrl(candidateIconUrl) && failedIconUrl !== candidateIconUrl;
  const canEditIcon = d.kind === "container" ? Boolean(d.container_host && d.name) : Boolean(d.ip);
  return (
    <div className="device-identity flex gap-2.5 items-center min-w-0">
      <button
        type="button"
        disabled={!canEditIcon}
        onClick={() => onEditIcon(d)}
        className={hasRealIcon ? "device-icon device-icon-btn has-real-icon" : "device-icon device-icon-btn"}
        title={canEditIcon ? "点击更换图标" : "暂无可绑定标识"}
        aria-label={`更换 ${d.name} 的图标`}
      >
        <DeviceIcon
          iconUrl={candidateIconUrl}
          alt=""
          size={34}
          fallback={<Icon size={17} />}
          onError={() => {
            if (candidateIconUrl) setFailedIconUrl(candidateIconUrl);
          }}
        />
        {canEditIcon && (
          <span className="device-icon-edit-badge" aria-hidden="true">
            <Pencil size={9} />
          </span>
        )}
        <i data-online={d.online} title={d.online ? "在线" : "空闲"} />
      </button>
      <div className="min-w-0">
        <div className="break-all font-semibold text-[13px]" title={d.name}>{d.name}</div>
        {d.ip && d.name !== d.ip && <div className="mono text-xs break-all">{d.ip}</div>}
        {info && <div className="text-[11px] text-[var(--text-secondary)] break-all">{info}</div>}
      </div>
    </div>
  );
}

function Countdown({ seconds, loaded }: { seconds: number; loaded: number }) {
  const [now, setNow] = useState(loaded);
  useEffect(() => {
    setNow(loaded);
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [loaded]);
  return <span className="flex items-center gap-1 tabular-nums text-[var(--accent)]">
    <Clock3 size={12} />{countdown(seconds - Math.max(0, Math.floor((now - loaded) / 1000)))}
  </span>;
}

export function DevicesCenter({ onConnections }: { onConnections: (ip: string) => void }) {
  const [overview, setOverview] = useState<DeviceOverview & { loaded: number }>();
  const [filter, setFilter] = useState<DeviceFilter>("all");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<DeviceSort>("default");
  const [modal, setModal] = useState<Device | null>();
  const [iconPickerDevice, setIconPickerDevice] = useState<Device | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [formError, setFormError] = useState("");
  const request = useRef(0);
  const { flash } = useToast();

  const refresh = useCallback(async () => {
    const id = ++request.current;
    setLoading(true);
    try {
      const result = await api.deviceOverview();
      if (id === request.current) {
        setOverview({ ...result, loaded: Date.now() });
        setError("");
      }
    } catch (e) {
      if (id === request.current) setError(e instanceof Error ? e.message : "设备列表读取失败");
    } finally {
      if (id === request.current) setLoading(false);
    }
  }, []);
  useEffect(() => {
    void refresh();
    return () => { ++request.current; };
  }, [refresh]);
  useEffect(() => {
    if (busy || modal !== undefined || iconPickerDevice !== null) return;
    const timer = window.setInterval(() => { if (!document.hidden) void refresh(); }, 15000);
    return () => window.clearInterval(timer);
  }, [refresh, busy, modal, iconPickerDevice]);

  const devices = useMemo(() => visibleDevices(overview?.devices ?? [], filter, sort, query), [overview, filter, sort, query]);
  const disabled = !overview?.boost_supported || busy;
  const open = (d: Device | null) => { setFormError(""); setModal(d); };

  async function change(run: () => Promise<{ closed_connections: number }>, message: string) {
    setBusy(true);
    setFormError("");
    try {
      const result = await run();
      if (modal === null) { setQuery(""); setFilter("all"); setSort("default"); }
      setModal(undefined);
      flash("ok", message + (result.closed_connections ? ` · 已断开 ${result.closed_connections} 条连接` : ""));
      await refresh();
    } catch (e) {
      const text = e instanceof Error ? e.message : "更新失败";
      if (modal === undefined) flash("error", text);
      else setFormError(text);
    } finally {
      setBusy(false);
    }
  }

  function submit(request: BoostRequest) {
    const boost = modal?.boost;
    const { target_outbound, note, close_connections } = request;
    if (boost) void change(() => api.updateBoost(boost.id, { target_outbound, note, close_connections }), "临时出口已更新");
    else void change(() => api.boostDevice(request), "已开启临时加速");
  }

  function renderDevice(d: Device) {
    const b = d.boost;
    const badge = routeBadge(d);
    const scope = b?.display_ip.includes("/") ? b.display_ip : "";
    return (
      <article key={[d.ip, d.mac, d.container_host, d.name].join("|")} className="device-row" data-boost={!!b}>
        <Identity device={d} onEditIcon={setIconPickerDevice} />
        <div className="device-policy min-w-0 space-y-1 text-xs break-words">
          {b ? <>
            <button className="device-route" disabled={disabled || d.shared_ip} onClick={() => open(d)}
              title="更改临时出口或备注">{badge.label}</button>
            <Countdown seconds={b.remaining_seconds} loaded={overview!.loaded} />
            {scope && <p className="mono text-[var(--warning-ink)]">整个网段 {scope}</p>}
            {b.note && <p className="text-[var(--text-secondary)] break-all">{b.note}</p>}
          </> : badge.kind === "default" ? (
            <span className="text-[var(--text-secondary)]">{badge.label}</span>
          ) : (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="device-policy-pill" data-scope={badge.scope}>
                {badge.label}
              </span>
              {badge.extra && <span className="device-policy-count">{badge.extra}</span>}
            </div>
          )}
        </div>
        <div className="device-traffic min-w-0 text-xs flex flex-wrap items-center gap-x-3 gap-y-1.5 lg:block lg:space-y-1">
          <button className="device-connections" disabled={!d.connections} onClick={() => onConnections(d.ip)}>
            <Activity size={12} /> {d.connections} 条连接
          </button>
          <div className="flex flex-wrap gap-x-2 gap-y-1 text-[11px] tabular-nums">
            <span className="inline-flex items-center gap-0.5"><ArrowDown size={12} color="var(--good-ink)" />{formatBytes(d.download)}</span>
            <span className="inline-flex items-center gap-0.5"><ArrowUp size={12} color="var(--accent)" />{formatBytes(d.upload)}</span>
          </div>
          {d.top_outbound && <p className="min-w-0 text-[var(--text-secondary)] truncate" title={d.top_outbound}>{d.top_outbound}</p>}
        </div>
        <div className="device-actions flex gap-1.5 items-center justify-end text-xs">
          {d.shared_ip ? <span className="text-[var(--text-secondary)]">跟随宿主机</span> : b ? <>
            <button className="pp-btn" disabled={disabled} title={scope || d.ip}
              onClick={() => void change(() => api.updateBoost(b.id, { extend_minutes: 60 }), "已续期，剩余时长最多 24 小时")}>+1h 续期</button>
            <button className="pp-btn" disabled={disabled} title={scope || d.ip}
              onClick={() => void change(() => api.revertBoost(b.id), "已恢复原策略")}>立即恢复</button>
          </> : (
            <button className="pp-btn" disabled={disabled || !d.ip} onClick={() => open(d)}>
              {d.ip ? <><Zap size={13} />临时切换</> : "暂无 IP"}
            </button>
          )}
        </div>
      </article>
    );
  }

  return (
    <section className="device-center space-y-4">
      <header className="flex flex-wrap gap-3 items-center justify-between">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">设备中心</h1>
          <p className="text-xs text-[var(--text-secondary)] mt-1">查看设备连接与分流策略，临时切换出口后到期自动恢复。</p>
        </div>
        <div className="flex gap-2">
          <button className="pp-btn" disabled={loading || busy} onClick={() => void refresh()}>
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} />刷新
          </button>
          <button className="pp-btn pp-btn-primary" disabled={disabled} onClick={() => open(null)}><Plus size={15} />按 IP 临时加速</button>
        </div>
      </header>
      {error && <StatusBanner tone="critical">{error}</StatusBanner>}
      {overview && (!overview.boost_supported || !overview.connections_available) && (
        <StatusBanner tone="warning">
          {overview.boost_unsupported_reason || "实时连接暂不可用，仍可查看设备和策略。"}
        </StatusBanner>
      )}
      {overview?.revert_pending && (
        <StatusBanner tone="warning" compact role="status">
          有临时规则已到期，正在等待网关恢复原策略。
        </StatusBanner>
      )}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
        {metrics.map(([key, label, count, Icon, color]) => (
          <button key={key} className="pp-card device-metric" aria-pressed={filter === key} onClick={() => setFilter(key)}>
            <span className="block text-xs text-[var(--text-secondary)]">{label}</span>
            <span className="block text-2xl font-semibold tabular-nums mt-1">{overview?.summary[count] ?? "—"}</span>
            <Icon size={17} color={`var(${color})`} />
          </button>
        ))}
      </div>
      <div className="device-tools flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-36">
          <Search size={15} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]" />
          <input className="pp-input w-full !pl-8" type="search" placeholder="名称 / IP / MAC / 厂商 / 出口"
            aria-label="搜索设备" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <div className="device-filters flex gap-1 flex-wrap">
          {filters.map(([key, label]) => (
            <button key={key} className="pg-source-chip" data-active={key === filter} aria-pressed={key === filter}
              onClick={() => setFilter(key)}>{label}</button>
          ))}
        </div>
        <select className="pp-input !text-xs" aria-label="设备排序" value={sort} onChange={(e) => setSort(e.target.value as DeviceSort)}>
          <option value="default">加速优先</option>
          <option value="traffic">按活跃流量</option>
          <option value="connections">按连接数</option>
          <option value="name">按名称</option>
        </select>
      </div>
      {devices.length ? (
        <div className="device-list">
          <div className="device-head"><span>设备 / 容器</span><span>当前策略</span><span>实时连接与流量</span><span className="text-right">操作</span></div>
          {devices.map(renderDevice)}
        </div>
      ) : (
        <EmptyState
          className="pp-card"
          icon={<MonitorSmartphone size={24} />}
          title={!overview ? (loading ? "正在读取设备…" : "暂时无法读取设备") : query || filter !== "all" ? "没有匹配的设备" : "暂无设备"}
        />
      )}
      {modal !== undefined && overview && (
        <DeviceBoostModal device={modal} options={overview.outbound_options} error={formError} busy={busy}
          onClose={() => setModal(undefined)} onSubmit={submit} />
      )}
      <DeviceIconPickerModal
        device={iconPickerDevice}
        onClose={() => setIconPickerDevice(null)}
        onSaved={(message) => {
          setIconPickerDevice(null);
          flash("ok", message);
          void refresh();
        }}
      />
    </section>
  );
}
