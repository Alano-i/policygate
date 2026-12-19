import { useEffect, useState } from "react";
import { ArrowRight, Check, ChevronDown, Network } from "lucide-react";
import { api, type TailscaleView } from "../api/client";
import { useToast } from "./ToastProvider";
import type { GatewayCapabilitiesResponse } from "../types";

interface Props {
  kernel: GatewayCapabilitiesResponse | null;
  onSaved: () => void | Promise<void>;
  onGoPublish?: () => void;
}

export function TailscaleCard({ kernel, onSaved, onGoPublish }: Props) {
  const { flash } = useToast();
  const [config, setConfig] = useState<TailscaleView>();
  const [key, setKey] = useState("");
  const [clear, setClear] = useState(false);
  const [routes, setRoutes] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);

  function populate(view: TailscaleView) {
    setConfig(view);
    setRoutes(view.advertise_routes.join(", "));
    setClear(false);
    setKey("");
  }
  useEffect(() => {
    let current = true;
    api.getTailscale().then(view => {
      if (current) populate(view);
    }).catch(() => { if (current) setError("无法读取 Tailscale 配置，请刷新设置"); });
    return () => { current = false; };
  }, []);

  const supported = kernel?.capabilities.find(c => c.id === "tailscale_endpoint")?.supported ?? config?.supported;
  const save = async () => {
    if (!config) return;
    setSaving(true);
    setError("");
    try {
      const { enabled, hostname, control_url, advertise_exit_node, accept_routes, ephemeral, state_directory } = config;
      populate(await api.saveTailscale({
        enabled, hostname, control_url, advertise_exit_node, accept_routes, ephemeral, state_directory,
        advertise_routes: routes.split(/[\s,，]+/).filter(Boolean),
        auth_key: clear || !key ? undefined : key,
        clear_auth_key: clear,
      }));
      setSaved(true);
      flash("ok", "Tailscale 已保存，请预演并发布");
      void onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <details className="pp-card p-4 sm:p-5 group text-xs" id="tailscale">
      <summary className="flex items-center gap-2 cursor-pointer list-none [&::-webkit-details-marker]:hidden">
        <Network size={16} className="text-[var(--accent)] shrink-0" />
        <span className="font-semibold text-sm flex-1">Tailscale 无公网接入</span>
        {config && <span className="pp-chip text-[11px]" style={{
          background: supported ? "var(--good-soft)" : "var(--warning-soft)",
          color: supported ? "var(--good-ink)" : "var(--warning-ink)",
        }}>{supported ? "内核支持" : "需 with_tailscale"}</span>}
        <ChevronDown size={15} className="group-open:rotate-180" />
      </summary>
      {config && (
        <fieldset disabled={saving} className="space-y-4 min-w-0 mt-4" onChange={() => setSaved(false)}>
          <div className="flex gap-2 items-center justify-between rounded-xl p-3 bg-[var(--surface-2)]">
            <div className="space-y-1">
              <div className="font-semibold">启用 Tailscale</div>
              <div className="text-[var(--text-secondary)]">默认仅允许访问家庭内网。发布后请在控制台批准网段。</div>
            </div>
            <input type="checkbox" role="switch" aria-label="启用 Tailscale" className="pg-ts-toggle"
              checked={config.enabled} onChange={e => setConfig({ ...config, enabled: e.target.checked })} />
          </div>
          {!supported && <p className="text-[var(--warning-ink)]">{config.missing_tag_reason || "当前网关不支持，发布时将跳过此端点"}</p>}
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="block space-y-1.5">
                <span>Auth Key</span>
                <input type="password" autoComplete="new-password" className="pp-input w-full mono" value={key}
                  placeholder={config.auth_key_preview || "tskey-auth-…"} disabled={clear} onChange={e => setKey(e.target.value)} />
              </label>
              {config.has_auth_key && <label className="flex items-center gap-2 mt-2">
                <input type="checkbox" checked={clear} onChange={e => { setClear(e.target.checked); setKey(""); }} />清空密钥
              </label>}
            </div>
            <label className="space-y-1.5">
              <span>主机名 · Hostname</span>
              <input className="pp-input w-full mono" value={config.hostname} maxLength={63}
                onChange={e => setConfig({ ...config, hostname: e.target.value })} />
            </label>
            <div>
              <label className="block space-y-1.5">
                <span>公布网段 · CIDR，以逗号分隔</span>
                <input className="pp-input w-full mono" value={routes} onChange={e => setRoutes(e.target.value)}
                  placeholder={config.suggested_route || "192.168.1.0/24"} />
              </label>
              {config.suggested_route && !routes && <button className="mt-1 text-[var(--accent)] cursor-pointer"
                onClick={() => { setRoutes(config.suggested_route); setSaved(false); }}>使用网关网段 {config.suggested_route}</button>}
            </div>
            <label className="space-y-1.5">
              <span>Headscale Control URL（可选）</span>
              <input className="pp-input w-full mono" value={config.control_url} placeholder="https://headscale.example.com"
                onChange={e => setConfig({ ...config, control_url: e.target.value })} />
            </label>
          </div>
          {config.control_url.toLowerCase().startsWith("http://") && (
            <p className="text-[var(--warning-ink)]">HTTP 不加密连接，请确认控制地址位于可信网络。</p>
          )}
          {kernel?.driver === "legacy_ssh" && (
            <p className="text-[var(--warning-ink)]">SSH 网关需先在本机登录。自动注入 Auth Key 需要原生网关。</p>
          )}
          <div className="flex flex-wrap gap-x-5 gap-y-3">
            <label className="flex gap-2 items-center"><input type="checkbox" checked={config.advertise_exit_node}
              onChange={e => setConfig({ ...config, advertise_exit_node: e.target.checked })} />允许作为出口节点 (Exit Node)</label>
            <label className="flex gap-2 items-center"><input type="checkbox" checked={config.accept_routes}
              onChange={e => setConfig({ ...config, accept_routes: e.target.checked })} />接受其他节点路由</label>
            <label className="flex gap-2 items-center"><input type="checkbox" checked={config.ephemeral}
              onChange={e => setConfig({ ...config, ephemeral: e.target.checked })} />临时节点</label>
          </div>
          {config.advertise_exit_node && <p className="text-[var(--warning-ink)]">获准的设备可使用家庭网关访问互联网。</p>}
          <div className="flex gap-2 flex-wrap items-center justify-end">
            {saved && onGoPublish && <button className="pp-btn" onClick={onGoPublish}>前往预演与发布 <ArrowRight size={14} /></button>}
            <button className="pp-btn pp-btn-primary" onClick={() => void save()}><Check size={14} />保存 Tailscale</button>
          </div>
        </fieldset>
      )}
      {error && <p role="alert" className="mt-3 text-[var(--critical-ink)]">{error}</p>}
    </details>
  );
}
