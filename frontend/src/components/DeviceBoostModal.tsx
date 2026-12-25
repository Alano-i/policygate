import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X, Zap } from "lucide-react";
import { validDeviceIP, type BoostRequest, type Device } from "../utils/deviceCenter";

interface Props {
  device: Device | null;
  options: string[];
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (request: BoostRequest) => void;
}

export function DeviceBoostModal({ device, options, busy, error, onClose, onSubmit }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const boost = device?.boost;
  const [ip, setIP] = useState(boost?.display_ip || device?.ip || "");
  const [target, setTarget] = useState(
    boost?.target_outbound ||
      options.find((o) => o === "默认代理" || o === "🚀 默认代理" || o === "节点选择") ||
      options[0]
  );
  const [minutes, setMinutes] = useState(120);
  const [note, setNote] = useState(boost?.note || "");
  const [disconnect, setDisconnect] = useState(true);
  const valid = validDeviceIP(ip);
  const subnet = ip.includes("/") && !ip.endsWith(ip.includes(":") ? "/128" : "/32");
  const switching = !boost || target !== boost.target_outbound;

  useEffect(() => {
    const node = dialog.current!;
    node.showModal();
    return () => node.close();
  }, []);

  return createPortal(
    <dialog ref={dialog} aria-labelledby="device-modal-title" className="device-modal pp-card pg-modal-panel"
      onCancel={(e) => { e.preventDefault(); if (!busy) onClose(); }}
      onClick={(e) => { if (!busy && e.target === e.currentTarget) onClose(); }}>
      <form className="p-5 space-y-4 text-[13px]" onSubmit={(e) => {
        e.preventDefault();
        if (!valid || busy || !target) return;
        onSubmit({ source_ip: ip.trim(), device_name: device?.name, mac: device?.mac,
          target_outbound: target, duration_minutes: minutes, note: note.trim(), close_connections: switching && disconnect });
      }}>
        <div className="flex items-center gap-2">
          <Zap size={17} color="var(--accent)" />
          <h2 id="device-modal-title" className="text-base font-semibold flex-1">{boost ? "更改临时出口" : "临时加速"}</h2>
          <button type="button" aria-label="关闭" className="pp-btn !p-1.5" disabled={busy} onClick={onClose}><X size={15} /></button>
        </div>
        {device ? (
          <div className="rounded-lg px-3 py-2.5 break-all bg-[var(--surface-2)]">
            <div className="font-medium">{device.name}</div>
            <div className="mt-1 text-xs mono text-[var(--text-secondary)]">{[ip, device.mac].filter(Boolean).join(" · ")}</div>
          </div>
        ) : (
          <label className="block">局域网 IP 或 CIDR
            <input autoFocus required className="pp-input mt-1.5 w-full mono" placeholder="192.168.1.50 或 192.168.1.0/24"
              value={ip} onChange={(e) => setIP(e.target.value)} aria-invalid={!!ip && !valid} />
            {ip && !valid && <span className="block text-xs mt-1 text-[var(--critical-ink)]">请输入有效的 IP 或非零前缀网段</span>}
          </label>
        )}
        {valid && subnet && <p className="text-xs text-[var(--warning-ink)]">此操作会影响该网段内的所有设备。</p>}
        <label className="block">目标出口
          <select className="pp-input mt-1.5 w-full" value={target} onChange={(e) => setTarget(e.target.value)}>
            {options.map((name) => <option key={name}>{name}</option>)}
          </select>
        </label>
        {!boost && (
          <fieldset>
            <legend>加速时长</legend>
            <div className="grid grid-cols-3 sm:grid-cols-6 gap-1.5 mt-1.5">
              {[30, 60, 120, 240, 480, 1440].map((m) => (
                <button type="button" key={m} aria-pressed={minutes === m} onClick={() => setMinutes(m)}
                  className="pp-btn !text-xs !px-1">{m < 60 ? "30分钟" : `${m / 60}小时`}</button>
              ))}
            </div>
          </fieldset>
        )}
        <label className="block">备注 <span className="text-[var(--text-muted)]">（可选）</span>
          <input className="pp-input mt-1.5 w-full" placeholder="例如：客厅看球 / 游戏加速" value={note}
            onChange={(e) => setNote(Array.from(e.target.value).slice(0, 64).join(""))} />
        </label>
        {switching && <label className="flex items-start gap-2 cursor-pointer text-[var(--text-secondary)]">
          <input className="mt-1 accent-[var(--accent)]" type="checkbox" checked={disconnect} onChange={(e) => setDisconnect(e.target.checked)} />
          {subnet ? "立即断开该网段现有连接，使新出口马上生效" : "立即断开该设备现有连接，使新出口马上生效"}
        </label>}
        {switching && <p className="text-xs text-[var(--text-secondary)]">切换和恢复会重载网关，其他设备的连接可能短暂中断。续期无需重载。</p>}
        {error && <p role="alert" className="text-[var(--critical-ink)]">{error}</p>}
        <div className="flex gap-2 justify-end">
          <button type="button" className="pp-btn" onClick={onClose} disabled={busy}>取消</button>
          <button type="submit" disabled={busy || !valid || !target} className="pp-btn pp-btn-primary">
            {busy ? "应用中…" : boost ? "保存更改" : "开始加速"}
          </button>
        </div>
      </form>
    </dialog>, document.body
  );
}
