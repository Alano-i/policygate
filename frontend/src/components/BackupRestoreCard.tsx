import { useRef, useState } from "react";
import { Archive, ArrowRight, Download, FileUp, RotateCcw, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { checkSnapshotFile, restoreBody, restoreCount, type BackupPreview } from "../utils/backup";
import { ConfirmDialog } from "./ConfirmDialog";
import { useToast } from "./ToastProvider";

interface Props {
  onRestored: () => void | Promise<void>;
  onGoPublish?: () => void;
}

export function BackupRestoreCard({ onRestored, onGoPublish }: Props) {
  const { flash } = useToast();
  const [include, setInclude] = useState(false);
  const [secrets, setSecrets] = useState(false);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [preview, setPreview] = useState<BackupPreview>();
  const [restored, setRestored] = useState(false);
  const bundle = useRef("");
  const count = preview ? restoreCount(preview, secrets) : 0;

  async function run(action: () => Promise<void>) {
    setBusy(true);
    try { await action(); }
    catch (e) { flash("error", e instanceof Error ? e.message : "快照操作失败"); }
    finally { setBusy(false); }
  }

  async function download() {
    const { blob, name } = await api.exportSnapshot(include);
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function inspect(file?: File) {
    bundle.current = "";
    setPreview(undefined);
    setSecrets(false);
    setRestored(false);
    if (!file) return;
    checkSnapshotFile(file);
    const raw = await file.text();
    const result = await api.previewSnapshot(raw);
    bundle.current = raw;
    setPreview(result);
  }

  async function restore() {
    const result = await api.restoreSnapshot(restoreBody(bundle.current, secrets));
    bundle.current = "";
    setConfirm(false);
    setPreview(undefined);
    setRestored(true);
    flash("ok", `已恢复 ${result.restored_files} 个文件，请预演并发布`);
    await onRestored();
  }

  return (
    <section id="snapshots" className="pp-card p-4 sm:p-5 space-y-4 text-xs">
      <h3 className="flex items-center gap-2 font-semibold text-sm">
        <Archive size={16} className="text-[var(--accent)]" />配置快照
      </h3>
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl bg-[var(--surface-2)] p-4">
          <h4 className="text-sm font-medium">导出快照</h4>
          <p className="text-[var(--text-secondary)]">保存当前草稿与业务配置，不包含运行记录和临时加速。</p>
          <label className="flex gap-2 items-center">
            <input type="checkbox" checked={include} disabled={busy} onChange={e => setInclude(e.target.checked)} />
            包含敏感凭据与订阅密钥（仅限本人迁移）
          </label>
          {include && <p className="text-[var(--warning-ink)]">文件含明文密钥，请离线保管，切勿分享。</p>}
          <button className="pp-btn" disabled={busy} onClick={() => void run(download)}>
            <Download size={14} />导出配置快照
          </button>
        </div>
        <div className="space-y-3 rounded-xl min-w-0 bg-[var(--surface-2)] p-4">
          <h4 className="text-sm font-medium">恢复快照</h4>
          <p className="text-[var(--text-secondary)]">仅导入可信的 JSON 文件，最大 5 MiB。默认保留当前登录口令防锁死。</p>
          <label className="pp-btn cursor-pointer relative focus-within:outline">
            <FileUp size={14} />选择快照
            <input className="sr-only" type="file" accept=".json,application/json" disabled={busy}
              onChange={e => {
                const file = e.target.files?.[0];
                e.target.value = "";
                void run(() => inspect(file));
              }} />
          </label>
          {restored && onGoPublish && <button className="pp-btn pp-btn-primary ml-2" onClick={onGoPublish}>
            前往预演与发布 <ArrowRight size={14} />
          </button>}
        </div>
      </div>
      {preview && (
        <div className="space-y-3" aria-live="polite">
          <div className="flex gap-2 items-center flex-wrap">
            <span className="flex items-center gap-1 text-[var(--good-ink)]"><ShieldCheck size={15} />校验通过</span>
            <span>{new Date(preview.exported_at).toLocaleString("zh-CN")}</span>
            <span className="pp-chip">{preview.file_count} 个文件</span>
            <span className="pp-chip">{preview.include_secrets ? "含敏感凭据" : "无凭据"}</span>
          </div>
          <div className="grid grid-cols-5 gap-1 sm:gap-3">
            {([["规则", "rules"], ["分组", "groups"], ["节点", "nodes"], ["订阅", "subscriptions"], ["DNS", "dns_rewrites"]] as const)
              .map(([label, field]) => <div key={field} className="rounded-lg p-2 bg-[var(--surface-2)] text-center">
                <div className="text-base font-semibold tabular-nums">{preview.summary[field]}</div>
                <div className="text-[var(--text-secondary)]">{label}</div>
              </div>)}
          </div>
          <details>
            <summary className="cursor-pointer text-[var(--text-secondary)]">查看文件</summary>
            {preview.files.map(f => <div className="flex justify-between gap-2 py-1" key={f.path}>
              <span className="mono break-all">{f.path}</span>
              <span className="shrink-0">{f.path === "secrets/tokens.json" || (f.is_secret && !secrets) ? "保留本机" : f.exists_locally ? "覆盖" : "新增"}</span>
            </div>)}
          </details>
          <div className="flex flex-wrap gap-3 items-center">
            {preview.include_secrets && <label className="flex items-center gap-2 text-[var(--warning-ink)]">
              <input type="checkbox" checked={secrets} onChange={e => setSecrets(e.target.checked)} />同时恢复敏感凭据
            </label>}
            <button className="pp-btn pp-btn-primary ml-auto" disabled={busy || !count} onClick={() => setConfirm(true)}>
              <RotateCcw size={14} />恢复配置
            </button>
          </div>
        </div>
      )}
      <ConfirmDialog open={confirm} title="恢复配置快照？" tone="warning" confirmVariant="primary" confirmLabel="确认恢复"
        description={`将写入 ${count} 个文件${secrets ? "，包括敏感凭据" : ""}。保留当前登录口令和订阅令牌。恢复后请预演并发布，网关不会自动重载。`}
        busy={busy} onCancel={() => setConfirm(false)} onConfirm={() => run(restore)} />
    </section>
  );
}
