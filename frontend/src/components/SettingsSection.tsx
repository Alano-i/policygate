import { useRef, useState, type ReactNode, type SetStateAction } from "react";
import { mergeSubmitted } from "../utils/settingsState";
import { useRequestGate, useUnsaved } from "./Guards";
import { useToast } from "./ToastProvider";

export function useSection<T extends object>(name: string, initial: T) {
  const [fields, setFields] = useState(initial);
  const [saved, setSaved] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);
  const [completed, setCompleted] = useState(false);
  const gate = useRequestGate();
  const pending = useRef(false);
  const { flash } = useToast();
  const dirty = !!saved && JSON.stringify(fields) !== JSON.stringify(saved);
  useUnsaved(dirty, saving);

  function field<K extends keyof T>(key: K) {
    return (value: SetStateAction<T[K]>) => setFields(prev => ({
      ...prev, [key]: typeof value === "function" ? (value as (v: T[K]) => T[K])(prev[key]) : value,
    }));
  }

  async function load<R>(request: Promise<R>, hydrate: (data: R) => T) {
    if (pending.current) return;
    const ticket = gate.begin("read");
    setLoading(true);
    try {
      const data = await request;
      if (!ticket.current()) return;
      const values = hydrate(data);
      setFields(values);
      setSaved(values);
      setError("");
      setSaveError("");
    } catch (err) {
      if (ticket.current()) setError(err instanceof Error ? err.message : "读取失败");
    } finally {
      if (ticket.current()) setLoading(false);
    }
  }

  async function save(write: () => Promise<T>, refresh?: () => Promise<unknown> | void) {
    if (error || loading || !saved || pending.current) return false;
    const ticket = gate.begin("write");
    pending.current = true;
    setSaving(true);
    setSaveError("");
    try {
      const accepted = await write();
      if (!ticket.current()) return false;
      setFields(current => mergeSubmitted(current, fields, accepted));
      setSaved(accepted);
      setCompleted(true);
      try {
        await refresh?.();
        flash("ok", name + "已保存");
      } catch {
        flash("warn", name + "已保存，但状态刷新失败");
      }
      return true;
    } catch (err) {
      if (ticket.current()) {
        const detail = err instanceof Error ? err.message : String(err);
        setSaveError(detail);
        flash("error", name + "保存失败：" + detail);
      }
      return false;
    } finally {
      pending.current = false;
      if (ticket.current()) setSaving(false);
    }
  }
  return { name, fields, field, saved, dirty, saving, completed, load, error, saveError, loading, save };
}

type Section = Pick<ReturnType<typeof useSection>, "name" | "loading" | "saving" | "dirty" | "error" | "saveError" | "completed">;

export function SettingsSection({ id, section, retry, summary, children, publish = false }: {
  id: string; section: Section; retry: () => void; summary: string; children: ReactNode; publish?: boolean;
}) {
  return <section id={id} aria-label={section.name} className="pp-card p-4 sm:p-5 scroll-mt-20">
    <div className="flex flex-wrap items-center gap-2 mb-3 text-xs" style={{ color: "var(--text-secondary)" }}>
      <strong>{section.name}</strong>
      {!section.error && !section.loading && <>
        <span>{summary}</span>
        <span>{publish ? "下次发布生效" : "保存后生效"}</span>
        {section.dirty || section.saveError ? <strong style={{ color: "var(--warning-ink)" }}>待保存</strong> :
          section.completed && <span>已保存</span>}
      </>}
    </div>
    {section.loading ? <div role="status">正在读取…</div> : section.error ?
      <div className="pp-error" role="alert">读取失败，已暂停保存。{section.error}
        <button className="pp-btn ml-2" onClick={retry}>重试</button>
      </div> : (
        <fieldset disabled={section.saving} className="min-w-0 space-y-4">
          {section.saveError && <p role="alert" className="pp-error">保存失败。{section.saveError}</p>}
          {children}
        </fieldset>
      )}
  </section>;
}
