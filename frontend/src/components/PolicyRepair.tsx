import { useState } from "react";
import { api } from "../api/client";
import type { PolicyResponse } from "../types";
import { compileError, draftWarning } from "../utils/policyForms";
import { useUnsaved } from "./Guards";
import { useToast } from "./ToastProvider";

export function PolicyRepair({ data, onUpdated }: {
  data: PolicyResponse;
  onUpdated: (value: PolicyResponse) => void;
}) {
  const [text, setText] = useState(data.raw_yaml ?? "");
  const [saving, setSaving] = useState(false);
  const { flash } = useToast();
  useUnsaved(text !== data.raw_yaml, saving);
  async function save() {
    setSaving(true);
    try {
      const result = await api.saveRawYaml(text);
      onUpdated(result);
      setText(result.raw_yaml);
      if (compileError(result)) flash("warn", draftWarning);
      else flash("ok", "草稿已保存");
    } catch (error) {
      flash("error", error instanceof Error ? error.message : "保存失败");
    } finally { setSaving(false); }
  }
  return <section className="pp-card p-4 space-y-3">
    <h2 className="font-semibold">修复策略草稿</h2>
    <p role="alert" className="pp-error">
      草稿结构不完整，请检查 routes、scenes、regions.list 和设备分流字段。{compileError(data)}
    </p>
    <label className="block">policy.yaml 原文
      <textarea className="pp-input w-full mono" rows={20} spellCheck={false}
        disabled={saving} value={text} onChange={e => setText(e.target.value)} />
    </label>
    <button className="pp-btn pp-btn-primary" onClick={save} disabled={saving || text === data.raw_yaml}>保存 YAML 草稿</button>
  </section>;
}
