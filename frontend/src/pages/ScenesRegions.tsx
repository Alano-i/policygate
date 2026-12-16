import { useMemo, useState } from "react";
import { ArrowLeft, ArrowRight, Check, Pencil, Plus, Trash2, X } from "lucide-react";
import { api } from "../api/client";
import { Modal } from "../components/Modal";
import { useToast } from "../components/ToastProvider";
import type { NodesResponse, PolicyDocument, PolicyResponse, RegionConfig, RegionGroupType, SceneConfig } from "../types";
import { applyRegionPatch, buildRegionConfig, normalizeRegionType } from "../utils/policyForms";
import {
  DRAFT_STALE_BLOCK_MESSAGE,
  POLICY_BUSY_BLOCK_MESSAGE,
  runSaveWithSecondaryReload,
  type RunPolicyMutation,
} from "../utils/rulesetDownload";

interface ScenesRegionsProps {
  policyData: PolicyResponse;
  nodesData: NodesResponse;
  onPolicyUpdated: (next: PolicyResponse) => void;
  onRefreshNodes: () => Promise<void>;
  policyBusy?: boolean;
  runPolicyMutation?: RunPolicyMutation;
}

const SPECIAL_OPTIONS = ["DIRECT", "🐸 手动选择", "♻️ 自动选择"];

const REGION_TYPE_OPTIONS: { value: RegionGroupType; label: string }[] = [
  { value: "fallback", label: "故障转移 · 默认 (fallback)" },
  { value: "urltest", label: "自动测速 (urltest)" },
  { value: "selector", label: "手动选择 (selector)" },
];

export function ScenesRegions({
  policyData,
  nodesData,
  onPolicyUpdated,
  onRefreshNodes,
  policyBusy = false,
  runPolicyMutation,
}: ScenesRegionsProps) {
  const policy = policyData.policy;
  const [localSaving, setLocalSaving] = useState(false);
  const [reloadingNodes, setReloadingNodes] = useState(false);
  const [nodesReloadError, setNodesReloadError] = useState<string | null>(null);
  const saving = Boolean(policyBusy || localSaving);
  const { flash } = useToast();
  const [editingNoteIdx, setEditingNoteIdx] = useState<number | null>(null);
  const [editingNoteVal, setEditingNoteVal] = useState("");
  const [showAddScene, setShowAddScene] = useState(false);
  const [newScene, setNewScene] = useState<{ name: string; note: string; defaultTarget: string }>({
    name: "",
    note: "",
    defaultTarget: "🚀 默认代理",
  });
  const [showAddRegion, setShowAddRegion] = useState(false);
  const [newRegion, setNewRegion] = useState<RegionConfig>({ name: "", filter: "", prefer: "" });

  const candidateOptions = useMemo(() => {
    const regions = (policy.regions?.list || []).map((r) => r.name);
    const scenes = (policy.scenes || []).map((s) => s.name);
    return [...regions, ...scenes, ...SPECIAL_OPTIONS];
  }, [policy]);

  const retryReloadNodes = async () => {
    setReloadingNodes(true);
    try {
      await onRefreshNodes();
      setNodesReloadError(null);
      flash("ok", "已刷新节点匹配预览");
    } catch (ex) {
      const msg = ex instanceof Error ? ex.message : String(ex);
      setNodesReloadError(msg);
      flash("error", `刷新节点匹配预览失败：${msg}`);
    } finally {
      setReloadingNodes(false);
    }
  };

  const savePolicy = async (next: PolicyDocument): Promise<boolean> => {
    if (saving) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return false;
    }
    setLocalSaving(true);
    try {
      const outcome = await runSaveWithSecondaryReload({
        saveFn: async () => {
          const exec = runPolicyMutation
            ? await runPolicyMutation(() => api.savePolicy(next), onPolicyUpdated)
            : { started: true as const, value: await api.savePolicy(next), needsDeferredRefresh: false };
          if (!exec.started) {
            flash("warn", exec.draftStale ? DRAFT_STALE_BLOCK_MESSAGE : POLICY_BUSY_BLOCK_MESSAGE);
            return { saved: false };
          }
          if (!runPolicyMutation) {
            onPolicyUpdated(exec.value);
          }
          return { saved: true, value: exec.value };
        },
        reloadFn: onRefreshNodes,
      });
      if (!outcome.saved) {
        return false;
      }
      if (outcome.reloadOk) {
        setNodesReloadError(null);
      } else {
        const msg =
          outcome.reloadError instanceof Error
            ? outcome.reloadError.message
            : String(outcome.reloadError || "未知错误");
        setNodesReloadError(msg);
        flash("warn", `策略草稿已保存，但刷新节点匹配预览失败（${msg}），可点击重试刷新`);
      }
      return true;
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
      return false;
    } finally {
      setLocalSaving(false);
    }
  };

  // --- Scene Helpers ---
  const setSceneDefault = (sceneIdx: number, target: string) => {
    const scenes = policy.scenes.map((s, idx) => {
      if (idx !== sceneIdx) return s;
      const rest = s.options.filter((o) => o !== target);
      return { ...s, options: [target, ...rest] };
    });
    void savePolicy({ ...policy, scenes });
  };

  const moveSceneOption = (sceneIdx: number, optIdx: number, delta: number) => {
    const s = policy.scenes[sceneIdx];
    const targetIdx = optIdx + delta;
    if (targetIdx < 0 || targetIdx >= s.options.length) return;
    const nextOpts = [...s.options];
    const [item] = nextOpts.splice(optIdx, 1);
    nextOpts.splice(targetIdx, 0, item);
    const scenes = policy.scenes.map((sc, i) => (i === sceneIdx ? { ...sc, options: nextOpts } : sc));
    void savePolicy({ ...policy, scenes });
  };

  const removeSceneOption = (sceneIdx: number, opt: string) => {
    const s = policy.scenes[sceneIdx];
    if (s.options.length <= 1) return;
    const scenes = policy.scenes.map((sc, i) =>
      i === sceneIdx ? { ...sc, options: sc.options.filter((o) => o !== opt) } : sc
    );
    void savePolicy({ ...policy, scenes });
  };

  const addSceneOption = (sceneIdx: number, opt: string) => {
    if (!opt) return;
    const s = policy.scenes[sceneIdx];
    if (s.options.includes(opt) || opt === s.name) return;
    const scenes = policy.scenes.map((sc, i) =>
      i === sceneIdx ? { ...sc, options: [...sc.options, opt] } : sc
    );
    void savePolicy({ ...policy, scenes });
  };

  const startEditNote = (idx: number, current: string) => {
    if (saving) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    setEditingNoteIdx(idx);
    setEditingNoteVal(current);
  };

  const commitSceneNote = async (idx: number) => {
    const trimmed = editingNoteVal.trim();
    const orig = (policy.scenes[idx]?.note || "").trim();
    if (trimmed === orig) {
      setEditingNoteIdx(null);
      return;
    }
    if (saving) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    const scenes = policy.scenes.map((sc, i) => {
      if (i !== idx) return sc;
      const copy = { ...sc };
      if (trimmed) copy.note = trimmed;
      else delete copy.note;
      return copy;
    });
    const ok = await savePolicy({ ...policy, scenes });
    if (ok) {
      setEditingNoteIdx(null);
    }
  };

  const createScene = async () => {
    const name = newScene.name.trim();
    if (!name || saving) return;
    const sc: SceneConfig = {
      name,
      note: newScene.note.trim() || undefined,
      options: [newScene.defaultTarget, "🐸 手动选择"].filter((v, i, a) => a.indexOf(v) === i),
    };
    const ok = await savePolicy({ ...policy, scenes: [...policy.scenes, sc] });
    if (ok) {
      setShowAddScene(false);
      setNewScene({ name: "", note: "", defaultTarget: "🚀 默认代理" });
    }
  };

  // --- Region Helpers ---
  const updateRegion = (idx: number, patch: Partial<RegionConfig>): Promise<boolean> => {
    const list = policy.regions.list.map((r, i) => (i === idx ? applyRegionPatch(r, patch) : r));
    return savePolicy({ ...policy, regions: { ...policy.regions, list } });
  };

  const createRegion = async () => {
    if (!newRegion.name.trim() || !newRegion.filter.trim() || saving) return;
    const list = [...policy.regions.list, buildRegionConfig(newRegion)];
    const ok = await savePolicy({ ...policy, regions: { ...policy.regions, list } });
    if (ok) {
      setShowAddRegion(false);
      setNewRegion({ name: "", filter: "", prefer: "" });
    }
  };

  const deleteRegion = (idx: number) => {
    const list = policy.regions.list.filter((_, i) => i !== idx);
    void savePolicy({ ...policy, regions: { ...policy.regions, list } });
  };

  const previewMap = useMemo(() => {
    const m = new Map<string, { matched_all: string[]; matched_surge: string[] }>();
    for (const r of nodesData.regions_preview || []) {
      m.set(r.name, { matched_all: r.matched_all, matched_surge: r.matched_surge });
    }
    return m;
  }, [nodesData.regions_preview]);

  return (
    <div className="space-y-6">
      {nodesReloadError && (
        <div
          className="px-3.5 py-2.5 rounded-xl flex flex-wrap items-center justify-between gap-2 text-xs"
          style={{
            background: "var(--warning-soft)",
            border: "1px solid var(--warning)",
            color: "var(--warning-ink)",
          }}
        >
          <span>
            策略草稿已保存，但节点匹配预览刷新失败（{nodesReloadError}），无需重复提交。
          </span>
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs shrink-0"
            disabled={reloadingNodes}
            onClick={() => void retryReloadNodes()}
          >
            {reloadingNodes ? "刷新中..." : "重试刷新节点预览"}
          </button>
        </div>
      )}
      {/* Scenes Section */}
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xl font-semibold m-0">场景组 (Scenes)</h2>
          <button className="pp-btn" onClick={() => setShowAddScene(true)}>
            <Plus size={14} /> 新增场景
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {policy.scenes.map((scene, sIdx) => {
            const addable = candidateOptions.filter((o) => o !== scene.name && !scene.options.includes(o));
            const routeCount = (policy.routes || []).filter((r) => r.to === scene.name).length;
            const isEditingNote = editingNoteIdx === sIdx;

            return (
              <div key={scene.name} className="pp-card p-4 flex flex-col gap-3">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-[15px]">{scene.name}</div>
                    <span className="pp-chip text-[11px] shrink-0">{routeCount} 条规则</span>
                  </div>

                  {/* Multi-line wrapping scene note with inline click-to-edit textarea */}
                  {isEditingNote ? (
                    <div className="space-y-1.5">
                      <textarea
                        className="pp-input w-full text-xs leading-relaxed"
                        rows={2}
                        autoFocus
                        disabled={saving}
                        placeholder="输入场景说明..."
                        value={editingNoteVal}
                        onChange={(e) => setEditingNoteVal(e.target.value)}
                        onBlur={() => {
                          void commitSceneNote(sIdx);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            e.preventDefault();
                            setEditingNoteIdx(null);
                          }
                        }}
                      />
                      <div className="flex justify-end gap-1.5">
                        <button
                          type="button"
                          className="pp-btn !py-0.5 !px-2 text-[11px]"
                          disabled={saving}
                          onMouseDown={(e) => {
                            e.preventDefault();
                            setEditingNoteIdx(null);
                          }}
                        >
                          <X size={11} /> 取消
                        </button>
                        <button
                          type="button"
                          className="pp-btn pp-btn-primary !py-0.5 !px-2 text-[11px]"
                          disabled={saving}
                          onMouseDown={(e) => {
                            e.preventDefault();
                            void commitSceneNote(sIdx);
                          }}
                        >
                          <Check size={11} /> {saving ? "保存中..." : "保存"}
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div
                      className="group flex items-start justify-between gap-2 rounded-md px-1.5 py-1 -mx-1.5 cursor-pointer transition hover:bg-black/[0.03] dark:hover:bg-white/[0.04]"
                      onClick={() => startEditNote(sIdx, scene.note || "")}
                      title="点击编辑说明"
                    >
                      <p
                        className="text-xs m-0 whitespace-normal break-words leading-relaxed flex-1"
                        style={{ color: scene.note ? "var(--text-secondary)" : "var(--text-muted)" }}
                      >
                        {scene.note || "点击添加场景说明..."}
                      </p>
                      <button
                        type="button"
                        className="opacity-50 group-hover:opacity-100 shrink-0 mt-0.5 cursor-pointer"
                        style={{ color: "var(--text-muted)" }}
                        aria-label="编辑说明"
                      >
                        <Pencil size={12} />
                      </button>
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2 text-xs">
                  <span className="w-12 shrink-0" style={{ color: "var(--text-secondary)" }}>
                    默认出口
                  </span>
                  <select
                    className="pp-input flex-1 text-xs"
                    disabled={saving}
                    value={scene.options[0] || ""}
                    onChange={(e) => setSceneDefault(sIdx, e.target.value)}
                  >
                    {scene.options.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1.5">
                  <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    候选顺序
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {scene.options.map((opt, oIdx) => (
                      <span
                        key={opt}
                        className={`pp-chip ${oIdx === 0 ? "pp-chip-scene" : ""}`}
                        style={{ paddingRight: "4px" }}
                      >
                        <span>{opt}</span>
                        <button
                          className="opacity-60 hover:opacity-100 cursor-pointer"
                          disabled={oIdx === 0 || saving}
                          onClick={() => moveSceneOption(sIdx, oIdx, -1)}
                          title="前移"
                        >
                          <ArrowLeft size={11} />
                        </button>
                        <button
                          className="opacity-60 hover:opacity-100 cursor-pointer"
                          disabled={oIdx === scene.options.length - 1 || saving}
                          onClick={() => moveSceneOption(sIdx, oIdx, 1)}
                          title="后移"
                        >
                          <ArrowRight size={11} />
                        </button>
                        {scene.options.length > 1 && (
                          <button
                            className="opacity-60 hover:opacity-100 cursor-pointer ml-0.5"
                            onClick={() => removeSceneOption(sIdx, opt)}
                            title="移除选项"
                          >
                            ×
                          </button>
                        )}
                      </span>
                    ))}
                  </div>
                </div>

                {addable.length > 0 && (
                  <div className="pt-1 mt-auto" style={{ borderTop: "1px solid var(--grid)" }}>
                    <select
                      className="pp-input w-full text-xs"
                      value=""
                      disabled={saving}
                      onChange={(e) => {
                        if (e.target.value) addSceneOption(sIdx, e.target.value);
                      }}
                    >
                      <option value="">＋ 添加候选出口...</option>
                      {addable.map((o) => (
                        <option key={o} value={o}>
                          {o}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Regions Section */}
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xl font-semibold m-0">地区组 (Regions)</h2>
          <button className="pp-btn" onClick={() => setShowAddRegion(true)}>
            <Plus size={14} /> 新增地区
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {policy.regions.list.map((reg, idx) => {
            const preview = previewMap.get(reg.name) || { matched_all: [], matched_surge: [] };
            const regionType = normalizeRegionType(reg.type);
            return (
              <div key={reg.name} className="pp-card p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-semibold text-[15px]">{reg.name}</div>
                  <div className="flex items-center gap-1.5">
                    <span className="pp-chip text-[11px]">
                      {preview.matched_all.length} 节点 · Surge {preview.matched_surge.length}
                    </span>
                    <button
                      className="pp-btn !p-1 pp-btn-danger"
                      title="删除地区"
                      onClick={() => deleteRegion(idx)}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-xs">
                  <span className="w-14 shrink-0" style={{ color: "var(--text-secondary)" }}>
                    策略类型
                  </span>
                  <select
                    className="pp-input flex-1 text-xs"
                    disabled={saving}
                    value={regionType}
                    onChange={(e) => {
                      const nextType = e.target.value as RegionGroupType;
                      if (nextType !== regionType) {
                        void updateRegion(idx, { type: nextType });
                      }
                    }}
                  >
                    {REGION_TYPE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      匹配正则 (filter)
                    </label>
                    <input
                      key={`filter-${reg.name}-${reg.filter}`}
                      className="pp-input w-full mono text-xs"
                      defaultValue={reg.filter}
                      disabled={saving}
                      onBlur={(e) => {
                        const target = e.currentTarget;
                        const nextVal = target.value;
                        if (nextVal !== reg.filter) {
                          void updateRegion(idx, { filter: nextVal }).then((ok) => {
                            if (!ok) target.value = reg.filter;
                          });
                        }
                      }}
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] mb-1" style={{ color: "var(--text-secondary)" }}>
                      优先关键词 (prefer)
                    </label>
                    <input
                      key={`prefer-${reg.name}-${reg.prefer || ""}`}
                      className="pp-input w-full mono text-xs"
                      defaultValue={reg.prefer || ""}
                      disabled={saving}
                      placeholder="如 IEPL|专线（可选）"
                      onBlur={(e) => {
                        const target = e.currentTarget;
                        const nextVal = target.value;
                        const prevVal = reg.prefer || "";
                        if (nextVal !== prevVal) {
                          void updateRegion(idx, { prefer: nextVal || undefined }).then((ok) => {
                            if (!ok) target.value = prevVal;
                          });
                        }
                      }}
                    />
                  </div>
                </div>

                <div>
                  <div className="text-[11px] mb-1.5" style={{ color: "var(--text-secondary)" }}>
                    命中节点
                  </div>
                  {preview.matched_all.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {preview.matched_all.map((tag, ni) => (
                        <span
                          key={tag}
                          className="pp-chip text-xs"
                          style={
                            ni === 0
                              ? { outline: "2px solid var(--accent)", outlineOffset: "-1px", fontWeight: 600 }
                              : undefined
                          }
                        >
                          {ni === 0 ? "主 · " : ""}
                          {tag}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="text-xs italic" style={{ color: "var(--text-muted)" }}>
                      暂无匹配节点（生成配置时会自动跳过）
                    </div>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Add Scene Modal */}
      <Modal open={showAddScene} title="新增场景组" onClose={() => setShowAddScene(false)}>
        <div className="space-y-3 text-xs">
          <div>
            <label className="block mb-1 font-medium">场景名称（建议带 Emoji）</label>
            <input
              className="pp-input w-full"
              placeholder="例如 🎮 游戏"
              value={newScene.name}
              onChange={(e) => setNewScene({ ...newScene, name: e.target.value })}
            />
          </div>
          <div>
            <label className="block mb-1 font-medium">说明</label>
            <textarea
              className="pp-input w-full"
              rows={2}
              placeholder="用途说明"
              value={newScene.note}
              onChange={(e) => setNewScene({ ...newScene, note: e.target.value })}
            />
          </div>
          <div>
            <label className="block mb-1 font-medium">默认出口</label>
            <select
              className="pp-input w-full"
              value={newScene.defaultTarget}
              onChange={(e) => setNewScene({ ...newScene, defaultTarget: e.target.value })}
            >
              {candidateOptions.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setShowAddScene(false)} disabled={saving}>
              取消
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={() => void createScene()}
              disabled={saving || !newScene.name.trim()}
            >
              {saving ? "保存中..." : "创建场景"}
            </button>
          </div>
        </div>
      </Modal>

      {/* Add Region Modal */}
      <Modal open={showAddRegion} title="新增地区组" onClose={() => setShowAddRegion(false)}>
        <div className="space-y-3 text-xs">
          <div>
            <label className="block mb-1 font-medium">地区名称</label>
            <input
              className="pp-input w-full"
              placeholder="例如 🇹🇼 台湾"
              value={newRegion.name}
              onChange={(e) => setNewRegion({ ...newRegion, name: e.target.value })}
            />
          </div>
          <div>
            <label className="block mb-1 font-medium">节点匹配正则 (filter)</label>
            <input
              className="pp-input w-full mono"
              placeholder="如 台|TW|Taiwan"
              value={newRegion.filter}
              onChange={(e) => setNewRegion({ ...newRegion, filter: e.target.value })}
            />
          </div>
          <div>
            <label className="block mb-1 font-medium">优先关键词 (prefer)</label>
            <input
              className="pp-input w-full mono"
              placeholder="如 CN2"
              value={newRegion.prefer || ""}
              onChange={(e) => setNewRegion({ ...newRegion, prefer: e.target.value })}
            />
          </div>
          <div>
            <label className="block mb-1 font-medium">策略类型 (type)</label>
            <select
              className="pp-input w-full"
              disabled={saving}
              value={normalizeRegionType(newRegion.type)}
              onChange={(e) => setNewRegion({ ...newRegion, type: e.target.value as RegionGroupType })}
            >
              {REGION_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setShowAddRegion(false)} disabled={saving}>
              取消
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={() => void createRegion()}
              disabled={saving || !newRegion.name.trim() || !newRegion.filter.trim()}
            >
              {saving ? "保存中..." : "创建地区"}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
