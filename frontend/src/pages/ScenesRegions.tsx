import { useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Check, ChevronDown, ChevronRight, GripVertical, Pencil, Plus, Search, Star, Trash2, X } from "lucide-react";
import { api } from "../api/client";
import { GroupIconsCard } from "../components/GroupIconsCard";
import { GroupIconField, GroupIconModal } from "../components/GroupIconModal";
import { GroupIconButton } from "../components/GroupIconPreview";
import { cleanGroupIcons, validateGroupIconValue } from "../utils/groupIcons";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { SmoothCollapse } from "../components/SmoothCollapse";
import { RegionNodes } from "../components/RegionNodes";
import { BUILTIN_EXITS, candidateGroups, searchRegion } from "../utils/sceneRegions";
import { Modal } from "../components/Modal";
import { useToast } from "../components/ToastProvider";
import { useMoveFlash, useTouchOrCompact } from "../hooks/useUiMotion";
import type { NodesResponse, PolicyDocument, PolicyResponse, RegionConfig, RegionGroupType, SceneConfig } from "../types";
import { applyRegionPatch, buildRegionConfig, normalizeRegionType } from "../utils/policyForms";
import {
  DRAFT_STALE_BLOCK_MESSAGE,
  POLICY_BUSY_BLOCK_MESSAGE,
  runSaveWithSecondaryReload,
  type RunPolicyMutation,
} from "../utils/rulesetDownload";
import { computeDragPreviewOrder, hasOrderChanged, moveItemByStep } from "../utils/uiHelpers";

interface ScenesRegionsProps {
  policyData: PolicyResponse;
  nodesData: NodesResponse;
  onPolicyUpdated: (next: PolicyResponse) => void;
  onRefreshNodes: () => Promise<void>;
  policyBusy?: boolean;
  runPolicyMutation?: RunPolicyMutation;
}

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
  const isTouchOrCompact = useTouchOrCompact();
  const { triggerFlash, getFlashClass } = useMoveFlash();
  const [editingNoteIdx, setEditingNoteIdx] = useState<number | null>(null);
  const [editingNoteVal, setEditingNoteVal] = useState("");
  const [iconTarget, setIconTarget] = useState<{ kind: "service" | "region"; name: string } | null>(null);
  const iconGroups = iconTarget?.kind === "region" ? policy.regions.list : policy.scenes;
  const iconIndex = iconGroups.findIndex((g) => g.name === iconTarget?.name);
  const [showAddScene, setShowAddScene] = useState(false);
  const [newScene, setNewScene] = useState<{ name: string; note: string; defaultTarget: string; icon?: string }>({
    name: "",
    note: "",
    defaultTarget: "🚀 默认代理",
  });
  const [showAddRegion, setShowAddRegion] = useState(false);
  const [newRegion, setNewRegion] = useState<RegionConfig>({ name: "", filter: "", prefer: "" });
  const [regionQuery, setRegionQuery] = useState("");
  const [pickerScene, setPickerScene] = useState<string | null>(null);
  const [sceneQuery, setSceneQuery] = useState("");
  const [expandedSceneOptions, setExpandedSceneOptions] = useState<Record<string, boolean>>({});
  const [sceneDrag, setSceneDrag] = useState<{
    sceneIdx: number;
    draggedOpt: string;
    previewOptions: string[];
  } | null>(null);
  const sceneDragRef = useRef<{
    sceneIdx: number;
    draggedOpt: string;
    initialOptions: string[];
    previewOptions: string[];
    rafId: number | null;
  } | null>(null);
  const pillRefs = useRef<Map<string, HTMLSpanElement>>(new Map());
  const [pendingDelete, setPendingDelete] = useState<
    | { kind: "scene"; idx: number; name: string; routeCount: number }
    | { kind: "region"; idx: number; name: string }
    | null
  >(null);

  const candidateOptions = useMemo(() => {
    const regions = (policy.regions?.list || []).map((r) => r.name);
    const scenes = (policy.scenes || []).map((s) => s.name);
    return [...regions, ...scenes, ...BUILTIN_EXITS];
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

  const savePolicy = async (draft: PolicyDocument): Promise<boolean> => {
    const next = cleanGroupIcons(draft);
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

  const clearSceneDrag = () => {
    if (sceneDragRef.current?.rafId != null) {
      window.cancelAnimationFrame(sceneDragRef.current.rafId);
    }
    sceneDragRef.current = null;
    setSceneDrag(null);
  };

  const commitSceneOptionsOrder = (sceneIdx: number, nextOpts: string[]): Promise<boolean> => {
    const scenes = policy.scenes.map((sc, i) => (i === sceneIdx ? { ...sc, options: nextOpts } : sc));
    return savePolicy({ ...policy, scenes });
  };

  const stepSceneOption = async (sceneIdx: number, optIdx: number, delta: -1 | 1, opt: string) => {
    const current = policy.scenes[sceneIdx]?.options || [];
    const { next, moved } = moveItemByStep(current, optIdx, delta);
    if (!moved) return;
    const ok = await commitSceneOptionsOrder(sceneIdx, next);
    if (ok) {
      triggerFlash(`${sceneIdx}::${opt}`);
    }
  };

  const commitSceneDragDrop = (sceneIdx: number) => {
    const active = sceneDragRef.current;
    clearSceneDrag();
    if (!active || active.sceneIdx !== sceneIdx) return;
    if (hasOrderChanged(active.initialOptions, active.previewOptions)) {
      void commitSceneOptionsOrder(sceneIdx, active.previewOptions);
    }
  };

  const deleteScene = async (idx: number) => {
    const scenes = policy.scenes.filter((_, i) => i !== idx);
    const ok = await savePolicy({ ...policy, scenes });
    if (ok) setPendingDelete(null);
  };

  const removeSceneOption = (sceneIdx: number, opt: string) => {
    const s = policy.scenes[sceneIdx];
    if (s.options.length <= 1) return;
    const scenes = policy.scenes.map((sc, i) =>
      i === sceneIdx ? { ...sc, options: sc.options.filter((o) => o !== opt) } : sc
    );
    void savePolicy({ ...policy, scenes });
  };

  const pickerIndex = policy.scenes.findIndex((scene) => scene.name === pickerScene);
  const picker = policy.scenes[pickerIndex];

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
    if (!name || saving || !validateGroupIconValue(newScene.icon ?? "")) return;
    const sc: SceneConfig = {
      name,
      icon: newScene.icon,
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
    if (!newRegion.name.trim() || !newRegion.filter.trim() || saving || !validateGroupIconValue(newRegion.icon ?? "")) return;
    const list = [...policy.regions.list, buildRegionConfig(newRegion)];
    const ok = await savePolicy({ ...policy, regions: { ...policy.regions, list } });
    if (ok) {
      setShowAddRegion(false);
      setNewRegion({ name: "", filter: "", prefer: "" });
    }
  };

  const deleteRegion = async (idx: number) => {
    const list = policy.regions.list.filter((_, i) => i !== idx);
    const ok = await savePolicy({ ...policy, regions: { ...policy.regions, list } });
    if (ok) setPendingDelete(null);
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
      <GroupIconsCard policy={policy} saving={saving} onSave={savePolicy} />
      {iconTarget && iconIndex >= 0 && (
        <GroupIconModal {...iconTarget} icon={iconGroups[iconIndex].icon} config={policy.group_icons} saving={saving}
          onClose={() => setIconTarget(null)}
          onSave={(icon) => {
            if (iconTarget.kind === "region") return updateRegion(iconIndex, { icon });
            const scenes = policy.scenes.map((s, i) => i === iconIndex ? { ...s, icon } : s);
            return savePolicy({ ...policy, scenes });
          }} />
      )}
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
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xl font-semibold m-0">场景组 (Scenes)</h2>
          <div className="flex items-center gap-2 flex-wrap">
            {policy.scenes.length > 4 && (
              <div className="relative">
                <Search
                  size={12}
                  className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--text-muted)" }}
                />
                <input
                  type="text"
                  className="pp-input !py-1 !pl-7 !pr-2.5 text-xs w-44"
                  placeholder="筛选场景组..."
                  value={sceneQuery}
                  onChange={(e) => setSceneQuery(e.target.value)}
                />
              </div>
            )}
            <button className="pp-btn" onClick={() => setShowAddScene(true)}>
              <Plus size={14} /> 新增场景
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 items-start">
          {policy.scenes.map((scene, sIdx) => {
            const sq = sceneQuery.trim().toLowerCase();
            if (
              sq &&
              !scene.name.toLowerCase().includes(sq) &&
              !(scene.note || "").toLowerCase().includes(sq) &&
              !scene.options.some((o) => o.toLowerCase().includes(sq))
            ) {
              return null;
            }
            const hasCandidates = candidateOptions.some((o) => o !== scene.name && !scene.options.includes(o));
            const routeCount = (policy.routes || []).filter((r) => r.to === scene.name).length;
            const isEditingNote = editingNoteIdx === sIdx;
            const isDraggingScene = sceneDrag?.sceneIdx === sIdx;
            const activeOptions = isDraggingScene ? sceneDrag.previewOptions : scene.options;
            const isOptsExpanded = Boolean(expandedSceneOptions[scene.name]);
            const renderOption = (opt: string, oIdx: number) => {
              const isPlaceholder = isDraggingScene && sceneDrag.draggedOpt === opt;
              const pillKey = `${sIdx}::${opt}`;
              const moveFlashClass = getFlashClass(pillKey);
              return (
                <span
                  key={opt}
                  ref={(el) => {
                    if (el) pillRefs.current.set(pillKey, el);
                    else pillRefs.current.delete(pillKey);
                  }}
                  draggable={!saving && !isTouchOrCompact}
                  onDragStart={(e) => {
                    if (saving || isTouchOrCompact) {
                      e.preventDefault();
                      return;
                    }
                    e.dataTransfer.effectAllowed = "move";
                    e.dataTransfer.setData("text/plain", opt);
                    const initial = [...scene.options];
                    const rafId = window.requestAnimationFrame(() => {
                      const cur = sceneDragRef.current;
                      if (!cur || cur.sceneIdx !== sIdx || cur.draggedOpt !== opt) return;
                      cur.rafId = null;
                      setSceneDrag({
                        sceneIdx: sIdx,
                        draggedOpt: opt,
                        previewOptions: [...cur.previewOptions],
                      });
                    });
                    sceneDragRef.current = {
                      sceneIdx: sIdx,
                      draggedOpt: opt,
                      initialOptions: initial,
                      previewOptions: [...initial],
                      rafId,
                    };
                  }}
                  onDragOver={(e) => {
                    const cur = sceneDragRef.current;
                    if (!cur || cur.sceneIdx !== sIdx) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                    if (cur.draggedOpt === opt) return;
                    const targetRect = e.currentTarget.getBoundingClientRect();
                    const dragEl = pillRefs.current.get(`${sIdx}::${cur.draggedOpt}`);
                    const dragRect = dragEl?.getBoundingClientRect();
                    const crossRow = Boolean(
                      dragRect && Math.abs(targetRect.top - dragRect.top) > targetRect.height * 0.5
                    );
                    const nextPreview = computeDragPreviewOrder(
                      cur.previewOptions,
                      cur.draggedOpt,
                      opt,
                      e.clientX,
                      targetRect.left + targetRect.width / 2,
                      crossRow
                    );
                    if (nextPreview !== cur.previewOptions) {
                      if (cur.rafId != null) {
                        window.cancelAnimationFrame(cur.rafId);
                        cur.rafId = null;
                      }
                      cur.previewOptions = nextPreview;
                      setSceneDrag({
                        sceneIdx: sIdx,
                        draggedOpt: cur.draggedOpt,
                        previewOptions: nextPreview,
                      });
                    }
                  }}
                  onDrop={(e) => {
                    if (sceneDragRef.current?.sceneIdx !== sIdx) return;
                    e.preventDefault();
                    e.stopPropagation();
                    commitSceneDragDrop(sIdx);
                  }}
                  onDragEnd={() => {
                    clearSceneDrag();
                  }}
                  className={`group/pill pp-chip max-w-full ${
                    oIdx === 0 ? "pp-chip-scene" : ""
                  } ${moveFlashClass} select-none transition-colors duration-150 motion-reduce:transition-none ${
                    saving || isTouchOrCompact ? "cursor-default" : "cursor-grab active:cursor-grabbing"
                  }`}
                  style={
                    isPlaceholder
                      ? {
                          border: "1px dashed color-mix(in srgb, var(--accent) 72%, transparent)",
                          background: "color-mix(in srgb, var(--accent) 10%, transparent)",
                          color: "color-mix(in srgb, var(--accent) 72%, transparent)",
                        }
                      : {
                          border: "1px solid transparent",
                        }
                  }
                  title={
                    isTouchOrCompact
                      ? "点击左右箭头调整顺序，首位为默认出口"
                      : "拖拽调整候选顺序，拖至第 1 位即设为默认出口"
                  }
                >
                  <GripVertical
                    size={11}
                    className={`pg-desktop-only shrink-0 -ml-0.5 ${
                      isPlaceholder ? "opacity-55" : "opacity-40 group-hover/pill:opacity-80"
                    }`}
                  />
                  {oIdx === 0 ? (
                    <Star size={12} fill="currentColor" className="shrink-0" aria-label="默认出口" />
                  ) : (
                    <button type="button" title="置顶设为默认" aria-label={`将 ${opt} 设为默认出口`}
                      className="pg-touch-reveal opacity-0 group-hover/pill:opacity-70 focus:opacity-100 hover:!opacity-100 cursor-pointer"
                      disabled={saving || isPlaceholder}
                      onClick={() => setSceneDefault(sIdx, opt)}
                    >
                      <Star size={12} />
                    </button>
                  )}
                  <span className={`truncate ${isPlaceholder ? "opacity-55" : ""}`}>{opt}</span>
                  {scene.options.length > 1 && (
                    <span
                      className={`pg-touch-only items-center gap-0.5 ml-1 ${
                        isPlaceholder ? "opacity-0 pointer-events-none" : ""
                      }`}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        className="pg-touch-step-btn"
                        disabled={saving || oIdx === 0}
                        onClick={(e) => {
                          e.stopPropagation();
                          void stepSceneOption(sIdx, oIdx, -1, opt);
                        }}
                        title="左移一位"
                        aria-label={`将 ${opt} 左移`}
                      >
                        <ArrowLeft size={11} />
                      </button>
                      <button
                        type="button"
                        className="pg-touch-step-btn"
                        disabled={saving || oIdx >= scene.options.length - 1}
                        onClick={(e) => {
                          e.stopPropagation();
                          void stepSceneOption(sIdx, oIdx, 1, opt);
                        }}
                        title="右移一位"
                        aria-label={`将 ${opt} 右移`}
                      >
                        <ArrowRight size={11} />
                      </button>
                    </span>
                  )}
                  {scene.options.length > 1 && (
                    <button
                      type="button"
                      className={`${
                        isPlaceholder
                          ? "opacity-0 pointer-events-none"
                          : "pg-touch-reveal opacity-0 group-hover/pill:opacity-70 hover:!opacity-100 focus:opacity-100"
                      } transition-opacity cursor-pointer ml-0.5 bg-transparent border-0 p-0 text-inherit leading-none`}
                      disabled={saving || isPlaceholder}
                      onClick={(e) => {
                        e.stopPropagation();
                        removeSceneOption(sIdx, opt);
                      }}
                      title="移除选项"
                      aria-label={`移除 ${opt}`}
                    >
                      ×
                    </button>
                  )}
                </span>
              );
            };

            // Keep the native drag source mounted for dragend (including Escape)
            // when its preview crosses the collapse boundary.
            const renderRange = (start: number, end: number) => {
              const options = activeOptions.slice(start, end);
              const pills = options.map((opt, i) => renderOption(opt, start + i));
              if (isDraggingScene && !options.includes(sceneDrag.draggedOpt)) {
                const original = scene.options.indexOf(sceneDrag.draggedOpt);
                if (original >= start && original < end) {
                  pills.push(<span key={sceneDrag.draggedOpt} hidden onDragEnd={clearSceneDrag} />);
                }
              }
              return pills;
            };

            return (
              <div key={scene.name} className="pp-card p-4 flex flex-col gap-3">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1 min-w-0">
                      <div className="font-semibold text-[15px] truncate">{scene.name}</div>
                      <GroupIconButton name={scene.name} kind="service" icon={scene.icon} config={policy.group_icons}
                        saving={saving} onClick={() => setIconTarget({ kind: "service", name: scene.name })} />
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span className="pp-chip text-[11px]">{routeCount} 条规则</span>
                      {policy.scenes.length > 1 && (
                        <button
                          type="button"
                          className="pp-btn !p-1 pp-btn-danger"
                          title="删除场景组"
                          disabled={saving}
                          onClick={() =>
                            setPendingDelete({ kind: "scene", idx: sIdx, name: scene.name, routeCount })
                          }
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
                    </div>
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

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      候选顺序
                    </span>
                    <span className="pg-desktop-only text-[10px]" style={{ color: "var(--text-muted)" }}>
                      拖拽排序，首位为默认
                    </span>
                    <span className="pg-touch-only text-[10px]" style={{ color: "var(--text-muted)" }}>
                      点击箭头调整顺序，首位为默认
                    </span>
                  </div>
                  <div
                    className={scene.options.length > 12 ? "max-h-44 overflow-y-auto" : ""}
                    onDragOver={(e) => {
                      if (sceneDragRef.current?.sceneIdx !== sIdx) return;
                      e.preventDefault();
                      e.dataTransfer.dropEffect = "move";
                    }}
                    onDrop={(e) => {
                      if (sceneDragRef.current?.sceneIdx !== sIdx) return;
                      e.preventDefault();
                      commitSceneDragDrop(sIdx);
                    }}
                  >
                    <div className="flex flex-wrap gap-1.5">
                      {renderRange(0, 6)}
                    </div>
                    {scene.options.length > 6 && (
                      <SmoothCollapse open={isOptsExpanded} lazy className="w-full">
                        <div className="flex flex-wrap gap-1.5 pt-1.5">
                          {renderRange(6, activeOptions.length)}
                        </div>
                      </SmoothCollapse>
                    )}
                  </div>
                  {scene.options.length > 6 && (
                    <button
                      type="button"
                      className="inline-flex items-center gap-1 text-[11px] font-medium cursor-pointer bg-transparent border-0 p-0 transition hover:opacity-80"
                      style={{ color: "var(--accent)" }}
                      aria-expanded={isOptsExpanded}
                      onClick={() =>
                        setExpandedSceneOptions((prev) => ({
                          ...prev,
                          [scene.name]: !prev[scene.name],
                        }))
                      }
                    >
                      {isOptsExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                      <span>{isOptsExpanded ? "收起" : `展开全部 (${scene.options.length})`}</span>
                    </button>
                  )}
                </div>

                {hasCandidates && (
                  <button type="button" className="pp-btn self-start !py-1 text-xs"
                    disabled={saving} onClick={() => setPickerScene(scene.name)}>
                    <Plus size={13} /> 添加候选出口
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Regions Section */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xl font-semibold m-0">地区组 (Regions)</h2>
          <div className="flex flex-wrap items-center gap-2">
            {policy.regions.list.length > 0 && (
              <div className="relative">
                <Search size={12} className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--text-muted)" }} />
                <input type="search" className="pp-input !py-1 !pl-7 !pr-2.5 text-xs w-52"
                  placeholder="筛选地区 / 正则 / 节点..." value={regionQuery}
                  onChange={(e) => setRegionQuery(e.target.value)} />
              </div>
            )}
            <button className="pp-btn" onClick={() => setShowAddRegion(true)}>
              <Plus size={14} /> 新增地区
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4 items-start">
          {policy.regions.list.map((reg, idx) => {
            const preview = previewMap.get(reg.name) || { matched_all: [], matched_surge: [] };
            const result = searchRegion(reg, preview.matched_all, regionQuery);
            if (!result) return null;
            const regionType = normalizeRegionType(reg.type);
            return (
              <div key={reg.name} className="pp-card p-4 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1 min-w-0">
                    <div className="font-semibold text-[15px] truncate" title={reg.name}>{reg.name}</div>
                    <GroupIconButton name={reg.name} kind="region" icon={reg.icon} config={policy.group_icons}
                      saving={saving} onClick={() => setIconTarget({ kind: "region", name: reg.name })} />
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="pp-chip text-[11px]">
                      {preview.matched_all.length} 节点 · Surge {preview.matched_surge.length}
                    </span>
                    <button
                      type="button"
                      className="pp-btn !p-1 pp-btn-danger"
                      title="删除地区组"
                      disabled={saving}
                      onClick={() => setPendingDelete({ kind: "region", idx, name: reg.name })}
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
                    aria-label="策略类型"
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
                  <RegionNodes primary={preview.matched_all[0]} {...result} search={regionQuery.trim().toLowerCase()} />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {picker && (
        <CandidatePicker
          policy={policy}
          scene={picker}
          saving={saving}
          onClose={() => setPickerScene(null)}
          onAdd={async (names) => {
            if (await commitSceneOptionsOrder(pickerIndex, [...picker.options, ...names])) setPickerScene(null);
          }}
        />
      )}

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
          <GroupIconField value={newScene.icon} disabled={saving}
            onChange={(icon) => setNewScene({ ...newScene, icon })} />
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setShowAddScene(false)} disabled={saving}>
              取消
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={() => void createScene()}
              disabled={saving || !newScene.name.trim() || !validateGroupIconValue(newScene.icon ?? "")}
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
            <label htmlFor="new-region-type" className="block mb-1 font-medium">策略类型 (type)</label>
            <select
              id="new-region-type"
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
          <GroupIconField value={newRegion.icon} disabled={saving}
            onChange={(icon) => setNewRegion({ ...newRegion, icon })} />
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setShowAddRegion(false)} disabled={saving}>
              取消
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={() => void createRegion()}
              disabled={saving || !newRegion.name.trim() || !newRegion.filter.trim() || !validateGroupIconValue(newRegion.icon ?? "")}
            >
              {saving ? "保存中..." : "创建地区"}
            </button>
          </div>
        </div>
      </Modal>
      {/* Confirm Delete Scene / Region */}
      <ConfirmDialog
        open={pendingDelete !== null}
        title={pendingDelete?.kind === "scene" ? "确认删除场景组" : "确认删除地区组"}
        targetName={pendingDelete?.name}
        description={
          pendingDelete?.kind === "scene"
            ? pendingDelete.routeCount > 0
              ? `当前有 ${pendingDelete.routeCount} 条分流规则指向该场景组。删除将写入草稿，请记得同步调整对应规则后再发布。`
              : "删除该场景组将保存到策略草稿，发布后从三端配置中移除。"
            : "删除该地区组将保存到策略草稿，引用它的场景组需同步调整，发布后生效。"
        }
        confirmLabel="确认删除"
        busy={saving}
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => {
          if (!pendingDelete) return;
          if (pendingDelete.kind === "scene") {
            void deleteScene(pendingDelete.idx);
          } else {
            void deleteRegion(pendingDelete.idx);
          }
        }}
      />
    </div>
  );
}

function CandidatePicker({ policy, scene, saving, onClose, onAdd }: {
  policy: PolicyDocument;
  scene: SceneConfig;
  saving: boolean;
  onClose: () => void;
  onAdd: (names: string[]) => Promise<void>;
}) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const groups = candidateGroups(policy.regions.list, policy.scenes, scene, query);
  return (
    <Modal open title={`添加候选出口 · ${scene.name}`} onClose={onClose} maxWidth="max-w-md">
      <div className="space-y-4 text-xs" onKeyDown={(e) => {
        if (e.key === "Escape") onClose();
      }}>
        <input autoFocus type="search" className="pp-input w-full" placeholder="搜索候选出口..."
          value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="space-y-4 max-h-[50vh] overflow-y-auto">
          {groups.map(({ label, options }) => (
            <div key={label}>
              <div className="pb-1.5 font-medium" style={{ color: "var(--text-secondary)" }}>{label}</div>
              <div className="grid grid-cols-2 gap-1.5">
                {options.map((name) => {
                  const checked = selected.includes(name);
                  return (
                    <label key={name} title={name}
                      className={`pp-chip !py-2 cursor-pointer ${checked ? "pp-chip-scene" : ""}`}>
                      <input type="checkbox" checked={checked} disabled={saving}
                        style={{ accentColor: "var(--accent)" }}
                        onChange={() => setSelected(checked ? selected.filter((v) => v !== name) : [...selected, name])} />
                      <span className="truncate">{name}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          ))}
          {!groups.length && <div style={{ color: "var(--text-muted)" }}>没有匹配的候选出口</div>}
        </div>
        <div className="flex justify-end gap-2">
          <button className="pp-btn" onClick={onClose}>取消</button>
          <button className="pp-btn pp-btn-primary" disabled={saving || !selected.length}
            onClick={() => void onAdd(selected)}>添加 ({selected.length})</button>
        </div>
      </div>
    </Modal>
  );
}
