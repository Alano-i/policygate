import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Check, MoreHorizontal, Plus, Search, Star, X } from "lucide-react";
import { api } from "../api/client";
import { GroupIconsCard } from "../components/GroupIconsCard";
import { GroupIconField, GroupIconModal } from "../components/GroupIconModal";
import { GroupIconButton, iconStatus } from "../components/GroupIconPreview";
import { cleanGroupIcons, formatGroupDisplayName, hasExplicitGroupIcon, validateGroupIconValue } from "../utils/groupIcons";
import { ConfirmDialog } from "../components/ConfirmDialog";
import {
  BUILTIN_EXITS,
  candidateGroups,
  computeSceneRowVisibleCount,
  enabledManualNodeTags,
  extractLeadingEmoji,
  preferredDefaultSceneTarget,
  searchRegion,
  summarizePolicyGroupRefs,
  validateNewGroupName,
  validateRenameGroupName,
} from "../utils/sceneRegions";
import { Modal } from "../components/Modal";
import { useToast } from "../components/ToastProvider";
import { StatusBanner } from "../components/ui";
import { useMoveFlash, useTouchOrCompact } from "../hooks/useUiMotion";
import type {
  AutoRegionGroupType,
  GroupIconValue,
  NodesResponse,
  PolicyDocument,
  PolicyResponse,
  RegionConfig,
  RegionGroupType,
  SceneConfig,
  SceneGroupType,
} from "../types";
import {
  applyAutoRegionType,
  applyRegionPatch,
  applyScenePatch,
  buildRegionConfig,
  normalizeAutoRegionType,
  normalizeRegionType,
  normalizeSceneType,
} from "../utils/policyForms";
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
  onViewGroupRules?: (groupName: string) => void;
}

const REGION_TYPE_OPTIONS: { value: RegionGroupType; label: string; shortLabel: string }[] = [
  { value: "fallback", label: "故障转移 · 默认 (fallback · PolicyGate 原生网关运行时支持自动切备，独立导出的 sing-box 配置仍为标准 selector)", shortLabel: "故障转移" },
  { value: "urltest", label: "自动测速 (urltest)", shortLabel: "自动测速" },
  { value: "smart", label: "智能选路 (smart · Surge 原生 smart，网关 sing-box 与 Clash 按 urltest 运行)", shortLabel: "智能选路" },
  { value: "selector", label: "手动选择 (selector)", shortLabel: "手动选择" },
];

const SCENE_TYPE_OPTIONS: { value: SceneGroupType; label: string; shortLabel: string }[] = [
  { value: "selector", label: "手动选择 · 默认 (selector)", shortLabel: "手动选择" },
  { value: "urltest", label: "自动测速 (urltest)", shortLabel: "自动测速" },
  { value: "fallback", label: "故障转移 (fallback · PolicyGate 原生网关运行时支持自动切备，独立导出的 sing-box 配置仍为标准 selector)", shortLabel: "故障转移" },
];

const AUTO_REGION_TYPE_OPTIONS: { value: AutoRegionGroupType; shortLabel: string }[] = [
  { value: "urltest", shortLabel: "自动测速" },
  { value: "smart", shortLabel: "智能选路" },
];

const CARD_VISIBLE_OPTIONS = 4;
const SCENE_ROW_GAP_PX = 6;
const SCENE_DIVIDER_OUTER_PX = 5;
const REGION_VISIBLE_NODES = 2;

export function ScenesRegions({
  policyData,
  nodesData,
  onPolicyUpdated,
  onRefreshNodes,
  policyBusy = false,
  runPolicyMutation,
  onViewGroupRules,
}: ScenesRegionsProps) {
  const policy = policyData.policy;
  const [localSaving, setLocalSaving] = useState(false);
  const [reloadingNodes, setReloadingNodes] = useState(false);
  const [nodesReloadError, setNodesReloadError] = useState<string | null>(null);
  const saving = Boolean(policyBusy || localSaving);
  const { flash } = useToast();
  const isTouchOrCompact = useTouchOrCompact();
  const { triggerFlash, getFlashClass } = useMoveFlash();

  // 浮层控制：卡片右上角「⋯」更多菜单与「+N」悬浮全量候选/节点池
  const [openMenuKey, setOpenMenuKey] = useState<string | null>(null);
  const [openTrayKey, setOpenTrayKey] = useState<string | null>(null);

  // 弹窗状态：说明编辑、地区匹配规则管理、图标库、重命名、候选增删管理、新建与删除确认
  const [noteModal, setNoteModal] = useState<{ idx: number; name: string; value: string } | null>(null);
  const [regionRuleModal, setRegionRuleModal] = useState<{
    name: string;
    filter: string;
    prefer: string;
  } | null>(null);
  const [iconTarget, setIconTarget] = useState<{ kind: "service" | "region"; name: string } | null>(null);
  const iconGroups = iconTarget?.kind === "region" ? policy.regions.list : policy.scenes;
  const iconIndex = iconGroups.findIndex((g) => g.name === iconTarget?.name);

  const [showAddScene, setShowAddScene] = useState(false);
  const [newScene, setNewScene] = useState<{
    name: string;
    note: string;
    defaultTarget: string;
    type?: SceneGroupType;
    icon?: string;
  }>(() => ({
    name: "",
    note: "",
    defaultTarget: preferredDefaultSceneTarget(policy.scenes || [], policy.regions?.list || []),
  }));
  const [renameState, setRenameState] = useState<{
    kind: "scene" | "region";
    oldName: string;
    newName: string;
    currentIcon?: GroupIconValue;
    migrateEmojiToIcon: boolean;
  } | null>(null);

  const [showAddRegion, setShowAddRegion] = useState(false);
  const [newRegion, setNewRegion] = useState<RegionConfig>({ name: "", filter: "", prefer: "" });
  const [regionQuery, setRegionQuery] = useState("");
  const [pickerScene, setPickerScene] = useState<string | null>(null);
  const [sceneQuery, setSceneQuery] = useState("");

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
  const sceneRowRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const sceneMeasureRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const [sceneVisibleCounts, setSceneVisibleCounts] = useState<Record<string, number>>({});

  const [pendingDelete, setPendingDelete] = useState<
    | { kind: "scene"; idx: number; name: string; routeCount: number }
    | { kind: "region"; idx: number; name: string }
    | null
  >(null);

  // 点击浮层外部或按下 Escape 时自动收起菜单与悬浮候选/节点池
  useEffect(() => {
    if (!openMenuKey && !openTrayKey) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Element | null;
      if (target?.closest("[data-pg-pop]")) return;
      setOpenMenuKey(null);
      setOpenTrayKey(null);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpenMenuKey(null);
        setOpenTrayKey(null);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [openMenuKey, openTrayKey]);

  const manualNodeTags = useMemo(
    () => enabledManualNodeTags(nodesData.nodes || [], policy.regions?.list || [], policy.scenes || []),
    [nodesData.nodes, policy.regions?.list, policy.scenes]
  );

  const candidateOptions = useMemo(() => {
    const regions = (policy.regions?.list || []).map((r) => r.name);
    const scenes = (policy.scenes || []).map((s) => s.name);
    return [...regions, ...manualNodeTags, ...scenes, ...BUILTIN_EXITS];
  }, [policy, manualNodeTags]);

  // 动态测量每张场景组卡片的单行可用宽度，保证绝不换行撑高卡片并在末尾精确显示 +N
  useLayoutEffect(() => {
    const draggingIdx = sceneDrag && !openTrayKey ? sceneDrag.sceneIdx : -1;

    const measureAll = () => {
      const nextCounts: Record<string, number> = {};
      (policy.scenes || []).forEach((sc, idx) => {
        if (idx === draggingIdx) return;
        const total = sc.options.length;
        if (total <= 1) {
          nextCounts[sc.name] = total;
          return;
        }
        const rowEl = sceneRowRefs.current.get(sc.name);
        const measureEl = sceneMeasureRefs.current.get(sc.name);
        if (!rowEl || !measureEl) return;
        const containerWidth = Math.floor(rowEl.getBoundingClientRect().width);
        if (containerWidth <= 0) return;

        const pillNodes = measureEl.querySelectorAll<HTMLElement>("[data-measure-pill]");
        const pillWidths: number[] = [];
        pillNodes.forEach((node) => {
          pillWidths.push(Math.ceil(node.getBoundingClientRect().width));
        });
        const plusEl = measureEl.querySelector<HTMLElement>("[data-measure-plus]");
        const collapseEl = measureEl.querySelector<HTMLElement>("[data-measure-collapse]");
        const reserveBadgeWidthPx = Math.max(
          plusEl ? Math.ceil(plusEl.getBoundingClientRect().width) : 42,
          collapseEl ? Math.ceil(collapseEl.getBoundingClientRect().width) : 44
        );
        const isUrlTest = normalizeSceneType(sc.type) === "urltest";
        nextCounts[sc.name] = computeSceneRowVisibleCount(total, pillWidths, containerWidth, {
          gapPx: SCENE_ROW_GAP_PX,
          hasDivider: !isUrlTest,
          dividerOuterWidthPx: SCENE_DIVIDER_OUTER_PX,
          reserveBadgeWidthPx,
          fallbackVisible: CARD_VISIBLE_OPTIONS,
        });
      });

      setSceneVisibleCounts((prev) => {
        let changed = false;
        const merged: Record<string, number> = draggingIdx >= 0 ? { ...prev } : {};
        for (const [k, v] of Object.entries(nextCounts)) {
          merged[k] = v;
          if (prev[k] !== v) changed = true;
        }
        if (!changed && Object.keys(prev).length === Object.keys(merged).length) {
          return prev;
        }
        return merged;
      });
    };

    measureAll();
    let cancelled = false;
    if (typeof document !== "undefined" && document.fonts?.ready) {
      void document.fonts.ready.then(() => {
        if (!cancelled) measureAll();
      });
    }
    if (typeof ResizeObserver === "undefined") {
      return () => {
        cancelled = true;
      };
    }
    const ro = new ResizeObserver(() => measureAll());
    sceneRowRefs.current.forEach((el) => ro.observe(el));
    return () => {
      cancelled = true;
      ro.disconnect();
    };
  }, [policy.scenes, sceneQuery, sceneDrag, openTrayKey]);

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

  // --- 场景组操作辅助 ---
  const updateScene = (idx: number, patch: Partial<SceneConfig>): Promise<boolean> => {
    const scenes = policy.scenes.map((s, i) => (i === idx ? applyScenePatch(s, patch) : s));
    return savePolicy({ ...policy, scenes });
  };

  const changeSceneType = async (idx: number, nextType: SceneGroupType) => {
    const current = policy.scenes[idx];
    if (!current) return;
    if (normalizeSceneType(current.type) === nextType) {
      setOpenMenuKey(null);
      return;
    }
    setOpenMenuKey(null);
    const ok = await updateScene(idx, { type: nextType });
    if (ok && nextType === "urltest" && current.options.includes("DIRECT")) {
      flash("warn", `已将「${current.name}」设为自动测速；候选池含 DIRECT 直连，测速时可能优先选中直连`);
    }
  };

  const setSceneDefault = (sceneIdx: number, target: string) => {
    const current = policy.scenes[sceneIdx];
    if (!current || current.options[0] === target || saving) return;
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
    const deletedName = policy.scenes[idx]?.name;
    const scenes = policy.scenes.filter((_, i) => i !== idx);
    const ok = await savePolicy({ ...policy, scenes });
    if (ok) {
      setPendingDelete(null);
      if (deletedName && openTrayKey === `scene:${deletedName}`) {
        setOpenTrayKey(null);
      }
    }
  };

  const pickerIndex = policy.scenes.findIndex((scene) => scene.name === pickerScene);
  const picker = policy.scenes[pickerIndex];

  const commitSceneNote = async () => {
    if (!noteModal || saving) return;
    const trimmed = noteModal.value.trim();
    const orig = (policy.scenes[noteModal.idx]?.note || "").trim();
    if (trimmed === orig) {
      setNoteModal(null);
      return;
    }
    const ok = await updateScene(noteModal.idx, { note: trimmed });
    if (ok) setNoteModal(null);
  };

  const newSceneNameErr = useMemo(
    () =>
      newScene.name.trim()
        ? validateNewGroupName(newScene.name, policy.regions?.list || [], policy.scenes || [], manualNodeTags)
        : null,
    [newScene.name, policy.regions?.list, policy.scenes, manualNodeTags]
  );

  const newRegionNameErr = useMemo(
    () =>
      newRegion.name.trim()
        ? validateNewGroupName(newRegion.name, policy.regions?.list || [], policy.scenes || [], manualNodeTags)
        : null,
    [newRegion.name, policy.regions?.list, policy.scenes, manualNodeTags]
  );

  const createScene = async () => {
    const name = newScene.name.trim();
    if (!name || newSceneNameErr || saving || !validateGroupIconValue(newScene.icon ?? "")) return;
    const target = candidateOptions.includes(newScene.defaultTarget)
      ? newScene.defaultTarget
      : preferredDefaultSceneTarget(policy.scenes || [], policy.regions?.list || []);
    const sc = applyScenePatch(
      {
        name,
        icon: newScene.icon,
        note: newScene.note,
        type: newScene.type,
        options: [target, "🐸 手动选择"].filter((v, i, a) => a.indexOf(v) === i),
      },
      { icon: newScene.icon, note: newScene.note, type: newScene.type }
    );
    const ok = await savePolicy({ ...policy, scenes: [...policy.scenes, sc] });
    if (ok) {
      setShowAddScene(false);
      setNewScene({
        name: "",
        note: "",
        defaultTarget: preferredDefaultSceneTarget(policy.scenes || [], policy.regions?.list || []),
      });
    }
  };

  const openRenameModal = (kind: "scene" | "region", oldName: string, currentIcon?: GroupIconValue) => {
    if (saving) {
      flash("warn", POLICY_BUSY_BLOCK_MESSAGE);
      return;
    }
    setOpenMenuKey(null);
    setOpenTrayKey(null);
    setRenameState({
      kind,
      oldName,
      newName: oldName,
      currentIcon,
      migrateEmojiToIcon: !hasExplicitGroupIcon(currentIcon),
    });
  };

  const commitGroupRename = async () => {
    if (!renameState || saving) return;
    const trimmed = renameState.newName.trim();
    const errMsg = validateRenameGroupName(
      trimmed,
      renameState.oldName,
      policy.regions?.list || [],
      policy.scenes || [],
      manualNodeTags
    );
    if (errMsg) return;
    const leading = extractLeadingEmoji(renameState.oldName);
    const shouldMigrateIcon =
      Boolean(leading) &&
      !hasExplicitGroupIcon(renameState.currentIcon) &&
      renameState.migrateEmojiToIcon &&
      trimmed === leading?.cleanName;
    if (trimmed === renameState.oldName && !shouldMigrateIcon) {
      setRenameState(null);
      return;
    }

    setLocalSaving(true);
    try {
      const payload: { kind: "scene" | "region"; old_name: string; new_name: string; icon?: GroupIconValue } = {
        kind: renameState.kind,
        old_name: renameState.oldName,
        new_name: trimmed,
      };
      if (shouldMigrateIcon && leading) {
        payload.icon = `EMOJI::${leading.emoji}`;
      }
      const outcome = await runSaveWithSecondaryReload({
        saveFn: async () => {
          const exec = runPolicyMutation
            ? await runPolicyMutation(() => api.renameGroup(payload), onPolicyUpdated)
            : { started: true as const, value: await api.renameGroup(payload), needsDeferredRefresh: false };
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
      if (!outcome.saved) return;
      if (outcome.reloadOk) {
        setNodesReloadError(null);
      } else {
        const msg =
          outcome.reloadError instanceof Error
            ? outcome.reloadError.message
            : String(outcome.reloadError || "未知错误");
        setNodesReloadError(msg);
      }
      const oldTrayKey = `${renameState.kind}:${renameState.oldName}`;
      if (openTrayKey === oldTrayKey) {
        setOpenTrayKey(`${renameState.kind}:${trimmed}`);
      }
      const totalRefs = outcome.value?.rename?.total_refs ?? 0;
      setRenameState(null);
      flash(
        "ok",
        totalRefs > 0
          ? `已重命名为「${trimmed}」，并自动同步 ${totalRefs} 处关联引用`
          : `已重命名为「${trimmed}」`
      );
    } catch (ex) {
      flash("error", ex instanceof Error ? ex.message : String(ex));
    } finally {
      setLocalSaving(false);
    }
  };

  // --- 地区组操作辅助 ---
  const updateAutoRegionType = (nextType: AutoRegionGroupType) => {
    if (normalizeAutoRegionType(policy.regions.auto_type) === nextType) return;
    void savePolicy({ ...policy, regions: applyAutoRegionType(policy.regions, nextType) });
  };

  const updateRegion = (idx: number, patch: Partial<RegionConfig>): Promise<boolean> => {
    const list = policy.regions.list.map((r, i) => (i === idx ? applyRegionPatch(r, patch) : r));
    return savePolicy({ ...policy, regions: { ...policy.regions, list } });
  };

  const commitRegionRule = async () => {
    if (!regionRuleModal || saving) return;
    const nextFilter = regionRuleModal.filter.trim();
    const nextPrefer = regionRuleModal.prefer.trim();
    if (!nextFilter) return;
    const targetIdx = policy.regions.list.findIndex((r) => r.name === regionRuleModal.name);
    if (targetIdx < 0) {
      setRegionRuleModal(null);
      flash("warn", `地区组「${regionRuleModal.name}」已不存在或已更名`);
      return;
    }
    const orig = policy.regions.list[targetIdx];
    if (orig.filter === nextFilter && (orig.prefer || "") === nextPrefer) {
      setRegionRuleModal(null);
      return;
    }
    const ok = await updateRegion(targetIdx, {
      filter: nextFilter,
      prefer: nextPrefer || undefined,
    });
    if (ok) setRegionRuleModal(null);
  };

  const createRegion = async () => {
    if (
      !newRegion.name.trim() ||
      newRegionNameErr ||
      !newRegion.filter.trim() ||
      saving ||
      !validateGroupIconValue(typeof newRegion.icon === "string" ? newRegion.icon : "")
    ) {
      return;
    }
    const list = [...policy.regions.list, buildRegionConfig(newRegion)];
    const ok = await savePolicy({ ...policy, regions: { ...policy.regions, list } });
    if (ok) {
      setShowAddRegion(false);
      setNewRegion({ name: "", filter: "", prefer: "" });
    }
  };

  const deleteRegion = async (idx: number) => {
    const deletedName = policy.regions.list[idx]?.name;
    const list = policy.regions.list.filter((_, i) => i !== idx);
    const ok = await savePolicy({ ...policy, regions: { ...policy.regions, list } });
    if (ok) {
      setPendingDelete(null);
      if (deletedName && openTrayKey === `region:${deletedName}`) {
        setOpenTrayKey(null);
      }
    }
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
        <GroupIconModal
          {...iconTarget}
          icon={iconGroups[iconIndex].icon}
          config={policy.group_icons}
          saving={saving}
          onClose={() => setIconTarget(null)}
          onSave={(icon) => {
            if (iconTarget.kind === "region") return updateRegion(iconIndex, { icon });
            return updateScene(iconIndex, { icon });
          }}
        />
      )}
      {nodesReloadError && (
        <StatusBanner
          tone="warning"
          compact
          actions={
            <button
              type="button"
              className="pp-btn !py-1 !px-2.5 text-xs shrink-0"
              disabled={reloadingNodes}
              onClick={() => void retryReloadNodes()}
            >
              {reloadingNodes ? "刷新中..." : "重试刷新节点预览"}
            </button>
          }
        >
          策略草稿已保存，但节点匹配预览刷新失败（{nodesReloadError}），无需重复提交。
        </StatusBanner>
      )}

      {/* 场景组 (Scenes) */}
      <section className="space-y-3.5">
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
            <button
              className="pp-btn"
              onClick={() => {
                if (!candidateOptions.includes(newScene.defaultTarget)) {
                  setNewScene((prev) => ({
                    ...prev,
                    defaultTarget: preferredDefaultSceneTarget(policy.scenes || [], policy.regions?.list || []),
                  }));
                }
                setShowAddScene(true);
              }}
            >
              <Plus size={14} /> 新增场景
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5 gap-3.5 items-stretch">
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
            const routeCount = (policy.routes || []).filter((r) => r.to === scene.name).length;
            const sceneType = normalizeSceneType(scene.type);
            const isUrlTest = sceneType === "urltest";
            const isDraggingScene = sceneDrag?.sceneIdx === sIdx;
            const activeOptions = isDraggingScene ? sceneDrag.previewOptions : scene.options;
            const menuKey = `scene:${scene.name}`;
            const isMenuOpen = openMenuKey === menuKey;
            const isTrayOpen = openTrayKey === menuKey;

            // 无描边、零悬停变宽的纯净拖拽胶囊（outside 仅支持拖动与点击置顶；inTray 在触屏下提供步进微调）
            const renderPill = (opt: string, oIdx: number, inTray = false) => {
              const isPlaceholder = isDraggingScene && sceneDrag.draggedOpt === opt;
              const isPrimary = oIdx === 0 && !isUrlTest;
              const pillKey = `${sIdx}::${inTray ? "tray::" : ""}${opt}`;
              const moveFlashClass = getFlashClass(`${sIdx}::${opt}`);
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
                    const dragEl = pillRefs.current.get(`${sIdx}::${inTray ? "tray::" : ""}${cur.draggedOpt}`);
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
                  onClick={() => {
                    if (!saving && !isUrlTest && !isPlaceholder && oIdx !== 0) {
                      setSceneDefault(sIdx, opt);
                    }
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-[8px] border-0 px-2.5 py-[6px] text-xs leading-none select-none transition-[background-color,color,opacity,transform] duration-150 motion-reduce:transition-none ${
                    inTray
                      ? "max-w-full"
                      : shownOptions.length === 1
                        ? "min-w-0 max-w-full"
                        : "shrink-0 max-w-full"
                  } ${
                    isPrimary
                      ? "bg-[var(--accent-soft)] text-[var(--accent)] font-semibold"
                      : "bg-[var(--chip)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:brightness-110"
                  } ${isPlaceholder ? "opacity-35" : ""} ${moveFlashClass} ${
                    saving
                      ? "cursor-default"
                      : isTouchOrCompact
                        ? isUrlTest || oIdx === 0
                          ? "cursor-default"
                          : "cursor-pointer active:scale-[0.97]"
                        : "cursor-grab active:cursor-grabbing active:scale-[0.97]"
                  }`}
                  title={
                    isUrlTest
                      ? "按住拖动调整顺序"
                      : oIdx === 0
                        ? "当前默认首选出口（可按住拖动调整顺序）"
                        : "点击设为首位默认出口，或按住拖动调整顺序"
                  }
                >
                  {isPrimary && <Star size={11} fill="currentColor" className="shrink-0" aria-label="默认出口" />}
                  <span className="truncate">{opt}</span>
                  {inTray && isTouchOrCompact && scene.options.length > 1 && (
                    <span
                      className="inline-flex items-center gap-0.5 ml-0.5"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <button
                        type="button"
                        className="pg-touch-step-btn"
                        disabled={saving || oIdx === 0}
                        onClick={() => void stepSceneOption(sIdx, oIdx, -1, opt)}
                        aria-label={`将 ${opt} 左移`}
                      >
                        <ArrowLeft size={11} />
                      </button>
                      <button
                        type="button"
                        className="pg-touch-step-btn"
                        disabled={saving || oIdx >= scene.options.length - 1}
                        onClick={() => void stepSceneOption(sIdx, oIdx, 1, opt)}
                        aria-label={`将 ${opt} 右移`}
                      >
                        <ArrowRight size={11} />
                      </button>
                    </span>
                  )}
                </span>
              );
            };

            const visibleLimit = Math.min(
              activeOptions.length,
              Math.max(1, sceneVisibleCounts[scene.name] ?? Math.min(activeOptions.length, CARD_VISIBLE_OPTIONS))
            );
            const shownOptions = activeOptions.slice(0, visibleLimit);
            const hiddenCount = Math.max(0, activeOptions.length - shownOptions.length);
            const keepDragSourceMounted =
              isDraggingScene &&
              !isTrayOpen &&
              !shownOptions.includes(sceneDrag.draggedOpt) &&
              scene.options.indexOf(sceneDrag.draggedOpt) < visibleLimit;

            const hasSceneIcon = Boolean(
              iconStatus({ name: scene.name, kind: "service", icon: scene.icon, config: policy.group_icons }).url
            );
            const sceneDisplayName = formatGroupDisplayName(
              scene.name,
              hasSceneIcon,
              policy.group_icons?.strip_emoji === true
            );

            return (
              <div
                key={scene.name}
                className={`pp-card relative p-4 flex flex-col justify-between gap-3.5 ${
                  isMenuOpen || isTrayOpen ? "z-30" : ""
                }`}
              >
                {/* 头部：左侧 42px 无描边大图标中心线 === 右侧「主标题 + 拉通副标题」整体中心线 */}
                <div className="flex items-center gap-3 min-h-[42px]">
                  <GroupIconButton
                    variant="card"
                    name={scene.name}
                    kind="service"
                    icon={scene.icon}
                    config={policy.group_icons}
                    saving={saving}
                    onClick={() => setIconTarget({ kind: "service", name: scene.name })}
                  />
                  <div className="flex-1 min-w-0 flex flex-col justify-center gap-[3px]">
                    <div className="flex items-center justify-between gap-2 leading-none">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <button
                          type="button"
                          disabled={saving}
                          title="点击重命名场景组（自动同步所有关联引用）"
                          onClick={() => openRenameModal("scene", scene.name, scene.icon)}
                          className="font-semibold text-[15px] leading-[20px] truncate bg-transparent border-0 p-0 text-left cursor-pointer hover:opacity-85"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {sceneDisplayName}
                        </button>
                        {sceneType !== "selector" && (
                          <span
                            className="shrink-0 rounded-[5px] border-0 px-1.5 py-[2.5px] text-[10.5px] font-medium leading-none"
                            style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                          >
                            {sceneType === "urltest" ? "自动测速" : "故障转移"}
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        {onViewGroupRules ? (
                          <button
                            type="button"
                            className="rounded-full border-0 px-2.5 py-[4.5px] text-[11px] font-medium leading-none cursor-pointer transition hover:opacity-85 active:scale-95"
                            style={
                              routeCount > 0
                                ? { color: "var(--accent)", background: "var(--accent-soft)" }
                                : { color: "var(--text-muted)", background: "var(--surface-2)" }
                            }
                            title={
                              routeCount > 0
                                ? `点击查看指向「${scene.name}」的 ${routeCount} 条分流规则`
                                : `当前无分流规则直接指向「${scene.name}」，点击前往规则工作台`
                            }
                            onClick={() => onViewGroupRules(scene.name)}
                          >
                            {routeCount} 条规则
                          </button>
                        ) : (
                          <span
                            className="rounded-full border-0 px-2.5 py-[4.5px] text-[11px] leading-none"
                            style={{ color: "var(--text-muted)", background: "var(--surface-2)" }}
                          >
                            {routeCount} 条规则
                          </span>
                        )}

                        <div className="relative inline-flex" data-pg-pop>
                          <button
                            type="button"
                            aria-label={`${scene.name} 更多操作`}
                            aria-expanded={isMenuOpen}
                            disabled={saving}
                            onClick={() => {
                              setOpenTrayKey(null);
                              setOpenMenuKey(isMenuOpen ? null : menuKey);
                            }}
                            className="size-[26px] rounded-[7px] border-0 bg-transparent grid place-items-center cursor-pointer transition hover:bg-[var(--surface-2)]"
                            style={{ color: isMenuOpen ? "var(--text-primary)" : "var(--text-muted)" }}
                          >
                            <MoreHorizontal size={15} />
                          </button>

                          {isMenuOpen && (
                            <div
                              className="absolute right-0 top-[calc(100%+6px)] w-56 rounded-xl p-1.5 z-30 pg-popover-panel text-xs"
                              style={{ transformOrigin: "top right" }}
                            >
                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => {
                                  setOpenMenuKey(null);
                                  setPickerScene(scene.name);
                                }}
                              >
                                <span>管理候选出口</span>
                                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                  {scene.options.length} 项
                                </span>
                              </button>

                              <div className="px-2.5 py-1.5 space-y-1.5">
                                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                  策略类型
                                </div>
                                <div
                                  className="grid grid-cols-3 gap-0.5 rounded-lg p-0.5"
                                  style={{ background: "var(--surface-2)" }}
                                >
                                  {SCENE_TYPE_OPTIONS.map((opt) => {
                                    const active = sceneType === opt.value;
                                    return (
                                      <button
                                        key={opt.value}
                                        type="button"
                                        disabled={saving}
                                        onClick={() => void changeSceneType(sIdx, opt.value)}
                                        className="rounded-md border-0 py-1 px-1.5 text-[11px] leading-tight whitespace-nowrap cursor-pointer transition"
                                        style={
                                          active
                                            ? {
                                                background: "var(--surface-1)",
                                                color: "var(--accent)",
                                                fontWeight: 600,
                                              }
                                            : {
                                                background: "transparent",
                                                color: "var(--text-secondary)",
                                              }
                                        }
                                      >
                                        {opt.shortLabel}
                                      </button>
                                    );
                                  })}
                                </div>
                              </div>

                              <div className="my-1 h-px" style={{ background: "var(--border)" }} />

                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => openRenameModal("scene", scene.name, scene.icon)}
                              >
                                <span>重命名策略组</span>
                              </button>
                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => {
                                  setOpenMenuKey(null);
                                  setIconTarget({ kind: "service", name: scene.name });
                                }}
                              >
                                <span>更换图标</span>
                              </button>
                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => {
                                  setOpenMenuKey(null);
                                  setNoteModal({ idx: sIdx, name: scene.name, value: scene.note || "" });
                                }}
                              >
                                <span>{scene.note ? "编辑场景说明" : "添加场景说明"}</span>
                              </button>

                              {policy.scenes.length > 1 && (
                                <>
                                  <div className="my-1 h-px" style={{ background: "var(--border)" }} />
                                  <button
                                    type="button"
                                    className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--critical-soft)]"
                                    style={{ color: "var(--critical-ink)" }}
                                    onClick={() => {
                                      setOpenMenuKey(null);
                                      setPendingDelete({ kind: "scene", idx: sIdx, name: scene.name, routeCount });
                                    }}
                                  >
                                    <span>删除场景组</span>
                                  </button>
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>

                    {scene.note && (
                      <div
                        className="w-full text-xs leading-[17px] truncate"
                        style={{ color: "var(--text-muted)" }}
                        title={scene.note}
                      >
                        {scene.note}
                      </div>
                    )}
                  </div>
                </div>

                {/* 候选出口区：严格单行不换行以保持整行卡片等高，超出项自动折叠至末尾 +N */}
                <div
                  ref={(el) => {
                    if (el) sceneRowRefs.current.set(scene.name, el);
                    else sceneRowRefs.current.delete(scene.name);
                  }}
                  className="relative flex flex-nowrap items-center gap-1.5 min-h-[24px] min-w-0 overflow-hidden"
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
                  {shownOptions.length > 0 && renderPill(shownOptions[0], 0, false)}
                  {!isUrlTest && shownOptions.length > 1 && (
                    <span
                      aria-hidden="true"
                      className="w-px h-3.5 mx-0.5 shrink-0"
                      style={{ background: "var(--border)" }}
                    />
                  )}
                  {shownOptions.slice(1).map((opt, idx) => renderPill(opt, idx + 1, false))}
                  {keepDragSourceMounted && (
                    <span key={`ghost-${sceneDrag.draggedOpt}`} hidden onDragEnd={clearSceneDrag} />
                  )}
                  {hiddenCount > 0 && (
                    <button
                      type="button"
                      data-pg-pop
                      aria-expanded={isTrayOpen}
                      title={isTrayOpen ? "收起全部候选" : `展开全部 ${activeOptions.length} 个候选出口`}
                      onClick={() => {
                        setOpenMenuKey(null);
                        setOpenTrayKey(isTrayOpen ? null : menuKey);
                      }}
                      className="shrink-0 whitespace-nowrap rounded-[8px] border-0 px-2.5 py-[6px] text-xs leading-none cursor-pointer transition active:scale-95"
                      style={
                        isTrayOpen
                          ? { background: "var(--accent-soft)", color: "var(--accent)", fontWeight: 600 }
                          : { background: "var(--surface-2)", color: "var(--text-muted)" }
                      }
                    >
                      {isTrayOpen ? "收起" : `+${hiddenCount}`}
                    </button>
                  )}

                  {/* 零高度隐藏测量层：精确读取各候选胶囊与末尾 +N 按钮真实像素宽度 */}
                  {scene.options.length > 1 && (
                    <div
                      ref={(el) => {
                        if (el) sceneMeasureRefs.current.set(scene.name, el);
                        else sceneMeasureRefs.current.delete(scene.name);
                      }}
                      aria-hidden="true"
                      className="pointer-events-none invisible absolute left-0 top-0 h-0 w-max flex flex-nowrap items-center gap-1.5 whitespace-nowrap"
                    >
                      {scene.options.map((opt, mIdx) => {
                        const mPrimary = mIdx === 0 && !isUrlTest;
                        return (
                          <span
                            key={`m-${opt}`}
                            data-measure-pill
                            className={`inline-flex items-center gap-1.5 shrink-0 px-2.5 py-[6px] text-xs leading-none ${
                              mPrimary ? "font-semibold" : ""
                            }`}
                          >
                            {mPrimary && <Star size={11} fill="currentColor" className="shrink-0" />}
                            <span>{opt}</span>
                          </span>
                        );
                      })}
                      <span data-measure-plus className="shrink-0 px-2.5 py-[6px] text-xs leading-none">
                        +{Math.max(1, scene.options.length - 1)}
                      </span>
                      <span data-measure-collapse className="shrink-0 px-2.5 py-[6px] text-xs leading-none font-semibold">
                        收起
                      </span>
                    </div>
                  )}
                </div>

                {/* +N 悬浮全量候选面板（不撑变形卡片网格，支持完整 1..N 拖拽调序） */}
                {isTrayOpen && (
                  <div
                    data-pg-pop
                    className="absolute left-0 right-0 top-[calc(100%+6px)] z-30 rounded-xl p-3.5 pg-popover-panel space-y-3"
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
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-[14px] font-semibold leading-snug" style={{ color: "var(--text-primary)" }}>
                          全部 {activeOptions.length} 个候选
                        </div>
                        <div className="text-xs leading-snug" style={{ color: "var(--text-muted)" }}>
                          {isTouchOrCompact ? "使用 ← / → 调整顺序" : "直接拖动调整顺序"}
                          {isUrlTest ? "" : " · 点击置顶"}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          className="rounded-lg border-0 px-2.5 py-1.5 text-xs leading-none whitespace-nowrap cursor-pointer transition hover:brightness-110"
                          style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                          onClick={() => {
                            setOpenTrayKey(null);
                            setPickerScene(scene.name);
                          }}
                        >
                          管理
                        </button>
                        <button
                          type="button"
                          className="rounded-lg border-0 px-2.5 py-1.5 text-xs leading-none whitespace-nowrap cursor-pointer transition hover:brightness-110"
                          style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
                          onClick={() => setOpenTrayKey(null)}
                        >
                          收起
                        </button>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {activeOptions.map((opt, idx) => renderPill(opt, idx, true))}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* 地区组 (Regions) —— 同步升级无描边 42px 大图标、中心对齐头部与 ⋯ 收纳删除菜单 */}
      <section className="space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xl font-semibold m-0">地区组 (Regions)</h2>
          <div className="flex flex-wrap items-center gap-2">
            {policy.regions.list.length > 0 && (
              <div className="relative">
                <Search
                  size={12}
                  className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--text-muted)" }}
                />
                <input
                  type="search"
                  className="pp-input !py-1 !pl-7 !pr-2.5 text-xs w-52"
                  placeholder="筛选地区 / 正则 / 节点..."
                  value={regionQuery}
                  onChange={(e) => setRegionQuery(e.target.value)}
                />
              </div>
            )}
            <button className="pp-btn" onClick={() => setShowAddRegion(true)}>
              <Plus size={14} /> 新增地区
            </button>
          </div>
        </div>

        {(() => {
          const autoType = normalizeAutoRegionType(policy.regions.auto_type);
          return (
            <div
              className="rounded-xl px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2.5 text-xs"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
                    ♻️ 自动选择
                  </span>
                  <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    系统内置全节点组
                  </span>
                </div>
                {autoType === "smart" && (
                  <p className="m-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                    Surge 客户端使用原生 smart 智能选路，网关 sing-box 与 Clash 订阅自动按 urltest 测速运行。
                  </p>
                )}
              </div>
              <div
                className="inline-grid grid-cols-2 gap-0.5 rounded-lg p-0.5 shrink-0"
                style={{ background: "var(--surface-2)" }}
                role="group"
                aria-label="自动选择策略类型"
              >
                {AUTO_REGION_TYPE_OPTIONS.map((opt) => {
                  const active = autoType === opt.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      disabled={saving}
                      aria-pressed={active}
                      onClick={() => updateAutoRegionType(opt.value)}
                      className="rounded-md border-0 py-1 px-2.5 text-[11px] leading-tight whitespace-nowrap cursor-pointer transition disabled:opacity-60"
                      style={
                        active
                          ? {
                              background: "var(--surface-1)",
                              color: "var(--accent)",
                              fontWeight: 600,
                            }
                          : {
                              background: "transparent",
                              color: "var(--text-secondary)",
                            }
                      }
                    >
                      {opt.shortLabel}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })()}

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4 3xl:grid-cols-5 gap-3.5 items-stretch">
          {policy.regions.list.map((reg, idx) => {
            const preview = previewMap.get(reg.name) || { matched_all: [], matched_surge: [] };
            const result = searchRegion(reg, preview.matched_all, regionQuery);
            if (!result) return null;
            const regionType = normalizeRegionType(reg.type);
            const isUrlTest = regionType === "urltest";
            const isSmart = regionType === "smart";
            const hidePrimaryStar = isUrlTest || isSmart;
            const menuKey = `region:${reg.name}`;
            const isMenuOpen = openMenuKey === menuKey;
            const isTrayOpen = openTrayKey === menuKey;
            const primaryNode = preview.matched_all[0];
            const searchTerm = regionQuery.trim().toLowerCase();
            const shownNodes = result.nodes.slice(0, REGION_VISIBLE_NODES);
            const hiddenCount = Math.max(0, result.nodes.length - REGION_VISIBLE_NODES);
            const subline = reg.prefer ? `优先 ${reg.prefer} · ${reg.filter}` : reg.filter;
            const subTitleTip = reg.prefer
              ? `匹配正则：${reg.filter}\n优先关键词：${reg.prefer}`
              : `匹配正则：${reg.filter}`;

            const renderNodePill = (node: string, nIdx: number, inTray = false) => {
              const isPrimary = !hidePrimaryStar && node === primaryNode;
              const isSearchHit = Boolean(searchTerm && nIdx < result.hitCount);
              return (
                <span
                  key={node}
                  title={isPrimary ? `主节点：${node}` : node}
                  className={`inline-flex items-center gap-1.5 rounded-[8px] border-0 px-2.5 py-[6px] text-xs leading-none select-none ${
                    inTray ? "max-w-full" : "min-w-0 max-w-[164px] 2xl:max-w-[220px]"
                  } ${
                    isPrimary
                      ? "bg-[var(--accent-soft)] text-[var(--accent)] font-semibold"
                      : isSearchHit
                        ? "bg-[var(--good-soft)] text-[var(--good-ink)] font-medium"
                        : "bg-[var(--chip)] text-[var(--text-secondary)]"
                  }`}
                >
                  {isPrimary && <Star size={11} fill="currentColor" className="shrink-0" aria-label="主节点" />}
                  <span className="truncate">{node}</span>
                </span>
              );
            };

            return (
              <div
                key={reg.name}
                className={`pp-card relative p-4 flex flex-col justify-between gap-3.5 ${
                  isMenuOpen || isTrayOpen ? "z-30" : ""
                }`}
              >
                {/* 头部：与场景组 1:1 统一的无描边 42px 大图标 + 中心线对齐主副标题 */}
                <div className="flex items-center gap-3 min-h-[42px]">
                  <GroupIconButton
                    variant="card"
                    name={reg.name}
                    kind="region"
                    icon={reg.icon}
                    config={policy.group_icons}
                    saving={saving}
                    onClick={() => setIconTarget({ kind: "region", name: reg.name })}
                  />
                  <div className="flex-1 min-w-0 flex flex-col justify-center gap-[3px]">
                    <div className="flex items-center justify-between gap-2 leading-none">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <button
                          type="button"
                          disabled={saving}
                          title="点击重命名地区组（自动同步所有关联引用）"
                          onClick={() => openRenameModal("region", reg.name, reg.icon)}
                          className="font-semibold text-[15px] leading-[20px] truncate bg-transparent border-0 p-0 text-left cursor-pointer hover:opacity-85"
                          style={{ color: "var(--text-primary)" }}
                        >
                          {formatGroupDisplayName(
                            reg.name,
                            Boolean(
                              iconStatus({
                                name: reg.name,
                                kind: "region",
                                icon: reg.icon,
                                config: policy.group_icons,
                              }).url
                            ),
                            policy.group_icons?.strip_emoji === true
                          )}
                        </button>
                        {regionType !== "fallback" && (
                          <span
                            className="shrink-0 rounded-[5px] border-0 px-1.5 py-[2.5px] text-[10.5px] font-medium leading-none"
                            style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                            title={
                              isSmart
                                ? "Surge 使用原生 smart 智能选路，网关 sing-box 与 Clash 自动按 urltest 测速运行"
                                : undefined
                            }
                          >
                            {isSmart ? "智能选路" : isUrlTest ? "自动测速" : "手动选择"}
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          data-pg-pop
                          aria-expanded={result.nodes.length > 0 ? isTrayOpen : undefined}
                          disabled={result.nodes.length === 0}
                          onClick={() => {
                            if (result.nodes.length === 0) return;
                            setOpenMenuKey(null);
                            setOpenTrayKey(isTrayOpen ? null : menuKey);
                          }}
                          title={
                            result.nodes.length > 0
                              ? `点击查看全部 ${result.nodes.length} 个命中节点（Surge 兼容 ${preview.matched_surge.length} 个）`
                              : "当前暂无匹配节点"
                          }
                          className={`rounded-full border-0 px-2.5 py-[4.5px] text-[11px] font-medium leading-none transition ${
                            result.nodes.length > 0 ? "cursor-pointer hover:opacity-85 active:scale-95" : "cursor-default"
                          }`}
                          style={
                            preview.matched_all.length > 0
                              ? { color: "var(--accent)", background: "var(--accent-soft)" }
                              : { color: "var(--text-muted)", background: "var(--surface-2)" }
                          }
                        >
                          {preview.matched_surge.length !== preview.matched_all.length
                            ? `${preview.matched_all.length} 节点 · Surge ${preview.matched_surge.length}`
                            : `${preview.matched_all.length} 节点`}
                        </button>

                        <div className="relative inline-flex" data-pg-pop>
                          <button
                            type="button"
                            aria-label={`${reg.name} 更多操作`}
                            aria-expanded={isMenuOpen}
                            disabled={saving}
                            onClick={() => {
                              setOpenTrayKey(null);
                              setOpenMenuKey(isMenuOpen ? null : menuKey);
                            }}
                            className="size-[26px] rounded-[7px] border-0 bg-transparent grid place-items-center cursor-pointer transition hover:bg-[var(--surface-2)]"
                            style={{ color: isMenuOpen ? "var(--text-primary)" : "var(--text-muted)" }}
                          >
                            <MoreHorizontal size={15} />
                          </button>

                          {isMenuOpen && (
                            <div
                              className="absolute right-0 top-[calc(100%+6px)] w-56 rounded-xl p-1.5 z-30 pg-popover-panel text-xs"
                              style={{ transformOrigin: "top right" }}
                            >
                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => {
                                  setOpenMenuKey(null);
                                  setRegionRuleModal({
                                    name: reg.name,
                                    filter: reg.filter,
                                    prefer: reg.prefer || "",
                                  });
                                }}
                              >
                                <span>管理匹配规则</span>
                                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                  {reg.prefer ? "含优先" : "正则"}
                                </span>
                              </button>

                              <div className="px-2.5 py-1.5 space-y-1.5">
                                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                  策略类型
                                </div>
                                <div
                                  className="grid grid-cols-2 gap-0.5 rounded-lg p-0.5"
                                  style={{ background: "var(--surface-2)" }}
                                >
                                  {REGION_TYPE_OPTIONS.map((opt) => {
                                    const active = regionType === opt.value;
                                    return (
                                      <button
                                        key={opt.value}
                                        type="button"
                                        disabled={saving}
                                        onClick={() => {
                                          setOpenMenuKey(null);
                                          if (opt.value !== regionType) {
                                            void updateRegion(idx, { type: opt.value });
                                          }
                                        }}
                                        className="rounded-md border-0 py-1 px-1.5 text-[11px] leading-tight whitespace-nowrap cursor-pointer transition"
                                        style={
                                          active
                                            ? {
                                                background: "var(--surface-1)",
                                                color: "var(--accent)",
                                                fontWeight: 600,
                                              }
                                            : {
                                                background: "transparent",
                                                color: "var(--text-secondary)",
                                              }
                                        }
                                      >
                                        {opt.shortLabel}
                                      </button>
                                    );
                                  })}
                                </div>
                                {isSmart && (
                                  <div className="text-[10.5px] leading-snug" style={{ color: "var(--text-muted)" }}>
                                    Surge 使用原生 smart，网关与 Clash 按 urltest 运行
                                  </div>
                                )}
                              </div>

                              <div className="my-1 h-px" style={{ background: "var(--border)" }} />

                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => openRenameModal("region", reg.name, reg.icon)}
                              >
                                <span>重命名地区组</span>
                              </button>
                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--surface-2)]"
                                onClick={() => {
                                  setOpenMenuKey(null);
                                  setIconTarget({ kind: "region", name: reg.name });
                                }}
                              >
                                <span>更换图标</span>
                              </button>

                              <div className="my-1 h-px" style={{ background: "var(--border)" }} />
                              <button
                                type="button"
                                className="w-full flex items-center justify-between rounded-lg border-0 bg-transparent px-2.5 py-1.5 text-left cursor-pointer hover:bg-[var(--critical-soft)]"
                                style={{ color: "var(--critical-ink)" }}
                                onClick={() => {
                                  setOpenMenuKey(null);
                                  setPendingDelete({ kind: "region", idx, name: reg.name });
                                }}
                              >
                                <span>删除地区组</span>
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>

                    <div
                      className="w-full text-xs leading-[17px] truncate mono"
                      style={{ color: "var(--text-muted)" }}
                      title={subTitleTip}
                    >
                      {subline}
                    </div>
                  </div>
                </div>

                {/* 命中节点胶囊区：与场景组候选区外观 1:1 统一，单行截断确保卡片严格等高 */}
                <div className="flex items-center gap-1.5 min-h-[24px] min-w-0">
                  {shownNodes.length === 0 ? (
                    <span className="text-xs leading-none py-[6px] truncate" style={{ color: "var(--text-muted)" }}>
                      暂无匹配节点（发布时自动跳过）
                    </span>
                  ) : (
                    <>
                      {renderNodePill(shownNodes[0], 0, false)}
                      {!hidePrimaryStar && shownNodes[0] === primaryNode && shownNodes.length > 1 && (
                        <span
                          aria-hidden="true"
                          className="w-px h-3.5 mx-0.5 shrink-0"
                          style={{ background: "var(--border)" }}
                        />
                      )}
                      {shownNodes.slice(1).map((node, nIdx) => renderNodePill(node, nIdx + 1, false))}
                      {hiddenCount > 0 && (
                        <button
                          type="button"
                          data-pg-pop
                          aria-expanded={isTrayOpen}
                          title={isTrayOpen ? "收起命中节点" : `展开全部 ${result.nodes.length} 个命中节点`}
                          onClick={() => {
                            setOpenMenuKey(null);
                            setOpenTrayKey(isTrayOpen ? null : menuKey);
                          }}
                          className="shrink-0 rounded-[8px] border-0 px-2.5 py-[6px] text-xs leading-none cursor-pointer transition active:scale-95"
                          style={
                            isTrayOpen
                              ? { background: "var(--accent-soft)", color: "var(--accent)", fontWeight: 600 }
                              : { background: "var(--surface-2)", color: "var(--text-muted)" }
                          }
                        >
                          {isTrayOpen ? "收起" : `+${hiddenCount}`}
                        </button>
                      )}
                    </>
                  )}
                </div>

                {/* +N 悬浮全量命中节点面板（与场景组 1:1 同款柔和纯外描边样式） */}
                {isTrayOpen && result.nodes.length > 0 && (
                  <div
                    data-pg-pop
                    className="absolute left-0 right-0 top-[calc(100%+6px)] z-30 rounded-xl p-3.5 pg-popover-panel space-y-3"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-[14px] font-semibold leading-snug" style={{ color: "var(--text-primary)" }}>
                          全部 {result.nodes.length} 个命中节点
                        </div>
                        <div className="text-xs leading-snug truncate" style={{ color: "var(--text-muted)" }}>
                          {isSmart
                            ? "Surge 智能选路 · 网关与 Clash 按测速"
                            : isUrlTest
                              ? "自动测速选最快"
                              : primaryNode
                                ? `主节点：${primaryNode}`
                                : "按匹配顺序切换"}{" "}
                          · Surge 兼容 {preview.matched_surge.length} 个
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          className="rounded-lg border-0 px-2.5 py-1.5 text-xs leading-none whitespace-nowrap cursor-pointer transition hover:brightness-110"
                          style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                          onClick={() => {
                            setOpenTrayKey(null);
                            setRegionRuleModal({
                              name: reg.name,
                              filter: reg.filter,
                              prefer: reg.prefer || "",
                            });
                          }}
                        >
                          管理
                        </button>
                        <button
                          type="button"
                          className="rounded-lg border-0 px-2.5 py-1.5 text-xs leading-none whitespace-nowrap cursor-pointer transition hover:brightness-110"
                          style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
                          onClick={() => setOpenTrayKey(null)}
                        >
                          收起
                        </button>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 max-h-56 overflow-y-auto">
                      {result.nodes.map((node, nIdx) => renderNodePill(node, nIdx, true))}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* 管理候选出口弹窗（统一收纳添加新候选与移除已有候选） */}
      {picker && (
        <SceneCandidatesModal
          policy={policy}
          scene={picker}
          manualNodes={manualNodeTags}
          saving={saving}
          onClose={() => setPickerScene(null)}
          onSaveOptions={(nextOpts) => commitSceneOptionsOrder(pickerIndex, nextOpts)}
        />
      )}

      {/* 管理地区匹配规则弹窗（统一收纳匹配正则与优先关键词） */}
      {regionRuleModal && (
        <Modal
          open
          title={`管理匹配规则 · ${regionRuleModal.name}`}
          onClose={() => {
            if (!saving) setRegionRuleModal(null);
          }}
          maxWidth="max-w-md"
        >
          <div className="space-y-3 text-xs">
            <div>
              <label className="block mb-1 font-medium" htmlFor="region-rule-filter">
                匹配正则
              </label>
              <input
                id="region-rule-filter"
                autoFocus
                className="pp-input w-full mono"
                disabled={saving}
                placeholder="例如 (?i)🇭🇰|香港|港|(?:^|[^A-Za-z])HK(?:[^A-Za-z]|$)"
                value={regionRuleModal.filter}
                onChange={(e) => setRegionRuleModal({ ...regionRuleModal, filter: e.target.value })}
                onKeyDown={(e) => {
                  if (!e.nativeEvent.isComposing && e.key === "Enter" && regionRuleModal.filter.trim() && !saving) {
                    e.preventDefault();
                    void commitRegionRule();
                  }
                }}
              />
              <p className="mt-1 mb-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                支持 <span className="mono">(?i)</span> 忽略大小写，以及 <span className="mono">^(?!.*(?:家宽|专线)).*</span> 负向前瞻排除任意位置关键词（或 <span className="mono">^(?!家宽|专线).*</span> 仅排除开头前缀）。
              </p>
            </div>
            <div>
              <label className="block mb-1 font-medium" htmlFor="region-rule-prefer">
                优先关键词
              </label>
              <input
                id="region-rule-prefer"
                className="pp-input w-full mono"
                disabled={saving}
                placeholder="如 IEPL|专线（可选，命中节点优先排在前面）"
                value={regionRuleModal.prefer}
                onChange={(e) => setRegionRuleModal({ ...regionRuleModal, prefer: e.target.value })}
                onKeyDown={(e) => {
                  if (!e.nativeEvent.isComposing && e.key === "Enter" && regionRuleModal.filter.trim() && !saving) {
                    e.preventDefault();
                    void commitRegionRule();
                  }
                }}
              />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button type="button" className="pp-btn" disabled={saving} onClick={() => setRegionRuleModal(null)}>
                取消
              </button>
              <button
                type="button"
                className="pp-btn pp-btn-primary"
                disabled={saving || !regionRuleModal.filter.trim()}
                onClick={() => void commitRegionRule()}
              >
                <Check size={13} /> {saving ? "保存中..." : "保存规则"}
              </button>
            </div>
          </div>
        </Modal>
      )}

      {/* 编辑场景说明弹窗 */}
      {noteModal && (
        <Modal
          open
          title={`场景说明 · ${noteModal.name}`}
          onClose={() => {
            if (!saving) setNoteModal(null);
          }}
          maxWidth="max-w-md"
        >
          <div className="space-y-3 text-xs">
            <textarea
              autoFocus
              rows={3}
              disabled={saving}
              className="pp-input w-full leading-relaxed"
              placeholder="输入简短说明（留空保存则在卡片中自动隐藏）..."
              value={noteModal.value}
              onChange={(e) => setNoteModal({ ...noteModal, value: e.target.value })}
              onKeyDown={(e) => {
                if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                  e.preventDefault();
                  void commitSceneNote();
                }
              }}
            />
            <div className="flex items-center justify-between gap-2 pt-1">
              {noteModal.value.trim() ? (
                <button
                  type="button"
                  className="pp-btn"
                  disabled={saving}
                  onClick={() => setNoteModal({ ...noteModal, value: "" })}
                >
                  清空文字
                </button>
              ) : (
                <span />
              )}
              <div className="flex items-center gap-2">
                <button type="button" className="pp-btn" disabled={saving} onClick={() => setNoteModal(null)}>
                  取消
                </button>
                <button
                  type="button"
                  className="pp-btn pp-btn-primary"
                  disabled={saving}
                  onClick={() => void commitSceneNote()}
                >
                  <Check size={13} /> {saving ? "保存中..." : "保存说明"}
                </button>
              </div>
            </div>
          </div>
        </Modal>
      )}

      {/* 新增场景组弹窗 */}
      <Modal open={showAddScene} title="新增场景组" onClose={() => setShowAddScene(false)}>
        <div className="space-y-3 text-xs">
          <div>
            <label className="block mb-1 font-medium">场景名称</label>
            <input
              className="pp-input w-full"
              placeholder="例如 游戏"
              aria-invalid={Boolean(newSceneNameErr)}
              value={newScene.name}
              onChange={(e) => setNewScene({ ...newScene, name: e.target.value })}
            />
            {newSceneNameErr && (
              <p role="alert" className="mt-1 m-0" style={{ color: "var(--critical-ink)" }}>
                {newSceneNameErr}
              </p>
            )}
          </div>
          <div>
            <label className="block mb-1 font-medium">说明（可选）</label>
            <textarea
              className="pp-input w-full"
              rows={2}
              placeholder="留空则在卡片中自动隐藏"
              value={newScene.note}
              onChange={(e) => setNewScene({ ...newScene, note: e.target.value })}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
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
            <div>
              <label className="block mb-1 font-medium">策略类型</label>
              <select
                className="pp-input w-full"
                value={normalizeSceneType(newScene.type)}
                onChange={(e) => setNewScene({ ...newScene, type: e.target.value as SceneGroupType })}
              >
                {SCENE_TYPE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <GroupIconField
            value={newScene.icon}
            disabled={saving}
            onChange={(icon) => setNewScene({ ...newScene, icon })}
          />
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setShowAddScene(false)} disabled={saving}>
              取消
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={() => void createScene()}
              disabled={saving || !newScene.name.trim() || Boolean(newSceneNameErr) || !validateGroupIconValue(newScene.icon ?? "")}
            >
              {saving ? "保存中..." : "创建场景"}
            </button>
          </div>
        </div>
      </Modal>

      {/* 新增地区组弹窗 */}
      <Modal open={showAddRegion} title="新增地区组" onClose={() => setShowAddRegion(false)}>
        <div className="space-y-3 text-xs">
          <div>
            <label className="block mb-1 font-medium">地区名称</label>
            <input
              className="pp-input w-full"
              placeholder="例如 台湾"
              aria-invalid={Boolean(newRegionNameErr)}
              value={newRegion.name}
              onChange={(e) => setNewRegion({ ...newRegion, name: e.target.value })}
            />
            {newRegionNameErr && (
              <p role="alert" className="mt-1 m-0" style={{ color: "var(--critical-ink)" }}>
                {newRegionNameErr}
              </p>
            )}
          </div>
          <div>
            <label className="block mb-1 font-medium">匹配正则</label>
            <input
              className="pp-input w-full mono"
              placeholder="如 (?i)🇹🇼|台湾|台北|(?:^|[^A-Za-z])TW(?:[^A-Za-z]|$)"
              value={newRegion.filter}
              onChange={(e) => setNewRegion({ ...newRegion, filter: e.target.value })}
            />
            <p className="mt-1 mb-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
              支持 <span className="mono">(?i)</span> 忽略大小写，以及 <span className="mono">^(?!.*(?:家宽|专线)).*</span> 负向前瞻排除任意位置关键词。
            </p>
          </div>
          <div>
            <label className="block mb-1 font-medium">优先关键词</label>
            <input
              className="pp-input w-full mono"
              placeholder="如 CN2"
              value={newRegion.prefer || ""}
              onChange={(e) => setNewRegion({ ...newRegion, prefer: e.target.value })}
            />
          </div>
          <div>
            <label htmlFor="new-region-type" className="block mb-1 font-medium">
              策略类型
            </label>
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
            {normalizeRegionType(newRegion.type) === "smart" && (
              <p className="mt-1 m-0 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
                Surge 客户端使用原生 smart 智能选路，网关 sing-box 与 Clash 订阅自动按 urltest 测速运行。
              </p>
            )}
          </div>
          <GroupIconField
            value={typeof newRegion.icon === "string" ? newRegion.icon : ""}
            disabled={saving}
            onChange={(icon) => setNewRegion({ ...newRegion, icon })}
          />
          <div className="flex justify-end gap-2 pt-2">
            <button className="pp-btn" onClick={() => setShowAddRegion(false)} disabled={saving}>
              取消
            </button>
            <button
              className="pp-btn pp-btn-primary"
              onClick={() => void createRegion()}
              disabled={
                saving ||
                !newRegion.name.trim() ||
                Boolean(newRegionNameErr) ||
                !newRegion.filter.trim() ||
                !validateGroupIconValue(typeof newRegion.icon === "string" ? newRegion.icon : "")
              }
            >
              {saving ? "保存中..." : "创建地区"}
            </button>
          </div>
        </div>
      </Modal>

      {/* 级联重命名场景组 / 地区组弹窗 */}
      {renameState &&
        (() => {
          const trimmed = renameState.newName.trim();
          const errMsg = validateRenameGroupName(
            trimmed,
            renameState.oldName,
            policy.regions?.list || [],
            policy.scenes || [],
            manualNodeTags
          );
          const leading = extractLeadingEmoji(renameState.oldName);
          const refParts = summarizePolicyGroupRefs(policy, renameState.oldName);
          const unchanged = trimmed === renameState.oldName;
          return (
            <Modal
              open
              title={renameState.kind === "scene" ? "重命名场景组" : "重命名地区组"}
              onClose={() => {
                if (!saving) setRenameState(null);
              }}
              maxWidth="max-w-md"
            >
              <div className="space-y-3 text-xs">
                <div>
                  <label className="block mb-1 font-medium" htmlFor="rename-group-input">
                    新名称
                  </label>
                  <input
                    id="rename-group-input"
                    autoFocus
                    className="pp-input w-full"
                    disabled={saving}
                    value={renameState.newName}
                    aria-invalid={Boolean(errMsg)}
                    onChange={(e) => setRenameState({ ...renameState, newName: e.target.value })}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !errMsg && !unchanged && !saving) {
                        e.preventDefault();
                        void commitGroupRename();
                      }
                    }}
                  />
                  {errMsg && (
                    <p role="alert" className="mt-1 m-0" style={{ color: "var(--critical-ink)" }}>
                      {errMsg}
                    </p>
                  )}
                </div>

                {leading && (
                  <div className="space-y-2">
                    {trimmed !== leading.cleanName && (
                      <button
                        type="button"
                        disabled={saving}
                        className="pp-chip cursor-pointer !px-2.5 !py-1 hover:opacity-85"
                        onClick={() => setRenameState({ ...renameState, newName: leading.cleanName })}
                      >
                        去除前缀 Emoji → {leading.cleanName}
                      </button>
                    )}
                    {!hasExplicitGroupIcon(renameState.currentIcon) && trimmed === leading.cleanName && (
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={renameState.migrateEmojiToIcon}
                          style={{ accentColor: "var(--accent)" }}
                          onChange={(e) => setRenameState({ ...renameState, migrateEmojiToIcon: e.target.checked })}
                        />
                        <span>同时将前缀 Emoji 设为组图标（EMOJI::{leading.emoji}，双端生效）</span>
                      </label>
                    )}
                  </div>
                )}

                <p className="m-0 leading-relaxed" style={{ color: "var(--text-muted)" }}>
                  保存时自动同步：{refParts.length > 0 ? `${refParts.join(" · ")}，以及` : ""}关联节点中转、Overlay 与加速引用。
                </p>

                <div className="flex justify-end gap-2 pt-1">
                  <button type="button" className="pp-btn" disabled={saving} onClick={() => setRenameState(null)}>
                    取消
                  </button>
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary"
                    disabled={saving || Boolean(errMsg) || unchanged}
                    onClick={() => void commitGroupRename()}
                  >
                    {saving ? "保存中..." : "保存并同步引用"}
                  </button>
                </div>
              </div>
            </Modal>
          );
        })()}

      {/* 删除确认弹窗 */}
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

function SceneCandidatesModal({
  policy,
  scene,
  manualNodes,
  saving,
  onClose,
  onSaveOptions,
}: {
  policy: PolicyDocument;
  scene: SceneConfig;
  manualNodes: string[];
  saving: boolean;
  onClose: () => void;
  onSaveOptions: (nextOptions: string[]) => Promise<boolean>;
}) {
  const [query, setQuery] = useState("");
  const [currentOptions, setCurrentOptions] = useState<string[]>(() => [...scene.options]);
  const draftScene = useMemo(() => ({ ...scene, options: currentOptions }), [scene, currentOptions]);
  const availableGroups = useMemo(
    () => candidateGroups(policy.regions.list, policy.scenes, draftScene, query, manualNodes),
    [policy.regions.list, policy.scenes, draftScene, query, manualNodes]
  );

  const hasChanges =
    currentOptions.length !== scene.options.length ||
    currentOptions.some((opt, idx) => opt !== scene.options[idx]);

  const removeCurrent = (opt: string) => {
    if (currentOptions.length <= 1) return;
    setCurrentOptions((prev) => prev.filter((item) => item !== opt));
  };

  const addCandidate = (opt: string) => {
    setCurrentOptions((prev) => (prev.includes(opt) ? prev : [...prev, opt]));
  };

  return (
    <Modal open title={`管理候选出口 · ${scene.name}`} onClose={onClose} maxWidth="max-w-lg">
      <div
        className="space-y-4 text-xs"
        onKeyDown={(e) => {
          if (e.key === "Escape" && !saving) onClose();
        }}
      >
        {/* 已选候选池：点击 × 移除（至少保留 1 项） */}
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="font-medium" style={{ color: "var(--text-secondary)" }}>
              当前候选出口（{currentOptions.length} 项）
            </span>
            <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
              点击标签右侧 × 移除，至少保留 1 项
            </span>
          </div>
          <div
            className="rounded-xl p-2.5 flex flex-wrap gap-1.5"
            style={{ background: "var(--surface-2)" }}
          >
            {currentOptions.map((opt, idx) => {
              const isFirst = idx === 0 && normalizeSceneType(scene.type) !== "urltest";
              return (
                <span
                  key={opt}
                  className={`inline-flex items-center gap-1.5 rounded-[8px] border-0 px-2.5 py-1.5 text-xs leading-none ${
                    isFirst
                      ? "bg-[var(--accent-soft)] text-[var(--accent)] font-semibold"
                      : "bg-[var(--surface-1)] text-[var(--text-primary)]"
                  }`}
                >
                  {isFirst && <Star size={11} fill="currentColor" className="shrink-0" />}
                  <span className="truncate max-w-[160px]">{opt}</span>
                  {currentOptions.length > 1 && (
                    <button
                      type="button"
                      disabled={saving}
                      aria-label={`移除 ${opt}`}
                      title={`移除 ${opt}`}
                      onClick={() => removeCurrent(opt)}
                      className="inline-flex items-center justify-center rounded border-0 bg-transparent p-0 cursor-pointer opacity-60 hover:opacity-100"
                      style={{ color: "inherit" }}
                    >
                      <X size={12} />
                    </button>
                  )}
                </span>
              );
            })}
          </div>
        </div>

        {/* 可添加候选池 */}
        <div className="space-y-2.5">
          <input
            type="search"
            className="pp-input w-full"
            placeholder="搜索可添加的地区组、自建节点、场景组或内置出口..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <div className="space-y-3 max-h-[40vh] overflow-y-auto pr-0.5">
            {availableGroups.map(({ label, options }) => (
              <div key={label}>
                <div className="pb-1.5 font-medium" style={{ color: "var(--text-secondary)" }}>
                  {label}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {options.map((name) => (
                    <button
                      key={name}
                      type="button"
                      disabled={saving}
                      title={`添加 ${name}`}
                      onClick={() => addCandidate(name)}
                      className="inline-flex items-center gap-1 rounded-[8px] border-0 px-2.5 py-1.5 text-xs leading-none cursor-pointer transition hover:brightness-110 active:scale-95"
                      style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                    >
                      <Plus size={12} />
                      <span className="truncate max-w-[160px]">{name}</span>
                    </button>
                  ))}
                </div>
              </div>
            ))}
            {!availableGroups.length && (
              <div className="py-2" style={{ color: "var(--text-muted)" }}>
                {query.trim() ? "没有匹配的候选出口" : "所有可用出口均已加入当前场景"}
              </div>
            )}
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <button type="button" className="pp-btn" disabled={saving} onClick={onClose}>
            取消
          </button>
          <button
            type="button"
            className="pp-btn pp-btn-primary"
            disabled={saving || !hasChanges}
            onClick={async () => {
              if (await onSaveOptions(currentOptions)) onClose();
            }}
          >
            {saving ? "保存中..." : "保存候选变更"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
