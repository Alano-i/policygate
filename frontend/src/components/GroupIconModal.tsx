import { useMemo, useRef, useState } from "react";
import { Check, ChevronDown, ChevronLeft, ChevronRight, Globe, Grid2x2, List, Search, X } from "lucide-react";
import type { GroupIconValue, SplitGroupIcon } from "../types";
import {
  applySplitIconPatch,
  groupIconPresetPrefix,
  groupOverride,
  iconDisabled,
  isSplitGroupIcon,
  normalizePastedGroupIcon,
  parseSurgeGroupIcon,
  presetThumbnailUrl,
  seedSplitFromScalar,
  validateGroupIconSpec,
  validateGroupIconUrl,
  validateGroupIconValue,
  validateGroupIconValueFor,
  validatePresetGroupIcon,
  validateSurgeGroupIcon,
} from "../utils/groupIcons";
import {
  lookupPresetIcon,
  PRESET_ICON_CATEGORIES,
  searchPresetIcons,
  type PresetIconCategory,
  type PresetIconItem,
} from "../utils/groupIconCatalog";
import {
  icons8FluencyUrl,
  searchLocalSurgeB1,
  searchRemoteSurgeB1,
  SURGE_B1_CATEGORIES,
  SURGE_B1_CURATED,
  SURGE_EMOJI_CATALOG,
  type SurgeB1Item,
} from "../utils/surgeIconCatalog";
import { GroupIconPreview, iconSourceLabel, iconStatus, type IconTarget } from "./GroupIconPreview";
import { Modal } from "./Modal";
import { SmoothCollapse } from "./SmoothCollapse";

export function GroupIconField({
  value = "",
  onChange,
  disabled,
}: {
  value?: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  const invalid = !validateGroupIconValue(value);
  return (
    <label className="block space-y-1.5">
      <span className="block font-medium">策略组图标（可选，支持预设 / URL / Surge 内置图标）</span>
      <input
        className="pp-input w-full mono"
        value={value}
        disabled={disabled}
        spellCheck={false}
        aria-invalid={invalid}
        placeholder="preset:youtube、https://cdn.example.test/icon.png、B1::Logos::Apple Logo 或 EMOJI::🇭🇰"
        onChange={(e) => onChange(e.target.value)}
        onPaste={(e) => {
          const text = e.clipboardData.getData("text");
          const cleaned = normalizePastedGroupIcon(text);
          if (cleaned !== text && validateGroupIconValue(cleaned)) {
            e.preventDefault();
            onChange(cleaned);
          }
        }}
      />
      {invalid && (
        <span className="block" role="alert" style={{ color: "var(--critical-ink)" }}>
          请填写有效的 preset:&lt;id&gt;、HTTP(S) 图片地址，或 Surge 内置图标（B1::分类::名称 / EMOJI::表情 / SF::符号名）。
        </span>
      )}
    </label>
  );
}

type PickerTab = "preset" | "emoji" | "surge" | "custom";

function initialTabFor(raw?: GroupIconValue): PickerTab {
  if (isSplitGroupIcon(raw)) return "custom";
  if (!raw || iconDisabled(raw)) return "preset";
  if (validatePresetGroupIcon(raw)) return "preset";
  const parsed = parseSurgeGroupIcon(raw);
  if (parsed?.kind === "emoji") return "emoji";
  if (parsed?.kind === "b1" || parsed?.kind === "sf") return "surge";
  if (validateGroupIconUrl(raw)) return "custom";
  return "preset";
}

function initialPresetCategory(kind: IconTarget["kind"], raw?: GroupIconValue): PresetIconCategory {
  if (typeof raw === "string" && validatePresetGroupIcon(raw)) {
    const found = lookupPresetIcon(raw.slice(groupIconPresetPrefix.length));
    if (found) return found.category;
  }
  return kind === "region" ? "regions" : "system";
}

function PresetGridTile({
  item,
  thumbUrl,
  selected,
  disabled,
  onSelect,
}: {
  item: PresetIconItem;
  thumbUrl: string;
  selected: boolean;
  disabled?: boolean;
  onSelect: () => void;
}) {
  const [failed, setFailed] = useState(false);
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onSelect}
      title={`${item.label} (preset:${item.id})`}
      aria-label={`选择通用图标 ${item.label}`}
      aria-pressed={selected}
      className="relative group flex flex-col items-center justify-center gap-1.5 p-2 rounded-xl cursor-pointer transition duration-150"
      style={{
        background: selected
          ? "color-mix(in srgb, var(--accent) 16%, var(--surface-2))"
          : "var(--surface-2)",
        border: selected
          ? "1.5px solid var(--accent)"
          : "1px solid color-mix(in srgb, var(--border) 75%, transparent)",
      }}
    >
      {selected && (
        <span
          className="absolute top-1 right-1 size-4 rounded-full grid place-items-center"
          style={{ background: "var(--accent)", color: "#fff" }}
        >
          <Check size={10} strokeWidth={3} />
        </span>
      )}
      <span className="size-9 rounded-lg grid place-items-center shrink-0">
        {failed ? (
          <span className="text-xl leading-none select-none" aria-hidden="true">
            {item.emoji}
          </span>
        ) : (
          <img
            key={thumbUrl}
            src={thumbUrl}
            width={30}
            height={30}
            alt=""
            className="object-contain transition-transform duration-150 group-hover:scale-105"
            loading="lazy"
            decoding="async"
            referrerPolicy="no-referrer"
            onError={() => setFailed(true)}
          />
        )}
      </span>
      <span
        className="w-full text-[10px] leading-tight text-center truncate px-0.5"
        style={{ color: selected ? "var(--text-primary)" : "var(--text-secondary)" }}
      >
        {item.label}
      </span>
    </button>
  );
}

function B1GridTile({
  item,
  selected,
  disabled,
  onSelect,
}: {
  item: SurgeB1Item;
  selected: boolean;
  disabled?: boolean;
  onSelect: () => void;
}) {
  const [failed, setFailed] = useState(false);
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onSelect}
      title={`${item.value} (${item.category})`}
      aria-label={`选择图标 ${item.name}`}
      aria-pressed={selected}
      className="relative group flex flex-col items-center justify-center gap-1.5 p-2 rounded-xl cursor-pointer transition duration-150"
      style={{
        background: selected
          ? "color-mix(in srgb, var(--accent) 16%, var(--surface-2))"
          : "var(--surface-2)",
        border: selected
          ? "1.5px solid var(--accent)"
          : "1px solid color-mix(in srgb, var(--border) 75%, transparent)",
      }}
    >
      {selected && (
        <span
          className="absolute top-1 right-1 size-4 rounded-full grid place-items-center"
          style={{ background: "var(--accent)", color: "#fff" }}
        >
          <Check size={10} strokeWidth={3} />
        </span>
      )}
      <span className="size-9 rounded-lg grid place-items-center shrink-0">
        {failed ? (
          <span
            className="text-[11px] font-semibold px-1.5 py-0.5 rounded mono"
            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
          >
            B1
          </span>
        ) : (
          <img
            src={icons8FluencyUrl(item.slug)}
            width={30}
            height={30}
            alt=""
            className="object-contain transition-transform duration-150 group-hover:scale-105"
            loading="lazy"
            decoding="async"
            referrerPolicy="no-referrer"
            onError={() => setFailed(true)}
          />
        )}
      </span>
      <span
        className="w-full text-[10px] leading-tight text-center truncate px-0.5"
        style={{ color: selected ? "var(--text-primary)" : "var(--text-secondary)" }}
      >
        {item.name}
      </span>
    </button>
  );
}

export function GroupIconModal(
  props: IconTarget & {
    saving: boolean;
    onClose: () => void;
    onSave: (icon: GroupIconValue) => Promise<boolean>;
  }
) {
  const [value, setValue] = useState<GroupIconValue>(() =>
    isSplitGroupIcon(props.icon) ? { ...props.icon } : props.icon || ""
  );
  const [tab, setTab] = useState<PickerTab>(() => initialTabFor(props.icon));
  const [presetCategory, setPresetCategory] = useState<PresetIconCategory>(() =>
    initialPresetCategory(props.kind, props.icon)
  );
  const [presetQuery, setPresetQuery] = useState("");
  const [b1View, setB1View] = useState<"grid" | "categories">("grid");
  const [b1Category, setB1Category] = useState<string>(() => {
    const parsed = typeof props.icon === "string" ? parseSurgeGroupIcon(props.icon) : null;
    if (parsed?.kind === "b1" && SURGE_B1_CATEGORIES.some((c) => c.id === parsed.category)) {
      return parsed.category;
    }
    return "featured";
  });
  const [b1Query, setB1Query] = useState("");
  const [remoteResult, setRemoteResult] = useState<{ term: string; items: SurgeB1Item[] }>({
    term: "",
    items: [],
  });
  const [searchingRemote, setSearchingRemote] = useState(false);
  const [remoteNotice, setRemoteNotice] = useState("");
  const remoteCtlRef = useRef<AbortController | null>(null);
  const [sfInput, setSfInput] = useState(() => {
    const parsed = typeof props.icon === "string" ? parseSurgeGroupIcon(props.icon) : null;
    return parsed?.kind === "sf" ? parsed.raw : "";
  });
  const [emojiCustom, setEmojiCustom] = useState("");
  const [splitOpen, setSplitOpen] = useState(() => isSplitGroupIcon(props.icon));
  const [failed, setFailed] = useState(false);

  const isSplit = isSplitGroupIcon(value);
  const scalarVal = typeof value === "string" ? value : "";
  const seededSplit = isSplit ? value : seedSplitFromScalar(scalarVal);
  const splitSurge = seededSplit.surge || "";
  const splitClash = seededSplit.clash || "";
  const off = !isSplit && iconDisabled(scalarVal);

  const { surge, clash } = iconStatus({ ...props, icon: value });
  const changeScalar = (next: string) => {
    setValue(next);
    setFailed(false);
  };
  const changeSplit = (patch: Partial<SplitGroupIcon>) => {
    setValue(applySplitIconPatch(value, patch));
    setSplitOpen(true);
    setFailed(false);
  };
  const mergeToUnified = () => {
    const unified = splitSurge && validateGroupIconValue(splitSurge)
      ? splitSurge
      : splitClash && validateGroupIconValue(splitClash)
        ? splitClash
        : "";
    setValue(unified);
    setSplitOpen(false);
    setFailed(false);
  };
  const close = () => {
    remoteCtlRef.current?.abort();
    if (!props.saving) props.onClose();
  };

  const runRemoteSearch = async () => {
    const term = b1Query.trim();
    if (term.length < 2 || searchingRemote) return;
    remoteCtlRef.current?.abort();
    const ctl = new AbortController();
    remoteCtlRef.current = ctl;
    setSearchingRemote(true);
    setRemoteNotice("");
    try {
      const items = await searchRemoteSurgeB1(term, ctl.signal);
      if (!ctl.signal.aborted) {
        setRemoteResult({ term, items });
        setRemoteNotice(items.length ? `已从 Icons8 扩展库补充 ${items.length} 项结果` : "Icons8 扩展库未找到更多匹配项");
      }
    } catch {
      if (!ctl.signal.aborted) {
        setRemoteResult({ term: "", items: [] });
        setRemoteNotice("在线检索暂不可用，可继续使用下方 96 项本地精选图标");
      }
    } finally {
      if (!ctl.signal.aborted) {
        setSearchingRemote(false);
      }
    }
  };

  const presetItems = useMemo(
    () => searchPresetIcons(presetQuery, presetCategory),
    [presetQuery, presetCategory]
  );

  const b1Items = useMemo(() => {
    const local = searchLocalSurgeB1(b1Query, b1Category);
    const term = b1Query.trim();
    if (!term || remoteResult.term !== term) return local;
    const seen = new Set(local.map((x) => x.value.toLowerCase()));
    const merged = [...local];
    for (const item of remoteResult.items) {
      if (!seen.has(item.value.toLowerCase())) {
        seen.add(item.value.toLowerCase());
        merged.push(item);
      }
    }
    return merged;
  }, [b1Query, b1Category, remoteResult]);

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of SURGE_B1_CURATED) {
      counts.set(item.category, (counts.get(item.category) || 0) + 1);
    }
    return counts;
  }, []);

  const currentCatMeta = SURGE_B1_CATEGORIES.find((c) => c.id === b1Category) || SURGE_B1_CATEGORIES[0];
  const invalidSurgeSide = isSplit && !validateGroupIconValueFor("surge", splitSurge);
  const invalidClashSide = isSplit && !validateGroupIconValueFor("clash", splitClash);
  const invalid = !validateGroupIconSpec(value);

  const clashSideError = (() => {
    if (!invalidClashSide) return "";
    if (/^(SF::|B1::)/i.test(splitClash.trim())) {
      return "Clash 端不支持 SF:: 或 B1:: 语法，请改用 preset:<id>、EMOJI::、HTTP(S) 地址，或点击右侧清空/合并为统一图标。";
    }
    return "Clash 端图标值无效，请使用 preset:<id>、EMOJI::表情、HTTP(S) 地址、none 或留空。";
  })();

  const missingSideHint = (() => {
    if (surge.value && !clash.value && clash.source !== "disabled") {
      return "Clash 端未输出图标，可改选「通用图标」或在「自定义与分端」为 Clash 单独指定。";
    }
    if (!surge.value && clash.value && surge.source !== "disabled") {
      return "Surge 端未输出图标，可改选「通用图标」或在「自定义与分端」为 Surge 单独指定。";
    }
    return "";
  })();

  const normalizedSfCandidate = (() => {
    const trimmed = sfInput.trim();
    if (!trimmed) return "";
    return /^sf::/i.test(trimmed) ? "SF::" + trimmed.slice(4) : "SF::" + trimmed;
  })();

  return (
    <Modal open title={`策略组图标 · ${props.name}`} onClose={close} maxWidth="max-w-xl">
      <div
        className="space-y-3.5 text-xs"
        onKeyDown={(e) => {
          if (e.key === "Escape") close();
        }}
      >
        {/* 顶部双端并排实时预览条（Surge vs Clash / Stash） */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <div
            className="p-2.5 rounded-xl flex items-center gap-2.5 min-w-0"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            <span
              className="size-9 shrink-0 rounded-lg grid place-items-center"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)", color: "var(--text-muted)" }}
            >
              <GroupIconPreview
                url={surge.value}
                disabled={surge.source === "disabled"}
                size={24}
                onFailure={() => setFailed(true)}
              />
            </span>
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5 flex-wrap">
                <strong className="text-xs">Surge</strong>
                <span className="pp-chip !text-[10px] !py-0 !px-1.5">
                  {iconSourceLabel(surge, props.config)}
                </span>
              </div>
              <div className="text-[11px] truncate mono" style={{ color: "var(--text-secondary)" }}>
                {surge.value || (surge.source === "disabled" ? "已显式禁用" : "不输出 icon-url")}
              </div>
            </div>
          </div>

          <div
            className="p-2.5 rounded-xl flex items-center gap-2.5 min-w-0"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          >
            <span
              className="size-9 shrink-0 rounded-lg grid place-items-center"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)", color: "var(--text-muted)" }}
            >
              <GroupIconPreview
                url={clash.value}
                disabled={clash.source === "disabled"}
                size={24}
                onFailure={() => setFailed(true)}
              />
            </span>
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5 flex-wrap">
                <strong className="text-xs">Clash / Stash</strong>
                <span className="pp-chip !text-[10px] !py-0 !px-1.5">
                  {iconSourceLabel(clash, props.config)}
                </span>
              </div>
              <div className="text-[11px] truncate mono" style={{ color: "var(--text-secondary)" }}>
                {clash.value || (clash.source === "disabled" ? "已显式禁用" : "不输出 icon")}
              </div>
            </div>
          </div>
        </div>

        {missingSideHint && (
          <div
            className="rounded-lg px-3 py-1.5 text-[11px] leading-relaxed"
            style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
          >
            {missingSideHint}
          </div>
        )}

        {failed && (
          <p className="m-0 text-[11px]" style={{ color: "var(--text-secondary)" }}>
            部分预览图受当前网络环境限制未能加载，已自动降级为本地徽章，不影响保存或客户端加载。
          </p>
        )}

        {/* 4 段清晰 Tab */}
        <div
          className="grid grid-cols-4 gap-1 p-1 rounded-xl"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          role="tablist"
          aria-label="图标来源"
        >
          {(
            [
              ["preset", "通用图标"],
              ["emoji", "Emoji"],
              ["surge", "Surge 原生"],
              ["custom", "自定义与分端"],
            ] as [PickerTab, string][]
          ).map(([id, text]) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={active}
                disabled={props.saving}
                onClick={() => setTab(id)}
                className="py-1.5 px-1 sm:px-1.5 rounded-lg text-[11px] sm:text-xs font-medium cursor-pointer transition text-center whitespace-nowrap"
                style={
                  active
                    ? {
                        background: "var(--surface-1)",
                        color: "var(--text-primary)",
                        boxShadow: "0 1px 3px rgba(0,0,0,0.12)",
                      }
                    : {
                        background: "transparent",
                        color: "var(--text-secondary)",
                      }
                }
              >
                {text}
              </button>
            );
          })}
        </div>

        {/* Tab 1: 通用图标（106 项内置 preset:<id>，纯本地即时搜索 0 远程请求） */}
        {tab === "preset" && (
          <div className="space-y-2.5">
            <div className="relative">
              <Search
                size={13}
                className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                style={{ color: "var(--text-muted)" }}
              />
              <input
                type="text"
                className="pp-input w-full !pl-8 !pr-7"
                placeholder="本地搜索 106 项通用图标（如 youtube、日本、ai、游戏、回家...）"
                value={presetQuery}
                disabled={props.saving || off}
                onChange={(e) => setPresetQuery(e.target.value)}
              />
              {presetQuery && (
                <button
                  type="button"
                  aria-label="清空搜索"
                  onClick={() => setPresetQuery("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded-full cursor-pointer bg-transparent border-0"
                  style={{ color: "var(--text-muted)" }}
                >
                  <X size={13} />
                </button>
              )}
            </div>

            {!presetQuery.trim() ? (
              <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
                {PRESET_ICON_CATEGORIES.map((cat) => {
                  const active = presetCategory === cat.id;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => setPresetCategory(cat.id)}
                      className={`pp-chip cursor-pointer shrink-0 !rounded-full !px-2.5 !py-1 ${
                        active ? "pp-chip-scene" : ""
                      }`}
                    >
                      {cat.label}
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                本地检索「{presetQuery.trim()}」命中 {presetItems.length} 项（0 外部搜索请求）
              </div>
            )}

            {presetItems.length > 0 ? (
              <div className="grid grid-cols-5 gap-2 max-h-60 overflow-y-auto pg-scroll-stable pr-0.5">
                {presetItems.map((item) => {
                  const presetVal = `${groupIconPresetPrefix}${item.id}`;
                  return (
                    <PresetGridTile
                      key={item.id}
                      item={item}
                      thumbUrl={presetThumbnailUrl(item, props.config)}
                      selected={!isSplit && !off && scalarVal === presetVal}
                      disabled={props.saving}
                      onSelect={() => changeScalar(presetVal)}
                    />
                  );
                })}
              </div>
            ) : (
              <div
                className="py-8 rounded-xl text-center"
                style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
              >
                未找到匹配的通用图标，可切换至「Emoji」或「自定义与分端」自由指定。
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Emoji（纯本地 Unicode 网格 0 外链请求 + Twemoji 实时桥接） */}
        {tab === "emoji" && (
          <div className="space-y-3">
            <div className="grid grid-cols-6 sm:grid-cols-9 gap-1.5 max-h-52 overflow-y-auto pg-scroll-stable pr-0.5">
              {SURGE_EMOJI_CATALOG.map((item) => {
                const selected = !isSplit && !off && scalarVal === item.value;
                return (
                  <button
                    key={item.value}
                    type="button"
                    disabled={props.saving}
                    onClick={() => changeScalar(item.value)}
                    title={`${item.label} (${item.value})`}
                    aria-pressed={selected}
                    className="flex flex-col items-center justify-center gap-1 py-2 px-1 rounded-xl cursor-pointer transition"
                    style={{
                      background: selected
                        ? "color-mix(in srgb, var(--accent) 16%, var(--surface-2))"
                        : "var(--surface-2)",
                      border: selected
                        ? "1.5px solid var(--accent)"
                        : "1px solid color-mix(in srgb, var(--border) 75%, transparent)",
                    }}
                  >
                    <span className="text-xl leading-none">{item.emoji}</span>
                    <span className="text-[10px] truncate max-w-full" style={{ color: "var(--text-secondary)" }}>
                      {item.label.split(" ")[0]}
                    </span>
                  </button>
                );
              })}
            </div>
            <div className="flex items-center gap-2">
              <input
                className="pp-input flex-1"
                placeholder="输入任意单个 Emoji（如 🦄）生成 EMOJI::..."
                value={emojiCustom}
                disabled={props.saving || off}
                onChange={(e) => setEmojiCustom(e.target.value)}
              />
              <button
                type="button"
                className="pp-btn"
                disabled={
                  props.saving ||
                  off ||
                  !emojiCustom.trim() ||
                  !validateSurgeGroupIcon(`EMOJI::${emojiCustom.trim()}`)
                }
                onClick={() => {
                  changeScalar(`EMOJI::${emojiCustom.trim()}`);
                  setEmojiCustom("");
                }}
              >
                应用 Emoji
              </button>
            </div>
            <p className="m-0 text-[11px]" style={{ color: "var(--text-secondary)" }}>
              Surge 原生渲染 Emoji；Clash 端标量 EMOJI:: 在未显式指定 Twemoji 镜像且开启自动匹配命中词表时优先随当前图标包输出，其余情况（及分端 clash 侧 EMOJI::）均桥接为 Twemoji PNG。
            </p>
          </div>
        )}

        {/* Tab 3: Surge 原生（96 项本地精选 + 显式在线搜索按钮 + SF Symbol） */}
        {tab === "surge" && (
          <div className="space-y-2.5">
            <div className="flex items-center gap-1.5">
              <div className="relative flex-1 min-w-0">
                <Search
                  size={13}
                  className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--text-muted)" }}
                />
                <input
                  type="text"
                  className="pp-input w-full !pl-8 !pr-7"
                  placeholder="本地筛选 96 项 B1 图标（如 apple、netflix、箭头...）"
                  value={b1Query}
                  disabled={props.saving || off}
                  onChange={(e) => {
                    setB1Query(e.target.value);
                    setRemoteNotice("");
                  }}
                />
                {b1Query && (
                  <button
                    type="button"
                    aria-label="清空搜索"
                    onClick={() => {
                      setB1Query("");
                      setRemoteNotice("");
                    }}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded-full cursor-pointer bg-transparent border-0"
                    style={{ color: "var(--text-muted)" }}
                  >
                    <X size={13} />
                  </button>
                )}
              </div>
              <button
                type="button"
                className="pp-btn shrink-0 !py-1.5 !px-2.5"
                disabled={props.saving || off || b1Query.trim().length < 2 || searchingRemote}
                title="仅在主动点击时向 search.icons8.com 查询扩展图标"
                onClick={() => void runRemoteSearch()}
              >
                <Globe size={13} />
                <span>{searchingRemote ? "搜索中..." : "在线搜索"}</span>
              </button>
              {!b1Query.trim() && (
                <button
                  type="button"
                  className="pp-btn shrink-0 !py-1.5 !px-2"
                  title={b1View === "categories" ? "返回图标网格" : "按 Surge 分类目录浏览"}
                  onClick={() => setB1View(b1View === "categories" ? "grid" : "categories")}
                >
                  {b1View === "categories" ? <Grid2x2 size={13} /> : <List size={13} />}
                </button>
              )}
            </div>
            <p className="m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
              默认仅本地筛选 96 项精选图标；仅当点击「在线搜索」时才会向 <span className="mono">search.icons8.com</span> 发起扩展检索。
              {remoteNotice && <span className="ml-1.5" style={{ color: "var(--text-secondary)" }}>· {remoteNotice}</span>}
            </p>

            {!b1Query.trim() && b1View === "categories" ? (
              <div
                className="max-h-52 overflow-y-auto pg-scroll-stable rounded-xl divide-y"
                style={{
                  background: "var(--surface-2)",
                  border: "1px solid var(--border)",
                  borderColor: "var(--border)",
                }}
              >
                {SURGE_B1_CATEGORIES.map((cat) => {
                  const count =
                    cat.id === "featured"
                      ? searchLocalSurgeB1("", "featured").length
                      : categoryCounts.get(cat.id) || 0;
                  const active = b1Category === cat.id;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => {
                        setB1Category(cat.id);
                        setB1View("grid");
                      }}
                      className="w-full flex items-center justify-between px-3.5 py-2 text-left cursor-pointer transition hover:bg-black/[0.04] dark:hover:bg-white/[0.05]"
                      style={{
                        background: active ? "color-mix(in srgb, var(--accent) 10%, transparent)" : "transparent",
                        borderBottom: "1px solid var(--border)",
                      }}
                    >
                      <span className="flex items-center gap-2">
                        <span className="font-medium text-xs" style={{ color: "var(--text-primary)" }}>
                          {cat.label}
                        </span>
                        <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                          {cat.zhLabel}
                        </span>
                      </span>
                      <span className="flex items-center gap-1.5" style={{ color: "var(--text-muted)" }}>
                        <span className="text-[11px]">{count}</span>
                        <ChevronRight size={14} />
                      </span>
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="space-y-2">
                {!b1Query.trim() ? (
                  <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
                    {b1Category !== "featured" && (
                      <button
                        type="button"
                        onClick={() => setB1View("categories")}
                        className="pp-chip cursor-pointer shrink-0 !px-2 !py-1"
                        title="返回全部分类目录"
                      >
                        <ChevronLeft size={11} /> 目录
                      </button>
                    )}
                    {SURGE_B1_CATEGORIES.slice(0, 8).map((cat) => {
                      const active = b1Category === cat.id;
                      return (
                        <button
                          key={cat.id}
                          type="button"
                          onClick={() => setB1Category(cat.id)}
                          className={`pp-chip cursor-pointer shrink-0 !rounded-full !px-2.5 !py-1 ${
                            active ? "pp-chip-scene" : ""
                          }`}
                        >
                          {cat.id === "featured" ? cat.zhLabel : cat.label}
                        </button>
                      );
                    })}
                    {!SURGE_B1_CATEGORIES.slice(0, 8).some((c) => c.id === b1Category) && (
                      <span className="pp-chip pp-chip-scene shrink-0 !rounded-full !px-2.5 !py-1">
                        {currentCatMeta.label}
                      </span>
                    )}
                  </div>
                ) : (
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    命中 {b1Items.length} 项图标
                  </div>
                )}

                {b1Items.length > 0 ? (
                  <div className="grid grid-cols-5 gap-2 max-h-44 overflow-y-auto pg-scroll-stable pr-0.5">
                    {b1Items.map((item) => (
                      <B1GridTile
                        key={item.value}
                        item={item}
                        selected={!isSplit && !off && scalarVal === item.value}
                        disabled={props.saving}
                        onSelect={() => changeScalar(item.value)}
                      />
                    ))}
                  </div>
                ) : (
                  <div
                    className="py-6 rounded-xl text-center"
                    style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
                  >
                    本地精选未命中，可点击上方「在线搜索」检索 Icons8 扩展库。
                  </div>
                )}
              </div>
            )}

            {/* 紧凑 SF Symbol 输入区 */}
            <div
              className="rounded-xl p-2.5 space-y-1.5"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium">SF Symbol（仅 Surge）</span>
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  如 SF::sparkles、SF::globe
                </span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  className="pp-input flex-1 mono !py-1"
                  placeholder="SF::sparkles 或 sparkles"
                  value={sfInput}
                  disabled={props.saving || off}
                  spellCheck={false}
                  onChange={(e) => setSfInput(e.target.value)}
                />
                <button
                  type="button"
                  className="pp-btn !py-1"
                  disabled={
                    props.saving ||
                    off ||
                    !normalizedSfCandidate ||
                    !validateSurgeGroupIcon(normalizedSfCandidate)
                  }
                  onClick={() => {
                    changeScalar(normalizedSfCandidate);
                    setSfInput(normalizedSfCandidate);
                  }}
                >
                  应用 SF
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Tab 4: 自定义与分端覆写 */}
        {tab === "custom" && (
          <div className="space-y-3">
            {!isSplit && (
              <div className="space-y-2">
                <GroupIconField
                  value={off ? "" : scalarVal}
                  onChange={changeScalar}
                  disabled={props.saving || off}
                />
                <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                  支持 <span className="mono">preset:&lt;id&gt;</span>、<span className="mono">https://...</span>、
                  <span className="mono">B1::分类::名称</span>、<span className="mono">EMOJI::表情</span> 或{" "}
                  <span className="mono">SF::符号名</span>，并支持直接粘贴 <span className="mono">icon-url="..."</span> 自动提取。
                </p>
              </div>
            )}

            <div
              className="rounded-xl p-3 space-y-2.5"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  className="flex items-center gap-1.5 text-left font-medium cursor-pointer bg-transparent border-0 p-0"
                  aria-expanded={splitOpen}
                  onClick={() => setSplitOpen(!splitOpen)}
                >
                  <ChevronDown size={14} className={splitOpen ? "" : "-rotate-90"} />
                  <span>Surge / Clash 分别指定（分端覆写）</span>
                </button>
                {isSplit && (
                  <button
                    type="button"
                    className="pp-chip cursor-pointer !px-2.5 !py-0.5 hover:opacity-85"
                    disabled={props.saving}
                    onClick={mergeToUnified}
                  >
                    合并为统一图标
                  </button>
                )}
              </div>

              <SmoothCollapse open={splitOpen}>
                <div className="space-y-3 pt-1">
                  {/* Surge 端输入 */}
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="split-icon-surge" className="font-medium">
                        Surge 端图标
                      </label>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          className="pp-chip cursor-pointer !text-[10px] !px-2 !py-0"
                          disabled={props.saving}
                          onClick={() => changeSplit({ surge: iconDisabled(splitSurge) ? "" : "none" })}
                        >
                          {iconDisabled(splitSurge) ? "取消禁用" : "禁用 Surge"}
                        </button>
                        {splitSurge && (
                          <button
                            type="button"
                            className="pp-chip cursor-pointer !text-[10px] !px-2 !py-0"
                            disabled={props.saving}
                            onClick={() => changeSplit({ surge: "" })}
                          >
                            清空
                          </button>
                        )}
                      </div>
                    </div>
                    <input
                      id="split-icon-surge"
                      className="pp-input w-full mono"
                      value={splitSurge}
                      disabled={props.saving}
                      spellCheck={false}
                      aria-invalid={invalidSurgeSide}
                      placeholder="如 SF::sparkles、B1::Logos::Apple Logo、preset:ai、URL 或留空继承"
                      onChange={(e) => changeSplit({ surge: e.target.value })}
                      onPaste={(e) => {
                        const text = e.clipboardData.getData("text");
                        const cleaned = normalizePastedGroupIcon(text);
                        if (cleaned !== text && validateGroupIconValueFor("surge", cleaned)) {
                          e.preventDefault();
                          changeSplit({ surge: cleaned });
                        }
                      }}
                    />
                    {invalidSurgeSide && (
                      <span className="block text-[11px]" role="alert" style={{ color: "var(--critical-ink)" }}>
                        Surge 端图标值无效，请使用 HTTP(S) 地址、preset:&lt;id&gt;、B1::、EMOJI::、SF::、none 或留空。
                      </span>
                    )}
                  </div>

                  {/* Clash 端输入 */}
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <label htmlFor="split-icon-clash" className="font-medium">
                        Clash / Stash 端图标
                      </label>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          className="pp-chip cursor-pointer !text-[10px] !px-2 !py-0"
                          disabled={props.saving}
                          onClick={() => changeSplit({ clash: iconDisabled(splitClash) ? "" : "none" })}
                        >
                          {iconDisabled(splitClash) ? "取消禁用" : "禁用 Clash"}
                        </button>
                        {splitClash && (
                          <button
                            type="button"
                            className="pp-chip cursor-pointer !text-[10px] !px-2 !py-0"
                            disabled={props.saving}
                            onClick={() => changeSplit({ clash: "" })}
                          >
                            清空
                          </button>
                        )}
                      </div>
                    </div>
                    <input
                      id="split-icon-clash"
                      className="pp-input w-full mono"
                      value={splitClash}
                      disabled={props.saving}
                      spellCheck={false}
                      aria-invalid={invalidClashSide}
                      placeholder="如 preset:ai、EMOJI::🇯🇵、https://... 或 none（不支持 SF:: / B1::）"
                      onChange={(e) => changeSplit({ clash: e.target.value })}
                      onPaste={(e) => {
                        const text = e.clipboardData.getData("text");
                        const cleaned = normalizePastedGroupIcon(text);
                        if (cleaned !== text && validateGroupIconValueFor("clash", cleaned)) {
                          e.preventDefault();
                          changeSplit({ clash: cleaned });
                        }
                      }}
                    />
                    {clashSideError && (
                      <span className="block text-[11px]" role="alert" style={{ color: "var(--critical-ink)" }}>
                        {clashSideError}
                      </span>
                    )}
                  </div>

                  <p className="m-0 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    任一侧留空时会继续继承系统覆写或全局自动匹配；若希望该端不输出图标，请点「禁用」。
                  </p>
                </div>
              </SmoothCollapse>
            </div>
          </div>
        )}

        {/* 非自定义 Tab 下显示紧凑的当前值条 */}
        {tab !== "custom" && (
          <div className="space-y-1">
            {isSplit ? (
              <div
                className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg"
                style={{ background: "var(--surface-2)" }}
              >
                <span className="text-[11px] truncate" style={{ color: "var(--text-secondary)" }}>
                  当前已启用分端覆写（点选上方图标将切换回统一模式）
                </span>
                <button
                  type="button"
                  className="pp-chip cursor-pointer shrink-0 !px-2 !py-0.5"
                  onClick={() => {
                    setTab("custom");
                    setSplitOpen(true);
                  }}
                >
                  编辑分端
                </button>
              </div>
            ) : (
              <>
                <div className="flex items-center gap-2">
                  <span className="shrink-0" style={{ color: "var(--text-secondary)" }}>
                    当前图标值
                  </span>
                  <input
                    className="pp-input flex-1 mono !py-1 text-xs"
                    value={off ? "" : scalarVal}
                    disabled={props.saving || off}
                    spellCheck={false}
                    aria-invalid={invalid}
                    placeholder="留空继承全局配置，或点选上方图标 / 粘贴 preset:..."
                    onChange={(e) => changeScalar(e.target.value)}
                    onPaste={(e) => {
                      const text = e.clipboardData.getData("text");
                      const cleaned = normalizePastedGroupIcon(text);
                      if (cleaned !== text && validateGroupIconValue(cleaned)) {
                        e.preventDefault();
                        changeScalar(cleaned);
                      }
                    }}
                  />
                </div>
                {invalid && (
                  <span className="block" role="alert" style={{ color: "var(--critical-ink)" }}>
                    图标值无效：请使用 preset:&lt;id&gt;、B1::、EMOJI::、SF:: 或合法 HTTP(S) 地址。
                  </span>
                )}
              </>
            )}
          </div>
        )}

        {!isSplit && (props.config?.auto_match || off || Boolean(groupOverride(props.name, props.config))) && (
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={off}
              disabled={props.saving}
              style={{ accentColor: "var(--accent)" }}
              onChange={(e) => changeScalar(e.target.checked ? "none" : "")}
            />
            不启用自动匹配图标（双端显式禁用该组图标）
          </label>
        )}

        <div className="flex gap-2 pt-1">
          <button className="pp-btn mr-auto" disabled={props.saving} onClick={() => changeScalar("")}>
            清空
          </button>
          <button className="pp-btn" disabled={props.saving} onClick={close}>
            取消
          </button>
          <button
            className="pp-btn pp-btn-primary"
            disabled={props.saving || invalid}
            onClick={async () => {
              if (await props.onSave(value)) props.onClose();
            }}
          >
            保存
          </button>
        </div>
      </div>
    </Modal>
  );
}
