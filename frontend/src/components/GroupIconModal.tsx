import { useEffect, useMemo, useState } from "react";
import { Check, ChevronLeft, ChevronRight, Grid2x2, List, Search, X } from "lucide-react";
import {
  groupOverride,
  iconDisabled,
  normalizePastedGroupIcon,
  parseSurgeGroupIcon,
  validateGroupIconUrl,
  validateGroupIconValue,
  validateSurgeGroupIcon,
} from "../utils/groupIcons";
import {
  icons8FluencyUrl,
  searchLocalSurgeB1,
  searchRemoteSurgeB1,
  SURGE_B1_CATEGORIES,
  SURGE_B1_CURATED,
  SURGE_EMOJI_CATALOG,
  type SurgeB1Item,
} from "../utils/surgeIconCatalog";
import { GroupIconPreview, iconStatus, type IconTarget } from "./GroupIconPreview";
import { Modal } from "./Modal";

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
      <span className="block font-medium">策略组图标（可选，支持 URL 或 Surge 内置图标）</span>
      <input
        className="pp-input w-full mono"
        value={value}
        disabled={disabled}
        spellCheck={false}
        aria-invalid={invalid}
        placeholder="https://cdn.example.test/icon.png 或 B1::Logos::Apple Logo 或 EMOJI::🇭🇰"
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
          请填写有效的 HTTP(S) 图片地址，或 Surge 内置图标（B1::分类::名称 / EMOJI::表情 / SF::符号名）。
        </span>
      )}
    </label>
  );
}

type PickerTab = "b1" | "emoji" | "url";

function initialTabFor(raw?: string): PickerTab {
  if (!raw || iconDisabled(raw)) return "b1";
  const parsed = parseSurgeGroupIcon(raw);
  if (parsed?.kind === "emoji") return "emoji";
  if (parsed?.kind === "b1") return "b1";
  if (validateGroupIconUrl(raw) || parsed?.kind === "sf") return "url";
  return "b1";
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
      <span className="size-10 rounded-lg grid place-items-center shrink-0">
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
            width={34}
            height={34}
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
    onSave: (icon: string) => Promise<boolean>;
  }
) {
  const [value, setValue] = useState(props.icon || "");
  const [tab, setTab] = useState<PickerTab>(() => initialTabFor(props.icon));
  const [b1View, setB1View] = useState<"grid" | "categories">("grid");
  const [category, setCategory] = useState<string>(() => {
    const parsed = parseSurgeGroupIcon(props.icon);
    if (parsed?.kind === "b1" && SURGE_B1_CATEGORIES.some((c) => c.id === parsed.category)) {
      return parsed.category;
    }
    return "featured";
  });
  const [query, setQuery] = useState("");
  const [remoteResult, setRemoteResult] = useState<{ term: string; items: SurgeB1Item[] }>({
    term: "",
    items: [],
  });
  const [searchingRemote, setSearchingRemote] = useState(false);
  const [emojiCustom, setEmojiCustom] = useState("");
  const [failed, setFailed] = useState(false);

  const { url, surgeIcon, clashIcon, parsed, disabled, label } = iconStatus({ ...props, icon: value });
  const off = iconDisabled(value);
  const change = (next: string) => {
    setValue(next);
    setFailed(false);
  };
  const close = () => {
    if (!props.saving) props.onClose();
  };

  // 在线扩展搜索 Icons8 Fluency 全库图标（防抖 240ms，仅在 b1 面板输入 >=2 字符时触发）
  useEffect(() => {
    const term = query.trim();
    if (tab !== "b1" || term.length < 2) {
      setRemoteResult({ term: "", items: [] });
      setSearchingRemote(false);
      return;
    }
    const ctl = new AbortController();
    setSearchingRemote(true);
    const timer = window.setTimeout(() => {
      searchRemoteSurgeB1(term, ctl.signal)
        .then((items) => {
          if (!ctl.signal.aborted) {
            setRemoteResult({ term, items });
            setSearchingRemote(false);
          }
        })
        .catch(() => {
          if (!ctl.signal.aborted) {
            setRemoteResult({ term: "", items: [] });
            setSearchingRemote(false);
          }
        });
    }, 240);
    return () => {
      ctl.abort();
      window.clearTimeout(timer);
    };
  }, [query, tab]);

  const b1Items = useMemo(() => {
    const local = searchLocalSurgeB1(query, category);
    const term = query.trim();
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
  }, [query, category, remoteResult]);

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of SURGE_B1_CURATED) {
      counts.set(item.category, (counts.get(item.category) || 0) + 1);
    }
    return counts;
  }, []);

  const currentCatMeta = SURGE_B1_CATEGORIES.find((c) => c.id === category) || SURGE_B1_CATEGORIES[0];
  const invalid = !validateGroupIconValue(value);

  return (
    <Modal open title="策略组图标（Surge / Clash）" onClose={close} maxWidth="max-w-xl">
      <div
        className="space-y-3.5 text-xs"
        onKeyDown={(e) => {
          if (e.key === "Escape") close();
        }}
      >
        {/* 顶部实时策略组卡片预览（对应 Surge 策略组图标预览卡） */}
        <div
          className="p-3 rounded-xl flex items-center gap-3"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <span
            className="size-12 shrink-0 rounded-xl grid place-items-center"
            style={{ background: "var(--surface-1)", border: "1px solid var(--border)", color: "var(--text-muted)" }}
          >
            <GroupIconPreview url={url} disabled={disabled} size={34} onFailure={() => setFailed(true)} />
          </span>
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex items-center gap-2 flex-wrap">
              <strong className="text-sm truncate">{props.name}</strong>
              <span className="pp-chip">{label}</span>
            </div>
            <div className="text-[11px] truncate mono" style={{ color: "var(--text-secondary)" }}>
              {disabled
                ? "Surge / Clash 均显式禁用图标"
                : surgeIcon
                  ? parsed
                    ? clashIcon
                      ? parsed.kind === "b1" && props.config?.clash_b1_icons
                        ? `Surge: ${surgeIcon} · Clash: 映射同款 Icons8 彩色图`
                        : `Surge: ${surgeIcon} · Clash: 回退 Qure 图标`
                      : `Surge: icon-url=${surgeIcon} · Clash: 自动跳过`
                    : "Surge + Clash 双端同步输出该图片地址"
                  : "未设置（留空继承全局图标配置）"}
            </div>
          </div>
        </div>

        {failed && (
          <p className="m-0" style={{ color: "var(--text-secondary)" }}>
            预览图加载受网络限制，不影响 Surge 客户端使用本地内置图标或保存配置。
          </p>
        )}

        {/* 三段式图标来源切换 */}
        <div
          className="grid grid-cols-3 gap-1 p-1 rounded-xl"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
          role="tablist"
          aria-label="图标来源"
        >
          {(
            [
              ["b1", "Surge 图标库 (B1)"],
              ["emoji", "Emoji / 国旗"],
              ["url", "自定义 URL / SF"],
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
                className="py-1.5 px-2 rounded-lg font-medium cursor-pointer transition text-center"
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

        {/* Tab 1: Surge B1 可视化图标库（支持分类目录浏览 + 关键字全库搜索） */}
        {tab === "b1" && (
          <div className="space-y-2.5">
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <Search
                  size={13}
                  className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  style={{ color: "var(--text-muted)" }}
                />
                <input
                  type="text"
                  className="pp-input w-full !pl-8 !pr-7"
                  placeholder="搜索 Surge 图标关键字（如 apple、netflix、home、箭头、鱼...）"
                  value={query}
                  disabled={props.saving || off}
                  onChange={(e) => setQuery(e.target.value)}
                />
                {query && (
                  <button
                    type="button"
                    aria-label="清空搜索"
                    onClick={() => setQuery("")}
                    className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded-full cursor-pointer bg-transparent border-0"
                    style={{ color: "var(--text-muted)" }}
                  >
                    <X size={13} />
                  </button>
                )}
              </div>
              {!query.trim() && (
                <button
                  type="button"
                  className="pp-btn shrink-0 !py-1.5 !px-2.5"
                  title={b1View === "categories" ? "返回图标网格" : "按 Surge 图标库分类目录浏览"}
                  onClick={() => setB1View(b1View === "categories" ? "grid" : "categories")}
                >
                  {b1View === "categories" ? <Grid2x2 size={13} /> : <List size={13} />}
                  <span>{b1View === "categories" ? "图标网格" : "分类目录"}</span>
                </button>
              )}
            </div>
            <p className="m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
              输入 2 个以上字符时会向 <span className="mono">search.icons8.com</span> 发起在线图标检索，仅在选中保存后写入本地配置。
            </p>

            {!query.trim() && b1View === "categories" ? (
              /* 仿 Surge 图标库分类目录列表视图 */
              <div
                className="max-h-72 overflow-y-auto rounded-xl divide-y"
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
                  const active = category === cat.id;
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => {
                        setCategory(cat.id);
                        setB1View("grid");
                      }}
                      className="w-full flex items-center justify-between px-3.5 py-2.5 text-left cursor-pointer transition hover:bg-black/[0.04] dark:hover:bg-white/[0.05]"
                      style={{
                        background: active ? "color-mix(in srgb, var(--accent) 10%, transparent)" : "transparent",
                        borderBottom: "1px solid var(--border)",
                      }}
                    >
                      <span className="flex items-center gap-2">
                        <span className="font-medium text-[13px]" style={{ color: "var(--text-primary)" }}>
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
              /* 5 列圆角彩色图标可视化网格 */
              <div className="space-y-2">
                {!query.trim() ? (
                  <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
                    {category !== "featured" && (
                      <button
                        type="button"
                        onClick={() => setB1View("categories")}
                        className="pp-chip cursor-pointer shrink-0 !px-2 !py-1"
                        title="返回全部分类目录"
                      >
                        <ChevronLeft size={11} /> 目录
                      </button>
                    )}
                    {SURGE_B1_CATEGORIES.slice(0, 9).map((cat) => {
                      const active = category === cat.id;
                      return (
                        <button
                          key={cat.id}
                          type="button"
                          onClick={() => setCategory(cat.id)}
                          className={`pp-chip cursor-pointer shrink-0 !rounded-full !px-2.5 !py-1 ${
                            active ? "pp-chip-scene" : ""
                          }`}
                        >
                          {cat.id === "featured" ? cat.zhLabel : cat.label}
                        </button>
                      );
                    })}
                    {!SURGE_B1_CATEGORIES.slice(0, 9).some((c) => c.id === category) && (
                      <span className="pp-chip pp-chip-scene shrink-0 !rounded-full !px-2.5 !py-1">
                        {currentCatMeta.label}
                      </span>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--text-muted)" }}>
                    <span>
                      搜索「{query.trim()}」命中 {b1Items.length} 个图标
                    </span>
                    {searchingRemote && <span>正在检索全量 Fluency 图标库...</span>}
                  </div>
                )}

                {b1Items.length > 0 ? (
                  <div className="grid grid-cols-5 gap-2 max-h-64 overflow-y-auto pr-0.5">
                    {b1Items.map((item) => (
                      <B1GridTile
                        key={item.value}
                        item={item}
                        selected={!off && value === item.value}
                        disabled={props.saving}
                        onSelect={() => change(item.value)}
                      />
                    ))}
                  </div>
                ) : (
                  <div
                    className="py-8 rounded-xl text-center"
                    style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
                  >
                    {searchingRemote ? "正在搜索图标..." : "未找到匹配图标，可尝试英文关键词（如 apple、cloud、shield）"}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Tab 2: Surge EMOJI:: 国旗与场景表情可视化点选 */}
        {tab === "emoji" && (
          <div className="space-y-3">
            <div className="grid grid-cols-6 sm:grid-cols-9 gap-1.5 max-h-56 overflow-y-auto pr-0.5">
              {SURGE_EMOJI_CATALOG.map((item) => {
                const selected = !off && value === item.value;
                return (
                  <button
                    key={item.value}
                    type="button"
                    disabled={props.saving}
                    onClick={() => change(item.value)}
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
                  change(`EMOJI::${emojiCustom.trim()}`);
                  setEmojiCustom("");
                }}
              >
                应用 Emoji
              </button>
            </div>
          </div>
        )}

        {/* Tab 3: 自定义外链 URL / SF Symbol / 原始声明编辑 */}
        {tab === "url" && (
          <div className="space-y-2">
            <GroupIconField value={off ? "" : value} onChange={change} disabled={props.saving || off} />
            <p className="m-0 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              填写 <span className="mono">https://...</span> 图片地址时 Surge 与 Clash 同步输出；填写{" "}
              <span className="mono">B1::分类::名称</span>、<span className="mono">EMOJI::表情</span> 或{" "}
              <span className="mono">SF::globe</span> 时 Surge 原生输出。Clash 端开启「复用 Surge B1 图标」时会将{" "}
              <span className="mono">B1::</span> 映射为 Icons8；其余内置格式（或未开启复用时）仅在启用「Qure 自动匹配」时按组名或{" "}
              <span className="mono">EMOJI::</span> 提示回退 Qure，否则自动跳过。支持直接粘贴{" "}
              <span className="mono">icon-url="..."</span> 自动提取。
            </p>
          </div>
        )}

        {/* 在可视化点选 Tab 下同样展示紧凑可编辑的当前图标表达式 */}
        {tab !== "url" && (
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <span className="shrink-0" style={{ color: "var(--text-secondary)" }}>
                当前图标值
              </span>
              <input
                className="pp-input flex-1 mono !py-1 text-xs"
                value={off ? "" : value}
                disabled={props.saving || off}
                spellCheck={false}
                aria-invalid={invalid}
                placeholder="留空继承全局配置，或点选上方图标 / 粘贴 B1::..."
                onChange={(e) => change(e.target.value)}
                onPaste={(e) => {
                  const text = e.clipboardData.getData("text");
                  const cleaned = normalizePastedGroupIcon(text);
                  if (cleaned !== text && validateGroupIconValue(cleaned)) {
                    e.preventDefault();
                    change(cleaned);
                  }
                }}
              />
            </div>
            {invalid && (
              <span className="block" role="alert" style={{ color: "var(--critical-ink)" }}>
                图标值无效：请使用合法的 B1::分类::名称、EMOJI::表情、SF::符号名 或 HTTP(S) 地址。
              </span>
            )}
          </div>
        )}

        {(props.config?.auto_match || off || groupOverride(props.name, props.config)) && (
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={off}
              disabled={props.saving}
              style={{ accentColor: "var(--accent)" }}
              onChange={(e) => change(e.target.checked ? "none" : "")}
            />
            不启用自动匹配图标（显式禁用该组图标）
          </label>
        )}

        <div className="flex gap-2 pt-1">
          <button className="pp-btn mr-auto" disabled={props.saving} onClick={() => change("")}>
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
