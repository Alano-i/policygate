import { useState } from "react";
import { ChevronDown, Image, Sparkles } from "lucide-react";
import type { GroupIconsConfig, GroupIconValue, PolicyDocument } from "../types";
import {
  activeGroupIconPack,
  CLASH_VERGE_MIRRORS,
  defaultClashVergeBaseUrl,
  defaultQureBaseUrl,
  defaultTwemojiBaseUrl,
  effectiveSurgeMode,
  excludeSystemOverrideKey,
  formatGroupDisplayName,
  groupOverride,
  hasExplicitGroupIcon,
  iconDisabled,
  isSplitGroupIcon,
  mergeSystemOverridesForSave,
  normalizeBaseUrlOnPackSwitch,
  QURE_MIRRORS,
  systemGroups,
  trimTrailingSlashes,
  TWEMOJI_MIRRORS,
  validateGroupIconBaseUrl,
  validateGroupIconSpec,
  validatePresetGroupIcon,
} from "../utils/groupIcons";
import { GroupIconModal } from "./GroupIconModal";
import { GroupIconPreview, iconStatus } from "./GroupIconPreview";
import { SmoothCollapse } from "./SmoothCollapse";

function hasManualPresetIcon(policy: PolicyDocument, cfg: GroupIconsConfig): boolean {
  const values: (GroupIconValue | undefined)[] = [
    ...policy.scenes.map((g) => g.icon),
    ...policy.regions.list.map((g) => g.icon),
    ...Object.values(cfg.system_overrides || {}),
  ];
  return values.some((v) => {
    if (typeof v === "string") return validatePresetGroupIcon(v);
    if (isSplitGroupIcon(v)) {
      return Boolean((v.surge && validatePresetGroupIcon(v.surge)) || (v.clash && validatePresetGroupIcon(v.clash)));
    }
    return false;
  });
}

function IconSummary({ policy }: { policy: PolicyDocument }) {
  const cfg = policy.group_icons;
  const allManual = [
    ...policy.scenes.map((g) => g.icon),
    ...policy.regions.list.map((g) => g.icon),
    ...Object.values(cfg?.system_overrides || {}),
  ];
  const manual = allManual.filter((v) => {
    if (!hasExplicitGroupIcon(v) || !validateGroupIconSpec(v)) return false;
    if (cfg?.auto_match || cfg?.clash_b1_icons) return true;
    return !iconDisabled(v);
  }).length;

  if (cfg?.auto_match) {
    const { pack } = activeGroupIconPack(cfg);
    const { mode } = effectiveSurgeMode(cfg);
    const packLabel = pack === "clash-verge" ? "Clash Verge" : "Qure Color";
    const surgeLabel =
      mode === "native" ? "Surge 原生优先" : pack === "clash-verge" ? "Surge PNG 兼容" : "双端同图床";
    return (
      <span
        className="pp-chip !whitespace-normal"
        style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
      >
        {packLabel} · {surgeLabel}
        {manual > 0 && ` · ${manual} 项覆写`}
        {cfg.strip_emoji && " · 去前缀 Emoji"}
      </span>
    );
  }
  if (cfg?.clash_b1_icons) {
    return (
      <span
        className="pp-chip !whitespace-normal"
        style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
      >
        Clash 复用 B1 已开{manual > 0 && ` · ${manual} 项覆写`}
        {cfg.strip_emoji && " · 去前缀 Emoji"}
      </span>
    );
  }
  return manual ? (
    <span className="pp-chip pp-chip-scene">
      仅手动图标 · {manual} 项{cfg?.strip_emoji && " · 去前缀 Emoji"}
    </span>
  ) : cfg?.strip_emoji ? (
    <span className="pp-chip" style={{ color: "var(--text-secondary)" }}>
      未启用 · 0 外链 · 去前缀 Emoji
    </span>
  ) : (
    <span className="pp-chip" style={{ color: "var(--text-secondary)" }}>
      未启用 · 0 外链
    </span>
  );
}

export function GroupIconsCard({
  policy,
  saving,
  onSave,
}: {
  policy: PolicyDocument;
  saving: boolean;
  onSave: (next: PolicyDocument) => Promise<boolean>;
}) {
  const [open, setOpen] = useState(false);
  const [systemsOpen, setSystemsOpen] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [pickerSystemGroup, setPickerSystemGroup] = useState<string | null>(null);
  const [draft, setDraft] = useState<GroupIconsConfig>();

  const latestOverrides = policy.group_icons?.system_overrides || {};
  const baseCfg = draft ?? policy.group_icons ?? {};
  // 顶卡草稿仅控制 5 个内置系统组；非系统组覆写始终实时承接最新 policy，防止与级联重命名冲突。
  const effectiveOverrides = mergeSystemOverridesForSave(
    latestOverrides,
    draft ? draft.system_overrides : latestOverrides
  );
  const cfg: GroupIconsConfig = { ...baseCfg, system_overrides: effectiveOverrides };

  const { pack } = activeGroupIconPack(cfg);
  const { mode: surgeMode } = effectiveSurgeMode(cfg);
  const selectedPack: "off" | "qure" | "clash-verge" = cfg.auto_match ? pack : "off";

  const count = systemGroups.filter((name) => hasExplicitGroupIcon(groupOverride(name, cfg))).length;
  const invalidBase = Boolean(cfg.base_url && !validateGroupIconBaseUrl(cfg.base_url));
  const invalidEmojiBase = Boolean(cfg.emoji_base_url && !validateGroupIconBaseUrl(cfg.emoji_base_url));
  const invalid =
    invalidBase ||
    invalidEmojiBase ||
    Object.values(effectiveOverrides).some((v) => !validateGroupIconSpec(v));

  const systemOverridesSnapshot = (): Record<string, GroupIconValue> => {
    const out: Record<string, GroupIconValue> = {};
    for (const name of systemGroups) {
      if (Object.prototype.hasOwnProperty.call(effectiveOverrides, name)) {
        out[name] = effectiveOverrides[name];
      }
    }
    return out;
  };

  const updateDraft = (patch: Partial<GroupIconsConfig>) => {
    setDraft({
      ...baseCfg,
      ...patch,
      system_overrides: patch.system_overrides ?? systemOverridesSnapshot(),
    });
  };

  const setOverride = (name: string, value: GroupIconValue) => {
    updateDraft({ system_overrides: { ...systemOverridesSnapshot(), [name]: value } });
  };

  const selectPack = (next: "off" | "qure" | "clash-verge") => {
    if (next === "off") {
      updateDraft({ auto_match: false });
      return;
    }
    updateDraft({
      auto_match: true,
      preset: next,
      base_url: normalizeBaseUrlOnPackSwitch(cfg.base_url, next),
    });
  };

  const reset = () => {
    setDraft({ system_overrides: {} });
  };

  const showMirrors = Boolean(cfg.auto_match || cfg.base_url);
  const showSurgePreference = Boolean(cfg.auto_match || hasManualPresetIcon(policy, cfg));
  const activeMirrors = pack === "clash-verge" ? CLASH_VERGE_MIRRORS : QURE_MIRRORS;
  const defaultPackBase = pack === "clash-verge" ? defaultClashVergeBaseUrl : defaultQureBaseUrl;
  const modalPreviewConfig = pickerSystemGroup ? excludeSystemOverrideKey(cfg, pickerSystemGroup) : cfg;

  return (
    <section className="pp-card">
      <button
        type="button"
        className="w-full flex items-center text-left cursor-pointer gap-3 px-4 py-2.5"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <span
          className="size-7 shrink-0 rounded-lg grid place-items-center"
          style={{ color: "var(--accent)", background: "var(--accent-soft)" }}
        >
          <Image size={16} />
        </span>
        <span className="flex flex-1 min-w-0 flex-wrap gap-x-3 gap-y-1 items-center">
          <span className="text-sm font-semibold">策略组图标（Surge / Clash）</span>
          <IconSummary policy={policy} />
          {draft && (
            <span className="text-xs" style={{ color: "var(--warning-ink)" }}>
              未保存
            </span>
          )}
          <span className="text-xs sm:ml-auto" style={{ color: "var(--text-muted)" }}>
            sing-box 自动忽略
          </span>
        </span>
        <ChevronDown size={16} className={open ? "rotate-180" : ""} />
      </button>

      <SmoothCollapse open={open} lazy>
        <fieldset
          disabled={saving}
          className="min-w-0 space-y-3.5 p-4 text-xs"
          style={{ borderTop: "1px solid var(--border)" }}
        >
          {/* 块 1：图标包自动匹配 3 选 1 */}
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="font-medium text-[13px]">图标包自动匹配</span>
              <span style={{ color: "var(--text-muted)" }}>按组名自动匹配图标，单组手动设置始终优先</span>
            </div>
            <div
              className="grid grid-cols-1 sm:grid-cols-3 gap-1 p-1 rounded-xl"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
              role="radiogroup"
              aria-label="图标包自动匹配"
            >
              {(
                [
                  ["off", "关闭（0 外链）"],
                  ["qure", "Qure Color（彩色 PNG）"],
                  ["clash-verge", "Clash Verge（极简 SVG）"],
                ] as ["off" | "qure" | "clash-verge", string][]
              ).map(([id, text]) => {
                const active = selectedPack === id;
                return (
                  <button
                    key={id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => selectPack(id)}
                    className="py-1.5 px-2.5 rounded-lg font-medium cursor-pointer transition text-center"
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
          </div>

          {/* 块 2：按包自适应镜像快捷 chip + 自定义前缀 */}
          {showMirrors && (
            <div className="space-y-2">
              <label className="block font-medium" htmlFor="group-icon-base">
                {pack === "clash-verge" ? "Clash Verge 图标镜像前缀（Base URL）" : "Qure 图标镜像前缀（Base URL）"}
              </label>
              <input
                id="group-icon-base"
                className="pp-input w-full mono"
                placeholder={defaultPackBase}
                spellCheck={false}
                value={cfg.base_url || ""}
                aria-invalid={invalidBase}
                onChange={(e) => updateDraft({ base_url: e.target.value })}
              />
              {invalidBase && (
                <p role="alert" className="m-0" style={{ color: "var(--critical-ink)" }}>
                  请填写不带查询参数的 HTTP(S) 前缀，最多 440 字节。
                </p>
              )}
              <div className="flex flex-wrap gap-1.5">
                {activeMirrors.map(([label, url]) => {
                  const active = trimTrailingSlashes(cfg.base_url || defaultPackBase) === trimTrailingSlashes(url);
                  return (
                    <button
                      type="button"
                      key={url}
                      aria-pressed={active}
                      className={
                        "pp-chip cursor-pointer !rounded-full !px-3 !py-1 hover:opacity-80 " +
                        (active ? "pp-chip-scene" : "")
                      }
                      onClick={() => updateDraft({ base_url: url })}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* 块 3：Surge 渲染偏好 2 段切换 */}
          {showSurgePreference && (
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-medium">Surge 端渲染偏好</span>
                <span style={{ color: "var(--text-muted)" }}>控制通用预设（preset:）与自动匹配在 Surge 的输出形式</span>
              </div>
              <div
                className="grid grid-cols-1 sm:grid-cols-2 gap-1 p-1 rounded-xl"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                role="radiogroup"
                aria-label="Surge 端渲染偏好"
              >
                {(
                  [
                    ["native", "原生内置优先（B1 / Emoji，0 外链）"],
                    ["image", pack === "clash-verge" ? "PNG 图床（Qure 兼容）" : "与 Clash 同款图床"],
                  ] as ["native" | "image", string][]
                ).map(([id, text]) => {
                  const active = surgeMode === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      onClick={() => updateDraft({ surge_mode: id })}
                      className="py-1.5 px-2.5 rounded-lg font-medium cursor-pointer transition text-center"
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
              {pack === "clash-verge" && surgeMode === "image" && (
                <p className="m-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                  Clash Verge 图标为 SVG，Surge iOS 对 SVG 兼容性有限；此模式自动输出 Qure 光栅 PNG 防止裂图。
                </p>
              )}
            </div>
          )}

          {/* 块 4：有图标策略组前缀 Emoji 自动隐藏开关 */}
          <label
            className="flex items-start justify-between gap-3 rounded-lg px-3 py-2.5 cursor-pointer"
            style={{ background: "var(--surface-2)" }}
          >
            <span className="min-w-0 space-y-0.5">
              <span className="block font-medium">自动隐藏有图标组的前缀 Emoji</span>
              <span className="block text-[11px]" style={{ color: "var(--text-muted)" }}>
                开启后，面板展示与 Surge / Clash 导出中实际带有图标的策略组将自动剥离组名开头的重复 Emoji（网关底层 ID 与无图标组原样保留）
              </span>
            </span>
            <input
              type="checkbox"
              className="mt-0.5 shrink-0"
              checked={cfg.strip_emoji === true}
              style={{ accentColor: "var(--accent)" }}
              onChange={(e) => updateDraft({ strip_emoji: e.target.checked })}
            />
          </label>

          {/* 折叠区 1：内置系统策略组图标覆写（5 组） */}
          <div className="rounded-lg px-3 py-2.5" style={{ background: "var(--surface-2)" }}>
            <button
              type="button"
              className="w-full flex items-center gap-2 text-left cursor-pointer font-medium"
              aria-expanded={systemsOpen}
              onClick={() => setSystemsOpen(!systemsOpen)}
            >
              <ChevronDown size={14} className={systemsOpen ? "" : "-rotate-90"} />
              内置系统策略组图标覆写（5 组）{count > 0 && <span className="pp-chip">{count} 项</span>}
            </button>
            <SmoothCollapse open={systemsOpen} lazy>
              <div className="space-y-2 pt-2.5">
                {systemGroups.map((name, index) => {
                  const value = groupOverride(name, cfg);
                  const split = isSplitGroupIcon(value);
                  const scalar = typeof value === "string" ? value : "";
                  const off = !split && iconDisabled(scalar);
                  const rowCfg = excludeSystemOverrideKey(cfg, name);
                  const rowStatus = iconStatus({ name, kind: "service", icon: value, config: rowCfg });
                  const bad = !validateGroupIconSpec(value);
                  const defaultHint = cfg.auto_match ? "留空继承自动匹配" : "留空无图标";

                  return (
                    <div key={name}>
                      <div className="flex items-center gap-2 flex-wrap">
                        <label
                          htmlFor={"icon-" + index}
                          className="w-36 flex items-center gap-2 font-medium shrink-0"
                          title={`${name} · ${rowStatus.label}`}
                        >
                          <span className="relative size-5 shrink-0 grid place-items-center">
                            {rowStatus.url ? (
                              <GroupIconPreview url={rowStatus.url} size={18} />
                            ) : (
                              <span className="size-1.5 rounded-full" style={{ background: "var(--border)" }} />
                            )}
                            {(rowStatus.isSplit || rowStatus.onlyOneSide) && (
                              <span
                                aria-hidden="true"
                                className="absolute -bottom-0.5 -right-0.5 size-1.5 rounded-full pointer-events-none"
                                style={{ background: rowStatus.isSplit ? "var(--accent)" : "var(--warning)" }}
                              />
                            )}
                          </span>
                          <span className="truncate">
                            {formatGroupDisplayName(name, Boolean(rowStatus.url), cfg.strip_emoji === true)}
                          </span>
                        </label>
                        {split ? (
                          <div
                            className="min-w-0 flex-1 basis-44 flex items-center gap-2 px-2.5 py-1.5 rounded-lg"
                            style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                            title={rowStatus.label}
                          >
                            <span className="pp-chip pp-chip-scene shrink-0 !text-[10px] !py-0 !px-1.5">分端覆写</span>
                            <span className="text-[11px] truncate mono" style={{ color: "var(--text-secondary)" }}>
                              S:{value.surge || "继承"} / C:{value.clash || "继承"}
                            </span>
                          </div>
                        ) : (
                          <input
                            id={"icon-" + index}
                            className="pp-input mono min-w-0 flex-1 basis-44"
                            spellCheck={false}
                            placeholder={off ? "已禁用" : defaultHint}
                            disabled={off}
                            aria-invalid={bad}
                            value={off ? "" : scalar}
                            onChange={(e) => setOverride(name, e.target.value)}
                          />
                        )}
                        <button
                          type="button"
                          className="pp-btn shrink-0 !py-1 !px-2 text-xs"
                          disabled={saving}
                          title={`从可视化图标库选择或分端编辑 ${name} 的图标 · ${rowStatus.label}`}
                          onClick={() => setPickerSystemGroup(name)}
                        >
                          <Sparkles size={12} /> 图标库
                        </button>
                        <label
                          className="inline-flex shrink-0 gap-1 items-center cursor-pointer"
                          title="显式禁用该组图标（输出时不生成自动匹配图标）"
                        >
                          <input
                            type="checkbox"
                            checked={off}
                            aria-label={"禁用 " + name + " 图标"}
                            style={{ accentColor: "var(--accent)" }}
                            onChange={(e) => setOverride(name, e.target.checked ? "none" : "")}
                          />
                          禁用
                        </label>
                      </div>
                      {bad && (
                        <p role="alert" className="m-0 mt-1" style={{ color: "var(--critical-ink)" }}>
                          图标值无效：请使用 preset:&lt;id&gt;、HTTP(S) 地址、Surge 内置图标或合法分端覆写。
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>
            </SmoothCollapse>
          </div>

          {/* 折叠区 2：高级镜像与兼容选项 */}
          <div className="rounded-lg px-3 py-2.5" style={{ background: "var(--surface-2)" }}>
            <button
              type="button"
              className="w-full flex items-center gap-2 text-left cursor-pointer font-medium"
              aria-expanded={advancedOpen}
              onClick={() => setAdvancedOpen(!advancedOpen)}
            >
              <ChevronDown size={14} className={advancedOpen ? "" : "-rotate-90"} />
              高级镜像与兼容选项
              {(cfg.emoji_base_url || cfg.clash_b1_icons) && <span className="pp-chip">已定制</span>}
            </button>
            <SmoothCollapse open={advancedOpen} lazy>
              <div className="space-y-3 pt-2.5">
                <div className="space-y-1.5">
                  <label className="block font-medium" htmlFor="group-icon-emoji-base">
                    Twemoji 镜像前缀（emoji_base_url，用于 Clash 桥接 EMOJI::）
                  </label>
                  <input
                    id="group-icon-emoji-base"
                    className="pp-input w-full mono"
                    placeholder={`自动（留空跟随图标包/默认 ${defaultTwemojiBaseUrl}）`}
                    spellCheck={false}
                    value={cfg.emoji_base_url || ""}
                    aria-invalid={invalidEmojiBase}
                    onChange={(e) => updateDraft({ emoji_base_url: e.target.value })}
                  />
                  {invalidEmojiBase && (
                    <p role="alert" className="m-0" style={{ color: "var(--critical-ink)" }}>
                      请填写不带查询参数的 HTTP(S) 前缀，最多 440 字节。
                    </p>
                  )}
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      aria-pressed={!cfg.emoji_base_url}
                      className={
                        "pp-chip cursor-pointer !rounded-full !px-3 !py-1 hover:opacity-80 " +
                        (!cfg.emoji_base_url ? "pp-chip-scene" : "")
                      }
                      onClick={() => updateDraft({ emoji_base_url: "" })}
                    >
                      自动（跟随图标包/默认 Twemoji）
                    </button>
                    {TWEMOJI_MIRRORS.map(([label, url]) => {
                      const active =
                        Boolean(cfg.emoji_base_url) &&
                        trimTrailingSlashes(cfg.emoji_base_url || "") === trimTrailingSlashes(url);
                      return (
                        <button
                          type="button"
                          key={url}
                          aria-pressed={active}
                          className={
                            "pp-chip cursor-pointer !rounded-full !px-3 !py-1 hover:opacity-80 " +
                            (active ? "pp-chip-scene" : "")
                          }
                          onClick={() => updateDraft({ emoji_base_url: url })}
                        >
                          {label}
                        </button>
                      );
                    })}
                  </div>
                  <p className="m-0 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    留空自动：标量 EMOJI:: 优先随自动匹配图标包，未命中回退默认 Twemoji；分端 clash 侧 EMOJI:: 固定走 Twemoji。指定镜像后所有 Clash 端 EMOJI:: 强制走该 Twemoji 镜像。
                  </p>
                </div>

                <label className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 cursor-pointer">
                  <span className="inline-flex items-center gap-2 font-medium">
                    <input
                      type="checkbox"
                      checked={cfg.clash_b1_icons === true}
                      style={{ accentColor: "var(--accent)" }}
                      onChange={(e) => updateDraft({ clash_b1_icons: e.target.checked })}
                    />
                    Clash 复用 Surge B1 图标（clash_b1_icons）
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>
                    仅影响直接填写 B1:: 的存量/原生配置，在 Clash 中映射为同款 Icons8 PNG
                  </span>
                </label>
              </div>
            </SmoothCollapse>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              className="pp-btn"
              title="关闭自动匹配，清空镜像和五个内置组的覆写，保留单组和自定义组覆写设置"
              onClick={reset}
            >
              恢复默认
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary"
              disabled={!draft || invalid}
              onClick={async () => {
                const payload: GroupIconsConfig = {
                  ...baseCfg,
                  system_overrides: mergeSystemOverridesForSave(
                    policy.group_icons?.system_overrides,
                    draft?.system_overrides
                  ),
                };
                if (await onSave({ ...policy, group_icons: payload })) setDraft(undefined);
              }}
            >
              保存图标配置
            </button>
          </div>
        </fieldset>
      </SmoothCollapse>

      {pickerSystemGroup && (
        <GroupIconModal
          name={pickerSystemGroup}
          kind="service"
          icon={groupOverride(pickerSystemGroup, cfg)}
          config={modalPreviewConfig}
          saving={saving}
          onClose={() => setPickerSystemGroup(null)}
          onSave={async (nextIcon) => {
            setOverride(pickerSystemGroup, nextIcon);
            return true;
          }}
        />
      )}
    </section>
  );
}
