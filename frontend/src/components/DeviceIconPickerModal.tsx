import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent } from "react";
import { Box, Check, Link2, Loader2, MonitorSmartphone, RotateCcw, Search, Trash2, Upload, X } from "lucide-react";
import { api } from "../api/client";
import type {
  CustomDeviceIconItem,
  DeviceIconCatalogItem,
  DeviceIconCatalogResponse,
  DeviceIconCatalogSource,
  DeviceIconOverrideTarget,
} from "../types";
import type { Device } from "../utils/deviceCenter";
import { iconSuggestionRequest, loadIconSuggestions } from "../utils/deviceIconSuggestions";
import { formatBytes } from "../utils/format";
import { DeviceIcon } from "./DeviceIcon";
import { Modal } from "./Modal";

interface DeviceIconPickerModalProps {
  device: Device | null;
  onClose: () => void;
  onSaved: (message: string) => void;
}

type PickerTab = DeviceIconCatalogSource | "custom";

const MAX_UPLOAD_BYTES = 1024 * 1024;
const ACCEPT_IMAGE_TYPES =
  ".png,.webp,.jpg,.jpeg,.gif,.ico,.svg,image/png,image/webp,image/jpeg,image/gif,image/x-icon,image/vnd.microsoft.icon,image/svg+xml";

const SOURCE_LABELS: Record<DeviceIconCatalogItem["source"], string> = {
  app: "应用",
  ui: "Ubiquiti",
  unifi: "UniFi",
};

function targetForDevice(device: Device): DeviceIconOverrideTarget | null {
  if (device.kind === "container") {
    if (!device.container_host || !device.name) return null;
    return {
      kind: "container",
      container_host: device.container_host,
      container_name: device.name,
    };
  }
  if (!device.ip) return null;
  return { kind: "device", ip: device.ip };
}

export function DeviceIconPickerModal({ device, onClose, onSaved }: DeviceIconPickerModalProps) {
  const [tab, setTab] = useState<PickerTab>("all");
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [catalog, setCatalog] = useState<DeviceIconCatalogResponse | null>(null);
  const [catalogSource, setCatalogSource] = useState<PickerTab | null>(null);
  const [suggestions, setSuggestions] = useState<{ device: Device; items: DeviceIconCatalogItem[] } | null>(null);
  const [customIcons, setCustomIcons] = useState<CustomDeviceIconItem[]>([]);
  const [customLoading, setCustomLoading] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [importingUrl, setImportingUrl] = useState(false);
  const [uploadingFile, setUploadingFile] = useState(false);
  const [deletingFile, setDeletingFile] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [importUrlInput, setImportUrlInput] = useState("");
  const [customNotice, setCustomNotice] = useState("");
  const [error, setError] = useState("");
  const [selectedUrl, setSelectedUrl] = useState("");
  const reqSeq = useRef(0);
  const openSeq = useRef(0);
  const recSeq = useRef(0);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadCustomIcons = useCallback(async () => {
    setCustomLoading(true);
    try {
      const res = await api.listCustomDeviceIcons();
      setCustomIcons(res.items ?? []);
    } catch {
      // Keep non-fatal if custom list fails during initial tab load.
    } finally {
      setCustomLoading(false);
    }
  }, []);

  // Reset state whenever modal opens for a new device/container.
  useEffect(() => {
    openSeq.current++;
    if (!device) return;
    const initialUrl = device.device_icon_url?.trim() || "";
    if (initialUrl.startsWith("/api/devices/icon/custom/")) {
      setTab("custom");
    } else {
      setTab(device.kind === "container" ? "app" : "all");
    }
    setQuery("");
    setDebouncedQuery("");
    setSelectedUrl(initialUrl);
    setImportUrlInput("");
    setCustomNotice("");
    setError("");
    void loadCustomIcons();
  }, [device, loadCustomIcons]);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQuery(query.trim()), 200);
    return () => window.clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    if (!device || tab === "custom") return;
    const seq = ++reqSeq.current;
    setLoading(true);
    setError("");
    api
      .getDeviceIconCatalog({ source: tab, q: debouncedQuery, limit: 48 })
      .then((res) => {
        if (seq === reqSeq.current) {
          setCatalog(res);
          setCatalogSource(tab);
        }
      })
      .catch((e) => {
        if (seq === reqSeq.current) {
          setError(e instanceof Error ? e.message : "图标库加载失败");
        }
      })
      .finally(() => {
        if (seq === reqSeq.current) {
          setLoading(false);
        }
      });
  }, [device, tab, debouncedQuery]);

  // Suggest icons for the current name while no search is typed. Independent of
  // the main catalog request, so it can neither block nor fail it.
  const suggestActive = Boolean(device) && tab !== "custom" && query.trim() === "";
  const suggestionsLoaded = suggestions?.device === device;
  useEffect(() => {
    const request = iconSuggestionRequest(device);
    if (!device || !request || !suggestActive || suggestionsLoaded) return;
    const open = openSeq.current;
    const rec = ++recSeq.current;
    void loadIconSuggestions(
      request,
      api.getDeviceIconCatalog,
      () => open === openSeq.current && rec === recSeq.current,
    ).then((found) => {
      if (found) setSuggestions({ device, items: found });
    });
    return () => {
      recSeq.current++;
    };
  }, [device, suggestActive, suggestionsLoaded]);

  const target = useMemo(() => (device ? targetForDevice(device) : null), [device]);

  if (!device) return null;

  const isContainer = device.kind === "container";
  const FallbackIcon = isContainer ? Box : MonitorSmartphone;
  const unifiAvailable = Boolean(catalog?.sources?.unifi?.available);
  // Never offer another source's icons while this tab's request is pending.
  const items = catalogSource === tab ? catalog?.items ?? [] : [];
  const suggestedItems = (suggestActive && suggestions?.device === device ? suggestions.items : [])
    .filter((item) => tab === "all" || item.source === tab);
  const catalogPending = loading || (catalogSource !== tab && !error);
  const currentUrl = device.device_icon_url?.trim() || "";
  const previewUrl = selectedUrl || currentUrl;
  const busyAction = saving || importingUrl || uploadingFile || Boolean(deletingFile);

  const tabs: { key: PickerTab; label: string; count?: number }[] = [
    { key: "all", label: "全部" },
    { key: "app", label: "Docker 与应用", count: catalog?.sources?.app?.count },
    { key: "ui", label: "Ubiquiti 硬件", count: catalog?.sources?.ui?.count },
    ...(unifiAvailable
      ? [{ key: "unifi" as const, label: "UniFi 指纹库", count: catalog?.sources?.unifi?.count }]
      : []),
    { key: "custom", label: "自定义", count: customIcons.length > 0 ? customIcons.length : undefined },
  ];

  async function handleImportUrl() {
    const trimmed = importUrlInput.trim();
    if (!trimmed || busyAction) return;
    setImportingUrl(true);
    setError("");
    setCustomNotice("");
    try {
      const res = await api.importDeviceIconUrl(trimmed);
      setSelectedUrl(res.icon_url);
      setImportUrlInput("");
      setCustomNotice(`已缓存到本地（${res.format.toUpperCase()} · ${formatBytes(res.bytes)}），点下方「保存应用」生效`);
      await loadCustomIcons();
    } catch (e) {
      setError(e instanceof Error ? e.message : "图片链接导入失败");
    } finally {
      setImportingUrl(false);
    }
  }

  async function handleUploadFile(file: File | null | undefined) {
    if (!file || busyAction) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setError("图片体积不能超过 1 MB");
      return;
    }
    setUploadingFile(true);
    setError("");
    setCustomNotice("");
    try {
      const res = await api.uploadDeviceIcon(file);
      setSelectedUrl(res.icon_url);
      setCustomNotice(`已上传并缓存到本地（${res.format.toUpperCase()} · ${formatBytes(res.bytes)}），点下方「保存应用」生效`);
      await loadCustomIcons();
    } catch (e) {
      setError(e instanceof Error ? e.message : "本地图片上传失败");
    } finally {
      setUploadingFile(false);
      if (fileInputRef.current) fileInputRef.current.value = "";
    }
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      void handleUploadFile(file);
    }
  }

  async function handleDeleteCustom(file: string, iconUrl: string) {
    if (busyAction) return;
    const seq = openSeq.current;
    setDeletingFile(file);
    setError("");
    try {
      await api.deleteCustomDeviceIcon(file);
      // The modal may show another device by now; leave its selection alone.
      if (seq === openSeq.current) {
        setSelectedUrl((prev) => (prev === iconUrl ? currentUrl : prev));
      }
      await loadCustomIcons();
    } catch (e) {
      if (seq === openSeq.current) {
        setError(e instanceof Error ? e.message : "删除自定义图标失败");
      }
    } finally {
      setDeletingFile(null);
    }
  }

  async function handleSave() {
    if (!target || !selectedUrl || busyAction) return;
    setSaving(true);
    setError("");
    try {
      await api.setDeviceIconOverride({ ...target, icon_url: selectedUrl });
      onSaved("已更新图标");
    } catch (e) {
      setError(e instanceof Error ? e.message : "保存图标失败");
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    if (!target || busyAction) return;
    setSaving(true);
    setError("");
    try {
      await api.deleteDeviceIconOverride(target);
      onSaved("已恢复默认图标");
    } catch (e) {
      setError(e instanceof Error ? e.message : "恢复默认图标失败");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open={Boolean(device)}
      title={isContainer ? "更换容器图标" : "更换设备图标"}
      onClose={() => {
        if (!busyAction) onClose();
      }}
      maxWidth="max-w-2xl"
    >
      <div className="space-y-4">
        {/* Target header + live preview */}
        <div
          className="flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex items-center justify-center w-10 h-10 shrink-0">
              <DeviceIcon
                iconUrl={previewUrl}
                alt=""
                size={38}
                fallback={<FallbackIcon size={20} style={{ color: "var(--text-secondary)" }} />}
              />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-[13.5px] truncate">{device.name}</span>
                <span
                  className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                  style={{
                    background: isContainer ? "var(--accent-soft)" : "var(--chip)",
                    color: isContainer ? "var(--accent)" : "var(--text-secondary)",
                  }}
                >
                  {isContainer ? "Docker 容器" : "物理设备"}
                </span>
                {device.icon_custom && (
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0"
                    style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                  >
                    已自定义
                  </span>
                )}
              </div>
              <div className="mono text-[11px] truncate mt-0.5" style={{ color: "var(--text-secondary)" }}>
                {isContainer
                  ? `${device.container_host || "-"} · ${device.name}${device.ip ? ` (${device.ip})` : ""}`
                  : device.ip || device.mac || "-"}
              </div>
            </div>
          </div>
        </div>

        {/* Source tabs */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="图标来源">
            {tabs.map((itemTab) => {
              const active = tab === itemTab.key;
              return (
                <button
                  key={itemTab.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className="pg-source-chip"
                  data-active={active ? "true" : "false"}
                  onClick={() => {
                    setError("");
                    setTab(itemTab.key);
                  }}
                >
                  <span>{itemTab.label}</span>
                  {typeof itemTab.count === "number" && itemTab.count > 0 && (
                    <span className="mono text-[10px] opacity-75">{itemTab.count}</span>
                  )}
                </button>
              );
            })}
          </div>

          {tab !== "custom" && (
            <div className="relative">
              <Search
                size={15}
                className="absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                style={{ color: "var(--text-muted)" }}
              />
              <input
                className="pp-input w-full !pl-9 !pr-8 text-xs"
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索应用或硬件，如 qbittorrent、emby、proxmox、cloud gateway、iphone、homepod…"
                aria-label="搜索图标"
                autoFocus
              />
              {query && (
                <button
                  type="button"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-0.5 rounded bg-transparent border-0 cursor-pointer"
                  style={{ color: "var(--text-muted)" }}
                  onClick={() => setQuery("")}
                  aria-label="清空搜索"
                >
                  <X size={14} />
                </button>
              )}
            </div>
          )}
        </div>

        {error && (
          <p
            role="alert"
            className="text-xs px-3 py-2 rounded-lg"
            style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}
          >
            {error}
          </p>
        )}

        {tab === "custom" ? (
          <div className="space-y-3.5 max-h-[410px] overflow-y-auto pr-1">
            {customNotice && (
              <p
                role="status"
                className="text-xs px-3 py-2 rounded-lg"
                style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
              >
                {customNotice}
              </p>
            )}

            {/* 1. URL Import (public + home LAN) */}
            <div
              className="rounded-xl p-3 space-y-2"
              style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium">
                  <Link2 size={13} style={{ color: "var(--accent)" }} />
                  粘贴图片链接导入
                </span>
                <span className="text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                  支持公网与局域网 HTTP(S)，自动缓存本地零外链
                </span>
              </div>
              <div className="flex gap-2">
                <input
                  className="pp-input flex-1 text-xs mono"
                  type="url"
                  value={importUrlInput}
                  disabled={busyAction}
                  onChange={(e) => setImportUrlInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void handleImportUrl();
                    }
                  }}
                  placeholder="https://... 或 http://192.168.1.10:8080/favicon.ico"
                  aria-label="自定义图片链接"
                />
                <button
                  type="button"
                  className="pp-btn pp-btn-primary text-xs shrink-0"
                  disabled={busyAction || !importUrlInput.trim()}
                  onClick={() => void handleImportUrl()}
                >
                  {importingUrl ? <Loader2 size={13} className="animate-spin" /> : <Link2 size={13} />}
                  抓取并预览
                </button>
              </div>
            </div>

            {/* 2. Local file upload (click or drag & drop) */}
            <div
              role="button"
              tabIndex={0}
              onClick={() => {
                if (!busyAction) fileInputRef.current?.click();
              }}
              onKeyDown={(e) => {
                if ((e.key === "Enter" || e.key === " ") && !busyAction) {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              onDragOver={(e) => {
                e.preventDefault();
                if (!busyAction) setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleDrop}
              className="rounded-xl px-4 py-3.5 text-center cursor-pointer transition flex flex-col items-center gap-1.5"
              style={{
                background: dragActive ? "var(--accent-soft)" : "var(--surface-2)",
                border: `1px dashed ${dragActive ? "var(--accent)" : "var(--border)"}`,
              }}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept={ACCEPT_IMAGE_TYPES}
                className="hidden"
                aria-label="上传本地图片"
                onChange={(e) => void handleUploadFile(e.target.files?.[0])}
              />
              {uploadingFile ? (
                <Loader2 size={18} className="animate-spin" style={{ color: "var(--accent)" }} />
              ) : (
                <Upload size={18} style={{ color: "var(--accent)" }} />
              )}
              <div className="text-xs font-medium">
                {uploadingFile ? "正在上传并校验图片…" : "点击选择或拖拽本地图片到此处"}
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                支持 PNG、WebP、JPEG、GIF、ICO、SVG（单文件 ≤ 1 MB，自动去重存本地）
              </div>
            </div>

            {/* 3. Previously imported custom icons reuse grid */}
            <div className="space-y-2">
              <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--text-muted)" }}>
                <span>已导入自定义图标（点击可复用给其他设备或容器）</span>
                {customLoading && (
                  <span className="inline-flex items-center gap-1">
                    <Loader2 size={11} className="animate-spin" />刷新中
                  </span>
                )}
              </div>
              {customIcons.length === 0 ? (
                <div
                  className="rounded-xl py-6 text-center text-xs"
                  style={{ background: "var(--surface-2)", color: "var(--text-muted)", border: "1px solid var(--border)" }}
                >
                  暂无已导入的自定义图标，可使用上方链接导入或本地上传
                </div>
              ) : (
                <div className="grid grid-cols-3 sm:grid-cols-4 gap-2">
                  {customIcons.map((item) => {
                    const selected = selectedUrl === item.icon_url;
                    const deleting = deletingFile === item.file;
                    return (
                      <div
                        key={item.file}
                        className="group relative rounded-xl transition"
                        style={{
                          background: selected ? "var(--accent-soft)" : "var(--surface-2)",
                          border: `1px solid ${selected ? "var(--accent)" : "var(--border)"}`,
                        }}
                      >
                        <button
                          type="button"
                          onClick={() => setSelectedUrl(item.icon_url)}
                          aria-pressed={selected}
                          className="w-full flex flex-col items-center text-center gap-1.5 p-2.5 bg-transparent border-0 cursor-pointer"
                          title={`${item.format.toUpperCase()} · ${formatBytes(item.bytes)}`}
                        >
                          {selected && (
                            <span
                              className="absolute top-1.5 left-1.5 w-4 h-4 rounded-full flex items-center justify-center"
                              style={{ background: "var(--accent)", color: "#fff" }}
                            >
                              <Check size={10} strokeWidth={3} />
                            </span>
                          )}
                          <div className="h-11 flex items-center justify-center">
                            <DeviceIcon iconUrl={item.icon_url} alt={item.file} size={40} />
                          </div>
                          <div className="flex items-center justify-center gap-1 text-[10px]" style={{ color: "var(--text-muted)" }}>
                            <span
                              className="px-1 py-0 rounded shrink-0 whitespace-nowrap uppercase"
                              style={{ background: "var(--surface-1)", color: "var(--text-secondary)" }}
                            >
                              {item.format}
                            </span>
                            <span className="mono tabular-nums">{formatBytes(item.bytes)}</span>
                          </div>
                        </button>
                        <button
                          type="button"
                          disabled={busyAction}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDeleteCustom(item.file, item.icon_url);
                          }}
                          className="absolute top-1.5 right-1.5 p-1 rounded-md opacity-0 group-hover:opacity-100 focus:opacity-100 transition cursor-pointer border-0"
                          style={{ background: "var(--surface-1)", color: "var(--text-muted)" }}
                          title="删除未使用的缓存图标"
                          aria-label={`删除自定义图标 ${item.file}`}
                        >
                          {deleting ? <Loader2 size={11} className="animate-spin" /> : <Trash2 size={11} />}
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        ) : (
          <>
          {suggestedItems.length > 0 && (
            <div role="group" aria-label="智能推荐">
              <div className="text-[11px] mb-1.5" style={{ color: "var(--text-muted)" }}>
                智能推荐（匹配当前名称）
              </div>
              <div className="grid grid-cols-4 sm:grid-cols-8 gap-1">
                {suggestedItems.map((item) => {
                  const selected = selectedUrl === item.icon_url;
                  return (
                    <button
                      key={`${item.source}:${item.id}`}
                      type="button"
                      onClick={() => setSelectedUrl(item.icon_url)}
                      aria-pressed={selected}
                      className="flex flex-col items-center gap-1 px-1 py-1.5 min-w-0 rounded-lg border-0 cursor-pointer transition"
                      style={{ background: selected ? "var(--accent-soft)" : "transparent" }}
                      title={`${item.name}${item.subtitle ? ` · ${item.subtitle}` : ""}`}
                    >
                      <span className="h-9 flex items-center justify-center">
                        <DeviceIcon iconUrl={item.icon_url} alt="" size={34} />
                      </span>
                      <span
                        className="w-full text-center text-[10.5px] truncate"
                        style={{ color: selected ? "var(--accent)" : "var(--text-secondary)" }}
                      >
                        {item.name}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
          {/* Catalog icon grid */}
          <div className="min-h-[260px] max-h-[380px] overflow-y-auto pr-1">
            {catalogPending && items.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-14 gap-2 text-xs" style={{ color: "var(--text-secondary)" }}>
                <Loader2 size={20} className="animate-spin" />
                <span>正在加载图标目录…</span>
              </div>
            ) : items.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-14 gap-1.5 text-xs" style={{ color: "var(--text-secondary)" }}>
                <span>未找到匹配的图标</span>
                <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  试试切换来源或输入英文型号/应用名（如 docker、gateway、synology），也可切至「自定义」上传图片
                </span>
              </div>
            ) : (
              <>
                <div className="flex items-center justify-between text-[11px] mb-2" style={{ color: "var(--text-muted)" }}>
                  <span>
                    {debouncedQuery
                      ? `找到 ${catalog?.total_matched ?? items.length} 项匹配，展示前 ${items.length} 项`
                      : `精选推荐（共 ${items.length} 项）`}
                  </span>
                  {loading && (
                    <span className="inline-flex items-center gap-1">
                      <Loader2 size={11} className="animate-spin" />更新中
                    </span>
                  )}
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-2">
                  {items.map((item) => {
                    const selected = selectedUrl === item.icon_url;
                    return (
                      <button
                        key={`${item.source}:${item.id}`}
                        type="button"
                        onClick={() => setSelectedUrl(item.icon_url)}
                        aria-pressed={selected}
                        className="group relative flex flex-col items-center text-center gap-1.5 p-2.5 rounded-xl cursor-pointer transition"
                        style={{
                          background: selected ? "var(--accent-soft)" : "var(--surface-2)",
                          border: `1px solid ${selected ? "var(--accent)" : "var(--border)"}`,
                        }}
                        title={`${item.name}${item.subtitle ? ` · ${item.subtitle}` : ""}`}
                      >
                        {selected && (
                          <span
                            className="absolute top-1.5 right-1.5 w-4 h-4 rounded-full flex items-center justify-center"
                            style={{ background: "var(--accent)", color: "#fff" }}
                          >
                            <Check size={10} strokeWidth={3} />
                          </span>
                        )}
                        <div className="h-11 flex items-center justify-center">
                          <DeviceIcon iconUrl={item.icon_url} alt="" size={40} />
                        </div>
                        <div className="w-full min-w-0">
                          <div className="text-[11.5px] font-medium truncate" style={{ color: "var(--text-primary)" }}>
                            {item.name}
                          </div>
                          <div className="flex items-center justify-center gap-1 mt-0.5 text-[10px]" style={{ color: "var(--text-muted)" }}>
                            <span
                              className="px-1 py-0 rounded shrink-0 whitespace-nowrap"
                              style={{ background: "var(--surface-1)", color: "var(--text-secondary)" }}
                            >
                              {SOURCE_LABELS[item.source]}
                            </span>
                            {item.subtitle && <span className="truncate">{item.subtitle}</span>}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </>
            )}
          </div>
          </>
        )}

        {/* Footer actions */}
        <div
          className="flex flex-wrap items-center justify-between gap-2 pt-3"
          style={{ borderTop: "1px solid var(--border)" }}
        >
          <button
            type="button"
            className="pp-btn text-xs"
            disabled={busyAction || !target}
            onClick={() => void handleReset()}
            title="清除自定义图标，恢复自动识别或默认图标"
          >
            <RotateCcw size={13} />
            恢复默认
          </button>
          <div className="flex items-center gap-2">
            <button type="button" className="pp-btn text-xs" disabled={busyAction} onClick={onClose}>
              取消
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={busyAction || !target || !selectedUrl || selectedUrl === currentUrl}
              onClick={() => void handleSave()}
            >
              {saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存应用
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
