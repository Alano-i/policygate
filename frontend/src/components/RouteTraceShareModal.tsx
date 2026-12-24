import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, Copy, Download, Monitor, Smartphone, X } from "lucide-react";
import type { RouteTraceResult } from "../types";
import {
  buildShareCardModel,
  formatShareCardFilename,
  renderRouteTraceShareCard,
  SHARE_CARD_SPECS,
  type ShareCardLayout,
} from "../utils/routeTraceShareCard";

interface RouteTraceShareModalProps {
  open: boolean;
  result: RouteTraceResult;
  maskTarget?: boolean;
  onClose: () => void;
}

function defaultLayoutForViewport(): ShareCardLayout {
  if (typeof window !== "undefined" && window.innerWidth < 768) {
    return "portrait";
  }
  return "landscape";
}

function canvasToPngBlob(canvas: HTMLCanvasElement): Promise<Blob> {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) {
        resolve(blob);
      } else {
        reject(new Error("Canvas export failed"));
      }
    }, "image/png");
  });
}

export function RouteTraceShareModal({
  open,
  result,
  maskTarget = false,
  onClose,
}: RouteTraceShareModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const feedbackTimerRef = useRef<number | null>(null);

  const [layout, setLayout] = useState<ShareCardLayout>(defaultLayoutForViewport);
  const [maskSensitive, setMaskSensitive] = useState<boolean>(true);
  const [generatedAt, setGeneratedAt] = useState<Date>(() => new Date());
  const [copying, setCopying] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: "ok" | "info" | "warn"; text: string } | null>(
    null,
  );

  // Sync dialog open state & top-layer modal stacking (ensures visibility above <dialog> drawers)
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open) {
      setLayout(defaultLayoutForViewport());
      setMaskSensitive(true);
      setGeneratedAt(new Date());
      setFeedback(null);
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [open, result]);

  useEffect(() => {
    return () => {
      if (feedbackTimerRef.current !== null) {
        window.clearTimeout(feedbackTimerRef.current);
      }
    };
  }, []);

  // Intercept Escape before Chromium's CloseWatcher fires grouped cancel events on nested <dialog>s
  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      onClose();
    };
    window.addEventListener("keydown", handleKeyDown, true);
    return () => window.removeEventListener("keydown", handleKeyDown, true);
  }, [open, onClose]);

  const effectiveMask = maskTarget || maskSensitive;

  const model = useMemo(
    () => buildShareCardModel(result, { maskSensitive: effectiveMask, generatedAt }),
    [effectiveMask, generatedAt, result],
  );

  useEffect(() => {
    if (!open) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    renderRouteTraceShareCard(canvas, model, layout);
  }, [layout, model, open]);

  if (!open) return null;

  const spec = SHARE_CARD_SPECS[layout];
  const pixelWidth = spec.width * spec.dpr;
  const pixelHeight = spec.height * spec.dpr;

  const showFeedback = (tone: "ok" | "info" | "warn", text: string) => {
    if (feedbackTimerRef.current !== null) {
      window.clearTimeout(feedbackTimerRef.current);
    }
    setFeedback({ tone, text });
    feedbackTimerRef.current = window.setTimeout(() => {
      feedbackTimerRef.current = null;
      setFeedback(null);
    }, 3600);
  };

  async function handleDownload() {
    const canvas = canvasRef.current;
    if (!canvas || downloading) return;
    setDownloading(true);
    try {
      const blob = await canvasToPngBlob(canvas);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = formatShareCardFilename(layout, generatedAt);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showFeedback("ok", `已开始下载 ${pixelWidth}×${pixelHeight} PNG`);
    } catch {
      showFeedback("warn", "导出 PNG 失败，请重试");
    } finally {
      setDownloading(false);
    }
  }

  async function handleCopy() {
    const canvas = canvasRef.current;
    if (!canvas || copying) return;

    const canCopyImage =
      typeof navigator !== "undefined" &&
      Boolean(navigator.clipboard?.write) &&
      typeof ClipboardItem !== "undefined" &&
      (typeof window === "undefined" || window.isSecureContext);

    if (!canCopyImage) {
      showFeedback("info", "当前 HTTP 环境请点击下载 PNG");
      return;
    }

    setCopying(true);
    try {
      const blob = await canvasToPngBlob(canvas);
      await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
      showFeedback("ok", "已复制图片");
    } catch {
      showFeedback("info", "当前 HTTP 环境请点击下载 PNG");
    } finally {
      setCopying(false);
    }
  }

  const dialogNode = (
    <dialog
      ref={dialogRef}
      aria-labelledby="route-trace-share-title"
      data-testid="route-trace-share-modal"
      onCancel={(event) => {
        event.preventDefault();
        event.stopPropagation();
        onClose();
      }}
      onClick={(event) => {
        event.stopPropagation();
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
      className="fixed inset-0 m-auto w-[min(960px,calc(100vw-1.5rem))] max-h-[92dvh] p-0 border-0 bg-transparent overflow-visible backdrop:bg-[var(--glass-backdrop)] backdrop:backdrop-blur-[3px]"
    >
      <div
        className="pp-card pg-modal-panel flex flex-col max-h-[92dvh] overflow-hidden"
        style={{ color: "var(--text-primary)" }}
      >
        {/* Top bar: Title + Layout Switch + Privacy Checkbox + Close */}
        <header
          className="shrink-0 flex flex-wrap items-center justify-between gap-2.5 px-4 sm:px-5 py-3.5"
          style={{ borderBottom: "1px solid var(--border)" }}
        >
          <div className="flex flex-wrap items-center gap-3 min-w-0">
            <h3 id="route-trace-share-title" className="font-semibold text-[15px] m-0">
              路由追踪分享图
            </h3>

            <div
              role="group"
              aria-label="分享图版式"
              className="inline-flex items-center gap-0.5 rounded-lg p-0.5"
              style={{
                background: "var(--surface-2)",
                border: "1px solid var(--border)",
              }}
            >
              {(
                [
                  { id: "landscape", label: "横版 16:9", Icon: Monitor },
                  { id: "portrait", label: "竖版 9:16", Icon: Smartphone },
                ] as const
              ).map(({ id, label, Icon }) => {
                const active = layout === id;
                return (
                  <button
                    key={id}
                    type="button"
                    aria-pressed={active}
                    data-testid={`share-layout-${id}`}
                    onClick={() => {
                      setLayout(id);
                      setFeedback(null);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer transition"
                    style={
                      active
                        ? {
                            background: "var(--surface-1)",
                            color: "var(--accent)",
                            boxShadow: "0 1px 2px rgba(15, 23, 42, 0.08)",
                          }
                        : {
                            background: "transparent",
                            color: "var(--text-secondary)",
                          }
                    }
                  >
                    <Icon size={13} />
                    {label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center gap-3 ml-auto">
            <label
              className={`inline-flex items-center gap-1.5 text-xs select-none ${
                maskTarget ? "opacity-75 cursor-not-allowed" : "cursor-pointer"
              }`}
              style={{ color: "var(--text-secondary)" }}
              title={maskTarget ? "已随当前节点隐藏地址模式自动开启保护" : undefined}
            >
              <input
                type="checkbox"
                checked={effectiveMask}
                disabled={maskTarget}
                onChange={(e) => {
                  setMaskSensitive(e.target.checked);
                  setFeedback(null);
                }}
                data-testid="share-mask-checkbox"
              />
              <span>隐藏首跳与目标 IP</span>
            </label>

            <button
              type="button"
              className="pp-btn !p-1.5"
              onClick={onClose}
              aria-label="关闭分享图预览"
              data-testid="share-modal-close"
            >
              <X size={16} />
            </button>
          </div>
        </header>

        {/* Center: Responsive 2x Canvas Preview Stage */}
        <div
          className="flex-1 min-h-0 overflow-y-auto p-3.5 sm:p-5 flex items-center justify-center"
          style={{
            background:
              "radial-gradient(ellipse 85% 75% at 50% 45%, rgba(16, 36, 68, 0.24) 0%, var(--surface-2) 100%)",
          }}
        >
          <canvas
            ref={canvasRef}
            width={pixelWidth}
            height={pixelHeight}
            data-testid="route-trace-share-canvas"
            data-layout={layout}
            className={`block rounded-xl shadow-2xl ${
              layout === "portrait" ? "max-h-[62vh]" : "max-h-[58vh]"
            }`}
            style={{
              width: layout === "portrait" ? "auto" : "100%",
              height: layout === "portrait" ? "min(62vh, 62dvh, 600px, calc((100vw - 4rem) * 16 / 9))" : "auto",
              maxWidth: layout === "portrait" ? "min(100%, 350px)" : "min(100%, 880px)",
              maxHeight: layout === "portrait" ? "min(62vh, 62dvh, 600px)" : "min(58vh, 58dvh, 500px)",
              aspectRatio: layout === "portrait" ? "9 / 16" : "16 / 9",
              objectFit: "contain",
            }}
          />
        </div>

        {/* Footer: Resolution Info + Feedback + Copy / Download Actions */}
        <footer
          className="shrink-0 flex flex-wrap items-center justify-between gap-2.5 px-4 sm:px-5 py-3"
          style={{ borderTop: "1px solid var(--border)", background: "var(--surface-1)" }}
        >
          <div className="flex flex-wrap items-center gap-2.5 text-xs min-w-0">
            <span className="mono px-2 py-0.5 rounded-md" style={{ background: "var(--chip)", color: "var(--text-secondary)" }}>
              {pixelWidth} × {pixelHeight} px · 2× PNG
            </span>
            {feedback && (
              <span
                role="status"
                data-testid="share-feedback"
                className="font-medium"
                style={{
                  color:
                    feedback.tone === "ok"
                      ? "var(--good-ink)"
                      : feedback.tone === "warn"
                      ? "var(--warning-ink)"
                      : "var(--accent)",
                }}
              >
                {feedback.text}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2 ml-auto">
            <button
              type="button"
              className="pp-btn text-xs"
              disabled={copying}
              onClick={() => void handleCopy()}
              data-testid="share-copy-btn"
            >
              {feedback?.tone === "ok" && feedback.text === "已复制图片" ? (
                <Check size={14} />
              ) : (
                <Copy size={14} />
              )}
              {copying ? "复制中…" : "复制图片"}
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={downloading}
              onClick={() => void handleDownload()}
              data-testid="share-download-btn"
            >
              <Download size={14} />
              {downloading ? "生成中…" : "下载 PNG"}
            </button>
          </div>
        </footer>
      </div>
    </dialog>
  );

  if (typeof document !== "undefined" && document.body) {
    return createPortal(dialogNode, document.body);
  }
  return dialogNode;
}
