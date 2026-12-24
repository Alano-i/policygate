import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  Copy,
  Pause,
  Play,
  RefreshCw,
  Search,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { recheckSession } from "../api/client";
import type { ClashLogFrame, LogLevel } from "../types";
import { buildRuntimeLogsWsUrl } from "../utils/format";

const MAX_LOG_ENTRIES = 1500;

type CategoryFilter = "all" | "dns" | "inbound" | "outbound" | "error";

interface LogEntry {
  id: number;
  time: string;
  level: string;
  payload: string;
}

const LEVEL_OPTIONS: { value: LogLevel; label: string }[] = [
  { value: "info", label: "info" },
  { value: "warning", label: "warning" },
  { value: "error", label: "error" },
  { value: "debug", label: "debug" },
];

const CATEGORY_OPTIONS: { id: CategoryFilter; label: string }[] = [
  { id: "all", label: "全部" },
  { id: "dns", label: "DNS" },
  { id: "inbound", label: "入站" },
  { id: "outbound", label: "出站" },
  { id: "error", label: "错误" },
];

function formatNowTime(): string {
  const d = new Date();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function matchesCategory(entry: LogEntry, cat: CategoryFilter): boolean {
  if (cat === "all") return true;
  const lvl = entry.level.toLowerCase();
  const txt = entry.payload.toLowerCase();
  if (cat === "dns") {
    return (
      txt.includes("dns") ||
      txt.includes("lookup") ||
      txt.includes("exchange") ||
      txt.includes("resolver") ||
      txt.includes("fakeip")
    );
  }
  if (cat === "inbound") {
    return (
      txt.includes("inbound") ||
      txt.includes("tproxy") ||
      txt.includes("redirect") ||
      txt.includes("tun/") ||
      txt.includes("mixed/")
    );
  }
  if (cat === "outbound") {
    return (
      txt.includes("outbound") ||
      txt.includes("dial") ||
      txt.includes("proxy") ||
      txt.includes("direct") ||
      txt.includes("matched")
    );
  }
  if (cat === "error") {
    return (
      lvl === "error" ||
      lvl === "warning" ||
      lvl === "fatal" ||
      txt.includes("error") ||
      txt.includes("failed") ||
      txt.includes("timeout") ||
      txt.includes("refused")
    );
  }
  return true;
}

function levelBadgeStyle(level: string): { bg: string; fg: string } {
  const l = level.toLowerCase();
  if (l === "error" || l === "fatal") {
    return { bg: "var(--critical-soft)", fg: "var(--critical-ink)" };
  }
  if (l === "warning" || l === "warn") {
    return { bg: "var(--warning-soft)", fg: "var(--warning-ink)" };
  }
  if (l === "debug") {
    return { bg: "var(--chip)", fg: "var(--text-muted)" };
  }
  return { bg: "var(--accent-soft)", fg: "var(--accent)" };
}

export function RuntimeLogsPanel() {
  const [level, setLevel] = useState<LogLevel>("info");
  const [category, setCategory] = useState<CategoryFilter>("all");
  const [keyword, setKeyword] = useState("");
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [wsState, setWsState] = useState<"connecting" | "connected" | "disconnected">("connecting");
  const [reconnectSeq, setReconnectSeq] = useState(0);
  const [copied, setCopied] = useState(false);

  const nextIdRef = useRef(1);
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  useEffect(() => {
    let ws: WebSocket | null = null;
    let retryTimer: number | null = null;
    let closedByCleanup = false;

    const connect = () => {
      if (closedByCleanup) return;
      setWsState("connecting");
      try {
        ws = new WebSocket(buildRuntimeLogsWsUrl(level));
      } catch {
        setWsState("disconnected");
        return;
      }

      ws.onopen = () => {
        if (!closedByCleanup) setWsState("connected");
      };

      ws.onmessage = (ev) => {
        if (closedByCleanup) return;
        let parsedLevel = level;
        let payload = String(ev.data || "");
        try {
          const frame = JSON.parse(ev.data) as ClashLogFrame;
          if (frame && typeof frame === "object") {
            if (typeof frame.type === "string" && frame.type.trim()) {
              parsedLevel = frame.type.trim().toLowerCase() as LogLevel;
            }
            if (typeof frame.payload === "string") {
              payload = frame.payload;
            }
          }
        } catch {
          // Non-JSON raw log line fallback
        }
        if (!payload.trim()) return;

        const item: LogEntry = {
          id: nextIdRef.current++,
          time: formatNowTime(),
          level: parsedLevel,
          payload,
        };
        setEntries((prev) => {
          const next = prev.length >= MAX_LOG_ENTRIES ? prev.slice(prev.length - MAX_LOG_ENTRIES + 1) : prev;
          return [...next, item];
        });
      };

      ws.onclose = (event) => {
        if (closedByCleanup) return;
        if (event.code === 1008) void recheckSession().catch(() => {});
        setWsState("disconnected");
        retryTimer = window.setTimeout(connect, 3000);
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [level, reconnectSeq]);

  const filteredEntries = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return entries.filter((item) => {
      if (!matchesCategory(item, category)) return false;
      if (!q) return true;
      return item.payload.toLowerCase().includes(q) || item.level.toLowerCase().includes(q);
    });
  }, [entries, category, keyword]);

  // Auto-scroll to bottom when new entries arrive and not paused
  useEffect(() => {
    if (pausedRef.current) return;
    const el = scrollContainerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [filteredEntries.length]);

  const handleResumeAndScroll = useCallback(() => {
    setPaused(false);
    window.requestAnimationFrame(() => {
      const el = scrollContainerRef.current;
      if (el) el.scrollTop = el.scrollHeight;
    });
  }, []);

  const handleCopySnippet = async () => {
    const slice = filteredEntries.slice(-100);
    const lines = [
      `# PolicyGate 代理内核实时日志排障片段（级别=${level}，筛选=${category}，共 ${slice.length} 条）`,
      ...slice.map((e) => `[${e.time}] [${e.level.toUpperCase()}] ${e.payload}`),
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback textarea copy
      const ta = document.createElement("textarea");
      ta.value = lines.join("\n");
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  };

  const statusMeta =
    wsState === "connected"
      ? { bg: "var(--good-soft)", fg: "var(--good-ink)", dot: "var(--good)", label: "已连接" }
      : wsState === "connecting"
      ? { bg: "var(--warning-soft)", fg: "var(--warning-ink)", dot: "var(--warning)", label: "连接中" }
      : { bg: "var(--critical-soft)", fg: "var(--critical-ink)", dot: "var(--critical)", label: "已断开" };

  return (
    <div className="pp-card p-3.5 sm:p-4 space-y-3">
      {/* Header & Status */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 flex-wrap">
          <h3 className="text-sm font-semibold m-0 inline-flex items-center gap-1.5">
            <Terminal size={15} style={{ color: "var(--accent)" }} /> 代理内核实时日志
          </h3>
          <span
            className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold"
            style={{ background: statusMeta.bg, color: statusMeta.fg }}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${wsState === "connected" ? "pg-sonar-dot" : ""}`}
              style={{ background: statusMeta.dot }}
            />
            {statusMeta.label}
          </span>
          <span className="text-[11px] mono" style={{ color: "var(--text-muted)" }}>
            缓冲 {entries.length} / {MAX_LOG_ENTRIES} 条（显示 {filteredEntries.length} 条）
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            onClick={() => (paused ? handleResumeAndScroll() : setPaused(true))}
          >
            {paused ? <Play size={12} /> : <Pause size={12} />}
            {paused ? "恢复滚动" : "暂停滚动"}
          </button>
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            disabled={filteredEntries.length === 0}
            onClick={() => void handleCopySnippet()}
          >
            {copied ? <Check size={12} style={{ color: "var(--good-ink)" }} /> : <Copy size={12} />}
            {copied ? "已复制" : "复制排障片段"}
          </button>
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            disabled={entries.length === 0}
            onClick={() => setEntries([])}
          >
            <Trash2 size={12} /> 清空
          </button>
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            onClick={() => setReconnectSeq((n) => n + 1)}
          >
            <RefreshCw size={12} /> 重连
          </button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1.5">
          <span className="text-xs" style={{ color: "var(--text-secondary)" }}>
            日志级别
          </span>
          <select
            className="pp-input !py-1 !px-2 text-xs mono"
            value={level}
            onChange={(e) => setLevel(e.target.value as LogLevel)}
            aria-label="日志级别"
          >
            {LEVEL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div
          className="inline-flex items-center p-0.5 rounded-lg"
          style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
        >
          {CATEGORY_OPTIONS.map((opt) => {
            const active = category === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setCategory(opt.id)}
                className="px-2.5 py-1 rounded-md text-xs cursor-pointer transition"
                style={{
                  background: active ? "var(--surface-1)" : "transparent",
                  color: active ? "var(--accent)" : "var(--text-secondary)",
                  fontWeight: active ? 600 : 400,
                }}
              >
                {opt.label}
              </button>
            );
          })}
        </div>

        <div className="relative flex-1 min-w-[180px]">
          <Search
            size={13}
            className="absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
            style={{ color: "var(--text-muted)" }}
          />
          <input
            type="text"
            className="pp-input w-full !pl-8 !pr-7 !py-1 text-xs"
            placeholder="按域名、关键词或客户端 IP 过滤..."
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          {keyword && (
            <button
              type="button"
              onClick={() => setKeyword("")}
              className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
              style={{ color: "var(--text-muted)" }}
              aria-label="清除搜索"
            >
              <X size={13} />
            </button>
          )}
        </div>
      </div>

      {/* Log Stream Viewport */}
      <div
        ref={scrollContainerRef}
        className="rounded-xl p-3 mono text-[12px] leading-relaxed overflow-y-auto h-[480px] sm:h-[540px] space-y-1"
        style={{
          background: "var(--surface-2)",
          border: "1px solid var(--border)",
        }}
      >
        {filteredEntries.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center gap-1.5 text-xs font-sans" style={{ color: "var(--text-muted)" }}>
            <Terminal size={20} />
            <div>
              {entries.length === 0
                ? wsState === "connected"
                  ? "已连接代理内核日志流，等待新日志输出..."
                  : "正在连接 sing-box / Mihomo 实时日志流..."
                : "当前筛选条件下无匹配日志"}
            </div>
          </div>
        ) : (
          filteredEntries.map((item) => {
            const st = levelBadgeStyle(item.level);
            return (
              <div
                key={item.id}
                className="flex items-start gap-2 px-2 py-1 rounded hover:opacity-95"
                style={{ background: "var(--surface-1)", border: "1px solid var(--grid)" }}
              >
                <span className="shrink-0 text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {item.time}
                </span>
                <span
                  className="shrink-0 px-1.5 py-0.2 rounded text-[10px] font-semibold uppercase"
                  style={{ background: st.bg, color: st.fg }}
                >
                  {item.level}
                </span>
                <span className="break-all flex-1" style={{ color: "var(--text-primary)" }}>
                  {item.payload}
                </span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
