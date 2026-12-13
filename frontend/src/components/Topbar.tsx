import { useRequestGate } from "./Guards";
import React, { useState } from "react";
import { Compass, Moon, Search, Settings, Sun, ArrowRight, Plus } from "lucide-react";
import { api } from "../api/client";
import type { DomainTestResponse } from "../types";

interface TopbarProps {
  ready: boolean;
  logoutBusy: boolean;
  outOfSync?: boolean;
  syncError?: string | null;
  dirty: boolean;
  hasLive: boolean;
  liveShortSha?: string;
  dark: boolean;
  hideQuickSearch?: boolean;
  onToggleTheme: () => void;
  onJumpQuickAdd: (domain: string) => void;
  onGoPublish: () => void;
  onLogout?: () => void;
  onGoSettings?: () => void;
}

export function Topbar({
  ready, logoutBusy, outOfSync, syncError, dirty,
  hasLive,
  liveShortSha,
  dark,
  hideQuickSearch = false,
  onToggleTheme,
  onJumpQuickAdd,
  onGoPublish,
  onLogout,
  onGoSettings,
}: TopbarProps) {
  const [query, setQuery] = useState("");
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<DomainTestResponse | null>(null);
  const [err, setErr] = useState("");

  const gate = useRequestGate();
  const handleTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    const request = gate.begin(query.trim());
    setTesting(true);
    setErr("");
    try {
      const res = await api.testDomain(query.trim(), request.signal);
      if (!request.current()) return;
      setResult(res);
    } catch (ex) {
      if (!request.current()) return;
      setErr(ex instanceof Error ? ex.message : String(ex));
      setResult(null);
    } finally {
      if (request.current()) setTesting(false);
    }
  };

  return (
    <header
      className="sticky top-0 z-30 flex items-center justify-between gap-1 px-2 sm:gap-3 sm:px-4 md:px-5 h-14"
      style={{ background: "var(--surface-1)", borderBottom: "1px solid var(--border)" }}
    >
      <div className="flex items-center gap-2 shrink-0">
        <Compass size={19} style={{ color: "var(--accent)" }} />
        <span className="hidden min-[440px]:inline font-semibold text-[15px] tracking-tight">PolicyGate</span>
        <span className="hidden lg:inline text-xs" style={{ color: "var(--text-muted)" }}>
          统一代理控制与策略中心
        </span>
      </div>

      {/* Desktop-only quick domain tester (hidden on mobile and hidden when already on RulesWorkbench) */}
      {!hideQuickSearch && (
        <div className="hidden md:flex relative flex-1 max-w-md mx-auto">
          <form onSubmit={handleTest} className="flex items-center w-full">
            <Search
              size={14}
              className="absolute left-2.5 pointer-events-none"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              type="text"
              className="pp-input w-full !pl-8 !pr-16 !py-1.5 text-xs"
              placeholder="快速测域名 / 粘贴 URL 回车..."
              value={query}
              aria-label="测试域名"
              onChange={(e) => {
                gate.cancel();
                setTesting(false);
                setErr("");
                setResult(null);
                setQuery(e.target.value);
              }}
            />
            <button
              type="submit"
              disabled={testing || !query.trim()}
              className="absolute right-1 px-2 py-0.5 rounded text-xs font-medium cursor-pointer disabled:cursor-not-allowed"
              style={{
                background: query.trim() ? "var(--accent-soft)" : "var(--surface-2)",
                color: query.trim() ? "var(--accent)" : "var(--text-muted)",
              }}
            >
              {testing ? "..." : "测试"}
            </button>
          </form>

          {(result || err) && (
            <div
              className="pp-card absolute left-0 right-0 top-11 p-3 shadow-lg z-40 text-xs"
              style={{ borderColor: "var(--accent)" }}
            >
              {err ? (
                <div className="flex items-center justify-between" style={{ color: "var(--critical-ink)" }}>
                  <span>{err}</span>
                  <button className="pp-btn !py-0.5 !px-2 text-xs" onClick={() => setErr("")}>
                    关闭
                  </button>
                </div>
              ) : (
                result && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="mono font-semibold truncate">{result.domain}</span>
                      <button
                        className="text-xs underline cursor-pointer"
                        style={{ color: "var(--text-muted)" }}
                        onClick={() => setResult(null)}
                      >
                        收起
                      </button>
                    </div>
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="pp-chip">{result.matched_rule?.ident || "兜底"}</span>
                      <ArrowRight size={12} style={{ color: "var(--text-muted)" }} />
                      {result.chain.map((c, i) => (
                        <React.Fragment key={i}>
                          {i > 0 && <ArrowRight size={11} style={{ color: "var(--text-muted)" }} />}
                          <span className={`pp-chip ${i === result.chain.length - 1 ? "pp-chip-scene" : ""}`}>{c}</span>
                        </React.Fragment>
                      ))}
                    </div>
                    <div className="flex items-center justify-between pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
                      <span style={{ color: "var(--text-secondary)" }}>{result.match_detail}</span>
                      <button
                        className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs"
                        onClick={() => {
                          onJumpQuickAdd(result.domain);
                          setResult(null);
                        }}
                      >
                        <Plus size={12} /> 加规则
                      </button>
                    </div>
                  </div>
                )
              )}
            </div>
          )}
        </div>
      )}

      {/* Status pill & theme toggle */}
      <div className="flex items-center gap-1 sm:gap-2 shrink-0 ml-auto md:ml-0">
        <button
          onClick={onGoPublish}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs cursor-pointer transition"
          style={{
            background: "var(--surface-2)",
            border: "1px solid var(--border)",
            color: "var(--text-secondary)",
          }}
          title={syncError || "点击前往预演与发布"}
        >
          <span
            className="w-2 h-2 rounded-full inline-block"
            style={{ background: !hasLive || outOfSync ? "var(--warning)" : dirty ? "var(--warning)" : "var(--good)" }}
          />
          {!ready ? "加载中…" : <>
            <span>{!hasLive ? "未发布" : outOfSync ? "网关未同步" : dirty ? "草稿待发布" : "线上一致"}</span>
            {dirty && outOfSync && <span className="hidden sm:inline">草稿待发布</span>}
            {liveShortSha && <span className="mono hidden lg:inline">{liveShortSha}</span>}
          </>}
        </button>

        {onLogout && <button className="pp-btn text-xs" disabled={logoutBusy} onClick={onLogout}>{logoutBusy ? "退出中…" : "退出登录"}</button>}
        {onGoSettings && (
          <button
            className="pp-btn !p-1.5"
            onClick={onGoSettings}
            title="系统设置"
            aria-label="系统设置"
          >
            <Settings size={15} />
          </button>
        )}

        <button
          className="pp-btn !p-1.5"
          onClick={onToggleTheme}
          title={dark ? "切换到浅色模式" : "切换到深色模式"}
          aria-label="切换深浅色"
        >
          {dark ? <Sun size={15} /> : <Moon size={15} />}
        </button>
      </div>
    </header>
  );
}
