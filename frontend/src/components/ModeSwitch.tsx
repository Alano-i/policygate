import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import type { ClashMode, RuntimeMode } from "../types";
import { useToast } from "./ToastProvider";

const options = [
  { mode: "rule", label: "规则", color: "var(--accent)", background: "var(--surface-1)" },
  { mode: "global", label: "全局", color: "var(--warning-ink)", background: "var(--warning-soft)" },
  { mode: "direct", label: "直连", color: "var(--good-ink)", background: "var(--good-soft)" },
] as const;

export function useRuntimeMode(enabled: boolean, onOverview: boolean) {
  const [mode, setMode] = useState<ClashMode | "">("");
  const [pending, setPending] = useState(false);
  const { flash } = useToast();
  const revision = useRef(0);
  const switching = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Ignore reads started before or during a mode change, or after unmount.
  const apply = useCallback((version: number, data: RuntimeMode) => {
    if (mounted.current && version === revision.current && !switching.current) {
      setMode(data.supported ? data.mode : "");
    }
  }, []);

  const loadOverview = useCallback(async () => {
    const version = ++revision.current;
    const data = await api.getRuntimeOverview().catch((error) => {
      apply(version, { mode: "", supported: false });
      throw error;
    });
    apply(version, {
      mode: data.clash_mode,
      supported: Boolean(
        data.online && data.deployment_mode !== "client_only" && data.clash_mode_supported
      ),
    });
    return data;
  }, [apply]);

  useEffect(() => {
    if (!enabled) {
      revision.current++;
      if (!switching.current) setMode("");
      return;
    }
    if (onOverview) return;
    const refresh = async () => {
      const version = ++revision.current;
      try {
        apply(version, await api.getRuntimeMode());
      } catch {
        apply(version, { mode: "", supported: false });
      }
    };
    void refresh();
    const timer = window.setInterval(() => {
      void refresh();
    }, 30_000);
    return () => {
      window.clearInterval(timer);
      revision.current++;
    };
  }, [enabled, onOverview, apply]);

  const change = useCallback(
    async (next: ClashMode) => {
      if (switching.current || next === mode) return;
      switching.current = true;
      setPending(true);
      try {
        const result = await api.setRuntimeMode(next);
        if (mounted.current) {
          setMode(result.supported ? result.mode : "");
        }
        flash(
          "ok",
          `已切换为${options.find((item) => item.mode === next)?.label}模式（仅运行时生效，不修改策略配置）`
        );
      } catch (error) {
        flash("error", error instanceof Error ? error.message : "运行模式切换失败");
      } finally {
        revision.current++;
        switching.current = false;
        if (mounted.current) {
          setPending(false);
        }
      }
    },
    [mode, flash]
  );

  return { mode: enabled ? mode : "", pending, change, loadOverview };
}

export type ModeControl = ReturnType<typeof useRuntimeMode>;

export function ModeSwitch({ control, className }: { control: ModeControl; className: string }) {
  if (!control.mode) return null;
  return (
    <div
      role="group"
      aria-label="运行模式"
      aria-busy={control.pending}
      className={`${className} shrink-0 items-center rounded-full p-0.5`}
      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
    >
      {options.map(({ mode, label, color, background }) => {
        const selected = control.mode === mode;
        return (
          <button
            key={mode}
            type="button"
            title={`${label}模式（仅运行时生效）`}
            aria-pressed={selected}
            disabled={control.pending}
            onClick={() => void control.change(mode)}
            className="rounded-full px-2 2xl:px-2.5 py-1 text-xs whitespace-nowrap transition cursor-pointer disabled:cursor-wait disabled:opacity-60"
            style={{
              color: selected ? color : "var(--text-secondary)",
              background: selected ? background : "transparent",
              fontWeight: selected ? 600 : 400,
              boxShadow: selected ? "0 1px 2px rgba(0,0,0,0.08)" : "none",
            }}
          >
            {label}
          </button>
        );
      })}
    </div>
  );
}
