import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import type { ClashMode } from "../types";
import {
  createRuntimeModeCoordinator,
  type RuntimeModeCoordinator,
} from "../utils/runtimePrewarm";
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
  const coordinatorRef = useRef<RuntimeModeCoordinator | null>(null);
  if (!coordinatorRef.current) {
    coordinatorRef.current = createRuntimeModeCoordinator({
      onModeChange: setMode,
      onPendingChange: setPending,
    });
  }

  useEffect(() => {
    const coordinator = coordinatorRef.current!;
    coordinator.setMounted(true);
    return () => {
      coordinator.setMounted(false);
    };
  }, []);

  const loadOverview = useCallback(async () => {
    return coordinatorRef.current!.runOverviewLoad(() => api.getRuntimeOverview());
  }, []);

  const prewarmOverview = useCallback(async () => {
    return coordinatorRef.current!.runOverviewLoad(() => api.getRuntimeOverview());
  }, []);

  const prewarmMode = useCallback(async () => {
    return coordinatorRef.current!.runModeLoad(() => api.getRuntimeMode(), {
      markPrewarm: true,
    });
  }, []);

  const cancelPrewarm = useCallback(() => {
    coordinatorRef.current!.cancelPrewarm();
  }, []);

  useEffect(() => {
    const coordinator = coordinatorRef.current!;
    coordinator.setEnabled(enabled);
    if (onOverview) {
      coordinator.clearPrewarm();
      return;
    }
    if (!enabled) return;

    let cancelled = false;
    let recoveredFromPrewarmFailure = false;
    let unsubscribePrewarmFailure: (() => void) | null = null;
    const refresh = async () => {
      if (cancelled) return;
      await coordinator.runModeLoad(() => api.getRuntimeMode(), {
        isActive: () => !cancelled,
      });
    };

    if (!coordinator.isPrewarmCurrent()) {
      void refresh();
    } else if (coordinator.isPrewarmPending()) {
      unsubscribePrewarmFailure = coordinator.onPrewarmFailure(() => {
        if (cancelled || recoveredFromPrewarmFailure) return;
        recoveredFromPrewarmFailure = true;
        unsubscribePrewarmFailure?.();
        unsubscribePrewarmFailure = null;
        void refresh();
      });
    }
    const timer = window.setInterval(() => {
      void refresh();
    }, 30_000);
    return () => {
      cancelled = true;
      unsubscribePrewarmFailure?.();
      unsubscribePrewarmFailure = null;
      window.clearInterval(timer);
    };
  }, [enabled, onOverview]);

  const change = useCallback(
    async (next: ClashMode) => {
      const outcome = await coordinatorRef.current!.runModeSwitch(next, (target) =>
        api.setRuntimeMode(target)
      );
      if (!outcome.started) return;
      if (outcome.error) {
        flash("error", outcome.error instanceof Error ? outcome.error.message : "运行模式切换失败");
      } else {
        flash(
          "ok",
          `已切换为${options.find((item) => item.mode === next)?.label}模式（仅运行时生效，不修改策略配置）`
        );
      }
    },
    [flash]
  );

  return {
    mode: enabled ? mode : "",
    pending,
    change,
    loadOverview,
    prewarmOverview,
    prewarmMode,
    cancelPrewarm,
  };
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
