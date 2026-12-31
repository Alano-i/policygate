import type { ClashMode, RuntimeMode, RuntimeOverview } from "../types";
import type { DelayedLoadingTimerEnv } from "./startup";

/**
 * Bounded soft wait after the core panel requests settle so fast LAN gateways
 * (<30ms) paint ModeSwitch and Overview in the very first frame, while offline
 * or slow gateways (up to 2s backend Clash API timeout) never block panel boot.
 */
export const RUNTIME_PREWARM_WAIT_MS = 150;

export type InitialRuntimePrewarmKind = "overview" | "mode" | "none";

export type InitialOverviewHandoff =
  | { id: number; status: "ready"; data: RuntimeOverview }
  | { id: number; status: "error"; error: unknown }
  | { id: number; status: "pending"; promise: Promise<RuntimeOverview> };

export type PrewarmWaitResult<T> =
  | { status: "ok"; value: T }
  | { status: "error"; error: unknown }
  | { status: "timeout" };

const DEFAULT_TIMER_ENV: DelayedLoadingTimerEnv = {
  setTimeout: (fn, ms) => globalThis.setTimeout(fn, ms),
  clearTimeout: (id) => globalThis.clearTimeout(id as ReturnType<typeof setTimeout>),
};

export function resolveInitialRuntimePrewarmKind(tab: string): InitialRuntimePrewarmKind {
  if (tab === "dashboard") return "none";
  if (tab === "overview") return "overview";
  return "mode";
}

export function canApplyRuntimePrewarm(input: {
  needsSetup?: boolean | null;
  deploymentMode?: string | null;
  gatewayConfigured?: boolean | null;
  showWizardManual?: boolean | null;
}): boolean {
  if (input.needsSetup || input.showWizardManual) return false;
  if (input.deploymentMode === "client_only") return false;
  if (input.gatewayConfigured === false) return false;
  return true;
}

export function runtimeModeFromOverview(
  data: Pick<RuntimeOverview, "clash_mode" | "online" | "deployment_mode" | "clash_mode_supported">
): RuntimeMode {
  return {
    mode: data.clash_mode,
    supported: Boolean(
      data.online && data.deployment_mode !== "client_only" && data.clash_mode_supported
    ),
  };
}

/**
 * Waits for an already-started prewarm promise up to `budgetMs`.
 * Clears the timer immediately on early settlement and always absorbs late
 * rejections after a timeout so they never trigger unhandledRejection.
 */
export function awaitPrewarmWithinBudget<T>(
  promise: Promise<T>,
  budgetMs = RUNTIME_PREWARM_WAIT_MS,
  env: DelayedLoadingTimerEnv = DEFAULT_TIMER_ENV
): Promise<PrewarmWaitResult<T>> {
  return new Promise((resolve) => {
    let settled = false;
    let timerId: unknown = null;

    const finish = (result: PrewarmWaitResult<T>) => {
      if (settled) return;
      settled = true;
      if (timerId !== null) {
        env.clearTimeout(timerId);
        timerId = null;
      }
      resolve(result);
    };

    if (budgetMs <= 0) {
      void promise.then(
        () => {},
        () => {}
      );
      finish({ status: "timeout" });
      return;
    }

    timerId = env.setTimeout(() => {
      timerId = null;
      finish({ status: "timeout" });
    }, budgetMs);

    promise.then(
      (value) => finish({ status: "ok", value }),
      (error) => finish({ status: "error", error })
    );
  });
}

export interface RuntimeModeCoordinatorCallbacks {
  onModeChange: (mode: ClashMode | "") => void;
  onPendingChange?: (pending: boolean) => void;
}

export interface RuntimeModeLoadOptions {
  markPrewarm?: boolean;
  isActive?: () => boolean;
}

export interface RuntimeModeSwitchOutcome {
  started: boolean;
  result?: RuntimeMode;
  error?: unknown;
}

export interface RuntimeModeCoordinator {
  getMode(): ClashMode | "";
  getRevision(): number;
  isSwitching(): boolean;
  isPrewarmCurrent(): boolean;
  isPrewarmPending(): boolean;
  onPrewarmFailure(listener: () => void): () => void;
  setMounted(mounted: boolean): void;
  setEnabled(enabled: boolean): void;
  clearPrewarm(): void;
  cancelPrewarm(): void;
  runOverviewLoad(
    fetcher: () => Promise<RuntimeOverview>,
    opts?: RuntimeModeLoadOptions
  ): Promise<RuntimeOverview>;
  runModeLoad(
    fetcher: () => Promise<RuntimeMode>,
    opts?: RuntimeModeLoadOptions
  ): Promise<RuntimeMode | null>;
  runModeSwitch(
    next: ClashMode,
    switcher: (next: ClashMode) => Promise<RuntimeMode>
  ): Promise<RuntimeModeSwitchOutcome>;
}

/**
 * Coordinates runtime Clash mode reads, initial boot prewarm, and user switches
 * with strict revision / switching / enabled / mount guards so stale or cancelled
 * async reads can never overwrite newer mode state.
 */
export function createRuntimeModeCoordinator(
  callbacks: RuntimeModeCoordinatorCallbacks
): RuntimeModeCoordinator {
  let mode: ClashMode | "" = "";
  let revision = 0;
  let switching = false;
  let mounted = true;
  let wasEnabled = false;
  let prewarmVersion: number | null = null;
  let prewarmPendingVersion: number | null = null;
  const prewarmFailureListeners = new Set<() => void>();

  const emitMode = (next: ClashMode | "") => {
    mode = next;
    if (mounted) {
      callbacks.onModeChange(next);
    }
  };

  const emitPending = (next: boolean) => {
    if (mounted) {
      callbacks.onPendingChange?.(next);
    }
  };

  const notifyPrewarmFailure = () => {
    if (!mounted || switching || prewarmFailureListeners.size === 0) return;
    for (const listener of [...prewarmFailureListeners]) {
      listener();
    }
  };

  const apply = (version: number, data: RuntimeMode, isActive?: () => boolean) => {
    if (!mounted || switching || version !== revision) return;
    if (isActive && !isActive()) return;
    emitMode(data.supported ? data.mode : "");
  };

  return {
    getMode: () => mode,
    getRevision: () => revision,
    isSwitching: () => switching,
    isPrewarmCurrent: () => prewarmVersion !== null && prewarmVersion === revision,
    isPrewarmPending: () => prewarmPendingVersion !== null && prewarmPendingVersion === revision,

    onPrewarmFailure(listener: () => void) {
      prewarmFailureListeners.add(listener);
      return () => {
        prewarmFailureListeners.delete(listener);
      };
    },

    setMounted(nextMounted: boolean) {
      mounted = nextMounted;
    },

    setEnabled(enabled: boolean) {
      if (enabled) {
        wasEnabled = true;
        return;
      }
      // Only clear and invalidate when transitioning from enabled -> disabled.
      // During initial panel loading (`enabled` starts false), preserve any
      // in-flight or settled prewarm until `loading` completes or `cancelPrewarm` runs.
      if (wasEnabled) {
        wasEnabled = false;
        revision++;
        prewarmVersion = null;
        prewarmPendingVersion = null;
        if (!switching) {
          emitMode("");
        }
      }
    },

    clearPrewarm() {
      prewarmVersion = null;
      prewarmPendingVersion = null;
    },

    cancelPrewarm() {
      revision++;
      prewarmVersion = null;
      prewarmPendingVersion = null;
      if (!switching) {
        emitMode("");
      }
    },

    async runOverviewLoad(fetcher, opts) {
      const version = ++revision;
      prewarmVersion = opts?.markPrewarm ? version : null;
      prewarmPendingVersion = opts?.markPrewarm ? version : null;
      try {
        const data = await fetcher();
        if (prewarmPendingVersion === version) {
          prewarmPendingVersion = null;
        }
        apply(version, runtimeModeFromOverview(data), opts?.isActive);
        return data;
      } catch (error) {
        const shouldNotifyPrewarmFailure =
          Boolean(opts?.markPrewarm) &&
          prewarmVersion === version &&
          prewarmPendingVersion === version &&
          version === revision &&
          mounted &&
          !switching &&
          (!opts?.isActive || opts.isActive());
        if (prewarmVersion === version) {
          prewarmVersion = null;
        }
        if (prewarmPendingVersion === version) {
          prewarmPendingVersion = null;
        }
        apply(version, { mode: "", supported: false }, opts?.isActive);
        if (shouldNotifyPrewarmFailure) {
          notifyPrewarmFailure();
        }
        throw error;
      }
    },

    async runModeLoad(fetcher, opts) {
      const version = ++revision;
      prewarmVersion = opts?.markPrewarm ? version : null;
      prewarmPendingVersion = opts?.markPrewarm ? version : null;
      try {
        const data = await fetcher();
        if (prewarmPendingVersion === version) {
          prewarmPendingVersion = null;
        }
        apply(version, data, opts?.isActive);
        return data;
      } catch {
        const shouldNotifyPrewarmFailure =
          Boolean(opts?.markPrewarm) &&
          prewarmVersion === version &&
          prewarmPendingVersion === version &&
          version === revision &&
          mounted &&
          !switching &&
          (!opts?.isActive || opts.isActive());
        if (prewarmVersion === version) {
          prewarmVersion = null;
        }
        if (prewarmPendingVersion === version) {
          prewarmPendingVersion = null;
        }
        apply(version, { mode: "", supported: false }, opts?.isActive);
        if (shouldNotifyPrewarmFailure) {
          notifyPrewarmFailure();
        }
        return null;
      }
    },

    async runModeSwitch(next, switcher) {
      if (switching || next === mode) {
        return { started: false };
      }
      switching = true;
      prewarmVersion = null;
      prewarmPendingVersion = null;
      emitPending(true);
      try {
        const result = await switcher(next);
        emitMode(result.supported ? result.mode : "");
        return { started: true, result };
      } catch (error) {
        return { started: true, error };
      } finally {
        revision++;
        prewarmVersion = null;
        prewarmPendingVersion = null;
        switching = false;
        emitPending(false);
      }
    },
  };
}
