import type { PipelineStep, StructuredDiff, SystemStatus } from "../types";

export const DEFAULT_RECOVERY_DELAYS_MS: readonly number[] = [
  500, 800, 1000, 1200, 1500, 1500, 2000, 2000, 2500, 3000,
];

export const PUBLISH_RECONNECT_DETAIL = "连接瞬断重连中，正在确认发布结果…";

export interface PublishDiffPayload {
  dirty: boolean;
  compile_ok: boolean;
  compile_errors: string[];
  compile_warnings: string[];
  diff: StructuredDiff;
  live: SystemStatus["live"];
  publish_busy?: boolean;
}

export type PublishRecoveryOutcome =
  | {
      status: "committed";
      nextStatus: SystemStatus;
      nextDiff: PublishDiffPayload;
      reloaded: boolean;
    }
  | {
      status: "aborted";
      nextStatus: SystemStatus;
      nextDiff: PublishDiffPayload;
      detail: string;
    }
  | {
      status: "timeout";
      nextStatus?: SystemStatus;
      nextDiff?: PublishDiffPayload;
      detail: string;
    }
  | {
      status: "cancelled";
    };

export function hasEnteredPublishStep5(step: PipelineStep, hasChanges: boolean): boolean {
  if (step.step === 5 && step.status === "running") {
    return true;
  }
  return step.step === 4 && step.status === "ok" && hasChanges && step.detail !== "与线上一致";
}

export async function settlePublishStream<T>(
  run: () => Promise<T>,
  getDelivered: () => T | null
): Promise<T> {
  try {
    return await run();
  } catch (ex) {
    const delivered = getDelivered();
    if (delivered !== null) {
      return delivered;
    }
    throw ex;
  }
}

export function shouldRecoverPublishDisconnect(params: {
  endpoint: "/api/publish/preview" | "/api/publish/apply";
  error: unknown;
  isApiError: boolean;
  receivedResult: boolean;
  enteredStep5: boolean;
}): boolean {
  return (
    params.endpoint === "/api/publish/apply" &&
    !params.isApiError &&
    !params.receivedResult &&
    params.enteredStep5 &&
    params.error !== undefined &&
    params.error !== null
  );
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isGatewaySynced(status: SystemStatus): boolean {
  if (typeof status.gateway_synced === "boolean") {
    return status.gateway_synced;
  }
  return Boolean(status.gateway_sync?.ok && !status.gateway_out_of_sync);
}

export async function waitForPublishRecovery(params: {
  previousCommitSha: string | null;
  expectReload: boolean;
  pollStatus: () => Promise<SystemStatus>;
  pollDiff: () => Promise<PublishDiffPayload>;
  isCancelled?: () => boolean;
  delaysMs?: readonly number[];
  sleep?: (ms: number) => Promise<void>;
}): Promise<PublishRecoveryOutcome> {
  const delays = params.delaysMs ?? DEFAULT_RECOVERY_DELAYS_MS;
  const sleep = params.sleep ?? defaultSleep;
  const isCancelled = params.isCancelled ?? (() => false);

  let lastStatus: SystemStatus | undefined;
  let lastDiff: PublishDiffPayload | undefined;

  for (const delay of delays) {
    if (isCancelled()) return { status: "cancelled" };
    await sleep(delay);
    if (isCancelled()) return { status: "cancelled" };

    let nextStatus: SystemStatus;
    let nextDiff: PublishDiffPayload;
    try {
      [nextStatus, nextDiff] = await Promise.all([params.pollStatus(), params.pollDiff()]);
    } catch {
      continue;
    }

    if (isCancelled()) return { status: "cancelled" };
    lastStatus = nextStatus;
    lastDiff = nextDiff;

    if (nextStatus.publish_busy === true) {
      continue;
    }

    const nextSha = nextStatus.live?.commit_sha ?? null;
    if (nextSha && nextSha !== params.previousCommitSha) {
      return {
        status: "committed",
        nextStatus,
        nextDiff,
        reloaded: params.expectReload && isGatewaySynced(nextStatus),
      };
    }

    if (nextStatus.publish_busy === false && nextSha === params.previousCommitSha) {
      return {
        status: "aborted",
        nextStatus,
        nextDiff,
        detail: "发布未生效，请检查网关状态或重试预演发布",
      };
    }
  }

  return {
    status: "timeout",
    nextStatus: lastStatus,
    nextDiff: lastDiff,
    detail: "连接中断后未能确认新版本落盘，请刷新状态或查看发布历史",
  };
}
