export const snapshotLimit = 5 * 1024 * 1024;

export interface BackupPreview {
  valid: true;
  exported_at: string;
  policygate_version: string;
  include_secrets: boolean;
  file_count: number;
  files: Array<{ path: string; is_secret: boolean; size_bytes: number; exists_locally: boolean }>;
  summary: { rules: number; groups: number; nodes: number; subscriptions: number; dns_rewrites: number };
}

export function checkSnapshotFile(file: { name: string; size: number }) {
  if (!/\.json$/i.test(file.name) || !file.size) throw new Error("请选择非空的 JSON 快照");
  if (file.size > snapshotLimit) throw new Error("快照不能超过 5 MiB");
}

// Retain the exact validated JSON. Never copy credentials into UI state fields or storage.
export function restoreBody(bundle: string, restoreSecrets: boolean) {
  const body = JSON.stringify({ bundle: JSON.parse(bundle), restore_secrets: restoreSecrets, preserve_auth: true });
  if (new TextEncoder().encode(body).length > snapshotLimit) throw new Error("恢复请求不能超过 5 MiB");
  return body;
}

export function restoreCount(preview: BackupPreview, restoreSecrets: boolean) {
  return preview.files.filter(file =>
    !file.is_secret || (restoreSecrets && file.path !== "secrets/tokens.json")
  ).length;
}
