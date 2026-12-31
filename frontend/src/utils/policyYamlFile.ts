export const POLICY_YAML_MAX_BYTES = 2 * 1024 * 1024;
export const POLICY_YAML_FILENAME = "policy.yaml";
export const POLICY_YAML_ACCEPT = ".yaml,.yml,text/yaml,text/plain";
export const POLICY_YAML_IMPORT_TOAST = "已载入 policy.yaml 到编辑区，确认无误后请点击「保存 YAML 草稿」";

export interface PolicyYamlFileLike {
  name?: string;
  size: number;
  arrayBuffer: () => Promise<ArrayBuffer>;
}

export function validatePolicyYamlFileMeta(file: { name?: string; size: number }): void {
  if (!file || typeof file.size !== "number" || file.size <= 0) {
    throw new Error("所选文件为空，请选择非空的 policy.yaml 文件");
  }
  if (file.size > POLICY_YAML_MAX_BYTES) {
    throw new Error("policy.yaml 文件不能超过 2 MiB");
  }
}

export function validatePolicyYamlText(text: string): string {
  const normalized = text.startsWith("\uFEFF") ? text.slice(1) : text;
  if (normalized.trim().length === 0) {
    throw new Error("文件内容为空，无法导入");
  }
  for (let i = 0; i < normalized.length; i += 1) {
    const code = normalized.charCodeAt(i);
    if (
      code === 0x00 ||
      (code >= 0x01 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f)
    ) {
      throw new Error("文件包含不可读的二进制控制字符，请选择纯文本 YAML 文件");
    }
  }
  return normalized;
}

export function decodePolicyYamlBytes(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) {
    throw new Error("所选文件为空，请选择非空的 policy.yaml 文件");
  }
  if (bytes.byteLength > POLICY_YAML_MAX_BYTES) {
    throw new Error("policy.yaml 文件不能超过 2 MiB");
  }
  for (let i = 0; i < bytes.byteLength; i += 1) {
    if (bytes[i] === 0x00) {
      throw new Error("文件包含不可读的二进制内容，请选择纯文本 YAML 文件");
    }
  }
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Error("文件不是有效的 UTF-8 文本，无法导入");
  }
  return validatePolicyYamlText(decoded);
}

export async function readPolicyYamlImportFile(file: PolicyYamlFileLike): Promise<string> {
  validatePolicyYamlFileMeta(file);
  const buffer = await file.arrayBuffer();
  return decodePolicyYamlBytes(new Uint8Array(buffer));
}

export interface YamlDraftTokenRef {
  current: number;
}

export function bumpYamlDraftToken(ref: YamlDraftTokenRef): number {
  ref.current += 1;
  return ref.current;
}

export async function loadLatestPolicyYamlImport(
  file: PolicyYamlFileLike,
  tokenRef: YamlDraftTokenRef,
  isMounted: () => boolean,
  onLoaded: (text: string) => void,
  onError: (message: string) => void
): Promise<boolean> {
  const token = bumpYamlDraftToken(tokenRef);
  try {
    const nextText = await readPolicyYamlImportFile(file);
    if (!isMounted() || tokenRef.current !== token) {
      return false;
    }
    onLoaded(nextText);
    return true;
  } catch (ex) {
    if (!isMounted() || tokenRef.current !== token) {
      return false;
    }
    onError(ex instanceof Error ? ex.message : String(ex));
    return false;
  }
}

export interface PolicyYamlExportEnv {
  BlobCtor?: typeof Blob;
  urlApi?: Pick<typeof URL, "createObjectURL" | "revokeObjectURL">;
  documentRef?: {
    createElement: (tag: "a") => { href: string; download: string; click: () => void };
  };
  scheduleRevoke?: (fn: () => void, delayMs: number) => unknown;
}

export function exportPolicyYamlText(
  yamlText: string,
  filename = POLICY_YAML_FILENAME,
  env: PolicyYamlExportEnv = {}
): void {
  const BlobCtor = env.BlobCtor ?? Blob;
  const urlApi = env.urlApi ?? URL;
  const scheduleRevoke =
    env.scheduleRevoke ??
    ((fn: () => void, delayMs: number) => {
      if (typeof window !== "undefined" && typeof window.setTimeout === "function") {
        window.setTimeout(fn, delayMs);
      } else {
        setTimeout(fn, delayMs);
      }
    });

  const blob = new BlobCtor([yamlText], { type: "text/yaml;charset=utf-8" });
  const href = urlApi.createObjectURL(blob);
  try {
    const link = env.documentRef ? env.documentRef.createElement("a") : document.createElement("a");
    link.href = href;
    link.download = filename;
    link.click();
    scheduleRevoke(() => urlApi.revokeObjectURL(href), 1000);
  } catch (err) {
    urlApi.revokeObjectURL(href);
    throw err;
  }
}
