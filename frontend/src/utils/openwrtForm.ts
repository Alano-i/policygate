import type {
  OpenWrtAuthMode,
  OpenWrtKeySource,
  OpenWrtSettingsResponse,
  OpenWrtTestResponse,
} from "../types";

export interface OpenWrtFormState {
  // Editable draft fields
  authMode: OpenWrtAuthMode;
  host: string;
  port: string;
  username: string;
  keySource: OpenWrtKeySource;
  privateKey: string;
  keyPath: string;
  clearPrivateKey: boolean;
  password: string;
  showPassword: boolean;
  clearPassword: boolean;

  // Host key re-trust authorization bound strictly to current mismatch fingerprint
  resetHostKey: boolean;
  mismatchFingerprint: string;
  mismatchOldFingerprint: string;

  // Saved server snapshot (hydrated from GET / PUT / DELETE)
  savedAuthMode: OpenWrtAuthMode;
  savedHost: string;
  savedPort: number;
  savedUsername: string;
  savedKeySource: OpenWrtKeySource;
  savedKeyPath: string;
  hasPrivateKey: boolean;
  keyFingerprint: string;
  hasPassword: boolean;
  hostKeyTrusted: boolean;
  hostKeyFingerprint: string;
  configured: boolean;
  syncedCount: number;

  // Ephemeral test result
  testRes: OpenWrtTestResponse | null;
}

export type OpenWrtFormPatch = Partial<
  Pick<
    OpenWrtFormState,
    | "authMode"
    | "host"
    | "port"
    | "username"
    | "keySource"
    | "privateKey"
    | "keyPath"
    | "clearPrivateKey"
    | "password"
    | "showPassword"
    | "clearPassword"
    | "resetHostKey"
  >
>;

export interface OpenWrtTestPayload {
  auth_mode: OpenWrtAuthMode;
  host: string;
  port: number;
  username: string;
  key_source?: OpenWrtKeySource;
  private_key?: string;
  key_path?: string;
  use_saved_private_key?: boolean;
  password?: string;
  use_saved_password?: boolean;
  trust_host_key?: boolean;
  reset_host_key?: boolean;
  expected_host_key_fingerprint?: string;
}

export interface OpenWrtSavePayload {
  auth_mode: OpenWrtAuthMode;
  host: string;
  port: number;
  username: string;
  key_source?: OpenWrtKeySource;
  private_key?: string;
  key_path?: string;
  clear_private_key?: boolean;
  password?: string;
  clear_password?: boolean;
  reset_host_key?: boolean;
  expected_host_key_fingerprint?: string;
}

export function normalizeOpenWrtAuthMode(raw?: string): OpenWrtAuthMode {
  return raw === "password" ? "password" : "key";
}

export function normalizeOpenWrtKeySource(raw?: string): OpenWrtKeySource {
  if (raw === "managed" || raw === "path") return raw;
  return "pasted";
}

export function normalizeOpenWrtPortNumber(raw?: number): number {
  return typeof raw === "number" && Number.isFinite(raw) && raw >= 1 && raw <= 65535
    ? Math.trunc(raw)
    : 22;
}

export function parseOpenWrtFormPort(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return 22;
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed) || parsed < 1 || parsed > 65535) return null;
  return parsed;
}

export function createEmptyOpenWrtFormState(): OpenWrtFormState {
  return {
    authMode: "key",
    host: "",
    port: "22",
    username: "root",
    keySource: "pasted",
    privateKey: "",
    keyPath: "",
    clearPrivateKey: false,
    password: "",
    showPassword: false,
    clearPassword: false,

    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",

    savedAuthMode: "key",
    savedHost: "",
    savedPort: 22,
    savedUsername: "root",
    savedKeySource: "pasted",
    savedKeyPath: "",
    hasPrivateKey: false,
    keyFingerprint: "",
    hasPassword: false,
    hostKeyTrusted: false,
    hostKeyFingerprint: "",
    configured: false,
    syncedCount: 0,

    testRes: null,
  };
}

/**
 * Hydrates OpenWrt form state from a GET / PUT response while unconditionally
 * wiping draft credentials, visibility toggles, conflict trust flags, and stale test output.
 */
export function hydrateOpenWrtFormFromResponse(
  cfg: OpenWrtSettingsResponse,
  fallback?: { host?: string; username?: string }
): OpenWrtFormState {
  const mode = normalizeOpenWrtAuthMode(cfg.auth_mode);
  const keySource = normalizeOpenWrtKeySource(cfg.key_source);
  const port = normalizeOpenWrtPortNumber(cfg.port);
  const host = cfg.host || fallback?.host || "";
  const username = cfg.username || fallback?.username || "root";
  const keyPath = cfg.key_path || "";

  return {
    authMode: mode,
    host,
    port: String(port),
    username,
    keySource,
    privateKey: "",
    keyPath,
    clearPrivateKey: false,
    password: "",
    showPassword: false,
    clearPassword: false,

    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",

    savedAuthMode: mode,
    savedHost: host,
    savedPort: port,
    savedUsername: username,
    savedKeySource: keySource,
    savedKeyPath: keyPath,
    hasPrivateKey: Boolean(cfg.has_private_key),
    keyFingerprint: cfg.key_fingerprint || "",
    hasPassword: Boolean(cfg.has_password),
    hostKeyTrusted: Boolean(cfg.host_key_trusted),
    hostKeyFingerprint: cfg.host_key_fingerprint || "",
    configured: Boolean(cfg.configured),
    syncedCount: cfg.synced_count || 0,

    testRes: null,
  };
}

export function resetOpenWrtFormAfterDelete(
  res?: Partial<OpenWrtSettingsResponse>
): OpenWrtFormState {
  return {
    ...createEmptyOpenWrtFormState(),
    configured: Boolean(res?.configured),
  };
}

export function isSameOpenWrtTarget(state: OpenWrtFormState): boolean {
  const host = state.host.trim();
  const parsedPort = parseOpenWrtFormPort(state.port);
  const username = state.username.trim() || "root";
  return Boolean(
    host &&
      host === state.savedHost.trim() &&
      parsedPort !== null &&
      parsedPort === state.savedPort &&
      username === (state.savedUsername.trim() || "root")
  );
}

export function resolveEffectiveOpenWrtKeySource(
  state: OpenWrtFormState,
  wizardMode = false
): { keySource: OpenWrtKeySource; keyPath: string } {
  if (!wizardMode) {
    return {
      keySource: state.keySource,
      keyPath: state.keyPath.trim(),
    };
  }
  if (state.privateKey.trim()) {
    return { keySource: "pasted", keyPath: "" };
  }
  if (isSameOpenWrtTarget(state) && state.savedAuthMode === "key") {
    return {
      keySource: state.savedKeySource,
      keyPath: state.savedKeySource === "path" ? state.savedKeyPath.trim() : "",
    };
  }
  return { keySource: "pasted", keyPath: "" };
}

export function clearOpenWrtEphemeralTrustState(state: OpenWrtFormState): OpenWrtFormState {
  return {
    ...state,
    testRes: null,
    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",
  };
}

/**
 * Updates editable OpenWrt form fields. Any change to destination, port,
 * username, auth mode, or key source immediately clears stale test results
 * and host key re-trust authorization.
 */
export function updateOpenWrtFormField(
  state: OpenWrtFormState,
  patch: OpenWrtFormPatch
): OpenWrtFormState {
  const identityChanged =
    (patch.host !== undefined && patch.host !== state.host) ||
    (patch.port !== undefined && patch.port !== state.port) ||
    (patch.username !== undefined && patch.username !== state.username) ||
    (patch.authMode !== undefined && patch.authMode !== state.authMode) ||
    (patch.keySource !== undefined && patch.keySource !== state.keySource);

  let next: OpenWrtFormState = { ...state, ...patch };

  if (identityChanged) {
    next = {
      ...next,
      testRes: null,
      resetHostKey: false,
      mismatchFingerprint: "",
      mismatchOldFingerprint: "",
    };
  }

  if (patch.authMode === "key") {
    next.showPassword = false;
  }

  if (patch.privateKey !== undefined && patch.privateKey && next.clearPrivateKey) {
    next.clearPrivateKey = false;
  }
  if (patch.password !== undefined && patch.password && next.clearPassword) {
    next.clearPassword = false;
  }

  // Never allow arming resetHostKey without an active mismatch fingerprint.
  if (next.resetHostKey && !next.mismatchFingerprint) {
    next.resetHostKey = false;
  }

  return next;
}

export function applyOpenWrtTestResponse(
  state: OpenWrtFormState,
  res: OpenWrtTestResponse
): OpenWrtFormState {
  if (res.ok) {
    return {
      ...state,
      testRes: res,
      resetHostKey: false,
      mismatchFingerprint: "",
      mismatchOldFingerprint: "",
      hostKeyTrusted: res.host_key_fingerprint ? true : state.hostKeyTrusted,
      hostKeyFingerprint: res.host_key_fingerprint || state.hostKeyFingerprint,
    };
  }
  if (res.host_key_mismatch) {
    const oldFp =
      res.old_host_key_fingerprint ||
      (isSameOpenWrtTarget(state) ? state.hostKeyFingerprint : "");
    return {
      ...state,
      testRes: res,
      // Always require a fresh confirmation tick for the newly reported fingerprint.
      resetHostKey: false,
      mismatchFingerprint: res.host_key_fingerprint || "",
      mismatchOldFingerprint: oldFp,
    };
  }
  return {
    ...state,
    testRes: res,
    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",
  };
}

export function canSaveOpenWrtForm(
  state: OpenWrtFormState,
  opts?: { hasManagedKey?: boolean; wizardMode?: boolean }
): boolean {
  const host = state.host.trim();
  const parsedPort = parseOpenWrtFormPort(state.port);
  if (!host || parsedPort === null) return false;
  if (state.resetHostKey && !state.mismatchFingerprint) return false;

  const sameTarget = isSameOpenWrtTarget(state);
  if (state.authMode === "key") {
    const { keySource, keyPath } = resolveEffectiveOpenWrtKeySource(
      state,
      Boolean(opts?.wizardMode)
    );
    if (keySource === "pasted") {
      const canReuse =
        sameTarget &&
        state.hasPrivateKey &&
        state.savedAuthMode === "key" &&
        state.savedKeySource === "pasted" &&
        !state.clearPrivateKey;
      return Boolean(state.privateKey.trim() || canReuse || state.clearPrivateKey);
    }
    if (keySource === "managed") {
      return Boolean(opts?.hasManagedKey);
    }
    return Boolean(keyPath);
  }

  const canReusePassword =
    sameTarget &&
    state.hasPassword &&
    state.savedAuthMode === "password" &&
    !state.clearPassword;
  return Boolean(state.password || canReusePassword || state.clearPassword);
}

export function buildOpenWrtTestPayload(
  state: OpenWrtFormState,
  opts?: { wizardMode?: boolean }
): { payload?: OpenWrtTestPayload; error?: string } {
  const host = state.host.trim();
  if (!host) {
    return { error: "请先填写 OpenWrt 路由器地址" };
  }
  const parsedPort = parseOpenWrtFormPort(state.port);
  if (parsedPort === null) {
    return { error: "SSH 端口必须在 1 到 65535 之间" };
  }
  if (state.resetHostKey && !state.mismatchFingerprint) {
    return { error: "请先执行「测试 OpenWrt」以确认新的 SSH 主机指纹" };
  }

  const username = state.username.trim() || "root";
  const sameTarget = isSameOpenWrtTarget(state);
  const retrustFields =
    state.resetHostKey && state.mismatchFingerprint
      ? {
          reset_host_key: true,
          expected_host_key_fingerprint: state.mismatchFingerprint,
        }
      : {};

  if (state.authMode === "key") {
    const { keySource, keyPath } = resolveEffectiveOpenWrtKeySource(
      state,
      Boolean(opts?.wizardMode)
    );
    return {
      payload: {
        auth_mode: "key",
        host,
        port: parsedPort,
        username,
        key_source: keySource,
        private_key: keySource === "pasted" ? state.privateKey || undefined : undefined,
        key_path: keySource === "path" ? keyPath || undefined : undefined,
        use_saved_private_key:
          keySource === "pasted"
            ? !state.privateKey.trim() &&
              !state.clearPrivateKey &&
              sameTarget &&
              state.hasPrivateKey &&
              state.savedAuthMode === "key" &&
              state.savedKeySource === "pasted"
            : undefined,
        ...retrustFields,
      },
    };
  }

  return {
    payload: {
      auth_mode: "password",
      host,
      port: parsedPort,
      username,
      password: state.password || undefined,
      use_saved_password:
        !state.password &&
        !state.clearPassword &&
        sameTarget &&
        state.hasPassword &&
        state.savedAuthMode === "password",
      ...retrustFields,
    },
  };
}

export function buildOpenWrtSavePayload(
  state: OpenWrtFormState,
  opts?: { hasManagedKey?: boolean; wizardMode?: boolean }
): { payload?: OpenWrtSavePayload; error?: string } {
  const host = state.host.trim();
  if (!host) {
    return { error: "请先填写 OpenWrt 路由器地址" };
  }
  const parsedPort = parseOpenWrtFormPort(state.port);
  if (parsedPort === null) {
    return { error: "SSH 端口必须在 1 到 65535 之间" };
  }
  if (state.resetHostKey && !state.mismatchFingerprint) {
    return { error: "请先执行「测试 OpenWrt」以确认新的 SSH 主机指纹" };
  }

  const username = state.username.trim() || "root";
  const sameTarget = isSameOpenWrtTarget(state);
  const retrustFields =
    state.resetHostKey && state.mismatchFingerprint
      ? {
          reset_host_key: true,
          expected_host_key_fingerprint: state.mismatchFingerprint,
        }
      : {};

  if (state.authMode === "key") {
    const { keySource, keyPath } = resolveEffectiveOpenWrtKeySource(
      state,
      Boolean(opts?.wizardMode)
    );
    if (keySource === "pasted") {
      const canReuse =
        sameTarget &&
        state.hasPrivateKey &&
        state.savedAuthMode === "key" &&
        state.savedKeySource === "pasted" &&
        !state.clearPrivateKey;
      if (!canReuse && !state.clearPrivateKey && !state.privateKey.trim()) {
        return { error: "请粘贴无口令 OpenSSH / PEM 私钥" };
      }
    } else if (keySource === "managed" && !opts?.hasManagedKey) {
      return { error: "尚未生成面板托管 SSH 密钥，请先点击「立即生成托管密钥」后再保存" };
    } else if (keySource === "path" && !keyPath) {
      return { error: "请填写私钥文件的绝对路径" };
    }

    return {
      payload: {
        auth_mode: "key",
        host,
        port: parsedPort,
        username,
        key_source: keySource,
        private_key:
          keySource === "pasted" && !state.clearPrivateKey
            ? state.privateKey || undefined
            : undefined,
        key_path: keySource === "path" ? keyPath : undefined,
        clear_private_key: keySource === "pasted" && state.clearPrivateKey ? true : undefined,
        ...retrustFields,
      },
    };
  }

  const canReusePassword =
    sameTarget &&
    state.hasPassword &&
    state.savedAuthMode === "password" &&
    !state.clearPassword;
  if (!canReusePassword && !state.clearPassword && !state.password) {
    return { error: "请填写 OpenWrt SSH 登录密码" };
  }

  return {
    payload: {
      auth_mode: "password",
      host,
      port: parsedPort,
      username,
      password: !state.clearPassword ? state.password || undefined : undefined,
      clear_password: state.clearPassword ? true : undefined,
      ...retrustFields,
    },
  };
}
