import type {
  ASUSAuthMode,
  ASUSKeySource,
  ASUSSettingsResponse,
  ASUSTestResponse,
} from "../types";

export interface ASUSFormState {
  // Editable draft fields
  authMode: ASUSAuthMode;
  host: string;
  port: string;
  username: string;
  keySource: ASUSKeySource;
  privateKey: string;
  keyPath: string;
  clearPrivateKey: boolean;
  password: string;
  showPassword: boolean;
  clearPassword: boolean;
  verifySsl: boolean;

  // Host key re-trust authorization bound strictly to current mismatch fingerprint
  resetHostKey: boolean;
  mismatchFingerprint: string;
  mismatchOldFingerprint: string;

  // Saved server snapshot (hydrated from GET / PUT / DELETE)
  savedAuthMode: ASUSAuthMode;
  savedHost: string;
  savedPort: number;
  savedUsername: string;
  savedKeySource: ASUSKeySource;
  savedKeyPath: string;
  savedVerifySsl: boolean;
  hasPrivateKey: boolean;
  keyFingerprint: string;
  hasPassword: boolean;
  hostKeyTrusted: boolean;
  hostKeyFingerprint: string;
  configured: boolean;
  routerModel: string;
  onlineCount: number;
  syncedCount: number;

  // Ephemeral test result
  testRes: ASUSTestResponse | null;
}

export type ASUSFormPatch = Partial<
  Pick<
    ASUSFormState,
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
    | "verifySsl"
    | "resetHostKey"
  >
>;

export interface ASUSTestPayload {
  auth_mode: ASUSAuthMode;
  host: string;
  port?: number;
  username: string;
  key_source?: ASUSKeySource;
  private_key?: string;
  key_path?: string;
  use_saved_private_key?: boolean;
  password?: string;
  use_saved_password?: boolean;
  verify_ssl?: boolean;
  trust_host_key?: boolean;
  reset_host_key?: boolean;
  expected_host_key_fingerprint?: string;
}

export interface ASUSSavePayload {
  auth_mode: ASUSAuthMode;
  host: string;
  port?: number;
  username: string;
  key_source?: ASUSKeySource;
  private_key?: string;
  key_path?: string;
  clear_private_key?: boolean;
  password?: string;
  clear_password?: boolean;
  verify_ssl?: boolean;
  reset_host_key?: boolean;
  expected_host_key_fingerprint?: string;
}

export function normalizeASUSAuthMode(raw?: string): ASUSAuthMode {
  if (raw === "http") return "http";
  return raw === "password" ? "password" : "key";
}

export function normalizeASUSHTTPHost(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  if (trimmed.includes("://")) {
    return trimmed.replace(/^[a-zA-Z]+:\/\//, (prefix) => prefix.toLowerCase());
  }
  const colonCount = (trimmed.match(/:/g) || []).length;
  if (colonCount > 1 && !trimmed.startsWith("[")) {
    return `http://[${trimmed}]`;
  }
  return `http://${trimmed}`;
}

export function normalizeASUSKeySource(raw?: string): ASUSKeySource {
  if (raw === "managed" || raw === "path") return raw;
  return "pasted";
}

export function normalizeASUSPortNumber(raw?: number): number {
  return typeof raw === "number" && Number.isFinite(raw) && raw >= 1 && raw <= 65535
    ? Math.trunc(raw)
    : 22;
}

export function parseASUSFormPort(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return 22;
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed) || parsed < 1 || parsed > 65535) return null;
  return parsed;
}

export function createEmptyASUSFormState(): ASUSFormState {
  return {
    authMode: "key",
    host: "",
    port: "22",
    username: "admin",
    keySource: "pasted",
    privateKey: "",
    keyPath: "",
    clearPrivateKey: false,
    password: "",
    showPassword: false,
    clearPassword: false,
    verifySsl: false,

    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",

    savedAuthMode: "key",
    savedHost: "",
    savedPort: 22,
    savedUsername: "admin",
    savedKeySource: "pasted",
    savedKeyPath: "",
    savedVerifySsl: false,
    hasPrivateKey: false,
    keyFingerprint: "",
    hasPassword: false,
    hostKeyTrusted: false,
    hostKeyFingerprint: "",
    configured: false,
    routerModel: "",
    onlineCount: 0,
    syncedCount: 0,

    testRes: null,
  };
}

/**
 * Hydrates ASUS router form state from a GET / PUT response while unconditionally
 * wiping draft credentials, visibility toggles, conflict trust flags, and stale test output.
 */
export function hydrateASUSFormFromResponse(
  cfg: ASUSSettingsResponse,
  fallback?: { host?: string; username?: string }
): ASUSFormState {
  const mode = normalizeASUSAuthMode(cfg.auth_mode);
  const keySource = normalizeASUSKeySource(cfg.key_source);
  const port = normalizeASUSPortNumber(cfg.port);
  const host = cfg.host || fallback?.host || "";
  const username = cfg.username || fallback?.username || "admin";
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
    verifySsl: Boolean(cfg.verify_ssl),

    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",

    savedAuthMode: mode,
    savedHost: host,
    savedPort: port,
    savedUsername: username,
    savedKeySource: keySource,
    savedKeyPath: keyPath,
    savedVerifySsl: Boolean(cfg.verify_ssl),
    hasPrivateKey: Boolean(cfg.has_private_key),
    keyFingerprint: cfg.key_fingerprint || "",
    hasPassword: Boolean(cfg.has_password),
    hostKeyTrusted: Boolean(cfg.host_key_trusted),
    hostKeyFingerprint: cfg.host_key_fingerprint || "",
    configured: Boolean(cfg.configured),
    routerModel: cfg.router_model || "",
    onlineCount: cfg.online_count || 0,
    syncedCount: cfg.synced_count || 0,

    testRes: null,
  };
}

export function resetASUSFormAfterDelete(
  res?: Partial<ASUSSettingsResponse>
): ASUSFormState {
  return {
    ...createEmptyASUSFormState(),
    configured: Boolean(res?.configured),
  };
}

export function isSameASUSTarget(state: ASUSFormState): boolean {
  const username = state.username.trim() || "admin";
  const savedUsername = state.savedUsername.trim() || "admin";
  if (state.authMode === "http") {
    const host = normalizeASUSHTTPHost(state.host);
    const savedHost = normalizeASUSHTTPHost(state.savedHost);
    return Boolean(host && host === savedHost && username === savedUsername);
  }
  const host = state.host.trim();
  const parsedPort = parseASUSFormPort(state.port);
  return Boolean(
    host &&
      host === state.savedHost.trim() &&
      parsedPort !== null &&
      parsedPort === state.savedPort &&
      username === savedUsername
  );
}

export function resolveEffectiveASUSKeySource(
  state: ASUSFormState,
  wizardMode = false
): { keySource: ASUSKeySource; keyPath: string } {
  if (!wizardMode) {
    return {
      keySource: state.keySource,
      keyPath: state.keyPath.trim(),
    };
  }
  if (state.privateKey.trim()) {
    return { keySource: "pasted", keyPath: "" };
  }
  if (isSameASUSTarget(state) && state.savedAuthMode === "key") {
    return {
      keySource: state.savedKeySource,
      keyPath: state.savedKeySource === "path" ? state.savedKeyPath.trim() : "",
    };
  }
  return { keySource: "pasted", keyPath: "" };
}

export function clearASUSEphemeralTrustState(state: ASUSFormState): ASUSFormState {
  return {
    ...state,
    testRes: null,
    resetHostKey: false,
    mismatchFingerprint: "",
    mismatchOldFingerprint: "",
  };
}

/**
 * Updates editable ASUS router form fields. Any change to destination, port,
 * username, auth mode, or key source immediately clears stale test results
 * and host key re-trust authorization.
 */
export function updateASUSFormField(
  state: ASUSFormState,
  patch: ASUSFormPatch
): ASUSFormState {
  const identityChanged =
    (patch.host !== undefined && patch.host !== state.host) ||
    (patch.port !== undefined && patch.port !== state.port) ||
    (patch.username !== undefined && patch.username !== state.username) ||
    (patch.authMode !== undefined && patch.authMode !== state.authMode) ||
    (patch.keySource !== undefined && patch.keySource !== state.keySource) ||
    (patch.verifySsl !== undefined && patch.verifySsl !== state.verifySsl);

  let next: ASUSFormState = { ...state, ...patch };

  if (identityChanged) {
    next = {
      ...next,
      testRes: null,
      resetHostKey: false,
      mismatchFingerprint: "",
      mismatchOldFingerprint: "",
    };
  }

  if (patch.authMode !== undefined && patch.authMode !== state.authMode) {
    next.showPassword = false;
    next.clearPassword = false;
    next.clearPrivateKey = false;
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

export function applyASUSTestResponse(
  state: ASUSFormState,
  res: ASUSTestResponse
): ASUSFormState {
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
      (isSameASUSTarget(state) ? state.hostKeyFingerprint : "");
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

export function canSaveASUSForm(
  state: ASUSFormState,
  opts?: { hasManagedKey?: boolean; wizardMode?: boolean }
): boolean {
  const host = state.host.trim();
  if (!host) return false;
  const sameTarget = isSameASUSTarget(state);
  if (state.authMode === "http") {
    const canReusePassword =
      sameTarget &&
      state.hasPassword &&
      state.savedAuthMode === "http" &&
      !state.clearPassword;
    return Boolean(state.password || canReusePassword || state.clearPassword);
  }
  const parsedPort = parseASUSFormPort(state.port);
  if (parsedPort === null) return false;
  if (state.resetHostKey && !state.mismatchFingerprint) return false;

  if (state.authMode === "key") {
    const { keySource, keyPath } = resolveEffectiveASUSKeySource(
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

export function buildASUSTestPayload(
  state: ASUSFormState,
  opts?: { wizardMode?: boolean }
): { payload?: ASUSTestPayload; error?: string } {
  const host = state.host.trim();
  if (!host) {
    return { error: "请先填写华硕路由器地址" };
  }
  const username = state.username.trim() || "admin";
  const sameTarget = isSameASUSTarget(state);

  if (state.authMode === "http") {
    return {
      payload: {
        auth_mode: "http",
        host,
        username,
        verify_ssl: state.verifySsl,
        password: state.password || undefined,
        use_saved_password:
          !state.password &&
          !state.clearPassword &&
          sameTarget &&
          state.hasPassword &&
          state.savedAuthMode === "http",
      },
    };
  }

  const parsedPort = parseASUSFormPort(state.port);
  if (parsedPort === null) {
    return { error: "SSH 端口必须在 1 到 65535 之间" };
  }
  if (state.resetHostKey && !state.mismatchFingerprint) {
    return { error: "请先执行「测试华硕路由器」以确认新的 SSH 主机指纹" };
  }

  const retrustFields =
    state.resetHostKey && state.mismatchFingerprint
      ? {
          reset_host_key: true,
          expected_host_key_fingerprint: state.mismatchFingerprint,
        }
      : {};

  if (state.authMode === "key") {
    const { keySource, keyPath } = resolveEffectiveASUSKeySource(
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

export function buildASUSSavePayload(
  state: ASUSFormState,
  opts?: { hasManagedKey?: boolean; wizardMode?: boolean }
): { payload?: ASUSSavePayload; error?: string } {
  const host = state.host.trim();
  if (!host) {
    return { error: "请先填写华硕路由器地址" };
  }
  const username = state.username.trim() || "admin";
  const sameTarget = isSameASUSTarget(state);

  if (state.authMode === "http") {
    const canReusePassword =
      sameTarget &&
      state.hasPassword &&
      state.savedAuthMode === "http" &&
      !state.clearPassword;
    if (!canReusePassword && !state.clearPassword && !state.password) {
      return { error: "请填写华硕路由器 WebUI 登录密码" };
    }
    return {
      payload: {
        auth_mode: "http",
        host,
        username,
        verify_ssl: state.verifySsl,
        password: !state.clearPassword ? state.password || undefined : undefined,
        clear_password: state.clearPassword ? true : undefined,
      },
    };
  }

  const parsedPort = parseASUSFormPort(state.port);
  if (parsedPort === null) {
    return { error: "SSH 端口必须在 1 到 65535 之间" };
  }
  if (state.resetHostKey && !state.mismatchFingerprint) {
    return { error: "请先执行「测试华硕路由器」以确认新的 SSH 主机指纹" };
  }

  const retrustFields =
    state.resetHostKey && state.mismatchFingerprint
      ? {
          reset_host_key: true,
          expected_host_key_fingerprint: state.mismatchFingerprint,
        }
      : {};

  if (state.authMode === "key") {
    const { keySource, keyPath } = resolveEffectiveASUSKeySource(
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
    return { error: "请填写华硕路由器 SSH 登录密码" };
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
