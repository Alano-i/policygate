import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Clock,
  Cloud,
  Copy,
  FileKey,
  Globe,
  Info,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  Radar,
  RefreshCw,
  Rocket,
  Router,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Wrench,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
import { Modal } from "./Modal";
import { SmoothCollapse } from "./SmoothCollapse";
import { useToast } from "./ToastProvider";
import type {
  DeviceConfig,
  GatewayCapabilitiesResponse,
  ManagedVerifyProviderResponse,
  RemoteAccessACMEEnvironment,
  RemoteAccessDDNSIpSource,
  RemoteAccessDNSCredentialsSummary,
  RemoteAccessDNSProvider,
  RemoteAccessFamily,
  RemoteAccessGrantView,
  RemoteAccessLegacyImportResponse,
  RemoteAccessMode,
  RemoteAccessProbeResponse,
  RemoteAccessProtocol,
  RemoteAccessStateResponse,
  RemoteAccessTarget,
  RemoteAccessTokenRecord,
  RemoteAccessUnifiWanItem,
} from "../types";
import { copyToClipboard } from "../utils/settingsMeta";
import {
  CERT_SOURCE_MOUNT_DIR,
  COMPOSE_CERT_MOUNT_SNIPPET,
  DDNS_TTL_DEFAULT,
  DDNS_TTL_MAX,
  DDNS_TTL_MIN,
  DNS_PROVIDER_OPTIONS,
  REMOTE_ACCESS_ERROR_LABELS,
  applyDirectManagedSlicePatch,
  applyLegacyTakeoverToDraft,
  buildLocalPortForwardingGuide,
  buildManagedDNSCredentialsPayload,
  buildRemoteAccessUpdatePayload,
  clearOneTimeTokenRevealState,
  computeRemoteAccessDraftFingerprint,
  computeRemoteAccessStatusBadges,
  createDefaultEndpointDraft,
  createOneTimeTokenRevealState,
  emptyDNSCredentialInputs,
  emptyDdnsTakeoverConfirmMap,
  emptyLegacyTakeover,
  evaluateAcmeEnvStatus,
  evaluateCertBadge,
  evaluateCheckSnapshotState,
  evaluateDdnsFamilyStatus,
  evaluateDdnsTakeoverGuard,
  evaluateUnifiWanOption,
  formatBlockingReasonGuide,
  formatConflictBanner,
  getDnsProviderLabel,
  getDnsProviderSpec,
  getProtocolOptions,
  getSubmittedDNSSecrets,
  isDdnsTakeoverConfirmed,
  mergeRemoteAccessSideRefresh,
  normalizeDdnsIpSource,
  normalizeFamiliesList,
  normalizeUnifiWanKey,
  parseAllowedGatewayPortsInput,
  parseRemoteAccessError,
  reconcileDdnsTakeoverConfirmMap,
  reconcileDnsCredentialInputsOnModeChange,
  reconcileDnsCredentialInputsOnProviderSync,
  reconcileDnsCredentialsOnRemoteRefresh,
  reconcilePostCheckState,
  resolveAnyTLSCapability,
  resolveExitDomainCapability,
  resolvePolicyDeviceTargets,
  resolveQuicCapability,
  stateToRemoteAccessDraft,
  validateAcmeEmailClient,
  validateDdnsTakeoverSubmission,
  validateExplicitBindAddress,
  validateFqdnClient,
  type BadgeTone,
  type BoundCheckSnapshot,
  type DdnsTakeoverConfirmMap,
  type DirectManagedSlicePatch,
  type ManagedDNSCredentialInputs,
  type OneTimeTokenRevealState,
  type RemoteAccessEndpointDraft,
  type RemoteAccessFormDraft,
} from "../utils/remoteAccess";

export interface RemoteAccessCardProps {
  sectionTitle?: string;
  kernelCaps: GatewayCapabilitiesResponse | null;
  subBaseUrl?: string;
  gatewayHostHint?: string;
  policyDevices?: Record<string, DeviceConfig>;
  refreshSignal?: number;
  onSettingsChanged?: () => void | Promise<void>;
  onGoPublish?: () => void;
}

function toneStyles(tone: BadgeTone): { bg: string; fg: string; border: string } {
  switch (tone) {
    case "ok":
      return { bg: "var(--good-soft)", fg: "var(--good-ink)", border: "var(--good)" };
    case "warn":
      return { bg: "var(--warning-soft)", fg: "var(--warning-ink)", border: "var(--warning)" };
    case "error":
      return { bg: "var(--critical-soft)", fg: "var(--critical-ink)", border: "var(--critical)" };
    case "accent":
      return { bg: "var(--accent-soft)", fg: "var(--accent)", border: "var(--accent)" };
    default:
      return { bg: "var(--chip)", fg: "var(--text-secondary)", border: "var(--border)" };
  }
}

function formatDateTimeShort(iso?: string | null): string {
  if (!iso) return "-";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function formatExpiryBadge(expiresAt?: string | null): { text: string; tone: BadgeTone } {
  if (!expiresAt) return { text: "长期有效", tone: "neutral" };
  const ts = Date.parse(expiresAt);
  if (Number.isNaN(ts)) return { text: expiresAt, tone: "neutral" };
  const days = Math.ceil((ts - Date.now()) / 86400000);
  if (days <= 0) return { text: "已过期", tone: "error" };
  if (days <= 7) return { text: `剩余 ${days} 天`, tone: "error" };
  if (days <= 30) return { text: `剩余 ${days} 天`, tone: "warn" };
  return { text: `剩余 ${days} 天`, tone: "ok" };
}

export function RemoteAccessCard({
  sectionTitle = "远程接入（回家入站）",
  kernelCaps,
  subBaseUrl = "",
  gatewayHostHint = "",
  policyDevices: policyDevicesProp,
  refreshSignal = 0,
  onSettingsChanged,
  onGoPublish,
}: RemoteAccessCardProps) {
  const { flash } = useToast();

  const [loading, setLoading] = useState(true);
  const [state, setState] = useState<RemoteAccessStateResponse | null>(null);
  const [form, setForm] = useState<RemoteAccessFormDraft | null>(null);
  // Strictly bind optimistic concurrency headers (expected_revision / If-Match) to the loaded/saved form snapshot.
  const [formRevision, setFormRevision] = useState<number | null>(null);
  const [formEtag, setFormEtag] = useState<string>("");
  const [savedFingerprint, setSavedFingerprint] = useState<string>("");
  const [remoteDraftRevision, setRemoteDraftRevision] = useState<number | null>(null);
  const [failClosedLock, setFailClosedLock] = useState<{
    message: string;
    emergencyDisablePath?: string;
  } | null>(null);
  const [loadError, setLoadError] = useState("");
  const [devicesMap, setDevicesMap] = useState<Record<string, DeviceConfig>>(policyDevicesProp || {});

  const [legacyImport, setLegacyImport] = useState<RemoteAccessLegacyImportResponse | null>(null);
  const [dismissedLegacy, setDismissedLegacy] = useState(false);

  const [expanded, setExpanded] = useState(false);
  const [advancedOpenByIdx, setAdvancedOpenByIdx] = useState<Record<number, boolean>>({});
  const [validationErrors, setValidationErrors] = useState<string[]>([]);
  const [endpointErrors, setEndpointErrors] = useState<Record<number, string[]>>({});
  const [conflictBanner, setConflictBanner] = useState("");

  // Action states
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [boundCheck, setBoundCheck] = useState<BoundCheckSnapshot | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeEndpointId, setProbeEndpointId] = useState("");
  const [probeResult, setProbeResult] = useState<RemoteAccessProbeResponse | null>(null);

  // Secondary confirmation for lan_direct_exit
  const [exitConfirmIdx, setExitConfirmIdx] = useState<number | null>(null);
  const [exitConfirmChecked, setExitConfirmChecked] = useState(false);

  // Device token issuance & revocation
  const [issuingGrantId, setIssuingGrantId] = useState<string | null>(null);
  const [issueTargetByGrant, setIssueTargetByGrant] = useState<Record<string, RemoteAccessTarget>>({});
  const [issueDaysByGrant, setIssueDaysByGrant] = useState<Record<string, number>>({});
  const [revokingGrantId, setRevokingGrantId] = useState<string | null>(null);
  const [revokingTokenId, setRevokingTokenId] = useState<string | null>(null);

  // One-time plaintext token modal (strictly in-memory; NEVER persisted, URL-embedded, or toasted)
  const [oneTimeReveal, setOneTimeReveal] = useState<OneTimeTokenRevealState | null>(null);
  const [modalCopied, setModalCopied] = useState<"" | "token" | "url" | "header">("");

  const [copiedSnippet, setCopiedSnippet] = useState<"" | "compose" | "guide">("");

  // Mode B Step 1: Write-only DNS provider credentials & read-only verify preview
  const [dnsProvider, setDnsProvider] = useState<RemoteAccessDNSProvider>("cloudflare");
  const [dnsCredInputs, setDnsCredInputs] = useState<ManagedDNSCredentialInputs>(() => emptyDNSCredentialInputs());
  const [savingDnsCreds, setSavingDnsCreds] = useState(false);
  const [clearingDnsCreds, setClearingDnsCreds] = useState(false);
  const [clearCredsModalOpen, setClearCredsModalOpen] = useState(false);
  const [verifyingProvider, setVerifyingProvider] = useState(false);
  const [dnsActionError, setDnsActionError] = useState("");
  const [verifyPreview, setVerifyPreview] = useState<ManagedVerifyProviderResponse | null>(null);

  // Mode B Step 2 & Step 3: ACME DNS-01 issuance, renewal & TXT cleanup
  const [acmeTosAccepted, setAcmeTosAccepted] = useState(false);
  const [acmeContactEmail, setAcmeContactEmail] = useState("");
  const [issuingAcmeEnv, setIssuingAcmeEnv] = useState<"" | RemoteAccessACMEEnvironment>("");
  const [renewingAcme, setRenewingAcme] = useState(false);
  const [cleaningTxt, setCleaningTxt] = useState(false);
  const [acmeActionError, setAcmeActionError] = useState("");
  const [showStagingDetails, setShowStagingDetails] = useState(false);

  // Mode B Step 4: Anti-pollution DDNS sync & conflict-fingerprint-bound explicit takeover confirmation
  const [syncingDdns, setSyncingDdns] = useState(false);
  const [ddnsActionError, setDdnsActionError] = useState("");
  const [takeoverConfirmByFamily, setTakeoverConfirmByFamily] = useState<DdnsTakeoverConfirmMap>(() =>
    emptyDdnsTakeoverConfirmMap()
  );
  // Mode B Step 4 (Progressive Disclosure): Optional UniFi gateway WAN selector
  const [unifiWans, setUnifiWans] = useState<RemoteAccessUnifiWanItem[]>([]);
  const [unifiDeviceName, setUnifiDeviceName] = useState("");
  const [loadingUnifiWans, setLoadingUnifiWans] = useState(false);
  const [unifiWansError, setUnifiWansError] = useState("");
  const [unifiWansLoadedOnce, setUnifiWansLoadedOnce] = useState(false);
  const lastRemoteDnsProviderRef = useRef<RemoteAccessDNSProvider | null>(null);

  // Sync policyDevices prop when provided
  useEffect(() => {
    if (policyDevicesProp) {
      setDevicesMap(policyDevicesProp);
    }
  }, [policyDevicesProp]);

  // Clear one-time plaintext token & write-only DNS credential inputs immediately on unmount / navigation away
  useEffect(() => {
    return () => {
      setOneTimeReveal(clearOneTimeTokenRevealState());
      setDnsCredInputs(emptyDNSCredentialInputs());
    };
  }, []);

  const closeOneTimeReveal = useCallback(() => {
    setOneTimeReveal(clearOneTimeTokenRevealState());
    setModalCopied("");
  }, []);

  useEffect(() => {
    if (!oneTimeReveal) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        closeOneTimeReveal();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [oneTimeReveal, closeOneTimeReveal]);

  // Unified remote DNS provider reconciliation across EVERY remote state merge path
  // (initial load, reload, draft save, post-check accepted/drifted, side-operation refresh).
  const syncRemoteDnsProviderState = useCallback(
    (
      remoteSummary: RemoteAccessDNSCredentialsSummary | null | undefined,
      opts?: { forceClearOnReload?: boolean; nextMode?: RemoteAccessMode | null }
    ) => {
      const prevLast = lastRemoteDnsProviderRef.current;
      const probe = reconcileDnsCredentialsOnRemoteRefresh({
        prevLastRemoteProvider: prevLast,
        remoteSummary,
        currentSelectedProvider: "cloudflare",
        currentInputs: emptyDNSCredentialInputs(),
        forceClearOnReload: opts?.forceClearOnReload,
        nextMode: opts?.nextMode,
      });
      lastRemoteDnsProviderRef.current = probe.nextLastRemoteProvider;
      setDnsProvider((curProvider) =>
        reconcileDnsCredentialsOnRemoteRefresh({
          prevLastRemoteProvider: prevLast,
          remoteSummary,
          currentSelectedProvider: curProvider,
          currentInputs: emptyDNSCredentialInputs(),
          forceClearOnReload: opts?.forceClearOnReload,
          nextMode: opts?.nextMode,
        }).nextSelectedProvider
      );
      if (probe.cleared) {
        setDnsCredInputs(emptyDNSCredentialInputs());
      }
    },
    []
  );

  const loadRemoteAccessState = useCallback(
    async (opts?: { preserveExpanded?: boolean }) => {
      setLoading(true);
      setLoadError("");
      setFailClosedLock(null);
      try {
        const [raRes, legacyRes] = await Promise.all([
          api.getRemoteAccess(true),
          api.getLegacyRemoteAccessImport().catch(() => null),
        ]);
        const nextForm = stateToRemoteAccessDraft(raRes);
        const rev = raRes.draft.revision;
        setState(raRes);
        setForm(nextForm);
        setFormRevision(rev);
        setFormEtag(raRes.etag || `"${rev}"`);
        setRemoteDraftRevision(rev);
        setSavedFingerprint(computeRemoteAccessDraftFingerprint(nextForm, rev));
        setBoundCheck(null);
        setConflictBanner("");
        setValidationErrors([]);
        setEndpointErrors({});
        setDnsActionError("");
        setAcmeActionError("");
        setDdnsActionError("");
        setUnifiWansError("");
        setUnifiWansLoadedOnce(false);
        setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
        syncRemoteDnsProviderState(raRes.dns_credentials_summary, {
          forceClearOnReload: true,
          nextMode: nextForm.mode,
        });
        if (raRes.acme_status?.production?.has_account || raRes.acme_status?.staging?.has_account) {
          setAcmeTosAccepted(true);
        }
        if (legacyRes) {
          setLegacyImport(legacyRes);
        }
        if (raRes.active.enabled && raRes.active.endpoints.length > 0) {
          setProbeEndpointId((prev) =>
            prev && raRes.active.endpoints.some((e) => e.id === prev)
              ? prev
              : raRes.active.endpoints[0].id
          );
        } else {
          setProbeEndpointId("");
        }
        if (!opts?.preserveExpanded) {
          setExpanded(
            Boolean(
              raRes.draft.enabled ||
                raRes.active.enabled ||
                raRes.needs_cert_source ||
                raRes.draft.mode === "managed"
            )
          );
        }

        // Load policy devices if parent didn't pass them
        if (!policyDevicesProp) {
          try {
            const nodesRes = await api.listNodes();
            setDevicesMap(nodesRes.devices || {});
          } catch {
            // non-fatal
          }
        }
      } catch (err) {
        const parsed = parseRemoteAccessError(err);
        if (parsed.isFailClosedLocked) {
          setFailClosedLock({
            message: parsed.message,
            emergencyDisablePath: parsed.emergencyDisablePath,
          });
        } else {
          setLoadError(parsed.message);
        }
      } finally {
        setLoading(false);
      }
    },
    [policyDevicesProp, syncRemoteDnsProviderState]
  );

  useEffect(() => {
    void loadRemoteAccessState({ preserveExpanded: refreshSignal > 0 });
  }, [loadRemoteAccessState, refreshSignal]);

  const currentFingerprint = useMemo(
    () => computeRemoteAccessDraftFingerprint(form, formRevision),
    [form, formRevision]
  );

  const isFormDirty = Boolean(form && savedFingerprint && currentFingerprint !== savedFingerprint);

  const hasRemoteDriftOrConflict = Boolean(
    conflictBanner ||
      (remoteDraftRevision !== null && formRevision !== null && remoteDraftRevision !== formRevision)
  );

  const evaluatedCheck = useMemo(
    () =>
      evaluateCheckSnapshotState(boundCheck, currentFingerprint, formRevision, savedFingerprint, {
        remoteRevision: remoteDraftRevision,
        hasConflict: Boolean(conflictBanner),
      }),
    [boundCheck, currentFingerprint, formRevision, savedFingerprint, remoteDraftRevision, conflictBanner]
  );

  const freshCheckResult = evaluatedCheck.freshResult;

  const quicCap = useMemo(
    () =>
      resolveQuicCapability({
        preflight: freshCheckResult?.gateway_preflight,
        gatewayStatus: state?.capabilities?.gateway_status,
        kernelCaps,
      }),
    [freshCheckResult, state, kernelCaps]
  );

  const anytlsCap = useMemo(
    () =>
      resolveAnyTLSCapability({
        preflight: freshCheckResult?.gateway_preflight,
        kernelCaps,
      }),
    [freshCheckResult, kernelCaps]
  );

  const exitDomainCap = useMemo(
    () =>
      resolveExitDomainCapability({
        preflight: freshCheckResult?.gateway_preflight,
        kernelCaps,
      }),
    [freshCheckResult, kernelCaps]
  );

  const statusBadges = useMemo(
    () => computeRemoteAccessStatusBadges(state, freshCheckResult, probeResult),
    [state, freshCheckResult, probeResult]
  );

  const deviceEntries = useMemo(
    () => Object.entries(devicesMap || {}).sort(([a], [b]) => a.localeCompare(b)),
    [devicesMap]
  );

  const effectiveGuide = useMemo(() => {
    if (
      evaluatedCheck.canCopyForwardingGuide &&
      freshCheckResult?.port_forwarding_guide &&
      freshCheckResult.port_forwarding_guide.rules.length > 0
    ) {
      return freshCheckResult.port_forwarding_guide;
    }
    if (form && form.endpoints.length > 0) {
      return buildLocalPortForwardingGuide(form.fqdn, form.endpoints);
    }
    return null;
  }, [evaluatedCheck.canCopyForwardingGuide, freshCheckResult, form]);

  const primaryBadge = useMemo<{ label: string; tone: BadgeTone }>(() => {
    if (failClosedLock || state?.locked) return { label: "锁定", tone: "error" };
    if (state?.emergency_disabled) return { label: "紧急停用锁定", tone: "error" };
    if (["pending", "gateway_applied", "uncertain"].includes(state?.intent?.status || "")) {
      return { label: "发布待确认", tone: "warn" };
    }
    if (state?.active.enabled) return { label: "已生效", tone: "ok" };
    if (state?.draft.enabled) return { label: "草稿待发布", tone: "warn" };
    return { label: "已关闭", tone: "neutral" };
  }, [failClosedLock, state]);

  const readyToEnable = Boolean(state?.capabilities?.ready_to_enable) && !failClosedLock && !state?.locked;

  const blockingItems = useMemo(() => {
    const items: { code: string; title: string; remediation: string }[] = [];
    if (failClosedLock) {
      const g = formatBlockingReasonGuide("RA_ADMIN_AUTH_MISSING", failClosedLock.message);
      items.push({ code: "RA_ADMIN_AUTH_MISSING", ...g });
    }
    for (const reason of state?.capabilities?.blocking_reasons || []) {
      if (items.some((x) => x.code === reason.code)) continue;
      const g = formatBlockingReasonGuide(reason.code, reason.message);
      items.push({ code: reason.code, ...g });
    }
    if (state?.needs_cert_source) {
      const g = formatBlockingReasonGuide("RA_CERT_MISSING");
      items.push({ code: "RA_CERT_MISSING", ...g });
    }
    return items;
  }, [failClosedLock, state]);

  // ---------------- Form Mutation Helpers ----------------

  const updateEndpoint = (idx: number, patch: Partial<RemoteAccessEndpointDraft>) => {
    setForm((prev) => {
      if (!prev) return prev;
      const next = prev.endpoints.map((ep, i) => (i === idx ? { ...ep, ...patch } : ep));
      return { ...prev, endpoints: next };
    });
  };

  const handleToggleEnabled = (nextEnabled: boolean) => {
    if (nextEnabled && !readyToEnable) {
      flash("warn", "当前前置条件未满足，请先按提示完成配置后再启用远程接入");
      return;
    }
    setForm((prev) => {
      if (!prev) return prev;
      const preferredFamily: RemoteAccessFamily =
        prev.mode === "managed" && prev.families && prev.families.length > 0 ? prev.families[0] : "ipv4";
      const nextEndpoints =
        nextEnabled && prev.endpoints.length === 0
          ? [createDefaultEndpointDraft([], gatewayHostHint, preferredFamily)]
          : prev.endpoints;
      return { ...prev, enabled: nextEnabled, endpoints: nextEndpoints };
    });
    if (nextEnabled) setExpanded(true);
  };

  const handleSwitchMode = (nextMode: "external" | "managed") => {
    const prevMode = form?.mode;
    setForm((prev) => {
      if (!prev || prev.mode === nextMode) return prev;
      const existingFamilies = normalizeFamiliesList(prev.families);
      return {
        ...prev,
        mode: nextMode,
        families: existingFamilies.length > 0 ? existingFamilies : ["ipv4"],
        ddns_enabled: prev.ddns_enabled ?? true,
        ddns_ttl: prev.ddns_ttl ?? DDNS_TTL_DEFAULT,
        ddns_ip_source: normalizeDdnsIpSource(prev.ddns_ip_source),
        ddns_unifi_wan: normalizeUnifiWanKey(prev.ddns_unifi_wan),
      };
    });
    const credTransition = reconcileDnsCredentialInputsOnModeChange(prevMode, nextMode, dnsCredInputs);
    if (credTransition.cleared) {
      setDnsCredInputs(credTransition.inputs);
      setDnsActionError("");
    }
    if (nextMode !== "managed") {
      setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
    }
    setValidationErrors([]);
  };

  const handleToggleFamily = (family: RemoteAccessFamily, enabled: boolean) => {
    setForm((prev) => {
      if (!prev) return prev;
      const cur = normalizeFamiliesList(prev.families);
      const next = enabled ? (cur.includes(family) ? cur : [...cur, family]) : cur.filter((f) => f !== family);
      return { ...prev, families: next };
    });
  };

  const handleAddEndpoint = () => {
    setForm((prev) => {
      if (!prev) return prev;
      const preferredFamily: RemoteAccessFamily =
        prev.mode === "managed" && prev.families && prev.families.length > 0 ? prev.families[0] : "ipv4";
      const nextEp = createDefaultEndpointDraft(prev.endpoints, gatewayHostHint, preferredFamily);
      return { ...prev, endpoints: [...prev.endpoints, nextEp] };
    });
  };

  const handleRemoveEndpoint = (idx: number) => {
    setForm((prev) => {
      if (!prev) return prev;
      return { ...prev, endpoints: prev.endpoints.filter((_, i) => i !== idx) };
    });
  };

  const handleToggleEndpointDevice = (idx: number, deviceId: string) => {
    setForm((prev) => {
      if (!prev) return prev;
      const ep = prev.endpoints[idx];
      if (!ep) return prev;
      const exists = ep.selected_devices.includes(deviceId);
      const nextDevices = exists
        ? ep.selected_devices.filter((d) => d !== deviceId)
        : [...ep.selected_devices, deviceId];
      const nextEndpoints = prev.endpoints.map((item, i) =>
        i === idx ? { ...item, selected_devices: nextDevices } : item
      );
      return { ...prev, endpoints: nextEndpoints };
    });
  };

  const handleApplyLegacyTakeover = () => {
    const primary = legacyImport?.inbounds?.[0];
    if (!primary || !form) return;
    setForm((prev) => (prev ? applyLegacyTakeoverToDraft(prev, primary, gatewayHostHint) : prev));
    setExpanded(true);
    setAdvancedOpenByIdx((prev) => ({ ...prev, 0: true }));
    flash(
      "ok",
      `已预填存量入站 ${primary.tag} 接管草稿（${
        primary.strategy === "isomorphic_takeover" ? "直接接管" : "并行过渡"
      }），请核对域名、证书路径、绑定地址与授权设备后保存`
    );
  };

  const handleClearLegacyTakeover = () => {
    setForm((prev) => (prev ? { ...prev, legacy_takeover: emptyLegacyTakeover() } : prev));
  };

  // ---------------- API Actions ----------------

  const handleSaveDraft = async () => {
    if (!form || !state || formRevision === null) return;
    if (remoteDraftRevision !== null && remoteDraftRevision !== formRevision) {
      const msg = `检测到远端草稿已更新至 r${remoteDraftRevision}（当前编辑表单仍基于 r${formRevision}），为防静默覆盖请先点击「重新加载最新草稿」后再保存。`;
      setConflictBanner(msg);
      flash("warn", "远端草稿版本已变化，请先重新加载最新草稿");
      return;
    }
    setConflictBanner("");
    const built = buildRemoteAccessUpdatePayload(form, formRevision, devicesMap);
    if (!built.ok) {
      setValidationErrors(built.errors);
      setEndpointErrors(built.endpointErrors);
      // Auto-open advanced drawer for any endpoint that failed bind_address / port / scope validation
      const nextAdv: Record<number, boolean> = { ...advancedOpenByIdx };
      Object.keys(built.endpointErrors).forEach((key) => {
        const i = Number(key);
        const errs = built.endpointErrors[i] || [];
        if (errs.some((e) => e.includes("绑定地址") || e.includes("目标端口") || e.includes("监听端口") || e.includes("宿主机管理端口"))) {
          nextAdv[i] = true;
        }
      });
      setAdvancedOpenByIdx(nextAdv);
      flash("error", built.errors[0] || "远程接入草稿校验未通过");
      return;
    }

    setValidationErrors([]);
    setEndpointErrors({});
    setSaving(true);
    try {
      const updated = await api.updateRemoteAccess(built.payload, formEtag || formRevision);
      const nextForm = stateToRemoteAccessDraft(updated);
      const nextRev = updated.draft.revision;
      setState(updated);
      setForm(nextForm);
      setFormRevision(nextRev);
      setFormEtag(updated.etag || `"${nextRev}"`);
      setRemoteDraftRevision(nextRev);
      setSavedFingerprint(computeRemoteAccessDraftFingerprint(nextForm, nextRev));
      syncRemoteDnsProviderState(updated.dns_credentials_summary, { nextMode: nextForm.mode });
      // Keep boundCheck intact so draftRevision mismatch automatically marks any prior preflight/guide stale until re-checked.
      if (onSettingsChanged) await onSettingsChanged();
      flash(
        "ok",
        updated.draft.enabled
          ? `远程接入草稿已保存（版本 r${nextRev}），请执行预检并前往「预演与发布」生效`
          : `远程接入已关闭并保存草稿（版本 r${nextRev}）`
      );
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      if (parsed.isConflict) {
        setBoundCheck(null);
        setConflictBanner(formatConflictBanner(parsed));
        flash("warn", "草稿版本冲突，请先刷新最新草稿");
      } else if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
        flash("error", parsed.message);
      } else {
        setValidationErrors([parsed.message]);
        flash("error", parsed.message);
      }
    } finally {
      setSaving(false);
    }
  };

  const handleCheckPreflight = async () => {
    if (!state || formRevision === null) return;
    if (hasRemoteDriftOrConflict || !evaluatedCheck.canRunCheck) {
      setBoundCheck(null);
      flash("warn", "检测到远端草稿版本漂移或并发冲突，请先点击「重新加载最新草稿」后再执行预检");
      return;
    }
    if (isFormDirty) {
      flash("warn", "当前表单存在未保存修改，请先点击「保存草稿」后再执行「检查证书与预检」");
      return;
    }
    setChecking(true);
    try {
      const checkFingerprint = currentFingerprint;
      const checkRevision = formRevision;
      const res = await api.checkRemoteAccess({ use_active: false, install_cert: false });
      // Immediately verify via read-only GET that server draft revision remained strictly equal to formRevision.
      const latestState = await api.getRemoteAccess(false);
      syncRemoteDnsProviderState(latestState.dns_credentials_summary);
      const reconciled = reconcilePostCheckState(res, latestState, checkRevision, checkFingerprint);
      if (!reconciled.accepted) {
        setBoundCheck(null);
        setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
        setState((prev) => mergeRemoteAccessSideRefresh(prev, latestState, checkRevision).nextState);
        setRemoteDraftRevision(reconciled.remoteRevision);
        setConflictBanner(reconciled.conflictNotice);
        flash("warn", reconciled.conflictNotice);
        return;
      }

      setState((prev) => {
        const merged = mergeRemoteAccessSideRefresh(prev, latestState, checkRevision).nextState;
        return res.acme_status ? applyDirectManagedSlicePatch(merged, { acme_status: res.acme_status }) || merged : merged;
      });
      setBoundCheck(reconciled.snapshot);
      if (!res.ok) {
        const firstMsg =
          res.config_errors?.[0]?.message ||
          res.gateway_preflight?.error ||
          res.gateway_preflight?.cert?.error ||
          res.error_code ||
          "预检存在未通过项";
        flash("warn", `预检完成（存在告警/阻断）：${firstMsg}`);
      } else if (!res.gateway_preflight) {
        flash(
          "warn",
          form?.mode === "managed"
            ? "基础校验通过，但未执行网关预检（请确认已保存完整域名、生产证书与端点后重新预检）"
            : "基础校验通过，但未执行网关预检（请确认已保存完整域名、证书路径与端点后重新预检）"
        );
      } else {
        flash("ok", "远程接入网关证书与端口预检全部通过");
      }
    } catch (err) {
      setBoundCheck(null);
      const parsed = parseRemoteAccessError(err);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      flash("error", `预检请求失败：${parsed.message}`);
    } finally {
      setChecking(false);
    }
  };

  const handleProbeLocal = async () => {
    const targetEp = probeEndpointId || state?.active.endpoints?.[0]?.id;
    if (!targetEp) {
      flash("warn", "尚无已发布生效的入站端点，请先发布后再执行本地握手自检");
      return;
    }
    setProbing(true);
    try {
      const res = await api.probeRemoteAccess(targetEp);
      setProbeResult(res);
      if (res.ok) {
        flash("ok", `端点 ${res.endpoint_id} 本地 TLS/SNI 握手通过（公网仍需外网设备独立验证）`);
      } else {
        flash("warn", `端点 ${res.endpoint_id} 自检完成，请查看 4 级诊断结果`);
      }
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      flash("error", `本地握手自检失败：${parsed.message}`);
    } finally {
      setProbing(false);
    }
  };

  // Drift-safe read-only slice refresh shared by ALL Mode A/B side operations.
  // NEVER mutates formRevision/formEtag or overwrites local draft edits; immediately flags remote revision drift.
  const refreshReadOnlySideSlices = useCallback(
    async (directPatch?: DirectManagedSlicePatch) => {
      if (directPatch) {
        setState((prev) => applyDirectManagedSlicePatch(prev, directPatch));
        if (directPatch.dns_credentials_summary !== undefined) {
          syncRemoteDnsProviderState(directPatch.dns_credentials_summary);
        }
      }
      try {
        const refreshed = await api.getRemoteAccess(false);
        const remoteRev = refreshed.draft.revision;
        const drifted = formRevision !== null && remoteRev !== formRevision;
        setState((prev) => mergeRemoteAccessSideRefresh(prev, refreshed, formRevision).nextState);
        setRemoteDraftRevision(remoteRev);
        syncRemoteDnsProviderState(refreshed.dns_credentials_summary);
        if (drifted) {
          const notice = `检测到远端草稿已更新至 r${remoteRev}（当前编辑表单仍基于 r${formRevision}），为防静默覆盖请先点击「重新加载最新草稿」后再保存。`;
          setBoundCheck(null);
          setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
          setConflictBanner(notice);
        }
      } catch {
        // Keep any direct slice patch intact; non-fatal if secondary read-only sync fails.
      }
    },
    [formRevision, syncRemoteDnsProviderState]
  );

  // ---------------- Mode B Step 1: DNS Provider Credentials & Read-Only Verify ----------------

  const handleSelectDnsProvider = (nextProvider: RemoteAccessDNSProvider) => {
    const transition = reconcileDnsCredentialInputsOnProviderSync(dnsProvider, nextProvider, dnsCredInputs);
    setDnsProvider(transition.provider);
    if (transition.cleared) {
      setDnsCredInputs(transition.inputs);
    }
    setDnsActionError("");
  };

  const handleSaveDnsCredentials = async () => {
    setDnsActionError("");
    const submittedSecrets = getSubmittedDNSSecrets(dnsCredInputs);
    const built = buildManagedDNSCredentialsPayload(dnsProvider, dnsCredInputs);
    if (!built.ok) {
      setDnsActionError(built.errors.join("；"));
      flash("error", built.errors[0] || "DNS 凭据校验未通过");
      return;
    }

    setSavingDnsCreds(true);
    try {
      const res = await api.updateManagedDnsCredentials(built.payload);
      // Write-only discipline: IMMEDIATELY clear all local password inputs upon save!
      setDnsCredInputs(emptyDNSCredentialInputs());
      setVerifyPreview(null);
      await refreshReadOnlySideSlices({ dns_credentials_summary: res.dns_credentials_summary });
      const fp = res.dns_credentials_summary.fingerprint_short
        ? `（指纹 ${res.dns_credentials_summary.fingerprint_short}）`
        : "";
      flash("ok", `已安全保存 ${getDnsProviderLabel(res.dns_credentials_summary.provider)} 凭据${fp}`);
    } catch (err) {
      const parsed = parseRemoteAccessError(err, submittedSecrets);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      setDnsActionError(parsed.message);
      flash("error", `保存 DNS 凭据失败：${parsed.message}`);
    } finally {
      setSavingDnsCreds(false);
    }
  };

  const handleClearDnsCredentials = async () => {
    setClearingDnsCreds(true);
    setDnsActionError("");
    try {
      const res = await api.deleteManagedDnsCredentials();
      setDnsCredInputs(emptyDNSCredentialInputs());
      setVerifyPreview(null);
      setClearCredsModalOpen(false);
      await refreshReadOnlySideSlices({ dns_credentials_summary: res.dns_credentials_summary });
      flash("ok", "已清除已保存的 DNS 托管凭据");
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      setDnsActionError(parsed.message);
      flash("error", `清除 DNS 凭据失败：${parsed.message}`);
    } finally {
      setClearingDnsCreds(false);
    }
  };

  const handleVerifyDnsProvider = async () => {
    setDnsActionError("");
    const fqdnCandidate = (form?.fqdn || "").trim();
    if (fqdnCandidate) {
      const fqdnErr = validateFqdnClient(fqdnCandidate, false);
      if (fqdnErr) {
        setDnsActionError(fqdnErr);
        flash("warn", fqdnErr);
        return;
      }
    }
    setVerifyingProvider(true);
    try {
      const res = await api.verifyManagedDnsProvider(fqdnCandidate ? { fqdn: fqdnCandidate } : {});
      setVerifyPreview(res);
      await refreshReadOnlySideSlices();
      if (res.ok) {
        flash("ok", `凭据验证通过，已定位托管区 ${res.zone?.zone_name || ""}`);
      } else {
        const msg =
          res.error || (res.error_code ? REMOTE_ACCESS_ERROR_LABELS[res.error_code] || res.error_code : "验证未通过");
        flash("warn", `凭据预览发现异常：${msg}`);
      }
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      setDnsActionError(parsed.message);
      flash("error", `验证凭据失败：${parsed.message}`);
    } finally {
      setVerifyingProvider(false);
    }
  };

  // ---------------- Mode B Step 2 & Step 3: ACME DNS-01 Issuance, Renewal & TXT Cleanup ----------------

  const handleAcmeIssue = async (
    environment: RemoteAccessACMEEnvironment,
    opts?: { resetCircuit?: boolean; forceRenew?: boolean }
  ) => {
    setAcmeActionError("");
    if (!acmeTosAccepted) {
      const msg = "请先勾选同意 Let's Encrypt 服务条款（tos_accepted）后再发起签发";
      setAcmeActionError(msg);
      flash("warn", msg);
      return;
    }
    const emailErr = validateAcmeEmailClient(acmeContactEmail);
    if (emailErr) {
      setAcmeActionError(emailErr);
      flash("warn", emailErr);
      return;
    }
    const fqdnCandidate = (form?.fqdn || "").trim();
    if (fqdnCandidate) {
      const fqdnErr = validateFqdnClient(fqdnCandidate, false);
      if (fqdnErr) {
        setAcmeActionError(fqdnErr);
        flash("warn", fqdnErr);
        return;
      }
    }

    setIssuingAcmeEnv(environment);
    try {
      const res = await api.issueManagedAcmeCert({
        environment,
        tos_accepted: true,
        contact_email: acmeContactEmail.trim() || null,
        force_renew: Boolean(opts?.forceRenew),
        reset_circuit: Boolean(opts?.resetCircuit),
        fqdn: fqdnCandidate || null,
      });
      await refreshReadOnlySideSlices(res.acme_status ? { acme_status: res.acme_status } : undefined);
      const envLabel = environment === "staging" ? "Staging 测试证书" : "生产证书";
      if (res.action === "skipped_not_due") {
        flash("ok", `${envLabel}仍在有效期内（剩余 ${res.days_remaining ?? "-"} 天），无需重复向 CA 下单`);
      } else if (res.action === "delivery_retried") {
        flash(
          res.ok ? "ok" : "warn",
          res.ok ? "已将本地有效生产证书重试交付至网关" : "证书重试交付未完成，请检查网关状态后重试"
        );
      } else if (environment === "staging") {
        flash("ok", "Staging DNS-01 链路测试签发成功（测试证书不会下发至网关）");
      } else if (res.gateway_delivery && !res.gateway_delivery.ok) {
        flash("warn", "生产证书已签发并落盘，但交付网关失败；请点击「检查续签 / 重试交付」");
      } else {
        flash("ok", `生产证书签发成功（剩余 ${res.days_remaining ?? 90} 天），可执行预检并前往发布`);
      }
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      const suffix = parsed.nextAllowedAt ? `（退避截止：${formatDateTimeShort(parsed.nextAllowedAt)}）` : "";
      const displayMsg = `${parsed.message}${suffix}`;
      setAcmeActionError(displayMsg);
      flash("error", `${environment === "staging" ? "Staging 测试签发" : "生产证书签发"}失败：${displayMsg}`);
      // Refresh read-only slices so persisted backoff / circuit_open / pending TXT count appear immediately
      await refreshReadOnlySideSlices();
    } finally {
      setIssuingAcmeEnv("");
    }
  };

  const handleAcmeRenewNow = async (opts?: { forceRenew?: boolean; resetCircuit?: boolean }) => {
    setAcmeActionError("");
    setRenewingAcme(true);
    try {
      const res = await api.renewManagedAcmeCertNow({
        force_renew: Boolean(opts?.forceRenew),
        reset_circuit: Boolean(opts?.resetCircuit),
      });
      await refreshReadOnlySideSlices(res.acme_status ? { acme_status: res.acme_status } : undefined);
      if (res.action === "delivery_retried") {
        flash(
          res.ok ? "ok" : "warn",
          res.ok ? "已将生产证书热更新交付至网关，指纹已对齐" : "重试交付至网关失败，已保留本地证书等待重试"
        );
      } else if (res.action === "delivery_backoff_active") {
        flash("warn", "证书交付处于退避窗口内，请稍后再试");
      } else if (res.action === "skipped_not_due") {
        flash("ok", `生产证书健康（剩余 ${res.days_remaining ?? "-"} 天），未进入自动续签窗口`);
      } else {
        flash("ok", "生产证书续签检查已完成");
      }
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      setAcmeActionError(parsed.message);
      flash("error", `续签/交付重试失败：${parsed.message}`);
      await refreshReadOnlySideSlices();
    } finally {
      setRenewingAcme(false);
    }
  };

  const handleAcmeCleanupTxt = async () => {
    setAcmeActionError("");
    setCleaningTxt(true);
    try {
      const res = await api.cleanupManagedAcmeTxt();
      await refreshReadOnlySideSlices(res.acme_status ? { acme_status: res.acme_status } : undefined);
      if (res.ok) {
        flash(
          "ok",
          `TXT 清理完成：删除 ${res.cleaned} 条，已不存在 ${res.already_absent} 条，剩余 ${res.remaining} 条`
        );
      } else {
        flash(
          "warn",
          `TXT 清理部分完成：删除 ${res.cleaned} 条，失败 ${res.failed} 条，剩余 ${res.remaining} 条`
        );
      }
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      setAcmeActionError(parsed.message);
      flash("error", `清理残留 TXT 失败：${parsed.message}`);
      await refreshReadOnlySideSlices();
    } finally {
      setCleaningTxt(false);
    }
  };

  // ---------------- Mode B Step 4: Anti-Pollution DDNS Sync & Explicit Takeover ----------------

  const handleDdnsSync = async (opts?: { allowTakeover?: boolean; families?: RemoteAccessFamily[] }) => {
    setDdnsActionError("");
    if (opts?.allowTakeover) {
      const targetFamilies: RemoteAccessFamily[] =
        opts.families && opts.families.length > 0 ? opts.families : normalizeFamiliesList(form?.families);
      const liveGuard = evaluateDdnsTakeoverGuard({
        state,
        form,
        hasRemoteDriftOrConflict,
      });
      const validation = validateDdnsTakeoverSubmission({
        families: targetFamilies,
        confirmedMap: takeoverConfirmByFamily,
        currentFingerprints: liveGuard.fingerprints,
        guardBlockReason: liveGuard.allowed ? undefined : liveGuard.blockReason,
      });
      if (!validation.ok) {
        setTakeoverConfirmByFamily(validation.nextConfirmedMap);
        setDdnsActionError(validation.reason);
        flash("warn", validation.reason);
        return;
      }
    }
    setSyncingDdns(true);
    try {
      const res = await api.syncManagedDdns({
        allow_takeover: Boolean(opts?.allowTakeover),
        ...(opts?.families && opts.families.length > 0 ? { families: opts.families } : {}),
      });
      const postSyncGuard = evaluateDdnsTakeoverGuard({
        state,
        ddnsStatusOverride: res.ddns_status,
        form,
        hasRemoteDriftOrConflict,
      });
      setTakeoverConfirmByFamily((prev) => {
        const reconciled = reconcileDdnsTakeoverConfirmMap(prev, postSyncGuard.fingerprints);
        if (opts?.allowTakeover && opts.families) {
          for (const f of opts.families) reconciled[f] = null;
        }
        return reconciled;
      });
      await refreshReadOnlySideSlices({ ddns_status: res.ddns_status });
      if (res.wrote_any) {
        flash("ok", "DDNS 已完成公网地址核验并同步写入 DNS 记录");
      } else if (res.synced_any) {
        flash("ok", "DDNS 地址与远端记录一致，无需写入");
      } else {
        const fams = [res.ddns_status?.families?.ipv4, res.ddns_status?.families?.ipv6].filter(Boolean);
        const pausedUnverified = fams.some((f) => f?.status === "paused_unverified_wan");
        const pausedConflict = fams.some((f) => f?.status === "paused_conflict");
        if (pausedUnverified) {
          flash("warn", "未能确认有效公网出口 IP，DDNS 已自动暂停写入（ACME 自动证书不受影响）");
        } else if (pausedConflict) {
          flash("warn", "检测到目标域名存在已有记录冲突，已暂停写入；请查看下方冲突提示");
        } else {
          flash("info", "DDNS 探针检查已完成（当前处于防抖观察、冷却期或退避状态）");
        }
      }
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      if (parsed.isFailClosedLocked) {
        setFailClosedLock({
          message: parsed.message,
          emergencyDisablePath: parsed.emergencyDisablePath,
        });
      }
      setDdnsActionError(parsed.message);
      flash("error", `触发 DDNS 同步失败：${parsed.message}`);
      await refreshReadOnlySideSlices();
    } finally {
      setSyncingDdns(false);
    }
  };

  const handleIssueToken = async (grant: RemoteAccessGrantView) => {
    const defaultTarget = grant.targets[0] || "clash";
    const target = issueTargetByGrant[grant.id] || defaultTarget;
    const days = Math.max(1, Math.min(365, Number(issueDaysByGrant[grant.id] ?? 90) || 90));
    setIssuingGrantId(grant.id);
    try {
      const issued = await api.issueRemoteAccessToken(grant.id, {
        target,
        expires_in_days: days,
        generation_policy: "active",
      });
      const origin = typeof window !== "undefined" ? window.location.origin : "";
      setOneTimeReveal(createOneTimeTokenRevealState(issued, subBaseUrl, origin));
      setModalCopied("");
      // Refresh ONLY read-only token/grant state; NEVER overwrite formRevision/formEtag onto an unsaved form
      await refreshReadOnlySideSlices();
      // Toast deliberately contains ZERO plaintext token or secret header/URL
      flash("ok", `已为设备 ${grant.device_id} (${target}) 签发专属令牌，请在弹窗内单次保存`);
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      flash("error", `签发专属令牌失败：${parsed.message}`);
    } finally {
      setIssuingGrantId(null);
    }
  };

  const handleRevokeGrant = async (grant: RemoteAccessGrantView) => {
    const devName = devicesMap[grant.device_id]?.name || grant.device_id;
    const ok = window.confirm(
      `确定永久撤销设备「${devName} (${grant.device_id})」在端点 ${grant.endpoint_id} 上的授权吗？\n\n撤销不可逆，其绑定的全部专属订阅令牌将立即失效；如需从网关剔除旧凭据，请随后前往「预演与发布」。`
    );
    if (!ok) return;
    setRevokingGrantId(grant.id);
    try {
      const res = await api.revokeRemoteAccessGrant(grant.id, "manual_revoke");
      await loadRemoteAccessState({ preserveExpanded: true });
      if (onSettingsChanged) await onSettingsChanged();
      flash(
        "ok",
        `已撤销设备 ${grant.device_id} 授权（同时吊销 ${res.revoked_token_count} 枚令牌），请前往「预演与发布」同步网关`
      );
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      flash("error", `撤销授权失败：${parsed.message}`);
    } finally {
      setRevokingGrantId(null);
    }
  };

  const handleRevokeToken = async (tok: RemoteAccessTokenRecord) => {
    const ok = window.confirm(`确定撤销令牌 ${tok.token_id}（${tok.device_id} · ${tok.target}）吗？撤销后无法恢复。`);
    if (!ok) return;
    setRevokingTokenId(tok.token_id);
    try {
      await api.revokeRemoteAccessToken(tok.token_id);
      await refreshReadOnlySideSlices();
      flash("ok", `已撤销设备令牌 ${tok.token_id}`);
    } catch (err) {
      const parsed = parseRemoteAccessError(err);
      flash("error", `撤销令牌失败：${parsed.message}`);
    } finally {
      setRevokingTokenId(null);
    }
  };

  const handleCopyStatic = async (text: string, kind: "compose" | "guide", label: string) => {
    await copyToClipboard(text);
    setCopiedSnippet(kind);
    window.setTimeout(() => setCopiedSnippet(""), 2000);
    flash("ok", `已复制${label}`);
  };

  const handleCopyModalSecret = async (text: string, field: "token" | "url" | "header") => {
    await copyToClipboard(text);
    setModalCopied(field);
    window.setTimeout(() => setModalCopied(""), 2000);
  };

  const handleGoPublishClick = () => {
    if (onGoPublish) {
      onGoPublish();
    } else if (typeof window !== "undefined") {
      window.location.assign("/publish");
    }
  };

  // Combine active + draft grants for token management view (preferring active status, deduplicated by grant.id)
  const managedGrants = useMemo(() => {
    if (!state) return [];
    const byId = new Map<string, RemoteAccessGrantView & { inActive: boolean; inDraft: boolean }>();
    for (const g of state.active.grants || []) {
      byId.set(g.id, { ...g, inActive: true, inDraft: false });
    }
    for (const g of state.draft.grants || []) {
      const prev = byId.get(g.id);
      if (prev) {
        byId.set(g.id, { ...g, inActive: true, inDraft: true });
      } else {
        byId.set(g.id, { ...g, inActive: false, inDraft: true });
      }
    }
    return Array.from(byId.values());
  }, [state]);

  const tokensByGrant = useMemo(() => {
    const map = new Map<string, RemoteAccessTokenRecord[]>();
    for (const tok of state?.tokens || []) {
      const list = map.get(tok.grant_id) || [];
      list.push(tok);
      map.set(tok.grant_id, list);
    }
    return map;
  }, [state]);

  const primaryBadgeStyle = toneStyles(primaryBadge.tone);

  const showLegacyBanner =
    !dismissedLegacy &&
    Boolean(legacyImport?.found) &&
    (legacyImport?.inbounds?.length ?? 0) > 0 &&
    !form?.legacy_takeover?.taken_over;

  const certSummaryBadge = useMemo(() => {
    const cert = freshCheckResult?.gateway_preflight?.cert || state?.capabilities?.gateway_status?.cert_status || null;
    if (!cert && !probeResult?.tiers?.local_config) return null;
    return evaluateCertBadge(cert, {
      matchesDisk: probeResult?.tiers?.local_config?.handshake_ok
        ? probeResult.tiers.local_config.matches_disk
        : undefined,
      verificationStatus: state?.capabilities?.gateway_status?.cert_status?.verification_status,
    });
  }, [freshCheckResult, state, probeResult]);

  const activeEndpoints = state?.active.enabled ? state.active.endpoints : [];

  const loadManagedUnifiWans = useCallback(
    async (opts?: { silent?: boolean }) => {
      setLoadingUnifiWans(true);
      setUnifiWansError("");
      try {
        const res = await api.getManagedUnifiWans();
        setUnifiWansLoadedOnce(true);
        if (!res.configured) {
          setUnifiWans([]);
          setUnifiDeviceName("");
          return;
        }
        if (!res.ok) {
          setUnifiWans([]);
          setUnifiDeviceName("");
          const msg =
            res.error ||
            (res.error_code ? REMOTE_ACCESS_ERROR_LABELS[res.error_code] || res.error_code : "") ||
            "无法从 UniFi 网关读取 WAN 接口列表";
          setUnifiWansError(msg);
          if (!opts?.silent) {
            flash("warn", `刷新 UniFi WAN 口失败：${msg}`);
          }
          return;
        }
        setUnifiWans(res.wans || []);
        setUnifiDeviceName(res.device_name || "");
      } catch (err) {
        setUnifiWansLoadedOnce(true);
        const parsed = parseRemoteAccessError(err);
        if (parsed.isFailClosedLocked) {
          setFailClosedLock({
            message: parsed.message,
            emergencyDisablePath: parsed.emergencyDisablePath,
          });
        }
        setUnifiWansError(parsed.message);
        if (!opts?.silent) {
          flash("error", `刷新 UniFi WAN 口失败：${parsed.message}`);
        }
      } finally {
        setLoadingUnifiWans(false);
      }
    },
    [flash]
  );

  const handleSelectDdnsIpSource = (nextSource: RemoteAccessDDNSIpSource) => {
    setForm((prev) => {
      if (!prev) return prev;
      let nextWan = nextSource === "unifi_wan" ? normalizeUnifiWanKey(prev.ddns_unifi_wan) : "";
      if (nextSource === "unifi_wan" && !nextWan && unifiWans.length > 0) {
        const firstPublic = unifiWans.find((w) => w.enable && w.up && w.is_public_ipv4);
        if (firstPublic) {
          nextWan = firstPublic.wan_key;
        }
      }
      return {
        ...prev,
        ddns_ip_source: nextSource,
        ddns_unifi_wan: nextWan,
      };
    });
    setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
    if (
      nextSource === "unifi_wan" &&
      Boolean(state?.capabilities?.unifi_configured) &&
      !unifiWansLoadedOnce &&
      !loadingUnifiWans
    ) {
      void loadManagedUnifiWans({ silent: true });
    }
  };

  // Mode B derived state (strictly sanitized read-only slices)
  const dnsCredsSummary = state?.dns_credentials_summary || null;
  const acmeStatus = state?.acme_status || null;
  const ddnsStatus = state?.ddns_status || null;
  const selectedProviderSpec = useMemo(() => getDnsProviderSpec(dnsProvider), [dnsProvider]);
  const managedFamilies = useMemo(() => normalizeFamiliesList(form?.families), [form?.families]);
  const unifiConfigured = Boolean(state?.capabilities?.unifi_configured);
  const ddnsIpSource: RemoteAccessDDNSIpSource = normalizeDdnsIpSource(form?.ddns_ip_source);
  const ddnsUnifiWan = normalizeUnifiWanKey(form?.ddns_unifi_wan);
  const showDdnsIpSourceControls = unifiConfigured || ddnsIpSource === "unifi_wan";
  const selectedUnifiWanObj = useMemo(
    () => unifiWans.find((w) => w.wan_key.toLowerCase() === ddnsUnifiWan) || null,
    [unifiWans, ddnsUnifiWan]
  );
  const selectedUnifiWanEval = useMemo(
    () => (selectedUnifiWanObj ? evaluateUnifiWanOption(selectedUnifiWanObj) : null),
    [selectedUnifiWanObj]
  );

  useEffect(() => {
    if (
      expanded &&
      form?.mode === "managed" &&
      ddnsIpSource === "unifi_wan" &&
      unifiConfigured &&
      !unifiWansLoadedOnce &&
      !loadingUnifiWans
    ) {
      void loadManagedUnifiWans({ silent: true });
    }
  }, [
    expanded,
    form?.mode,
    ddnsIpSource,
    unifiConfigured,
    unifiWansLoadedOnce,
    loadingUnifiWans,
    loadManagedUnifiWans,
  ]);
  const activeManagedSameFqdn = Boolean(
    state?.active.enabled &&
      state.active.mode === "managed" &&
      state.active.fqdn &&
      form?.fqdn &&
      state.active.fqdn.trim().toLowerCase() === form.fqdn.trim().toLowerCase()
  );
  const stagingAcmeEval = useMemo(
    () => evaluateAcmeEnvStatus(acmeStatus?.staging),
    [acmeStatus?.staging]
  );
  const prodAcmeEval = useMemo(
    () => evaluateAcmeEnvStatus(acmeStatus?.production, { activeManagedSameFqdn }),
    [acmeStatus?.production, activeManagedSameFqdn]
  );
  const ipv4DdnsEval = useMemo(
    () => evaluateDdnsFamilyStatus(ddnsStatus?.families?.ipv4),
    [ddnsStatus?.families?.ipv4]
  );
  const ipv6DdnsEval = useMemo(
    () => evaluateDdnsFamilyStatus(ddnsStatus?.families?.ipv6),
    [ddnsStatus?.families?.ipv6]
  );
  const ddnsTakeoverGuard = useMemo(
    () =>
      evaluateDdnsTakeoverGuard({
        state,
        form,
        hasRemoteDriftOrConflict,
      }),
    [state, form, hasRemoteDriftOrConflict]
  );

  // Automatically invalidate any stale takeover confirmation whenever drift occurs, target mismatches, or conflict changes.
  useEffect(() => {
    setTakeoverConfirmByFamily((prev) => {
      const next = reconcileDdnsTakeoverConfirmMap(prev, ddnsTakeoverGuard.fingerprints);
      return prev.ipv4 === next.ipv4 && prev.ipv6 === next.ipv6 ? prev : next;
    });
  }, [ddnsTakeoverGuard.fingerprints]);
  const pendingTxtCount = acmeStatus?.pending_txt_cleanup_count || 0;
  const ddnsProviderBackoffActive = Boolean(
    ddnsStatus?.provider_next_retry_at &&
      !Number.isNaN(Date.parse(ddnsStatus.provider_next_retry_at)) &&
      Date.parse(ddnsStatus.provider_next_retry_at) > Date.now()
  );

  return (
    <section
      className="pp-card p-4 sm:p-5 space-y-4"
      data-testid="remote-access-card"
    >
      {/* ==================== Header (Always Visible — Collapsed & Expanded) ==================== */}
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div className="space-y-1 min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            <KeyRound size={16} style={{ color: "var(--accent)" }} />
            <h3 className="text-sm font-semibold m-0">{sectionTitle}</h3>
            <span
              className="pp-chip text-[11px] font-semibold"
              style={{
                background: primaryBadgeStyle.bg,
                color: primaryBadgeStyle.fg,
              }}
              data-testid="ra-primary-badge"
            >
              {primaryBadge.label}
            </span>
            {expanded && formRevision !== null && (
              <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                {remoteDraftRevision !== null && remoteDraftRevision !== formRevision
                  ? `草稿 r${formRevision} · 远端 r${remoteDraftRevision}`
                  : `草稿 r${formRevision}`}
              </span>
            )}
          </div>
          <p className="text-xs m-0" style={{ color: "var(--text-secondary)" }}>
            为已授权设备提供回连内网能力，默认不监听公网端口。
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0 flex-wrap">
          <button
            type="button"
            className="pp-btn !py-1 !px-2.5 text-xs"
            disabled={loading}
            onClick={() => void loadRemoteAccessState({ preserveExpanded: true })}
            title="刷新远程接入状态"
          >
            <RefreshCw size={12} className={loading ? "animate-spin" : ""} />
            刷新
          </button>
          {!failClosedLock && !loadError && (
            <button
              type="button"
              className="pp-btn !py-1 !px-2.5 text-xs"
              aria-expanded={expanded}
              onClick={() => setExpanded((v) => !v)}
              data-testid="ra-toggle-expand"
            >
              <ChevronRight
                size={13}
                className={`transition-transform duration-200 ${expanded ? "rotate-90" : ""}`}
              />
              {expanded ? "收起配置" : "展开配置"}
            </button>
          )}
        </div>
      </div>

      {/* ==================== Loading / Hard Error ==================== */}
      {loading && !state && !failClosedLock && (
        <div
          className="rounded-lg px-3 py-3 text-xs flex items-center gap-2"
          style={{ background: "var(--surface-1)", border: "1px solid var(--border)", color: "var(--text-secondary)" }}
        >
          <Loader2 size={14} className="animate-spin" /> 正在加载远程接入状态与网关前置能力...
        </div>
      )}

      {loadError && (
        <div
          className="rounded-lg px-3 py-2.5 text-xs flex items-start gap-2"
          style={{
            background: "var(--critical-soft)",
            color: "var(--critical-ink)",
            border: "1px solid var(--critical)",
          }}
        >
          <AlertTriangle size={14} className="shrink-0 mt-0.5" />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="font-semibold">无法加载远程接入配置</div>
            <div className="break-words">{loadError}</div>
          </div>
        </div>
      )}

      {/* ==================== Prerequisites / Auth Lock / Legacy Cert Source Warnings ==================== */}
      {blockingItems.length > 0 && (
        <div
          className="rounded-lg p-3 space-y-2 text-xs"
          style={{
            background: failClosedLock || state?.locked ? "var(--critical-soft)" : "var(--warning-soft)",
            border: `1px solid ${failClosedLock || state?.locked ? "var(--critical)" : "var(--warning)"}`,
            color: failClosedLock || state?.locked ? "var(--critical-ink)" : "var(--warning-ink)",
          }}
          data-testid="ra-prerequisites-banner"
        >
          <div className="flex items-center gap-1.5 font-semibold">
            {failClosedLock || state?.locked ? <Lock size={14} /> : <ShieldAlert size={14} />}
            {failClosedLock || state?.locked
              ? "未配置管理员认证，远程接入已自动锁定"
              : "启用远程接入前需满足以下前置条件"}
          </div>
          <div className="space-y-1.5">
            {blockingItems.map((item) => (
              <div
                key={item.code}
                className="rounded-md px-2.5 py-2 space-y-0.5"
                style={{ background: "var(--surface-1)", border: "1px solid var(--border)", color: "var(--text-primary)" }}
              >
                <div className="flex items-center gap-1.5 flex-wrap">
                  <span
                    className="mono text-[10px] px-1.5 py-0.5 rounded font-semibold"
                    style={{
                      background: failClosedLock || state?.locked ? "var(--critical-soft)" : "var(--warning-soft)",
                      color: failClosedLock || state?.locked ? "var(--critical-ink)" : "var(--warning-ink)",
                    }}
                  >
                    {item.code}
                  </span>
                  <span className="font-semibold text-xs">{item.title}</span>
                </div>
                <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {item.remediation}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Emergency Disabled / Pending Intent Notices */}
      {state?.emergency_disabled && (
        <div
          className="rounded-lg px-3 py-2.5 text-xs flex items-start gap-2"
          style={{
            background: "var(--critical-soft)",
            color: "var(--critical-ink)",
            border: "1px solid var(--critical)",
          }}
        >
          <ShieldAlert size={14} className="shrink-0 mt-0.5" />
          <span>
            远程接入当前处于紧急停用隔离态，旧设备令牌已全部吊销。请确认管理员认证正常后前往「预演与发布」下发洁净配置并移除主路由旧端口映射。
          </span>
        </div>
      )}

      {state && ["pending", "gateway_applied", "uncertain"].includes(state.intent?.status || "") && (
        <div
          className="rounded-lg px-3 py-2.5 text-xs flex items-start justify-between gap-2 flex-wrap"
          style={{
            background: "var(--warning-soft)",
            color: "var(--warning-ink)",
            border: "1px solid var(--warning)",
          }}
        >
          <div className="flex items-start gap-2 min-w-0 flex-1">
            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
            <span>
              上次发布未完成（状态：<span className="mono font-semibold">{state.intent.status}</span>
              ），受影响设备订阅已临时锁定，请前往「预演与发布」重新发布以恢复。
            </span>
          </div>
          <button type="button" className="pp-btn !py-1 !px-2.5 text-xs shrink-0" onClick={handleGoPublishClick}>
            <Rocket size={12} /> 前往预演与发布
          </button>
        </div>
      )}

      {/* ==================== Expanded Configuration Body ==================== */}
      <SmoothCollapse open={Boolean(expanded && state && form && !failClosedLock)} lazy>
      {state && form && !failClosedLock && (
        <div className="space-y-4 pt-2" style={{ borderTop: "1px solid var(--grid)" }}>
          {/* Independent Status Badges Strip */}
          <div
            className="flex flex-wrap items-center justify-between gap-2.5 pb-1"
            data-testid="ra-status-strip"
          >
            <label
              className="inline-flex items-center gap-2 text-xs font-semibold cursor-pointer"
              style={{ opacity: readyToEnable || form.enabled ? 1 : 0.6 }}
            >
              <input
                type="checkbox"
                checked={form.enabled}
                disabled={!readyToEnable && !form.enabled}
                onChange={(e) => handleToggleEnabled(e.target.checked)}
                data-testid="ra-enable-checkbox"
              />
              <span>启用远程接入（保存草稿后需发布生效）</span>
            </label>

            <div className="flex flex-wrap items-center gap-1.5">
              {statusBadges
                .filter((b) => b.id !== "lifecycle")
                .map((b) => {
                  const st = toneStyles(b.tone);
                  return (
                    <span
                      key={b.id}
                      className="pp-chip text-[11px] font-medium"
                      style={{ background: st.bg, color: st.fg }}
                      data-testid={`ra-badge-${b.id}`}
                    >
                      {b.label}
                    </span>
                  );
                })}
            </div>
          </div>

          {/* Legacy Unmanaged Inbound Takeover Hint (Sanitized Summary Only — Zero Secrets) */}
          {showLegacyBanner && legacyImport?.inbounds?.[0] && (
            <div
              className="rounded-lg p-3 space-y-2 text-xs"
              style={{
                background: "var(--accent-soft)",
                border: "1px solid var(--accent)",
              }}
              data-testid="ra-legacy-banner"
            >
              <div className="flex items-start justify-between gap-2 flex-wrap">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="font-semibold flex items-center gap-1.5" style={{ color: "var(--accent)" }}>
                    <Info size={14} /> 检测到存量未托管入站（{legacyImport.inbounds[0].tag}）
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-primary)" }}>
                    在模板 <span className="mono">{legacyImport.overlay_file}</span> 中发现{" "}
                    <span className="mono font-semibold">{legacyImport.inbounds[0].tag}</span>（协议{" "}
                    <span className="mono">{legacyImport.inbounds[0].type}</span> · 端口{" "}
                    <span className="mono">{legacyImport.inbounds[0].listen_port ?? "-"}</span> ·{" "}
                    {legacyImport.inbounds[0].user_count} 个用户 ·{" "}
                    {legacyImport.inbounds[0].tls_enabled ? "已开启 TLS" : "未开启完整 TLS"} · 建议策略：
                    <strong>
                      {legacyImport.inbounds[0].strategy === "isomorphic_takeover" ? "直接接管" : "并行过渡"}
                    </strong>
                    ）。仅展示脱敏摘要，不读取明文凭据。
                  </div>
                  {legacyImport.inbounds[0].strategy_reasons.length > 0 && (
                    <ul className="m-0 pl-4 space-y-0.5 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {legacyImport.inbounds[0].strategy_reasons.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                  <button
                    type="button"
                    className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs"
                    onClick={handleApplyLegacyTakeover}
                    data-testid="ra-legacy-prefill-btn"
                  >
                    预填接管草稿
                  </button>
                  <button
                    type="button"
                    className="pp-btn !py-1 !px-2 text-xs"
                    onClick={() => setDismissedLegacy(true)}
                  >
                    暂不接管
                  </button>
                </div>
              </div>
            </div>
          )}

          {form.legacy_takeover.taken_over && (
            <div
              className="rounded-lg px-3 py-2 text-xs flex items-center justify-between gap-2 flex-wrap"
              style={{ background: "var(--surface-1)", border: "1px solid var(--accent)" }}
            >
              <span style={{ color: "var(--text-secondary)" }}>
                已标记接管存量入站 <span className="mono font-semibold">{form.legacy_takeover.source_tag}</span>（
                {form.legacy_takeover.strategy === "isomorphic_takeover" ? "直接接管" : "并行过渡"}
                ），发布后将停用旧入站。
              </span>
              <button type="button" className="pp-btn !py-0.5 !px-2 text-[11px]" onClick={handleClearLegacyTakeover}>
                取消接管标记
              </button>
            </div>
          )}

          {/* ==================== Screen 1: Mode Switcher + FQDN + Cert Source ==================== */}
          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {/* Mode A (External Cert & DDNS) */}
              <button
                type="button"
                onClick={() => handleSwitchMode("external")}
                className="rounded-lg p-3 space-y-1 text-left cursor-pointer transition w-full"
                style={{
                  background: form.mode === "external" ? "var(--accent-soft)" : "var(--surface-1)",
                  border: form.mode === "external" ? "1.5px solid var(--accent)" : "1px solid var(--border)",
                }}
                aria-pressed={form.mode === "external"}
                data-testid="ra-mode-a-card"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className="text-xs font-semibold"
                    style={{ color: form.mode === "external" ? "var(--accent)" : "var(--text-primary)" }}
                  >
                    模式 A · 挂载已有证书与外部 DDNS
                  </span>
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                    style={
                      form.mode === "external"
                        ? { background: "var(--accent)", color: "#ffffff" }
                        : { background: "var(--chip)", color: "var(--text-secondary)" }
                    }
                  >
                    {form.mode === "external" ? "当前已选" : "点击切换"}
                  </span>
                </div>
                <p className="text-[11px] m-0" style={{ color: "var(--text-secondary)" }}>
                  复用你现有的外部 DDNS 与 ACME 证书续期流程，以只读方式挂载证书至受控目录，由网关自动校验并热重载。
                </p>
              </button>

              {/* Mode B (Managed Anti-Pollution DDNS & Built-in ACME DNS-01) */}
              <button
                type="button"
                onClick={() => handleSwitchMode("managed")}
                className="rounded-lg p-3 space-y-1 text-left cursor-pointer transition w-full"
                style={{
                  background: form.mode === "managed" ? "var(--accent-soft)" : "var(--surface-1)",
                  border: form.mode === "managed" ? "1.5px solid var(--accent)" : "1px solid var(--border)",
                }}
                aria-pressed={form.mode === "managed"}
                data-testid="ra-mode-b-card"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className="text-xs font-semibold"
                    style={{ color: form.mode === "managed" ? "var(--accent)" : "var(--text-primary)" }}
                  >
                    模式 B · 自动托管 DDNS 与证书
                  </span>
                  <span
                    className="px-1.5 py-0.5 rounded text-[10px] font-semibold shrink-0"
                    style={
                      form.mode === "managed"
                        ? { background: "var(--accent)", color: "#ffffff" }
                        : { background: "var(--chip)", color: "var(--text-secondary)" }
                    }
                  >
                    {form.mode === "managed" ? "当前已选" : "点击切换"}
                  </span>
                </div>
                <p className="text-[11px] m-0" style={{ color: "var(--text-secondary)" }}>
                  面板托管 Cloudflare / 阿里云 / 腾讯云 DNS 凭据，通过内置 DNS-01 自动签发续期证书并运行防污染 DDNS。
                </p>
              </button>
            </div>

            {/* Public Domain (FQDN) & Mode-Specific Cert Source */}
            <div
              className="rounded-lg p-3.5 space-y-3"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="block text-xs font-semibold" htmlFor="ra-fqdn-input">
                    公网域名（FQDN）
                  </label>
                  <input
                    id="ra-fqdn-input"
                    type="text"
                    className="pp-input w-full mono"
                    placeholder="home.example.com"
                    value={form.fqdn}
                    onChange={(e) => setForm({ ...form, fqdn: e.target.value })}
                  />
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    填写指向家庭宽带的完整域名（禁止填写 URL、通配符或裸 IP），同时作为 TLS SNI 校验域名。
                  </div>
                </div>

                {form.mode === "external" ? (
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="text-xs font-semibold inline-flex items-center gap-1">
                        <FileKey size={13} style={{ color: "var(--accent)" }} />
                        受控只读证书目录
                      </span>
                      <button
                        type="button"
                        className="pp-btn !py-0.5 !px-2 text-[11px]"
                        onClick={() => void handleCopyStatic(COMPOSE_CERT_MOUNT_SNIPPET, "compose", " Compose 挂载片段")}
                        data-testid="ra-copy-compose-btn"
                      >
                        {copiedSnippet === "compose" ? <Check size={11} /> : <Copy size={11} />}
                        {copiedSnippet === "compose" ? "已复制片段" : "复制 Compose 挂载片段"}
                      </button>
                    </div>
                    <div
                      className="rounded-md px-2.5 py-2 mono text-[11px] overflow-x-auto whitespace-nowrap"
                      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                    >
                      {CERT_SOURCE_MOUNT_DIR}
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      网关仅从该受控只读目录读取证书并安装至私有目录，绝不直接读取宿主机任意路径。
                    </div>
                  </div>
                ) : (
                  <div className="space-y-1" data-testid="ra-mode-b-summary-box">
                    <span className="text-xs font-semibold inline-flex items-center gap-1">
                      <Sparkles size={13} style={{ color: "var(--accent)" }} />
                      托管证书来源（免手动挂载）
                    </span>
                    <div
                      className="rounded-md px-2.5 py-2 text-[11px] space-y-1"
                      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                    >
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span style={{ color: "var(--text-secondary)" }}>DNS 凭据：</span>
                        <span
                          className="pp-chip text-[10px] font-semibold"
                          style={
                            dnsCredsSummary?.configured
                              ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                              : { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                          }
                        >
                          {dnsCredsSummary?.configured
                            ? `已配置 · ${getDnsProviderLabel(dnsCredsSummary.provider)}`
                            : "待录入"}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span style={{ color: "var(--text-secondary)" }}>生产证书：</span>
                        <span
                          className="pp-chip text-[10px] font-semibold"
                          style={
                            acmeStatus?.production_ready_for_fqdn
                              ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                              : { background: "var(--chip)", color: "var(--text-secondary)" }
                          }
                        >
                          {acmeStatus?.production_ready_for_fqdn ? "生产证书就绪" : "待完成正式签发"}
                        </span>
                      </div>
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      模式 B 无需填写外部证书相对路径；按下方 Step 1–4 依次完成凭据、ACME 证书与 DDNS 配置后保存并发布。
                    </div>
                  </div>
                )}
              </div>

              {form.mode === "external" && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <div className="space-y-1">
                    <label className="block text-xs font-medium" htmlFor="ra-chain-path-input">
                      证书链相对路径（chain_path）
                    </label>
                    <input
                      id="ra-chain-path-input"
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="fullchain.pem"
                      value={form.external_chain_relpath}
                      onChange={(e) => setForm({ ...form, external_chain_relpath: e.target.value })}
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-xs font-medium" htmlFor="ra-key-path-input">
                      私钥相对路径（key_path）
                    </label>
                    <input
                      id="ra-key-path-input"
                      type="text"
                      className="pp-input w-full mono"
                      placeholder="privkey.pem"
                      value={form.external_key_relpath}
                      onChange={(e) => setForm({ ...form, external_key_relpath: e.target.value })}
                    />
                  </div>
                </div>
              )}

              {/* Cert Status Detail Strip (if known) */}
              {certSummaryBadge && (
                <div
                  className="rounded-md px-3 py-2 text-xs flex items-center justify-between gap-2 flex-wrap"
                  style={{
                    background: toneStyles(certSummaryBadge.tone).bg,
                    color: toneStyles(certSummaryBadge.tone).fg,
                    border: `1px solid ${toneStyles(certSummaryBadge.tone).border}`,
                  }}
                  data-testid="ra-cert-status-banner"
                >
                  <span className="font-semibold">{certSummaryBadge.label}</span>
                  <span className="text-[11px] opacity-95">{certSummaryBadge.detail}</span>
                </div>
              )}
            </div>

            {/* ==================== Mode B Full-Link Managed Panels (Step 1 -> Step 2 & 3 -> Step 4) ==================== */}
            {form.mode === "managed" && (
              <div className="space-y-3" data-testid="ra-managed-panels">
                {/* ---------- STEP 1: Write-Only DNS Provider Credentials & Read-Only Preview ---------- */}
                <div
                  className="rounded-xl p-3.5 space-y-3 text-xs"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  data-testid="ra-managed-step1-dns"
                >
                  <div className="flex items-start justify-between gap-2 flex-wrap">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-semibold flex items-center gap-1.5 flex-wrap">
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                        >
                          Step 1
                        </span>
                        <Cloud size={14} style={{ color: "var(--accent)" }} />
                        <span>DNS 服务商凭据与记录检查</span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        建议使用最小权限 API 密钥；凭据仅本地只写保存，界面不回显明文。
                      </div>
                    </div>

                    {/* Sanitized dns_credentials_summary badge */}
                    <div className="flex items-center gap-1.5 flex-wrap" data-testid="ra-dns-creds-summary">
                      {dnsCredsSummary?.configured ? (
                        <>
                          <span
                            className="pp-chip text-[11px] font-semibold"
                            style={{
                              background: "var(--good-soft)",
                              color: "var(--good-ink)",
                              border: "1px solid var(--good)",
                            }}
                            data-testid="ra-dns-creds-status-badge"
                          >
                            已设置 · {getDnsProviderLabel(dnsCredsSummary.provider)}
                          </span>
                          {dnsCredsSummary.fingerprint_short && (
                            <span className="pp-chip mono text-[10px]" data-testid="ra-dns-creds-fingerprint">
                              指纹 {dnsCredsSummary.fingerprint_short}
                            </span>
                          )}
                          {dnsCredsSummary.updated_at && (
                            <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                              更新于 {formatDateTimeShort(dnsCredsSummary.updated_at)}
                            </span>
                          )}
                        </>
                      ) : (
                        <span
                          className="pp-chip text-[11px] font-medium"
                          style={{
                            background: "var(--chip)",
                            color: "var(--text-secondary)",
                            border: "1px solid var(--border)",
                          }}
                          data-testid="ra-dns-creds-status-badge"
                        >
                          未配置
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Provider Segmented Selector */}
                  <div className="space-y-1.5">
                    <div className="text-xs font-medium">托管 DNS 服务商</div>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2" data-testid="ra-dns-provider-selector">
                      {DNS_PROVIDER_OPTIONS.map((opt) => {
                        const selected = dnsProvider === opt.value;
                        return (
                          <button
                            key={opt.value}
                            type="button"
                            onClick={() => handleSelectDnsProvider(opt.value)}
                            className="rounded-lg px-3 py-2 text-left cursor-pointer transition flex items-center justify-between gap-2"
                            style={{
                              background: selected ? "var(--accent-soft)" : "var(--surface-2)",
                              border: selected ? "1.5px solid var(--accent)" : "1px solid var(--border)",
                              color: selected ? "var(--accent)" : "var(--text-primary)",
                            }}
                            aria-pressed={selected}
                            data-testid={`ra-dns-provider-${opt.value}`}
                          >
                            <span className="font-semibold text-xs">{opt.label}</span>
                            <span className="mono text-[10px] opacity-80">{opt.value}</span>
                          </button>
                        );
                      })}
                    </div>
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      {selectedProviderSpec.permissionHint}
                    </div>
                  </div>

                  {/* Write-Only Provider-Specific Credential Inputs (Strictly 1-2 required fields only) */}
                  <div
                    className={`grid grid-cols-1 ${selectedProviderSpec.fields.length > 1 ? "sm:grid-cols-2" : ""} gap-3`}
                    data-testid="ra-dns-creds-inputs"
                  >
                    {selectedProviderSpec.fields.map((field) => (
                      <div key={field.key} className="space-y-1">
                        <label
                          className="block text-xs font-medium"
                          htmlFor={`ra-dns-field-${field.key}`}
                        >
                          {field.label}（只写）
                        </label>
                        <input
                          id={`ra-dns-field-${field.key}`}
                          type="password"
                          autoComplete="off"
                          spellCheck={false}
                          data-lpignore="true"
                          className="pp-input w-full mono"
                          placeholder={
                            dnsCredsSummary?.configured && dnsCredsSummary.provider === dnsProvider
                              ? "已配置；留空保持不变，输入新值可轮换覆盖"
                              : field.placeholder
                          }
                          value={dnsCredInputs[field.key]}
                          onChange={(e) =>
                            setDnsCredInputs((prev) => ({
                              ...prev,
                              [field.key]: e.target.value,
                            }))
                          }
                          data-testid={`ra-dns-input-${field.key}`}
                        />
                      </div>
                    ))}
                  </div>

                  {dnsActionError && (
                    <div
                      className="rounded-md px-3 py-2 text-[11px] flex items-start gap-2"
                      style={{
                        background: "var(--critical-soft)",
                        color: "var(--critical-ink)",
                        border: "1px solid var(--critical)",
                      }}
                      data-testid="ra-dns-error-banner"
                    >
                      <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                      <span className="break-words">{dnsActionError}</span>
                    </div>
                  )}

                  {/* Step 1 Action Buttons */}
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      className="pp-btn pp-btn-primary text-xs"
                      disabled={savingDnsCreds}
                      onClick={() => void handleSaveDnsCredentials()}
                      data-testid="ra-dns-save-creds-btn"
                    >
                      {savingDnsCreds ? <Loader2 size={12} className="animate-spin" /> : <Check size={12} />}
                      保存凭据
                    </button>

                    <button
                      type="button"
                      className="pp-btn text-xs"
                      disabled={verifyingProvider || !dnsCredsSummary?.configured}
                      title={!dnsCredsSummary?.configured ? "请先保存 DNS 托管凭据后再验证" : undefined}
                      onClick={() => void handleVerifyDnsProvider()}
                      data-testid="ra-dns-verify-btn"
                    >
                      {verifyingProvider ? <Loader2 size={12} className="animate-spin" /> : <ShieldCheck size={12} />}
                      验证凭据与预览记录
                    </button>

                    <button
                      type="button"
                      className="pp-btn pp-btn-danger text-xs ml-auto"
                      disabled={clearingDnsCreds || !dnsCredsSummary?.configured}
                      onClick={() => setClearCredsModalOpen(true)}
                      data-testid="ra-dns-clear-creds-btn"
                    >
                      <Trash2 size={12} />
                      清除凭据
                    </button>
                  </div>

                  {/* Read-Only verify-provider Preview Result */}
                  {verifyPreview && (
                    <div
                      className="rounded-md p-3 space-y-2.5"
                      style={{
                        background: "var(--surface-2)",
                        border: `1px solid ${verifyPreview.ok ? "var(--good)" : "var(--critical)"}`,
                      }}
                      data-testid="ra-dns-verify-preview"
                    >
                      {!verifyPreview.ok ? (
                        <div className="space-y-1.5">
                          <div className="font-semibold flex items-center gap-1.5" style={{ color: "var(--critical-ink)" }}>
                            <XCircle size={13} />
                            凭据验证未通过（只读检查）
                          </div>
                          <div className="text-[11px]" style={{ color: "var(--critical-ink)" }}>
                            {verifyPreview.error_code && (
                              <span className="mono font-semibold">[{verifyPreview.error_code}] </span>
                            )}
                            {verifyPreview.error ||
                              (verifyPreview.error_code ? REMOTE_ACCESS_ERROR_LABELS[verifyPreview.error_code] : "验证失败")}
                          </div>
                          {typeof verifyPreview.retry_after === "number" && (
                            <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                              服务商建议等待 {verifyPreview.retry_after} 秒后再试。
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="space-y-2.5">
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <div className="font-semibold flex items-center gap-1.5" style={{ color: "var(--good-ink)" }}>
                              <CheckCircle2 size={13} />
                              只读验证通过 · 自动发现权威托管区
                            </div>
                            <span className="pp-chip text-[10px]">
                              {getDnsProviderLabel(verifyPreview.provider)} · 只读检查
                            </span>
                          </div>

                          {verifyPreview.zone && (
                            <div
                              className="rounded px-2.5 py-2 grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]"
                              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                            >
                              <div className="min-w-0">
                                <span style={{ color: "var(--text-muted)" }}>权威托管区：</span>
                                <span className="mono font-semibold break-all">{verifyPreview.zone.zone_name}</span>
                              </div>
                              <div className="min-w-0">
                                <span style={{ color: "var(--text-muted)" }}>Zone ID：</span>
                                <span className="mono break-all">{verifyPreview.zone.zone_id}</span>
                              </div>
                              <div className="min-w-0">
                                <span style={{ color: "var(--text-muted)" }}>子域名：</span>
                                <span className="mono font-semibold">{verifyPreview.zone.rr_name}</span>
                              </div>
                            </div>
                          )}

                          {(verifyPreview.has_cname_conflict || verifyPreview.has_proxied_conflict) && (
                            <div
                              className="rounded px-2.5 py-2 text-[11px] space-y-0.5"
                              style={{
                                background: "var(--critical-soft)",
                                color: "var(--critical-ink)",
                                border: "1px solid var(--critical)",
                              }}
                            >
                              {verifyPreview.has_cname_conflict && (
                                <div>• 检测到 CNAME 冲突：目标域名已存在 CNAME 记录，DDNS 将停止写入 A/AAAA 记录。</div>
                              )}
                              {verifyPreview.has_proxied_conflict && (
                                <div>• 检测到 Cloudflare 代理开启 (proxied=true)：系统禁止自动关闭代理，请手动改为仅 DNS 解析。</div>
                              )}
                            </div>
                          )}

                          {verifyPreview.families_preview && Object.keys(verifyPreview.families_preview).length > 0 && (
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                              {(["ipv4", "ipv6"] as const).map((fam) => {
                                const fp = verifyPreview.families_preview?.[fam];
                                if (!fp) return null;
                                const badgeTone: BadgeTone = fp.owned
                                  ? "ok"
                                  : fp.takeover_required
                                  ? "warn"
                                  : fp.conflict_code
                                  ? "error"
                                  : "neutral";
                                const st = toneStyles(badgeTone);
                                const badgeLabel = fp.owned
                                  ? "本系统已归属"
                                  : fp.takeover_required
                                  ? "已有非托管记录（需显式接管）"
                                  : fp.conflict_code
                                  ? fp.conflict_code
                                  : "尚无记录（首次同步新建）";
                                return (
                                  <div
                                    key={fam}
                                    className="rounded p-2.5 space-y-1.5"
                                    style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                                  >
                                    <div className="flex items-center justify-between gap-2 flex-wrap">
                                      <span className="font-semibold text-[11px]">
                                        {fam.toUpperCase()}（{fp.record_type} 记录 · 现有 {fp.existing_count} 条）
                                      </span>
                                      <span className="pp-chip text-[10px]" style={{ background: st.bg, color: st.fg }}>
                                        {badgeLabel}
                                      </span>
                                    </div>
                                    {fp.existing_records.length > 0 ? (
                                      <div className="space-y-1">
                                        {fp.existing_records.map((rec) => (
                                          <div
                                            key={rec.record_id || `${rec.type}-${rec.value}`}
                                            className="mono text-[10px] rounded px-2 py-1 break-all"
                                            style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                                          >
                                            {rec.type} {rec.value} · TTL {rec.ttl}s
                                            {rec.proxied ? " · proxied=true" : ""}
                                            {rec.line ? ` · 线路 ${rec.line}` : ""}
                                          </div>
                                        ))}
                                      </div>
                                    ) : (
                                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                        目标域名当前无 {fp.record_type} 记录。
                                      </div>
                                    )}
                                    {fp.conflict_code && !fp.takeover_required && (
                                      <div className="text-[11px]" style={{ color: "var(--critical-ink)" }}>
                                        {REMOTE_ACCESS_ERROR_LABELS[fp.conflict_code] || fp.conflict_code}
                                      </div>
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* ---------- STEP 2 & STEP 3: Built-in ACME DNS-01 Certificate Engine ---------- */}
                <div
                  className="rounded-xl p-3.5 space-y-3 text-xs"
                  style={{ background: "var(--surface-2)" }}
                  data-testid="ra-managed-step23-acme"
                >
                  <div className="flex items-start justify-between gap-2 flex-wrap">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-semibold flex items-center gap-2 flex-wrap">
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                        >
                          Step 2 &amp; 3
                        </span>
                        <ShieldCheck size={14} style={{ color: "var(--accent)" }} />
                        <span>ACME 自动证书</span>
                        <span
                          className="inline-flex items-center h-5 px-2 rounded-md text-[10.5px] font-semibold"
                          style={{
                            background: "var(--surface-1)",
                            color: "var(--text-secondary)",
                            border: "1px solid var(--border)",
                          }}
                        >
                          Let&apos;s Encrypt · DNS-01
                        </span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        自动签发并续签单域名证书，到期前 30 天内自动更新至网关。
                      </div>
                    </div>

                    <span
                      className="pp-chip text-[11px] font-semibold"
                      style={
                        acmeStatus?.production_ready_for_fqdn
                          ? {
                              background: "var(--good-soft)",
                              color: "var(--good-ink)",
                              border: "1px solid var(--good)",
                            }
                          : {
                              background: "var(--chip)",
                              color: "var(--text-secondary)",
                              border: "1px solid var(--border)",
                            }
                      }
                      data-testid="ra-acme-ready-badge"
                    >
                      {acmeStatus?.production_ready_for_fqdn ? "生产证书已就绪" : "尚未就绪"}
                    </span>
                  </div>

                  {/* ToS & Optional Contact Email */}
                  <div
                    className="pt-2.5 space-y-2.5"
                    style={{ borderTop: "1px solid var(--grid)" }}
                  >
                    <label className="flex items-start gap-2 cursor-pointer text-xs">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        checked={acmeTosAccepted}
                        onChange={(e) => setAcmeTosAccepted(e.target.checked)}
                        data-testid="ra-acme-tos-checkbox"
                      />
                      <span>
                        我已阅读并同意 <strong>Let&apos;s Encrypt 服务条款</strong>
                        ，允许面板自动注册 ACME 账户并通过 DNS-01 写入或清理临时 TXT 挑战记录。
                      </span>
                    </label>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <label className="block text-xs font-medium" htmlFor="ra-acme-email-input">
                            ACME 联系邮箱
                          </label>
                          <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            可选
                          </span>
                        </div>
                        <input
                          id="ra-acme-email-input"
                          type="email"
                          className="pp-input w-full mono"
                          placeholder="admin@example.com"
                          value={acmeContactEmail}
                          onChange={(e) => setAcmeContactEmail(e.target.value)}
                          data-testid="ra-acme-email-input"
                        />
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        仅在首次注册 ACME 账户时向 Let&apos;s Encrypt 提交，用于接收证书到期或安全通知。
                      </div>
                    </div>
                  </div>

                  {/* Two-Step Guided Issuance Buttons */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div
                      className="rounded-lg p-3 space-y-2 flex flex-col justify-between"
                      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                    >
                      <div className="space-y-1">
                        <div className="font-semibold text-xs flex items-center justify-between gap-2">
                          <span>Step 2 · Staging 测试签发</span>
                          {acmeStatus?.staging?.cert_valid && (
                            <span
                              className="pp-chip text-[10px]"
                              style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                            >
                              链路已验证
                            </span>
                          )}
                        </div>
                        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          仅验证 DNS-01 传播与凭据链路，不会签发受信任证书，也不会下发至网关。
                        </div>
                      </div>
                      <button
                        type="button"
                        className="pp-btn text-xs w-full"
                        disabled={Boolean(issuingAcmeEnv) || !dnsCredsSummary?.configured}
                        onClick={() => void handleAcmeIssue("staging")}
                        data-testid="ra-acme-issue-staging-btn"
                      >
                        {issuingAcmeEnv === "staging" ? (
                          <Loader2 size={12} className="animate-spin" />
                        ) : (
                          <ShieldCheck size={12} />
                        )}
                        Staging 测试签发
                      </button>
                    </div>

                    <div
                      className="rounded-lg p-3 space-y-2 flex flex-col justify-between"
                      style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                    >
                      <div className="space-y-1">
                        <div className="font-semibold text-xs flex items-center justify-between gap-2">
                          <span>Step 3 · 签发生产证书</span>
                          <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                            建议先完成 Staging 验证
                          </span>
                        </div>
                        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                          签发正式受信任证书；若已启用托管模式，签发后将自动更新至网关。
                        </div>
                      </div>
                      <button
                        type="button"
                        className="pp-btn pp-btn-primary text-xs w-full"
                        disabled={Boolean(issuingAcmeEnv) || !dnsCredsSummary?.configured}
                        onClick={() => void handleAcmeIssue("production")}
                        data-testid="ra-acme-issue-prod-btn"
                      >
                        {issuingAcmeEnv === "production" ? (
                          <Loader2 size={12} className="animate-spin" />
                        ) : (
                          <Sparkles size={12} />
                        )}
                        签发生产证书
                      </button>
                    </div>
                  </div>

                  {/* ACME Error Feedback */}
                  {acmeActionError && (
                    <div
                      className="rounded-md px-3 py-2 text-[11px] flex items-start gap-2"
                      style={{
                        background: "var(--critical-soft)",
                        color: "var(--critical-ink)",
                        border: "1px solid var(--critical)",
                      }}
                      data-testid="ra-acme-error-banner"
                    >
                      <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                      <span className="break-words">{acmeActionError}</span>
                    </div>
                  )}

                  {/* V3 Hierarchy: Full-Width 3-Column Production Status + Quiet Sandbox Bottom Bar */}
                  <div className="space-y-2.5">
                    {/* Production 3-Column Strip */}
                    {(() => {
                      const prod = acmeStatus?.production;
                      const prodStyle = toneStyles(prodAcmeEval.statusBadge.tone);
                      const align = prodAcmeEval.gatewayAlignment;
                      const alignStyle = toneStyles(align.tone);
                      const totalLife =
                        typeof prod?.total_lifetime_days === "number" && prod.total_lifetime_days > 0
                          ? prod.total_lifetime_days
                          : 90;
                      const remDays = typeof prod?.days_remaining === "number" ? prod.days_remaining : null;
                      const lifePct =
                        remDays === null ? 0 : Math.max(0, Math.min(100, (remDays / totalLife) * 100));
                      const lifeFillColor =
                        prodAcmeEval.expiryBadge?.tone === "error"
                          ? "var(--critical)"
                          : prodAcmeEval.expiryBadge?.tone === "warn"
                          ? "var(--warning)"
                          : "var(--good)";
                      const shortFp = (fp?: string | null) => {
                        const s = (fp || "").trim();
                        if (!s) return "";
                        return s.length > 20 ? `${s.slice(0, 12)}…${s.slice(-4)}` : s;
                      };
                      const renewalDaysLabel = Math.max(
                        1,
                        Math.round(prodAcmeEval.expiryBadge?.renewalWindowDays ?? 30)
                      );
                      const hasProdAlerts = Boolean(
                        (prodAcmeEval.backoffActive && prodAcmeEval.backoffDeadline) ||
                          prodAcmeEval.circuitOpen ||
                          (prod?.last_error_code && !prodAcmeEval.circuitOpen)
                      );

                      return (
                        <div className="space-y-2" data-testid="ra-acme-production-card">
                          <div
                            className="pg-cert-strip"
                            style={{
                              borderColor: prodAcmeEval.circuitOpen
                                ? "var(--critical)"
                                : align.canRetryDelivery
                                ? "var(--warning)"
                                : "var(--border)",
                            }}
                          >
                            {/* Column 1: Domain & Status */}
                            <div className="pg-cert-col">
                              <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
                                <span>托管域名</span>
                                <span
                                  className="pp-chip text-[10px] font-semibold"
                                  style={{ background: prodStyle.bg, color: prodStyle.fg }}
                                  data-testid="ra-acme-prod-status"
                                >
                                  {prodAcmeEval.statusBadge.label}
                                </span>
                              </div>
                              <div className="flex items-center gap-2 text-[15px] font-semibold mono min-w-0" style={{ color: "var(--text-primary)" }}>
                                <span
                                  className={`pg-status-dot ${
                                    prodAcmeEval.circuitOpen
                                      ? "pg-status-dot-error"
                                      : prodAcmeEval.statusBadge.tone === "ok"
                                      ? "pg-status-dot-good"
                                      : prodAcmeEval.statusBadge.tone === "warn"
                                      ? "pg-status-dot-warn"
                                      : "pg-status-dot-muted"
                                  }`}
                                />
                                <span className="truncate" title={prod?.fqdn || form?.fqdn || ""}>
                                  {prod?.fqdn || form?.fqdn || "未配置域名"}
                                </span>
                              </div>
                              <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                自动写入并清理 DNS TXT 记录
                              </div>
                            </div>

                            {/* Column 2: Certificate Lifetime */}
                            <div className="pg-cert-col">
                              <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
                                <span>证书余量</span>
                                <span>≤{renewalDaysLabel} 天自动续签</span>
                              </div>
                              <div className="flex items-baseline gap-2">
                                {remDays !== null ? (
                                  <>
                                    <span className="text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
                                      {remDays > 0 ? `剩余 ${remDays} 天` : "已过期"}
                                    </span>
                                    <span className="text-xs" style={{ color: "var(--text-muted)" }}>
                                      / {totalLife} 天
                                    </span>
                                  </>
                                ) : (
                                  <span className="text-[15px] font-semibold" style={{ color: "var(--text-muted)" }}>
                                    尚未签发
                                  </span>
                                )}
                              </div>
                              <div className="pg-life-bar" aria-hidden="true">
                                <div
                                  className="pg-life-bar-fill"
                                  style={{ width: `${lifePct}%`, background: lifeFillColor }}
                                />
                              </div>
                              <div className="flex items-center justify-between gap-2 flex-wrap text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                <span className="mono">{prod?.not_after ? `${formatDateTimeShort(prod.not_after)} 到期` : "等待首次签发"}</span>
                                {prodAcmeEval.expiryBadge && (
                                  <span
                                    className="sr-only"
                                    data-testid="ra-acme-prod-expiry"
                                  >
                                    {prodAcmeEval.expiryBadge.label}
                                  </span>
                                )}
                              </div>
                            </div>

                            {/* Column 3: Dual-End Fingerprint Alignment */}
                            <div className="pg-cert-col" data-testid="ra-acme-fingerprint-align">
                              <div className="flex items-center justify-between gap-2 text-[11px] font-semibold" style={{ color: "var(--text-muted)" }}>
                                <span>双端部署一致性</span>
                                <span
                                  className="inline-flex items-center gap-1 text-[11px] font-semibold shrink-0"
                                  style={{ color: alignStyle.fg }}
                                  data-testid="ra-acme-align-badge"
                                >
                                  {align.status === "aligned" && <Check size={12} />}
                                  {align.status === "aligned" ? "已同步" : align.label}
                                </span>
                              </div>
                              <div
                                className="text-[13.5px] font-semibold mono truncate"
                                style={{ color: prod?.leaf_sha256 ? "var(--text-primary)" : "var(--text-muted)" }}
                                title={prod?.leaf_sha256 || ""}
                              >
                                {prod?.leaf_sha256 ? shortFp(prod.leaf_sha256) : "未签发"}
                              </div>
                              <div className="space-y-1 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                {align.status === "aligned" ? (
                                  <div>面板生产证书与网关在用指纹一致</div>
                                ) : (
                                  <>
                                    <div className="mono text-[10.5px] truncate" title={prod?.leaf_sha256 || ""}>
                                      面板 {prod?.leaf_sha256 ? shortFp(prod.leaf_sha256) : "未签发"} · 网关{" "}
                                      {prod?.gateway_installed_sha256 ? shortFp(prod.gateway_installed_sha256) : "尚未安装"}
                                    </div>
                                    <div>{align.detail}</div>
                                  </>
                                )}
                                {prod?.delivery_next_retry_at && align.canRetryDelivery && (
                                  <div style={{ color: "var(--warning-ink)" }}>
                                    自动交付重试：{formatDateTimeShort(prod.delivery_next_retry_at)}
                                  </div>
                                )}
                                {align.canRetryDelivery && (
                                  <div className="pt-0.5">
                                    <button
                                      type="button"
                                      className="pp-btn !py-0.5 !px-2 text-[11px]"
                                      disabled={renewingAcme}
                                      onClick={() => void handleAcmeRenewNow()}
                                      data-testid="ra-acme-inline-retry-delivery-btn"
                                    >
                                      {renewingAcme ? <Loader2 size={11} className="animate-spin" /> : <RefreshCw size={11} />}
                                      重试交付到网关
                                    </button>
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>

                          {/* Production Alerts (Shown Only When Active) */}
                          {hasProdAlerts && (
                            <div className="space-y-2">
                              {prodAcmeEval.backoffActive && prodAcmeEval.backoffDeadline && (
                                <div
                                  className="rounded-lg px-3 py-2 text-[11px] space-y-0.5"
                                  style={{
                                    background: "var(--warning-soft)",
                                    color: "var(--warning-ink)",
                                    border: "1px solid var(--warning)",
                                  }}
                                  data-testid="ra-acme-prod-backoff"
                                >
                                  <div className="font-semibold flex items-center gap-1">
                                    <Clock size={12} /> 限流/失败退避截止：{formatDateTimeShort(prodAcmeEval.backoffDeadline)}
                                  </div>
                                  <div>
                                    已累计失败 {prod?.consecutive_failures || 1} 次；退避期满前拒绝向 ACME 重复下单，手动触发不可绕过退避。
                                  </div>
                                </div>
                              )}

                              {prodAcmeEval.circuitOpen && (
                                <div
                                  className="rounded-lg px-3 py-2 text-[11px] space-y-1.5"
                                  style={{
                                    background: "var(--critical-soft)",
                                    color: "var(--critical-ink)",
                                    border: "1px solid var(--critical)",
                                  }}
                                  data-testid="ra-acme-prod-circuit"
                                >
                                  <div className="font-semibold flex items-center gap-1">
                                    <ShieldAlert size={13} /> 生产签发已熔断 · {prod?.circuit_reason || "RA_ACME_CIRCUIT_OPEN"}
                                  </div>
                                  <div>{prodAcmeEval.circuitReasonLabel}</div>
                                  {prod?.last_error_message && (
                                    <div className="opacity-90 break-words">{prod.last_error_message}</div>
                                  )}
                                  <button
                                    type="button"
                                    className="pp-btn !py-1 !px-2.5 text-[11px]"
                                    disabled={Boolean(issuingAcmeEnv)}
                                    onClick={() => void handleAcmeIssue("production", { resetCircuit: true })}
                                    data-testid="ra-acme-reset-prod-circuit-btn"
                                  >
                                    {issuingAcmeEnv === "production" ? (
                                      <Loader2 size={11} className="animate-spin" />
                                    ) : (
                                      <Wrench size={11} />
                                    )}
                                    重置熔断并重试
                                  </button>
                                </div>
                              )}

                              {prod?.last_error_code && !prodAcmeEval.circuitOpen && (
                                <div className="text-[11px] break-words px-1" style={{ color: "var(--critical-ink)" }}>
                                  最近异常：<span className="mono font-semibold">[{prod.last_error_code}]</span>{" "}
                                  {prod.last_error_message || REMOTE_ACCESS_ERROR_LABELS[prod.last_error_code] || ""}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })()}

                    {/* Quiet Sandbox Bottom Bar */}
                    {(() => {
                      const stg = acmeStatus?.staging;
                      const stgStyle = toneStyles(stagingAcmeEval.statusBadge.tone);
                      const stagingNeedsAttention = stagingAcmeEval.backoffActive || stagingAcmeEval.circuitOpen;
                      const stagingExpanded = stagingNeedsAttention || showStagingDetails;
                      const stagingSummary = stagingAcmeEval.circuitOpen
                        ? `熔断中 · ${stg?.circuit_reason || "CIRCUIT_OPEN"}`
                        : stagingAcmeEval.backoffActive && stagingAcmeEval.backoffDeadline
                        ? `退避等待至 ${formatDateTimeShort(stagingAcmeEval.backoffDeadline)}`
                        : stg?.cert_valid
                        ? "DNS-01 传播校验通过，未触碰生产证书"
                        : stg?.last_error_code
                        ? stg.status === "backoff" && stg.next_allowed_at && !Number.isNaN(Date.parse(stg.next_allowed_at))
                          ? `上次记录为 ${stg.last_error_code}，退避窗口已结束，不影响线上续签`
                          : `上次记录为 ${stg.last_error_code}，不影响线上续签`
                        : "尚未执行沙箱演练，不影响生产证书";

                      return (
                        <div className="space-y-2" data-testid="ra-acme-staging-card">
                          <div className="pg-sandbox-bar">
                            <div className="flex items-center gap-2 min-w-0 flex-wrap">
                              <span
                                className={`pg-status-dot ${
                                  stagingAcmeEval.circuitOpen
                                    ? "pg-status-dot-error"
                                    : stagingAcmeEval.backoffActive
                                    ? "pg-status-dot-warn"
                                    : stg?.cert_valid
                                    ? "pg-status-dot-good"
                                    : "pg-status-dot-muted"
                                }`}
                              />
                              <strong className="text-xs" style={{ color: "var(--text-primary)" }}>
                                沙箱演练
                              </strong>
                              <span
                                className="pp-chip text-[10px] font-semibold"
                                style={{ background: stgStyle.bg, color: stgStyle.fg }}
                                data-testid="ra-acme-staging-status"
                              >
                                {stagingAcmeEval.statusBadge.label}
                              </span>
                              <span className="text-[11.5px] truncate" style={{ color: "var(--text-secondary)" }}>
                                {stagingSummary}
                              </span>
                            </div>

                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                className="pp-btn !h-[26px] !px-2.5 !text-[11.5px]"
                                disabled={Boolean(issuingAcmeEnv) || !dnsCredsSummary?.configured}
                                onClick={() => void handleAcmeIssue("staging")}
                              >
                                {issuingAcmeEnv === "staging" ? <Loader2 size={11} className="animate-spin" /> : "测试签发"}
                              </button>
                              {!stagingNeedsAttention && (
                                <button
                                  type="button"
                                  className={`pg-text-btn${showStagingDetails ? " active" : ""}`}
                                  aria-expanded={showStagingDetails}
                                  onClick={() => setShowStagingDetails((v) => !v)}
                                >
                                  日志
                                  {showStagingDetails ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
                                </button>
                              )}
                            </div>
                          </div>

                          {stagingExpanded && (
                            <div
                              className="rounded-xl p-3 space-y-2 text-[11px]"
                              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                            >
                              <div className="flex items-center justify-between gap-2 flex-wrap" style={{ color: "var(--text-secondary)" }}>
                                <span>目标域名：{stg?.fqdn ? <span className="mono">{stg.fqdn}</span> : "-"}</span>
                                <span>账户：{stg?.has_account ? "已注册" : "未注册"}</span>
                                {stg?.not_after && (
                                  <span>到期时间：<span className="mono">{formatDateTimeShort(stg.not_after)}</span></span>
                                )}
                              </div>
                              {stg?.leaf_sha256 && (
                                <div className="truncate mono" style={{ color: "var(--text-secondary)" }} title={stg.leaf_sha256}>
                                  证书指纹：{stg.leaf_sha256.slice(0, 24)}...
                                </div>
                              )}

                              {stagingAcmeEval.backoffActive && stagingAcmeEval.backoffDeadline && (
                                <div
                                  className="rounded px-2.5 py-2 text-[11px] space-y-0.5"
                                  style={{
                                    background: "var(--warning-soft)",
                                    color: "var(--warning-ink)",
                                    border: "1px solid var(--warning)",
                                  }}
                                  data-testid="ra-acme-staging-backoff"
                                >
                                  <div className="font-semibold flex items-center gap-1">
                                    <Clock size={12} /> Staging 退避窗口截止：{formatDateTimeShort(stagingAcmeEval.backoffDeadline)}
                                  </div>
                                  <div>退避期内禁止重复下单，手动点击亦不可绕过退避。</div>
                                </div>
                              )}

                              {stagingAcmeEval.circuitOpen && (
                                <div
                                  className="rounded px-2.5 py-2 text-[11px] space-y-1.5"
                                  style={{
                                    background: "var(--critical-soft)",
                                    color: "var(--critical-ink)",
                                    border: "1px solid var(--critical)",
                                  }}
                                  data-testid="ra-acme-staging-circuit"
                                >
                                  <div className="font-semibold flex items-center gap-1">
                                    <ShieldAlert size={13} /> Staging 签发已熔断 · {stg?.circuit_reason || "CIRCUIT_OPEN"}
                                  </div>
                                  <div>{stagingAcmeEval.circuitReasonLabel}</div>
                                  <button
                                    type="button"
                                    className="pp-btn !py-1 !px-2 text-[11px]"
                                    disabled={Boolean(issuingAcmeEnv)}
                                    onClick={() => void handleAcmeIssue("staging", { resetCircuit: true })}
                                    data-testid="ra-acme-reset-staging-circuit-btn"
                                  >
                                    <Wrench size={11} /> 重置熔断并重试
                                  </button>
                                </div>
                              )}

                              {stg?.last_error_code && !stagingAcmeEval.circuitOpen && (
                                <div className="break-words mono" style={{ color: stagingAcmeEval.backoffActive ? "var(--critical-ink)" : "var(--text-secondary)" }}>
                                  {stg.last_attempt_at ? `${formatDateTimeShort(stg.last_attempt_at)} · ` : ""}
                                  {stg.last_error_code} ·{" "}
                                  {stg.last_error_message || REMOTE_ACCESS_ERROR_LABELS[stg.last_error_code] || ""}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })()}
                  </div>

                  {/* Pending TXT Cleanups Warning Box (if any leftover challenge records exist) */}
                  {pendingTxtCount > 0 && (
                    <div
                      className="rounded-md p-2.5 space-y-1.5 text-[11px]"
                      style={{
                        background: "var(--warning-soft)",
                        color: "var(--warning-ink)",
                        border: "1px solid var(--warning)",
                      }}
                      data-testid="ra-acme-pending-txt-box"
                    >
                      <div className="font-semibold flex items-center gap-1.5">
                        <AlertTriangle size={13} />
                        检测到 {pendingTxtCount} 条待清理的 ACME 残留 TXT 挑战记录（仅清理本系统归属记录）
                      </div>
                      <div className="space-y-1">
                        {(acmeStatus?.pending_txt_cleanups || []).map((entry) => (
                          <div
                            key={entry.id}
                            className="mono text-[10px] rounded px-2 py-1 break-all"
                            style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
                          >
                            {entry.challenge_fqdn} ({entry.environment} · {entry.zone_name}) · {formatDateTimeShort(entry.created_at)}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* ACME Maintenance Actions */}
                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    <button
                      type="button"
                      className="pp-btn text-xs"
                      disabled={renewingAcme}
                      onClick={() => void handleAcmeRenewNow()}
                      data-testid="ra-acme-renew-now-btn"
                    >
                      {renewingAcme ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
                      检查续签 / 重试交付
                    </button>

                    <button
                      type="button"
                      className="pp-btn text-xs"
                      disabled={cleaningTxt || !dnsCredsSummary?.configured}
                      onClick={() => void handleAcmeCleanupTxt()}
                      data-testid="ra-acme-cleanup-txt-btn"
                    >
                      {cleaningTxt ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />}
                      清理残留 TXT
                      {pendingTxtCount > 0 && (
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                          style={{ background: "var(--warning)", color: "#191919" }}
                          data-testid="ra-acme-pending-txt-badge"
                        >
                          {pendingTxtCount}
                        </span>
                      )}
                    </button>
                  </div>
                </div>

                {/* ---------- STEP 4: Anti-Pollution DDNS Config & WAN Evidence Status ---------- */}
                <div
                  className="rounded-xl p-3.5 space-y-3 text-xs"
                  style={{ background: "var(--surface-2)" }}
                  data-testid="ra-managed-step4-ddns"
                >
                  <div className="flex items-start justify-between gap-2 flex-wrap">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-semibold flex items-center gap-1.5 flex-wrap">
                        <span
                          className="px-1.5 py-0.5 rounded text-[10px] font-semibold"
                          style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                        >
                          Step 4
                        </span>
                        <Globe size={14} style={{ color: "var(--accent)" }} />
                        <span>DDNS 自动同步与公网 IP 状态</span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                        {ddnsIpSource === "unifi_wan"
                          ? "直接读取 UniFi 网关指定 WAN 口公网 IP 并自动防误写；关闭后保留现有记录。"
                          : "自动探测公网 IP 并更新解析（绕过本机代理、防误写）；关闭后保留现有记录。"}
                      </div>
                    </div>

                    <button
                      type="button"
                      className="pp-btn text-xs shrink-0"
                      disabled={syncingDdns || !dnsCredsSummary?.configured}
                      title={!dnsCredsSummary?.configured ? "请先在 Step 1 保存 DNS 凭据" : undefined}
                      onClick={() => void handleDdnsSync({ allowTakeover: false })}
                      data-testid="ra-ddns-sync-btn"
                    >
                      {syncingDdns ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
                      立即同步 DDNS
                    </button>
                  </div>

                  {/* Form-Bound DDNS Settings (Saved via PUT /api/remote-access) */}
                  <div
                    className="pt-2.5 space-y-2.5"
                    style={{ borderTop: "1px solid var(--grid)" }}
                  >
                    <label className="inline-flex items-center gap-2 text-xs font-semibold cursor-pointer">
                      <input
                        type="checkbox"
                        checked={form.ddns_enabled ?? true}
                        onChange={(e) => setForm({ ...form, ddns_enabled: e.target.checked })}
                        data-testid="ra-ddns-enabled-checkbox"
                      />
                      <span>启用托管 DDNS 自动同步（修改后请点击下方「保存草稿」）</span>
                    </label>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-start">
                      <label
                        className="rounded-md px-2.5 py-2 flex items-start gap-2 cursor-pointer"
                        style={{
                          background: managedFamilies.includes("ipv4") ? "var(--accent-soft)" : "var(--surface-1)",
                          border: `1px solid ${managedFamilies.includes("ipv4") ? "var(--accent)" : "var(--border)"}`,
                        }}
                      >
                        <input
                          type="checkbox"
                          className="mt-0.5"
                          checked={managedFamilies.includes("ipv4")}
                          onChange={(e) => handleToggleFamily("ipv4", e.target.checked)}
                          data-testid="ra-ddns-ipv4-toggle"
                        />
                        <div className="space-y-0.5">
                          <div className="font-semibold text-xs">启用 IPv4（A 记录）</div>
                          <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                            国内多源公网 IP 一致即自动同步
                          </div>
                        </div>
                      </label>

                      <label
                        className="rounded-md px-2.5 py-2 flex items-start gap-2 cursor-pointer"
                        style={{
                          background: managedFamilies.includes("ipv6") ? "var(--accent-soft)" : "var(--surface-1)",
                          border: `1px solid ${managedFamilies.includes("ipv6") ? "var(--accent)" : "var(--border)"}`,
                        }}
                      >
                        <input
                          type="checkbox"
                          className="mt-0.5"
                          checked={managedFamilies.includes("ipv6")}
                          onChange={(e) => handleToggleFamily("ipv6", e.target.checked)}
                          data-testid="ra-ddns-ipv6-toggle"
                        />
                        <div className="space-y-0.5">
                          <div className="font-semibold text-xs">启用 IPv6（AAAA 记录）</div>
                          <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                            默认关闭；需匹配本机固定公网 IPv6
                          </div>
                        </div>
                      </label>

                      <div className="space-y-1">
                        <label className="block text-xs font-medium" htmlFor="ra-ddns-ttl-input">
                          记录 TTL（秒，{DDNS_TTL_MIN}–{DDNS_TTL_MAX}）
                        </label>
                        <input
                          id="ra-ddns-ttl-input"
                          type="number"
                          min={DDNS_TTL_MIN}
                          max={DDNS_TTL_MAX}
                          className="pp-input w-full mono"
                          value={form.ddns_ttl ?? DDNS_TTL_DEFAULT}
                          onChange={(e) => setForm({ ...form, ddns_ttl: Number(e.target.value) })}
                          data-testid="ra-ddns-ttl-input"
                        />
                        <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                          默认 600s；阿里云与腾讯云免费套餐需 ≥ 600s。
                        </div>
                      </div>
                    </div>

                    {/* Progressive Disclosure: Public IP Source Selector (only visible when UniFi is configured or already selected) */}
                    {showDdnsIpSourceControls && (
                      <div
                        className="pt-2.5 space-y-2.5"
                        style={{ borderTop: "1px solid var(--grid)" }}
                        data-testid="ra-ddns-ip-source-section"
                      >
                        <div className="space-y-1">
                          <div className="text-xs font-medium">公网 IP 获取方式</div>
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                            <button
                              type="button"
                              onClick={() => handleSelectDdnsIpSource("public_probe")}
                              className="rounded-md px-3 py-2 text-left cursor-pointer transition space-y-0.5"
                              style={{
                                background: ddnsIpSource === "public_probe" ? "var(--accent-soft)" : "var(--surface-1)",
                                border:
                                  ddnsIpSource === "public_probe"
                                    ? "1.5px solid var(--accent)"
                                    : "1px solid var(--border)",
                              }}
                              aria-pressed={ddnsIpSource === "public_probe"}
                              data-testid="ra-ddns-source-public-probe"
                            >
                              <div
                                className="font-semibold text-xs"
                                style={{
                                  color: ddnsIpSource === "public_probe" ? "var(--accent)" : "var(--text-primary)",
                                }}
                              >
                                国内多源公网探测（默认）
                              </div>
                              <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                                多源探测并自动绕过本机代理，默认可用
                              </div>
                            </button>

                            <button
                              type="button"
                              onClick={() => handleSelectDdnsIpSource("unifi_wan")}
                              className="rounded-md px-3 py-2 text-left cursor-pointer transition space-y-0.5"
                              style={{
                                background: ddnsIpSource === "unifi_wan" ? "var(--accent-soft)" : "var(--surface-1)",
                                border:
                                  ddnsIpSource === "unifi_wan"
                                    ? "1.5px solid var(--accent)"
                                    : "1px solid var(--border)",
                              }}
                              aria-pressed={ddnsIpSource === "unifi_wan"}
                              data-testid="ra-ddns-source-unifi-wan"
                            >
                              <div
                                className="font-semibold text-xs"
                                style={{
                                  color: ddnsIpSource === "unifi_wan" ? "var(--accent)" : "var(--text-primary)",
                                }}
                              >
                                已对接的 UniFi 网关 WAN 口
                              </div>
                              <div className="text-[10px]" style={{ color: "var(--text-secondary)" }}>
                                复用系统设置 UniFi 本地接口，精确读取指定 WAN 口公网 IP
                              </div>
                            </button>
                          </div>
                        </div>

                        {ddnsIpSource === "unifi_wan" && (
                          <div className="space-y-2">
                            {!unifiConfigured ? (
                              <div
                                className="rounded-md p-2.5 text-[11px] space-y-2"
                                style={{
                                  background: "var(--warning-soft)",
                                  color: "var(--warning-ink)",
                                  border: "1px solid var(--warning)",
                                }}
                                data-testid="ra-ddns-unifi-unconfigured-warning"
                              >
                                <div className="font-semibold flex items-center gap-1.5">
                                  <AlertTriangle size={13} />
                                  系统设置中尚未配置 UniFi 本地接口
                                </div>
                                <div>
                                  当前草稿仍指向 UniFi 网关 WAN 口（
                                  <span className="mono font-semibold">{ddnsUnifiWan || "未选择"}</span>
                                  ），同步时将自动暂停写入且不删除既有 DNS 记录。请前往「系统设置 → UniFi 控制器」完成配置，或切回「国内多源公网探测（默认）」。
                                </div>
                                <button
                                  type="button"
                                  className="pp-btn !py-1 !px-2.5 text-[11px]"
                                  onClick={() => handleSelectDdnsIpSource("public_probe")}
                                  data-testid="ra-ddns-fallback-public-probe-btn"
                                >
                                  切回国内多源公网探测
                                </button>
                              </div>
                            ) : (
                              <div
                                className="rounded-md p-2.5 space-y-2"
                                style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                                data-testid="ra-ddns-unifi-wan-picker"
                              >
                                <div className="flex items-center justify-between gap-2 flex-wrap">
                                  <div className="flex items-center gap-1.5 flex-wrap">
                                    <Router size={13} style={{ color: "var(--accent)" }} />
                                    <span className="font-semibold text-xs">目标 UniFi WAN 接口</span>
                                    {unifiDeviceName && (
                                      <span className="pp-chip text-[10px]">{unifiDeviceName}</span>
                                    )}
                                    {ddnsUnifiWan && (
                                      <span
                                        className="pp-chip mono text-[10px] font-semibold"
                                        style={{
                                          background: "var(--accent-soft)",
                                          color: "var(--accent)",
                                        }}
                                      >
                                        已选 {ddnsUnifiWan}
                                      </span>
                                    )}
                                  </div>
                                  <button
                                    type="button"
                                    className="pp-btn !py-0.5 !px-2 text-[11px]"
                                    disabled={loadingUnifiWans}
                                    onClick={() => void loadManagedUnifiWans({ silent: false })}
                                    data-testid="ra-ddns-unifi-refresh-btn"
                                  >
                                    <RefreshCw size={11} className={loadingUnifiWans ? "animate-spin" : ""} />
                                    刷新 WAN 口
                                  </button>
                                </div>

                                {unifiWansError && (
                                  <div
                                    className="rounded px-2.5 py-1.5 text-[11px] flex items-start gap-1.5"
                                    style={{
                                      background: "var(--critical-soft)",
                                      color: "var(--critical-ink)",
                                      border: "1px solid var(--critical)",
                                    }}
                                    data-testid="ra-ddns-unifi-error"
                                  >
                                    <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                                    <span className="break-words">{unifiWansError}</span>
                                  </div>
                                )}

                                {loadingUnifiWans && unifiWans.length === 0 ? (
                                  <div
                                    className="text-[11px] flex items-center gap-1.5 py-1"
                                    style={{ color: "var(--text-secondary)" }}
                                  >
                                    <Loader2 size={12} className="animate-spin" />
                                    正在从 UniFi 网关读取 WAN 接口列表...
                                  </div>
                                ) : unifiWans.length > 0 ? (
                                  <div className="space-y-1.5">
                                    {unifiWans.map((wan) => {
                                      const evalOpt = evaluateUnifiWanOption(wan);
                                      const badgeSt = toneStyles(evalOpt.badgeTone);
                                      const selected = ddnsUnifiWan === wan.wan_key.toLowerCase();
                                      return (
                                        <button
                                          key={wan.wan_key}
                                          type="button"
                                          onClick={() => {
                                            setForm({ ...form, ddns_unifi_wan: wan.wan_key });
                                            setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
                                          }}
                                          className="w-full rounded-md px-2.5 py-2 text-left cursor-pointer transition flex items-center justify-between gap-2 flex-wrap"
                                          style={{
                                            background: selected ? "var(--accent-soft)" : "var(--surface-2)",
                                            border: selected
                                              ? "1.5px solid var(--accent)"
                                              : "1px solid var(--border)",
                                            opacity: evalOpt.isRecommendedPublic || selected ? 1 : 0.82,
                                          }}
                                          aria-pressed={selected}
                                          data-testid={`ra-ddns-unifi-wan-${wan.wan_key}`}
                                        >
                                          <div className="min-w-0 space-y-0.5">
                                            <div className="mono text-[11px] font-semibold break-all">
                                              {evalOpt.summaryText}
                                            </div>
                                            {(wan.isp_name || wan.port_idx !== null || wan.is_public_ipv6) && (
                                              <div
                                                className="text-[10px] flex items-center gap-2 flex-wrap"
                                                style={{ color: "var(--text-muted)" }}
                                              >
                                                {wan.isp_name && <span>运营商：{wan.isp_name}</span>}
                                                {wan.port_idx !== null && <span>端口 #{wan.port_idx}</span>}
                                                {wan.is_public_ipv6 && (
                                                  <span className="mono">IPv6: {wan.ipv6[0]}</span>
                                                )}
                                              </div>
                                            )}
                                          </div>
                                          <span
                                            className="pp-chip text-[10px] font-semibold shrink-0"
                                            style={{
                                              background: badgeSt.bg,
                                              color: badgeSt.fg,
                                              border: `1px solid ${badgeSt.border}`,
                                            }}
                                          >
                                            {evalOpt.badgeLabel}
                                          </span>
                                        </button>
                                      );
                                    })}
                                  </div>
                                ) : (
                                  <div className="space-y-1.5">
                                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                      暂未拉取到 UniFi 网关 WAN 接口列表，可点击「刷新 WAN 口」重试或手动指定接口键名（如 wan1、wan2）：
                                    </div>
                                    <input
                                      type="text"
                                      className="pp-input w-40 mono text-xs"
                                      placeholder="wan1"
                                      value={form.ddns_unifi_wan || ""}
                                      onChange={(e) => {
                                        setForm({ ...form, ddns_unifi_wan: e.target.value.toLowerCase() });
                                        setTakeoverConfirmByFamily(emptyDdnsTakeoverConfirmMap());
                                      }}
                                      data-testid="ra-ddns-unifi-wan-input"
                                    />
                                  </div>
                                )}

                                {unifiWansLoadedOnce &&
                                  unifiWans.length > 0 &&
                                  ddnsUnifiWan &&
                                  !selectedUnifiWanObj && (
                                    <div
                                      className="rounded px-2.5 py-1.5 text-[11px]"
                                      style={{
                                        background: "var(--warning-soft)",
                                        color: "var(--warning-ink)",
                                        border: "1px solid var(--warning)",
                                      }}
                                    >
                                      当前草稿配置的接口 <span className="mono font-semibold">{ddnsUnifiWan}</span>{" "}
                                      未出现在网关 WAN 列表中，请在上方重新选择可用接口。
                                    </div>
                                  )}

                                {selectedUnifiWanEval &&
                                  !selectedUnifiWanEval.isRecommendedPublic &&
                                  selectedUnifiWanEval.cautionMessage && (
                                    <div
                                      className="rounded px-2.5 py-1.5 text-[11px] flex items-start gap-1.5"
                                      style={{
                                        background: "var(--warning-soft)",
                                        color: "var(--warning-ink)",
                                        border: "1px solid var(--warning)",
                                      }}
                                      data-testid="ra-ddns-unifi-nonpublic-warning"
                                    >
                                      <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                                      <span>{selectedUnifiWanEval.cautionMessage}</span>
                                    </div>
                                  )}

                                <div className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                  请选择标注「在线公网」的 WAN 接口，避免选择 CGNAT 非公网、内网接口或离线口；切换来源或 WAN 口后请点击下方「保存草稿」。
                                </div>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Provider-Wide DDNS Rate Limit Banner */}
                  {ddnsProviderBackoffActive && ddnsStatus?.provider_next_retry_at && (
                    <div
                      className="rounded-md px-3 py-2 text-[11px] flex items-start gap-2"
                      style={{
                        background: "var(--warning-soft)",
                        color: "var(--warning-ink)",
                        border: "1px solid var(--warning)",
                      }}
                      data-testid="ra-ddns-provider-backoff"
                    >
                      <Clock size={13} className="shrink-0 mt-0.5" />
                      <span>
                        DNS 服务商触发限流退避（{ddnsStatus.provider_last_rate_limit_code || "DNS_RATE_LIMITED"}），IPv4/IPv6 共享退避至{" "}
                        <span className="mono font-semibold">{formatDateTimeShort(ddnsStatus.provider_next_retry_at)}</span>，期间保持旧解析不变。
                      </span>
                    </div>
                  )}

                  {ddnsActionError && (
                    <div
                      className="rounded-md px-3 py-2 text-[11px] flex items-start gap-2"
                      style={{
                        background: "var(--critical-soft)",
                        color: "var(--critical-ink)",
                        border: "1px solid var(--critical)",
                      }}
                      data-testid="ra-ddns-error-banner"
                    >
                      <AlertTriangle size={13} className="shrink-0 mt-0.5" />
                      <span className="break-words">{ddnsActionError}</span>
                    </div>
                  )}

                  {/* Per-Family DDNS Runtime Status Cards (IPv4 & IPv6) */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                    {(
                      [
                        { fam: "ipv4" as const, title: "IPv4（A 记录）运行态", evalRes: ipv4DdnsEval, fstate: ddnsStatus?.families?.ipv4 },
                        { fam: "ipv6" as const, title: "IPv6（AAAA 记录）运行态", evalRes: ipv6DdnsEval, fstate: ddnsStatus?.families?.ipv6 },
                      ] as const
                    ).map(({ fam, title, evalRes, fstate }) => {
                      const statusSt = toneStyles(evalRes.statusBadge.tone);
                      const evSt = toneStyles(evalRes.evidenceBadge.tone);
                      const currentTakeoverFp = ddnsTakeoverGuard.allowed
                        ? ddnsTakeoverGuard.fingerprints[fam]
                        : null;
                      const takeoverConfirmed =
                        ddnsTakeoverGuard.allowed &&
                        isDdnsTakeoverConfirmed(takeoverConfirmByFamily, fam, currentTakeoverFp);
                      return (
                        <div
                          key={fam}
                          className="rounded-lg p-3 space-y-2"
                          style={{
                            background: "var(--surface-1)",
                            border: `1px solid ${
                              evalRes.isPausedUnverifiedWan
                                ? "var(--warning)"
                                : evalRes.canExplicitTakeover || evalRes.isHardConflict
                                ? "var(--critical)"
                                : "var(--border)"
                            }`,
                          }}
                          data-testid={`ra-ddns-family-${fam}`}
                        >
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <span className="font-semibold text-xs">{title}</span>
                            <span
                              className="pp-chip text-[10px] font-semibold"
                              style={{ background: statusSt.bg, color: statusSt.fg }}
                              data-testid={`ra-ddns-status-${fam}`}
                            >
                              {evalRes.statusBadge.label}
                            </span>
                          </div>

                          {/* WAN Evidence Badge */}
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span
                              className="pp-chip text-[10px] font-medium"
                              style={{ background: evSt.bg, color: evSt.fg, border: `1px solid ${evSt.border}` }}
                              data-testid={`ra-ddns-evidence-${fam}`}
                            >
                              {evalRes.evidenceBadge.label}
                            </span>
                            <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                              {evalRes.evidenceBadge.detail}
                            </span>
                          </div>

                          {/* Plain-Language Callout for paused_unverified_wan */}
                          {evalRes.isPausedUnverifiedWan && (
                            <div
                              className="rounded px-2.5 py-2 text-[11px] space-y-1"
                              style={{
                                background: "var(--warning-soft)",
                                color: "var(--warning-ink)",
                                border: "1px solid var(--warning)",
                              }}
                              data-testid={`ra-ddns-paused-unverified-${fam}`}
                            >
                              <div className="font-semibold flex items-center gap-1">
                                <ShieldAlert size={13} /> 防污染保护已自动触发
                              </div>
                              <div>{evalRes.pausedUnverifiedExplanation}</div>
                            </div>
                          )}

                          {/* Synced IP, Debounce Candidate & Cooldown Metadata */}
                          <div className="text-[11px] space-y-1" style={{ color: "var(--text-secondary)" }}>
                            <div className="flex items-center justify-between gap-2 flex-wrap">
                              <span>
                                当前已同步 IP：
                                <span className="mono font-semibold" style={{ color: "var(--text-primary)" }}>
                                  {fstate?.current_ip || "尚未同步"}
                                </span>
                              </span>
                              {fstate?.last_updated_at && (
                                <span className="text-[10px]" style={{ color: "var(--text-muted)" }}>
                                  更新于 {formatDateTimeShort(fstate.last_updated_at)}
                                </span>
                              )}
                            </div>

                            {evalRes.hasDebounceCandidate && (
                              <div
                                className="rounded px-2 py-1 text-[10px]"
                                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
                                data-testid={`ra-ddns-debounce-${fam}`}
                              >
                                两轮防抖观察：{evalRes.debounceText}
                                {fstate?.first_seen_at ? ` · 首见 ${formatDateTimeShort(fstate.first_seen_at)}` : ""}
                              </div>
                            )}

                            {evalRes.inCooldown && (
                              <div className="text-[10px]" style={{ color: "var(--warning-ink)" }}>
                                冷却期生效中（300s 防抖动保护
                                {evalRes.cooldownRemainingSec > 0 ? `，约剩余 ${evalRes.cooldownRemainingSec} 秒` : ""}），暂缓重复写入。
                              </div>
                            )}

                            {evalRes.backoffActive && fstate?.next_retry_at && (
                              <div className="text-[10px]" style={{ color: "var(--warning-ink)" }}>
                                退避重试截止：{formatDateTimeShort(fstate.next_retry_at)}（连续异常 {fstate.consecutive_errors} 次）
                              </div>
                            )}

                            {evalRes.errorSummary && (
                              <div className="text-[11px] break-words" style={{ color: "var(--critical-ink)" }}>
                                最近错误：{evalRes.errorSummary}
                              </div>
                            )}
                          </div>

                          {/* Explicit Inline Takeover Confirmation for Non-Owned / Externally Modified Records */}
                          {evalRes.canExplicitTakeover && (
                            <div
                              className="rounded p-2.5 space-y-2 text-[11px]"
                              style={{
                                background: "var(--warning-soft)",
                                color: "var(--warning-ink)",
                                border: "1px solid var(--warning)",
                              }}
                              data-testid={`ra-ddns-takeover-box-${fam}`}
                            >
                              <div className="font-semibold flex items-center gap-1">
                                <AlertTriangle size={13} /> 检测到已有非托管记录冲突（默认绝不静默覆盖）
                              </div>
                              {fstate?.conflicts && fstate.conflicts.length > 0 && (
                                <div className="space-y-1">
                                  {fstate.conflicts.map((rec) => (
                                    <div
                                      key={rec.record_id || `${rec.type}-${rec.value}`}
                                      className="mono text-[10px] rounded px-2 py-1 break-all"
                                      style={{ background: "var(--surface-1)", color: "var(--text-primary)" }}
                                    >
                                      {rec.type} {rec.name} → {rec.value}（TTL {rec.ttl}s · ID {rec.record_id}）
                                    </div>
                                  ))}
                                </div>
                              )}
                              {!currentTakeoverFp && (
                                <div className="text-[10px]" style={{ color: "var(--warning-ink)" }}>
                                  {ddnsTakeoverGuard.blockReason ||
                                    "当前服务商、目标域名或冲突记录快照已变更，请先点击「立即同步 DDNS」刷新最新冲突记录后再确认接管。"}
                                </div>
                              )}
                              <label
                                className={`flex items-start gap-1.5 ${
                                  ddnsTakeoverGuard.allowed && currentTakeoverFp
                                    ? "cursor-pointer"
                                    : "cursor-not-allowed opacity-60"
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  className="mt-0.5"
                                  disabled={!ddnsTakeoverGuard.allowed || !currentTakeoverFp}
                                  checked={takeoverConfirmed}
                                  onChange={(e) =>
                                    setTakeoverConfirmByFamily((prev) => ({
                                      ...prev,
                                      [fam]:
                                        e.target.checked && ddnsTakeoverGuard.allowed && currentTakeoverFp
                                          ? currentTakeoverFp
                                          : null,
                                    }))
                                  }
                                  data-testid={`ra-ddns-takeover-confirm-${fam}`}
                                />
                                <span>我确认上述已有 {fam.toUpperCase()} 记录可由本系统接管并更新为最新公网 IP。</span>
                              </label>
                              <button
                                type="button"
                                className="pp-btn pp-btn-primary !py-1 !px-2.5 text-[11px]"
                                disabled={syncingDdns || !ddnsTakeoverGuard.allowed || !takeoverConfirmed}
                                onClick={() => void handleDdnsSync({ allowTakeover: true, families: [fam] })}
                                data-testid={`ra-ddns-takeover-btn-${fam}`}
                              >
                                {syncingDdns ? <Loader2 size={11} className="animate-spin" /> : <Check size={11} />}
                                接管已有记录并同步
                              </button>
                            </div>
                          )}

                          {/* Hard Conflict Notice (CNAME / Proxied / Multiple / Line — Cannot Auto-Takeover) */}
                          {evalRes.isHardConflict && fstate?.conflicts && fstate.conflicts.length > 0 && (
                            <div
                              className="rounded p-2 text-[11px] space-y-1"
                              style={{
                                background: "var(--critical-soft)",
                                color: "var(--critical-ink)",
                                border: "1px solid var(--critical)",
                              }}
                            >
                              <div className="font-semibold">硬性解析冲突（请前往 DNS 服务商控制台手动清理后再同步）：</div>
                              {fstate.conflicts.map((rec) => (
                                <div key={rec.record_id || `${rec.type}-${rec.value}`} className="mono text-[10px] break-all">
                                  • {rec.type} {rec.name} → {rec.value}
                                  {rec.proxied ? " (proxied=true)" : ""}
                                  {rec.line ? ` (线路：${rec.line})` : ""}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {ddnsStatus?.last_sync_at && (
                    <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                      最近同步检测：{formatDateTimeShort(ddnsStatus.last_sync_at)}
                      {ddnsStatus.fqdn ? ` · 目标域名 ${ddnsStatus.fqdn}` : ""}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* ==================== Inbound Endpoints Editor ==================== */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="space-y-0.5">
                <div className="text-xs font-semibold flex items-center gap-1.5">
                  <Globe size={14} style={{ color: "var(--accent)" }} />
                  入站端点与授权设备（{form.endpoints.length} 条）
                </div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  支持 Trojan + TLS、VMess + TLS、AnyTLS + TLS（需 sing-box 1.12+）与 Hysteria2（Hysteria2 需网关支持 QUIC：{quicCap.supported ? "已就绪" : "当前不可用"}）。
                </div>
              </div>
              <button
                type="button"
                className="pp-btn !py-1 !px-2.5 text-xs"
                onClick={handleAddEndpoint}
                data-testid="ra-add-endpoint-btn"
              >
                <Plus size={12} /> 新增入站端点
              </button>
            </div>

            {form.endpoints.length === 0 ? (
              <div
                className="rounded-lg p-4 text-center text-xs space-y-2"
                style={{ background: "var(--surface-1)", border: "1px dashed var(--border)", color: "var(--text-muted)" }}
              >
                <div>尚未配置远程接入端点。勾选上方「启用远程接入」或点击「新增入站端点」将默认创建 1 条 Trojan + TLS 端点。</div>
              </div>
            ) : (
              <div className="space-y-3">
                {form.endpoints.map((ep, idx) => {
                  const protoOptions = getProtocolOptions(quicCap, ep.protocol, anytlsCap);
                  const epErrs = endpointErrors[idx] || [];
                  const advOpen = Boolean(advancedOpenByIdx[idx]);
                  const bindErrInline = ep.bind_address ? validateExplicitBindAddress(ep.bind_address, ep.family) : null;
                  const hy2Incompatible = ep.protocol === "hysteria2" && !quicCap.supported;
                  const anytlsIncompatible = ep.protocol === "anytls" && !anytlsCap.supported;

                  return (
                    <div
                      key={idx}
                      className="rounded-xl p-3.5 space-y-3"
                      style={{
                        background: "var(--surface-2)",
                        boxShadow: epErrs.length > 0 ? "inset 0 0 0 1px var(--critical)" : undefined,
                      }}
                      data-testid={`ra-endpoint-${idx}`}
                    >
                      {/* Endpoint Top Row */}
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <div className="flex items-center gap-2 flex-wrap min-w-0">
                          <span className="text-xs font-semibold">端点 #{idx + 1}</span>
                          <input
                            type="text"
                            className="pp-input !py-1 !px-2 text-xs mono w-36"
                            value={ep.id}
                            onChange={(e) => updateEndpoint(idx, { id: e.target.value.toLowerCase() })}
                            placeholder="home-trojan"
                            aria-label={`端点 ${idx + 1} ID`}
                          />
                          <span className="pp-chip mono text-[10px]">tag: ra-{ep.id || "..."}</span>
                          <select
                            className="pp-input !py-1 !px-2 text-xs"
                            value={ep.family}
                            onChange={(e) => updateEndpoint(idx, { family: e.target.value as RemoteAccessFamily })}
                            aria-label={`端点 ${idx + 1} 地址族`}
                          >
                            <option value="ipv4">IPv4</option>
                            <option value="ipv6">IPv6</option>
                          </select>
                          <span
                            className="pp-chip text-[10px]"
                            style={
                              ep.scope === "lan_direct_exit"
                                ? { background: "var(--warning-soft)", color: "var(--warning-ink)" }
                                : { background: "var(--good-soft)", color: "var(--good-ink)" }
                            }
                          >
                            {ep.scope === "lan_direct_exit" ? "内网 + 本地宽带直出" : "仅访问内网"}
                          </span>
                        </div>
                        <button
                          type="button"
                          className="pp-btn pp-btn-danger !py-1 !px-2 text-xs"
                          onClick={() => handleRemoveEndpoint(idx)}
                          title="删除此端点"
                        >
                          <Trash2 size={12} /> 删除
                        </button>
                      </div>

                      {/* Core Endpoint Fields */}
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div className="space-y-1">
                          <label className="block text-xs font-medium">协议</label>
                          <select
                            className="pp-input w-full"
                            value={ep.protocol}
                            onChange={(e) => updateEndpoint(idx, { protocol: e.target.value as RemoteAccessProtocol })}
                            data-testid={`ra-ep-protocol-${idx}`}
                          >
                            {protoOptions.map((opt) => (
                              <option key={opt.value} value={opt.value} disabled={opt.disabled}>
                                {opt.label}
                              </option>
                            ))}
                          </select>
                          {hy2Incompatible && (
                            <div className="text-[11px]" style={{ color: "var(--critical-ink)" }}>
                              {quicCap.reason}，请切换为 {anytlsCap.supported ? "Trojan、VMess 或 AnyTLS" : "Trojan 或 VMess"}。
                            </div>
                          )}
                          {anytlsIncompatible && (
                            <div className="text-[11px]" style={{ color: "var(--critical-ink)" }}>
                              {anytlsCap.reason}，请升级 sing-box 至 1.12+ 或切换其他协议。
                            </div>
                          )}
                        </div>

                        <div className="space-y-1">
                          <label className="block text-xs font-medium">公网端口（{ep.protocol === "hysteria2" ? "UDP" : "TCP"}）</label>
                          <input
                            type="number"
                            min={1}
                            max={65535}
                            className="pp-input w-full mono"
                            value={ep.public_port}
                            onChange={(e) => {
                              const nextPort = Number(e.target.value);
                              updateEndpoint(idx, {
                                public_port: nextPort,
                                ...(ep.separate_ports ? {} : { listen_port: nextPort }),
                              });
                            }}
                            data-testid={`ra-ep-public-port-${idx}`}
                          />
                        </div>

                        <div className="space-y-1">
                          <label className="block text-xs font-medium">允许访问的内网网段（LAN CIDR）</label>
                          <input
                            type="text"
                            className="pp-input w-full mono"
                            placeholder={ep.family === "ipv6" ? "例如 2001:db8:1::/48" : "例如 192.0.2.0/24"}
                            value={ep.lan_cidrs_text}
                            onChange={(e) => updateEndpoint(idx, { lan_cidrs_text: e.target.value })}
                            data-testid={`ra-ep-lan-cidrs-${idx}`}
                          />
                          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                            默认仅允许访问以下内网网段（多段用逗号分隔，禁止 0.0.0.0/0）。
                          </div>
                        </div>
                      </div>

                      {/* Authorized Devices Multi-Select */}
                      <div className="space-y-1.5">
                        <div className="text-xs font-medium">授权设备（来自策略 devices 列表）</div>
                        {deviceEntries.length === 0 ? (
                          <div
                            className="rounded-md px-2.5 py-2 text-[11px]"
                            style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
                          >
                            当前策略尚未声明设备，请先在「路由规则工作台 → 设备」中定义个人设备后再勾选授权。
                          </div>
                        ) : (
                          <div className="flex flex-wrap gap-2">
                            {deviceEntries.map(([devId, devMeta]) => {
                              const checked = ep.selected_devices.includes(devId);
                              const targets = resolvePolicyDeviceTargets(devMeta);
                              return (
                                <label
                                  key={devId}
                                  className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs cursor-pointer transition"
                                  style={{
                                    background: checked ? "var(--accent-soft)" : "var(--surface-2)",
                                    border: `1px solid ${checked ? "var(--accent)" : "var(--border)"}`,
                                    color: checked ? "var(--accent)" : "var(--text-primary)",
                                  }}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    onChange={() => handleToggleEndpointDevice(idx, devId)}
                                  />
                                  <span className="font-medium">{devMeta.name || devId}</span>
                                  <span className="mono text-[10px] opacity-75">
                                    {devId} · {targets.join("/")}
                                  </span>
                                </label>
                              );
                            })}
                          </div>
                        )}
                      </div>

                      {/* Collapsible Advanced Options */}
                      <div className="pt-1" style={{ borderTop: "1px solid var(--grid)" }}>
                        <button
                          type="button"
                          className="inline-flex items-center gap-1.5 text-xs font-medium cursor-pointer py-1 px-0 bg-transparent border-0"
                          style={{ color: "var(--text-secondary)" }}
                          aria-expanded={advOpen}
                          onClick={() => setAdvancedOpenByIdx((prev) => ({ ...prev, [idx]: !prev[idx] }))}
                          data-testid={`ra-ep-advanced-toggle-${idx}`}
                        >
                          <ChevronRight
                            size={14}
                            className={`transition-transform duration-200 ${advOpen ? "rotate-90" : ""}`}
                          />
                          高级选项（网关绑定地址、内外端口分离、目标端口白名单与访问作用域）
                          {!ep.bind_address.trim() && (
                            <span
                              className="pp-chip text-[10px]"
                              style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                            >
                              需填写网关绑定地址
                            </span>
                          )}
                        </button>

                        <SmoothCollapse open={advOpen} lazy>
                          <div className="mt-2.5 space-y-3 pt-2.5" style={{ borderTop: "1px solid var(--grid)" }}>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                              <div className="space-y-1">
                                <div className="flex items-center justify-between gap-2">
                                  <label className="text-xs font-medium">显式网关 LAN 绑定地址（bind_address）</label>
                                  {gatewayHostHint &&
                                    validateExplicitBindAddress(gatewayHostHint, ep.family) === null && (
                                      <button
                                        type="button"
                                        className="pp-btn !py-0.5 !px-1.5 text-[10px]"
                                        onClick={() => updateEndpoint(idx, { bind_address: gatewayHostHint })}
                                      >
                                        填入 {gatewayHostHint}
                                      </button>
                                    )}
                                </div>
                                <input
                                  type="text"
                                  className="pp-input w-full mono"
                                  placeholder={
                                    ep.family === "ipv6"
                                      ? "例如 2001:db8::10（禁止 ::）"
                                      : "例如 192.0.2.10（<网关 LAN IP>，禁止 0.0.0.0）"
                                  }
                                  value={ep.bind_address}
                                  onChange={(e) => updateEndpoint(idx, { bind_address: e.target.value })}
                                  data-testid={`ra-ep-bind-address-${idx}`}
                                />
                                <div
                                  className="text-[11px]"
                                  style={{ color: bindErrInline ? "var(--critical-ink)" : "var(--text-muted)" }}
                                >
                                  {bindErrInline || "必须绑定至网关显式 LAN IP，严禁填写 0.0.0.0 / :: 或回环地址。"}
                                </div>
                              </div>

                              <div className="space-y-1">
                                <label className="block text-xs font-medium">目标端口白名单（allowed_ports，可选）</label>
                                <input
                                  type="text"
                                  className="pp-input w-full mono"
                                  placeholder="留空不限；例如 22, 80, 443, 3000"
                                  value={ep.allowed_ports_text}
                                  onChange={(e) => updateEndpoint(idx, { allowed_ports_text: e.target.value })}
                                />
                                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                  限制授权设备访问内网时仅可连接指定目标端口。
                                </div>
                              </div>
                            </div>

                            <div className="space-y-1">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <label
                                  htmlFor={`ra-ep-allowed-gateway-ports-${idx}`}
                                  className="block text-xs font-medium"
                                >
                                  宿主机管理端口显式白名单（allowed_gateway_ports，默认关闭，仅 TCP）
                                </label>
                                {(() => {
                                  const parsed = parseAllowedGatewayPortsInput(ep.allowed_gateway_ports_text || "", [
                                    ep.listen_port,
                                  ]);
                                  return parsed.ports.length > 0 && parsed.errors.length === 0 ? (
                                    <span
                                      className="pp-chip text-[10px]"
                                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                                    >
                                      已显式放行宿主机 TCP 管理端口
                                    </span>
                                  ) : null;
                                })()}
                              </div>
                              <input
                                id={`ra-ep-allowed-gateway-ports-${idx}`}
                                type="text"
                                className="pp-input w-full mono"
                                placeholder="默认留空（拒绝访问宿主机）；按需显式填写如 8080, 22"
                                value={ep.allowed_gateway_ports_text || ""}
                                onChange={(e) => updateEndpoint(idx, { allowed_gateway_ports_text: e.target.value })}
                                data-testid={`ra-ep-allowed-gateway-ports-${idx}`}
                              />
                              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                                仅对已认证设备放行 TCP 访问宿主机受控单播地址（GATEWAY_LAN_IP / 端点绑定地址），绝不放行回环或链路本地地址，且硬性禁止
                                53 / 1053 / 7890 / 7895 / 9095 及控制/监听端口。若宿主机额外启用了内核层{" "}
                                <code className="mono">policygate_ra_acl</code>，需同步配置{" "}
                                <code className="mono">GATEWAY_RA_GATEWAY_MGMT_PORTS</code>。
                              </div>
                            </div>

                            {/* Internal / External Port Separation */}
                            <div className="space-y-1.5">
                              <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                                <input
                                  type="checkbox"
                                  checked={ep.separate_ports}
                                  onChange={(e) =>
                                    updateEndpoint(idx, {
                                      separate_ports: e.target.checked,
                                      listen_port: e.target.checked ? ep.listen_port : ep.public_port,
                                    })
                                  }
                                />
                                <span>启用内外端口分离（主路由外部端口与网关内部监听端口不同）</span>
                              </label>
                              {ep.separate_ports && (
                                <div className="flex flex-wrap items-center gap-2 pl-5">
                                  <span className="text-xs" style={{ color: "var(--text-secondary)" }}>
                                    网关内部监听端口（listen_port）：
                                  </span>
                                  <input
                                    type="number"
                                    min={1}
                                    max={65535}
                                    className="pp-input w-28 mono"
                                    value={ep.listen_port}
                                    onChange={(e) => updateEndpoint(idx, { listen_port: Number(e.target.value) })}
                                    data-testid={`ra-ep-listen-port-${idx}`}
                                  />
                                  <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                                    映射关系：{ep.protocol === "hysteria2" ? "UDP" : "TCP"} {ep.public_port} →{" "}
                                    {ep.bind_address || "<网关 LAN IP>"}:{ep.listen_port}
                                  </span>
                                </div>
                              )}
                            </div>

                            {/* Scope Switcher with Explicit Risk Confirmation */}
                            <div className="space-y-1.5">
                              <div className="text-xs font-medium">访问作用域（scope）</div>
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                <button
                                  type="button"
                                  onClick={() => updateEndpoint(idx, { scope: "lan_only", allow_domain_targets: false })}
                                  className="rounded-lg p-2.5 text-left cursor-pointer transition space-y-0.5"
                                  style={{
                                    background: ep.scope === "lan_only" ? "var(--good-soft)" : "var(--surface-2)",
                                    border: `1.5px solid ${ep.scope === "lan_only" ? "var(--good)" : "var(--border)"}`,
                                  }}
                                >
                                  <div className="text-xs font-semibold">仅访问内网（lan_only · 默认推荐）</div>
                                  <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                    仅放行上述 LAN CIDR，拒绝一切公网出口与网关管理面访问。
                                  </div>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    if (ep.scope !== "lan_direct_exit") {
                                      setExitConfirmIdx(idx);
                                      setExitConfirmChecked(false);
                                    }
                                  }}
                                  className="rounded-lg p-2.5 text-left cursor-pointer transition space-y-0.5"
                                  style={{
                                    background: ep.scope === "lan_direct_exit" ? "var(--warning-soft)" : "var(--surface-2)",
                                    border: `1.5px solid ${ep.scope === "lan_direct_exit" ? "var(--warning)" : "var(--border)"}`,
                                  }}
                                  data-testid={`ra-ep-scope-exit-${idx}`}
                                >
                                  <div className="text-xs font-semibold">内网 + 网关本地宽带直出公网（lan_direct_exit）</div>
                                  <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                                    允许授权设备经家庭本地宽带直出公网（不经过上游代理节点），需二次确认风险。
                                  </div>
                                </button>
                              </div>
                              {ep.scope === "lan_direct_exit" && (
                                <div
                                  className="rounded-lg p-2.5 space-y-1.5"
                                  style={{
                                    background: ep.allow_domain_targets ? "var(--warning-soft)" : "var(--surface-2)",
                                    border: `1px solid ${ep.allow_domain_targets ? "var(--warning)" : "var(--border)"}`,
                                  }}
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <label className="inline-flex items-center gap-2 text-xs font-medium cursor-pointer">
                                      <input
                                        type="checkbox"
                                        checked={Boolean(ep.allow_domain_targets)}
                                        disabled={!exitDomainCap.supported && !ep.allow_domain_targets}
                                        onChange={(e) =>
                                          updateEndpoint(idx, { allow_domain_targets: e.target.checked })
                                        }
                                        data-testid={`ra-ep-allow-domain-targets-${idx}`}
                                      />
                                      <span>允许公网出口域名目标（allow_domain_targets，默认关闭，仅限 TCP）</span>
                                    </label>
                                    {ep.allow_domain_targets && (
                                      <span
                                        className="pp-chip text-[10px]"
                                        style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                                      >
                                        已开启 TCP 域名出口解析
                                      </span>
                                    )}
                                  </div>
                                  <div className="text-[11px] space-y-1" style={{ color: "var(--text-secondary)" }}>
                                    <div>
                                      仅在 <code className="mono">ra-lan</code> 与宿主机管理规则之后对{" "}
                                      <strong>TCP 域名目标</strong>执行直连非 FakeIP DNS 解析（
                                      <code className="mono">ipv4_only</code> + <code className="mono">disable_cache</code>
                                      ），并在放行 <code className="mono">ra-exit</code> 前严格拦截私网、LAN、受保护地址与 IPv6；UDP 域名仍一律拒绝。
                                    </div>
                                    <div>
                                      客户端受管订阅默认仅下发 LAN CIDR 规则，如需将公网域名流量路由至本出口，请在客户端额外配置域名分流规则。若宿主机启用了可选{" "}
                                      <code className="mono">policygate_ra_acl</code>，请确认公网出口与本机 DNS 策略一致。
                                    </div>
                                    {!exitDomainCap.supported && (
                                      <div style={{ color: "var(--warning-ink)" }}>
                                        版本门禁：{exitDomainCap.reason}
                                      </div>
                                    )}
                                  </div>
                                </div>
                              )}
                            </div>
                          </div>
                        </SmoothCollapse>
                      </div>

                      {epErrs.length > 0 && (
                        <div
                          className="rounded-md px-2.5 py-2 text-[11px] space-y-0.5"
                          style={{
                            background: "var(--critical-soft)",
                            color: "var(--critical-ink)",
                            border: "1px solid var(--critical)",
                          }}
                        >
                          {epErrs.map((msg, i) => (
                            <div key={i}>• {msg}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* ==================== Validation & Concurrency Conflict Alerts ==================== */}
          {conflictBanner && (
            <div
              className="rounded-lg px-3 py-2.5 text-xs flex items-center justify-between gap-2 flex-wrap"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
              data-testid="ra-conflict-banner"
            >
              <div className="flex items-start gap-2 min-w-0 flex-1">
                <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                <span>{conflictBanner}</span>
              </div>
              <button
                type="button"
                className="pp-btn !py-1 !px-2.5 text-xs shrink-0"
                onClick={() => void loadRemoteAccessState({ preserveExpanded: true })}
              >
                <RefreshCw size={12} /> 重新加载最新草稿
              </button>
            </div>
          )}

          {validationErrors.length > 0 && (
            <div
              className="rounded-lg px-3 py-2.5 text-xs space-y-1"
              style={{
                background: "var(--critical-soft)",
                color: "var(--critical-ink)",
                border: "1px solid var(--critical)",
              }}
              data-testid="ra-validation-errors"
            >
              <div className="font-semibold flex items-center gap-1.5">
                <XCircle size={14} /> 保存前请修正以下校验问题：
              </div>
              <ul className="m-0 pl-4 space-y-0.5">
                {validationErrors.map((err, i) => (
                  <li key={i}>{err}</li>
                ))}
              </ul>
            </div>
          )}

          {/* ==================== Action Bar ==================== */}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              className="pp-btn pp-btn-primary text-xs"
              disabled={saving}
              onClick={() => void handleSaveDraft()}
              data-testid="ra-save-draft-btn"
            >
              {saving ? <Loader2 size={13} className="animate-spin" /> : <Check size={13} />}
              保存草稿
            </button>

            <button
              type="button"
              className="pp-btn text-xs"
              disabled={checking || !evaluatedCheck.canRunCheck}
              title={
                !evaluatedCheck.canRunCheck
                  ? "远端草稿存在版本漂移或并发冲突，请先点击「重新加载最新草稿」后再执行预检"
                  : undefined
              }
              onClick={() => void handleCheckPreflight()}
              data-testid="ra-check-btn"
            >
              {checking ? <Loader2 size={13} className="animate-spin" /> : <ShieldCheck size={13} />}
              检查证书与预检
            </button>

            <div className="inline-flex items-center gap-1.5">
              {activeEndpoints.length > 1 && (
                <select
                  className="pp-input !py-1 !px-2 text-xs mono"
                  value={probeEndpointId}
                  onChange={(e) => setProbeEndpointId(e.target.value)}
                  aria-label="选择已发布端点执行本地握手自检"
                >
                  {activeEndpoints.map((ep) => (
                    <option key={ep.id} value={ep.id}>
                      {ep.id} ({ep.protocol})
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                className="pp-btn text-xs"
                disabled={probing || activeEndpoints.length === 0}
                title={
                  activeEndpoints.length === 0
                    ? "需先发布生效远程接入端点后才能执行本地 TLS/SNI 握手自检"
                    : "仅对已发布生效的端点执行本地网关 TLS/SNI 握手与 DNS/授权检查"
                }
                onClick={() => void handleProbeLocal()}
                data-testid="ra-probe-btn"
              >
                {probing ? <Loader2 size={13} className="animate-spin" /> : <Radar size={13} />}
                本地握手自检
              </button>
            </div>

            <button
              type="button"
              className="pp-btn text-xs ml-auto"
              onClick={handleGoPublishClick}
              data-testid="ra-go-publish-btn"
            >
              <Rocket size={13} /> 前往预演与发布
            </button>
          </div>

          {/* ==================== Preflight Check Results ==================== */}
          {evaluatedCheck.isStale && (
            <div
              className="rounded-lg px-3 py-2.5 text-xs flex items-center justify-between gap-2 flex-wrap"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
              data-testid="ra-check-stale-banner"
            >
              <div className="flex items-start gap-2 min-w-0 flex-1">
                <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                <span>
                  {evaluatedCheck.blockedByRemoteDrift
                    ? "检测到远端草稿版本漂移或并发冲突，上次预检结果与端口转发指引已失效；请先点击「重新加载最新草稿」后再执行预检。"
                    : isFormDirty
                    ? "表单草稿已修改，上次预检结果与端口转发指引已失效；请先点击「保存草稿」并重新执行「检查证书与预检」。"
                    : "草稿版本已更新，上次预检结果与端口转发指引已失效；请重新执行「检查证书与预检」以校验最新端口并解锁规则复制。"}
                </span>
              </div>
            </div>
          )}

          {freshCheckResult && (
            <div
              className="rounded-lg p-3.5 space-y-3 text-xs"
              style={{
                background: "var(--surface-1)",
                border: `1px solid ${
                  evaluatedCheck.status === "passed" ? "var(--good)" : "var(--warning)"
                }`,
              }}
              data-testid="ra-check-result"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="font-semibold flex items-center gap-1.5">
                  {evaluatedCheck.status === "passed" ? (
                    <CheckCircle2 size={14} style={{ color: "var(--good)" }} />
                  ) : (
                    <AlertTriangle size={14} style={{ color: "var(--warning)" }} />
                  )}
                  {evaluatedCheck.headline}
                </div>
                <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {formatDateTimeShort(freshCheckResult.checked_at)}
                </span>
              </div>

              {evaluatedCheck.status === "gateway_not_run" && (
                <div
                  className="rounded-md px-3 py-2 text-[11px] flex items-start gap-2"
                  style={{
                    background: "var(--warning-soft)",
                    color: "var(--warning-ink)",
                    border: "1px solid var(--warning)",
                  }}
                  data-testid="ra-gateway-preflight-skipped"
                >
                  <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                  <span>
                    {form.mode === "managed"
                      ? "仅完成基础校验：补全域名、生产证书和端点并保存草稿后，将校验网关证书与端口占用。"
                      : "仅完成基础校验：补全域名、证书路径和端点并保存草稿后，将校验网关证书与端口占用。"}
                  </span>
                </div>
              )}

              {freshCheckResult.dns_zone && (
                <div
                  className="rounded-md px-2.5 py-2 text-[11px] flex items-center justify-between gap-2 flex-wrap"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  data-testid="ra-check-dns-zone"
                >
                  <span>
                    权威 DNS 托管区：<span className="mono font-semibold">{freshCheckResult.dns_zone.zone_name}</span>（
                    {getDnsProviderLabel(freshCheckResult.dns_zone.provider)} · RR{" "}
                    <span className="mono">{freshCheckResult.dns_zone.rr_name}</span>）
                  </span>
                  {freshCheckResult.cert_binding?.generation && (
                    <span className="pp-chip mono text-[10px]">
                      候选证书代 {freshCheckResult.cert_binding.generation}
                    </span>
                  )}
                </div>
              )}

              {freshCheckResult.unifi_wan_check && (
                <div
                  className="rounded-md px-2.5 py-2 text-[11px] space-y-1"
                  style={{
                    background: freshCheckResult.unifi_wan_check.ok ? "var(--good-soft)" : "var(--critical-soft)",
                    color: freshCheckResult.unifi_wan_check.ok ? "var(--good-ink)" : "var(--critical-ink)",
                    border: `1px solid ${freshCheckResult.unifi_wan_check.ok ? "var(--good)" : "var(--critical)"}`,
                  }}
                  data-testid="ra-check-unifi-wan"
                >
                  <div className="font-semibold flex items-center gap-1.5 flex-wrap">
                    <Router size={12} />
                    <span>UniFi WAN 预检：</span>
                    <span>{freshCheckResult.unifi_wan_check.message || (freshCheckResult.unifi_wan_check.ok ? "正常" : "异常")}</span>
                  </div>
                  {(freshCheckResult.unifi_wan_check.warnings || []).map((w, i) => (
                    <div key={i} className="opacity-90">
                      • {w}
                    </div>
                  ))}
                </div>
              )}

              {freshCheckResult.config_errors.length > 0 && (
                <div
                  className="rounded-md p-2.5 space-y-1"
                  style={{
                    background: "var(--critical-soft)",
                    color: "var(--critical-ink)",
                    border: "1px solid var(--critical)",
                  }}
                >
                  {freshCheckResult.config_errors.map((ce, i) => (
                    <div key={i}>
                      <span className="mono font-semibold">[{ce.code}]</span> {ce.message}
                    </div>
                  ))}
                </div>
              )}

              {freshCheckResult.gateway_preflight && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {freshCheckResult.gateway_preflight.cert && (
                    <div
                      className="rounded-md p-2.5 space-y-1"
                      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                    >
                      <div className="font-semibold flex items-center justify-between gap-2">
                        <span>{form.mode === "managed" ? "托管证书校验（Mode B）" : "外部证书校验"}</span>
                        <span
                          className="pp-chip text-[10px]"
                          style={(() => {
                            const b = evaluateCertBadge(freshCheckResult.gateway_preflight?.cert);
                            const st = toneStyles(b.tone);
                            return { background: st.bg, color: st.fg };
                          })()}
                        >
                          {evaluateCertBadge(freshCheckResult.gateway_preflight.cert).label}
                        </span>
                      </div>
                      <div className="text-[11px] space-y-0.5" style={{ color: "var(--text-secondary)" }}>
                        {freshCheckResult.gateway_preflight.cert.subject_cn && (
                          <div>Subject CN：<span className="mono">{freshCheckResult.gateway_preflight.cert.subject_cn}</span></div>
                        )}
                        {freshCheckResult.gateway_preflight.cert.san_dns && freshCheckResult.gateway_preflight.cert.san_dns.length > 0 && (
                          <div className="truncate">
                            SAN：<span className="mono">{freshCheckResult.gateway_preflight.cert.san_dns.join(", ")}</span>
                          </div>
                        )}
                        {freshCheckResult.gateway_preflight.cert.not_after && (
                          <div>到期时间：<span className="mono">{formatDateTimeShort(freshCheckResult.gateway_preflight.cert.not_after)}</span></div>
                        )}
                        {freshCheckResult.gateway_preflight.cert.leaf_sha256 && (
                          <div className="truncate">
                            证书指纹：<span className="mono">{freshCheckResult.gateway_preflight.cert.leaf_sha256.slice(0, 24)}...</span>
                          </div>
                        )}
                        {freshCheckResult.gateway_preflight.source_generation && (
                          <div className="truncate">
                            来源证书代：<span className="mono">{freshCheckResult.gateway_preflight.source_generation}</span>
                          </div>
                        )}
                        {freshCheckResult.gateway_preflight.cert.error && (
                          <div style={{ color: "var(--critical-ink)" }}>{freshCheckResult.gateway_preflight.cert.error}</div>
                        )}
                      </div>
                    </div>
                  )}

                  {freshCheckResult.gateway_preflight.ports && freshCheckResult.gateway_preflight.ports.length > 0 && (
                    <div
                      className="rounded-md p-2.5 space-y-1"
                      style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                    >
                      <div className="font-semibold">网关监听端口占用预检</div>
                      <div className="space-y-1">
                        {freshCheckResult.gateway_preflight.ports.map((p) => (
                          <div key={`${p.endpoint_id}-${p.listen_port}`} className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="mono truncate">
                              {p.tag} ({p.transport.toUpperCase()} {p.bind_address}:{p.listen_port})
                            </span>
                            <span
                              className="pp-chip text-[10px] shrink-0"
                              style={
                                p.available
                                  ? { background: "var(--good-soft)", color: "var(--good-ink)" }
                                  : { background: "var(--critical-soft)", color: "var(--critical-ink)" }
                              }
                            >
                              {p.available
                                ? p.owned_by_ra
                                  ? "当前受管占用（可用）"
                                  : p.owned_by_legacy_takeover
                                  ? "待接管端口（可用）"
                                  : "可绑定"
                                : p.error_code || "端口冲突"}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* Client Overlay Conflict Notices */}
              {freshCheckResult.client_overlay_conflicts.length > 0 && (
                <div className="space-y-1.5" data-testid="ra-client-conflicts">
                  <div className="font-semibold" style={{ color: "var(--warning-ink)" }}>
                    客户端模板兼容提示（{freshCheckResult.client_overlay_conflicts.length} 项）
                  </div>
                  {freshCheckResult.client_overlay_conflicts.map((c, i) => (
                    <div
                      key={`${c.code}-${i}`}
                      className="rounded-md px-2.5 py-2 text-[11px] space-y-0.5"
                      style={{
                        background: c.severity === "warning" ? "var(--warning-soft)" : "var(--accent-soft)",
                        color: c.severity === "warning" ? "var(--warning-ink)" : "var(--text-primary)",
                        border: `1px solid ${c.severity === "warning" ? "var(--warning)" : "var(--border)"}`,
                      }}
                    >
                      <div>
                        <span className="mono font-semibold">[{c.code}]</span> {c.message}
                      </div>
                      {c.recommendation && <div className="opacity-90">建议：{c.recommendation}</div>}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* ==================== 4-Tier Honest Local Self-Check Panel ==================== */}
          {probeResult && (
            <div
              className="rounded-lg p-3.5 space-y-2.5 text-xs"
              style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
              data-testid="ra-probe-result"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="font-semibold flex items-center gap-1.5">
                  <Radar size={14} style={{ color: "var(--accent)" }} />
                  本地自检结果 · <span className="mono">{probeResult.endpoint_id}</span> ({probeResult.protocol})
                </div>
                <span className="mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                  {formatDateTimeShort(probeResult.probed_at)}
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {/* Tier 1: Local Config & TLS/SNI Handshake */}
                {(() => {
                  const t = probeResult.tiers.local_config;
                  const tone: BadgeTone = t.status === "ok" ? "ok" : t.status === "warn" ? "warn" : "error";
                  const st = toneStyles(tone);
                  return (
                    <div
                      className="rounded-md p-2.5 space-y-1"
                      style={{ background: "var(--surface-2)", border: `1px solid ${st.border}` }}
                      data-testid="ra-probe-tier-local"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold">1. 网关本地 TLS/SNI 握手</span>
                        <span className="pp-chip text-[10px]" style={{ background: st.bg, color: st.fg }}>
                          {t.status === "ok" ? "通过" : t.status === "warn" ? "需外网 QUIC 验证" : "异常"}
                        </span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {t.summary}
                      </div>
                      {(t.tls_version || t.latency_ms > 0) && (
                        <div className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                          {[t.tls_version, t.latency_ms ? `${t.latency_ms} ms` : "", t.matches_disk ? "指纹一致" : ""]
                            .filter(Boolean)
                            .join(" · ")}
                        </div>
                      )}
                    </div>
                  );
                })()}

                {/* Tier 2: DNS & WAN Family Consistency */}
                {(() => {
                  const t = probeResult.tiers.dns_and_wan;
                  const tone: BadgeTone = t.status === "ok" ? "ok" : t.status === "warn" ? "warn" : "error";
                  const st = toneStyles(tone);
                  return (
                    <div
                      className="rounded-md p-2.5 space-y-1"
                      style={{ background: "var(--surface-2)", border: `1px solid ${st.border}` }}
                      data-testid="ra-probe-tier-dns"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold">2. 域名解析与地址族一致性</span>
                        <span className="pp-chip text-[10px]" style={{ background: st.bg, color: st.fg }}>
                          {t.status === "ok" ? "一致" : "提醒"}
                        </span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {t.summary}
                      </div>
                    </div>
                  );
                })()}

                {/* Tier 3: Public Transport — ALWAYS Honest */}
                <div
                  className="rounded-md p-2.5 space-y-1"
                  style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  data-testid="ra-probe-tier-public"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">3. 公网连通性状态</span>
                    <span
                      className="pp-chip text-[10px]"
                      style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                    >
                      公网未验证
                    </span>
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                    {probeResult.tiers.public_transport.summary}
                  </div>
                </div>

                {/* Tier 4: Device Auth & Active Tokens */}
                {(() => {
                  const t = probeResult.tiers.device_auth;
                  const tone: BadgeTone = t.status === "ok" ? "ok" : "warn";
                  const st = toneStyles(tone);
                  return (
                    <div
                      className="rounded-md p-2.5 space-y-1"
                      style={{ background: "var(--surface-2)", border: `1px solid ${st.border}` }}
                      data-testid="ra-probe-tier-auth"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold">4. 设备授权与专属令牌</span>
                        <span className="pp-chip text-[10px]" style={{ background: st.bg, color: st.fg }}>
                          {t.active_grant_count} 授权 · {t.active_token_count} 令牌
                        </span>
                      </div>
                      <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {t.summary}
                      </div>
                    </div>
                  );
                })()}
              </div>
            </div>
          )}

          {/* ==================== Copyable Main-Router Port Forwarding Guide ==================== */}
          {effectiveGuide && effectiveGuide.rules.length > 0 && (
            <div
              className="rounded-lg p-3.5 space-y-2.5 text-xs"
              style={{
                background: "var(--surface-1)",
                border: `1px solid ${evaluatedCheck.isStale ? "var(--warning)" : "var(--border)"}`,
              }}
              data-testid="ra-forwarding-guide"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="font-semibold flex items-center gap-1.5 flex-wrap">
                  <Router size={14} style={{ color: "var(--accent)" }} />
                  主路由端口转发指引
                  {evaluatedCheck.canCopyForwardingGuide ? (
                    <span
                      className="pp-chip text-[10px]"
                      style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                    >
                      已通过当前草稿预检
                    </span>
                  ) : evaluatedCheck.blockedByRemoteDrift ? (
                    <span
                      className="pp-chip text-[10px]"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      远端版本已漂移 · 请重载草稿
                    </span>
                  ) : evaluatedCheck.isStale ? (
                    <span
                      className="pp-chip text-[10px]"
                      style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                    >
                      旧指引已失效 · 请重新预检
                    </span>
                  ) : (
                    <span
                      className="pp-chip text-[10px]"
                      style={{ background: "var(--chip)", color: "var(--text-secondary)" }}
                    >
                      草稿预览 · 预检通过后可复制
                    </span>
                  )}
                </div>
                <button
                  type="button"
                  className="pp-btn !py-1 !px-2.5 text-xs"
                  disabled={!evaluatedCheck.canCopyForwardingGuide}
                  title={
                    evaluatedCheck.canCopyForwardingGuide
                      ? "复制已通过预检的主路由端口转发规则"
                      : evaluatedCheck.blockedByRemoteDrift
                      ? "检测到远端版本漂移或冲突，请先重新加载最新草稿并重新预检后再复制"
                      : "请先保存草稿并完成「检查证书与预检」后再复制转发规则"
                  }
                  onClick={() => void handleCopyStatic(effectiveGuide.copyable_text, "guide", "主路由端口转发指引")}
                  data-testid="ra-copy-guide-btn"
                >
                  {copiedSnippet === "guide" ? <Check size={12} /> : <Copy size={12} />}
                  {!evaluatedCheck.canCopyForwardingGuide
                    ? evaluatedCheck.blockedByRemoteDrift
                      ? "请重载草稿后预检"
                      : evaluatedCheck.isStale
                      ? "请重新预检后复制"
                      : "需先完成预检"
                    : copiedSnippet === "guide"
                    ? "已复制转发规则"
                    : "复制转发规则"}
                </button>
              </div>

              <div className="space-y-1.5">
                {effectiveGuide.rules.map((r) => (
                  <div
                    key={`${r.endpoint_id}-${r.public_port}-${r.listen_port}`}
                    className="rounded-md px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5"
                    style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                  >
                    <div className="mono font-semibold text-xs">{r.rule_text}</div>
                    <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
                      {r.note}
                    </div>
                  </div>
                ))}
              </div>

              <div
                className="rounded-md px-2.5 py-2 text-[11px]"
                style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
              >
                <strong>IPv6 放行提示：</strong>
                {effectiveGuide.ipv6_guidance}
              </div>

              <div
                className="rounded-md px-2.5 py-2 text-[11px] space-y-0.5"
                style={{
                  background: "var(--critical-soft)",
                  color: "var(--critical-ink)",
                  border: "1px solid var(--critical)",
                }}
              >
                <div className="font-semibold flex items-center gap-1">
                  <ShieldAlert size={13} /> 安全红线：严禁暴露管理端口（:8080 / :9095）
                </div>
                {effectiveGuide.security_warnings.map((w, i) => (
                  <div key={i}>• {w}</div>
                ))}
              </div>
            </div>
          )}

          {/* ==================== Device Exclusive Subscription Token Management ==================== */}
          <div
            className="rounded-xl p-3.5 space-y-3 text-xs"
            style={{ background: "var(--surface-2)" }}
            data-testid="ra-tokens-section"
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="space-y-0.5">
                <div className="font-semibold flex items-center gap-1.5">
                  <KeyRound size={14} style={{ color: "var(--accent)" }} />
                  设备专属订阅令牌管理
                </div>
                <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                  每台授权设备拥有独立令牌，令牌仅在签发时显示一次，请立即保存。
                </div>
              </div>
              {state.revocations_summary && (
                <span className="pp-chip text-[10px]">
                  历史撤销：{state.revocations_summary.grant_ids} 授权 · {state.revocations_summary.token_ids} 令牌
                </span>
              )}
            </div>

            {managedGrants.length === 0 ? (
              <div
                className="rounded-md px-3 py-3 text-center text-[11px]"
                style={{ background: "var(--surface-2)", color: "var(--text-muted)" }}
              >
                暂无已保存的设备授权。请在上方端点勾选授权设备并点击「保存草稿」后，即可为设备签发专属订阅令牌。
              </div>
            ) : (
              <div className="space-y-2.5">
                {managedGrants.map((grant) => {
                  const devMeta = devicesMap[grant.device_id];
                  const devLabel = devMeta?.name || grant.device_id;
                  const grantTokens = tokensByGrant.get(grant.id) || [];
                  const activeTokens = grantTokens.filter((t) => !t.revoked);
                  const selectedTarget = issueTargetByGrant[grant.id] || grant.targets[0] || "clash";
                  const selectedDays = issueDaysByGrant[grant.id] ?? 90;
                  const canIssue = grant.enabled && !grant.revoked;

                  return (
                    <div
                      key={grant.id}
                      className="rounded-lg p-3 space-y-2.5"
                      style={{
                        background: "var(--surface-1)",
                        border: `1px solid ${grant.revoked ? "var(--critical)" : "var(--border)"}`,
                        opacity: grant.revoked ? 0.72 : 1,
                      }}
                      data-testid={`ra-grant-row-${grant.id}`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="space-y-0.5 min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="font-semibold text-[13px]">{devLabel}</span>
                            <span className="pp-chip mono text-[10px]">{grant.device_id}</span>
                            <span className="pp-chip mono text-[10px]">端点 {grant.endpoint_id}</span>
                            {grant.revoked ? (
                              <span
                                className="pp-chip text-[10px] font-semibold"
                                style={{ background: "var(--critical-soft)", color: "var(--critical-ink)" }}
                              >
                                已永久撤销
                              </span>
                            ) : grant.inActive ? (
                              <span
                                className="pp-chip text-[10px] font-semibold"
                                style={{ background: "var(--good-soft)", color: "var(--good-ink)" }}
                              >
                                已生效 · 有效令牌 {grant.active_token_count} 枚
                              </span>
                            ) : (
                              <span
                                className="pp-chip text-[10px] font-semibold"
                                style={{ background: "var(--warning-soft)", color: "var(--warning-ink)" }}
                              >
                                草稿待发布 · 有效令牌 {grant.active_token_count} 枚
                              </span>
                            )}
                          </div>
                          <div className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                            目标：{grant.targets.join(" / ")}
                            {grant.credential_fingerprint_short
                              ? ` · 凭据指纹 ${grant.credential_fingerprint_short}`
                              : ""}
                          </div>
                        </div>

                        {canIssue && (
                          <div className="flex flex-wrap items-center gap-1.5 min-w-0 max-w-full">
                            {grant.targets.length > 1 && (
                              <select
                                className="pp-input !py-1 !px-2 text-xs"
                                value={selectedTarget}
                                onChange={(e) =>
                                  setIssueTargetByGrant((prev) => ({
                                    ...prev,
                                    [grant.id]: e.target.value as RemoteAccessTarget,
                                  }))
                                }
                                aria-label={`为 ${grant.device_id} 选择令牌客户端目标`}
                              >
                                {grant.targets.map((t) => (
                                  <option key={t} value={t}>
                                    {t}
                                  </option>
                                ))}
                              </select>
                            )}
                            <select
                              className="pp-input !py-1 !px-2 text-xs"
                              value={selectedDays}
                              onChange={(e) =>
                                setIssueDaysByGrant((prev) => ({
                                  ...prev,
                                  [grant.id]: Number(e.target.value),
                                }))
                              }
                              aria-label={`为 ${grant.device_id} 选择令牌有效期`}
                            >
                              <option value={30}>30 天</option>
                              <option value={90}>90 天</option>
                              <option value={180}>180 天</option>
                              <option value={365}>365 天</option>
                            </select>
                            <button
                              type="button"
                              className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs"
                              disabled={issuingGrantId === grant.id}
                              onClick={() => void handleIssueToken(grant)}
                              data-testid={`ra-issue-token-btn-${grant.id}`}
                            >
                              {issuingGrantId === grant.id ? (
                                <Loader2 size={12} className="animate-spin" />
                              ) : (
                                <KeyRound size={12} />
                              )}
                              签发专属令牌
                            </button>
                            <button
                              type="button"
                              className="pp-btn pp-btn-danger !py-1 !px-2.5 text-xs"
                              disabled={revokingGrantId === grant.id}
                              onClick={() => void handleRevokeGrant(grant)}
                              data-testid={`ra-revoke-grant-btn-${grant.id}`}
                            >
                              {revokingGrantId === grant.id ? (
                                <Loader2 size={12} className="animate-spin" />
                              ) : (
                                <Trash2 size={12} />
                              )}
                              撤销设备授权
                            </button>
                          </div>
                        )}
                      </div>

                      {/* Active Token Records (Sanitized IDs Only) */}
                      {activeTokens.length > 0 && (
                        <div className="space-y-1 pt-1.5" style={{ borderTop: "1px solid var(--grid)" }}>
                          {activeTokens.map((tok) => {
                            const exp = formatExpiryBadge(tok.expires_at);
                            const st = toneStyles(exp.tone);
                            return (
                              <div
                                key={tok.token_id}
                                className="flex flex-wrap items-center justify-between gap-2 rounded px-2.5 py-1.5 text-[11px]"
                                style={{ background: "var(--surface-1)", border: "1px solid var(--border)" }}
                              >
                                <div className="flex items-center gap-2 flex-wrap min-w-0">
                                  <span className="mono font-medium">{tok.token_id}</span>
                                  <span className="pp-chip text-[10px]">{tok.target}</span>
                                  <span className="pp-chip text-[10px]" style={{ background: st.bg, color: st.fg }}>
                                    {exp.text}
                                  </span>
                                  <span style={{ color: "var(--text-muted)" }}>
                                    签发于 {formatDateTimeShort(tok.created_at)}
                                  </span>
                                </div>
                                <button
                                  type="button"
                                  className="pp-btn pp-btn-danger !py-0.5 !px-2 text-[11px]"
                                  disabled={revokingTokenId === tok.token_id}
                                  onClick={() => void handleRevokeToken(tok)}
                                >
                                  撤销令牌
                                </button>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
      </SmoothCollapse>

      {/* ==================== MODAL: Confirm Clear DNS Provider Credentials ==================== */}
      <Modal
        open={clearCredsModalOpen}
        title="确认清除已保存的 DNS 托管凭据"
        onClose={() => {
          if (!clearingDnsCreds) setClearCredsModalOpen(false);
        }}
        maxWidth="max-w-md"
      >
        <div className="space-y-3 text-xs" data-testid="ra-dns-clear-modal">
          <div
            className="rounded-lg p-3 space-y-1.5"
            style={{
              background: "var(--critical-soft)",
              color: "var(--critical-ink)",
              border: "1px solid var(--critical)",
            }}
          >
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle size={14} /> 清除后影响说明
            </div>
            <ul className="m-0 pl-4 space-y-1">
              <li>将立即删除受控私有目录中的 DNS 服务商 API 凭据文件。</li>
              <li>已签发的本地证书与现有 DNS 解析记录不会被删除，但后续 ACME 自动续签与 DDNS 同步将暂停，直到重新录入凭据。</li>
            </ul>
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              className="pp-btn"
              disabled={clearingDnsCreds}
              onClick={() => setClearCredsModalOpen(false)}
            >
              取消
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-danger"
              disabled={clearingDnsCreds}
              onClick={() => void handleClearDnsCredentials()}
              data-testid="ra-dns-clear-confirm-btn"
            >
              {clearingDnsCreds ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />}
              确认清除凭据
            </button>
          </div>
        </div>
      </Modal>

      {/* ==================== MODAL: Explicit Secondary Confirmation for lan_direct_exit ==================== */}
      <Modal
        open={exitConfirmIdx !== null}
        title="确认放开网关本地宽带直出公网（lan_direct_exit）"
        onClose={() => {
          setExitConfirmIdx(null);
          setExitConfirmChecked(false);
        }}
        maxWidth="max-w-lg"
      >
        <div className="space-y-3 text-xs">
          <div
            className="rounded-lg p-3 space-y-1.5"
            style={{
              background: "var(--warning-soft)",
              color: "var(--warning-ink)",
              border: "1px solid var(--warning)",
            }}
          >
            <div className="font-semibold flex items-center gap-1.5">
              <AlertTriangle size={14} /> 放宽作用域安全提示
            </div>
            <ul className="m-0 pl-4 space-y-1">
              <li>
                启用 <span className="mono">lan_direct_exit</span> 后，该端点的授权设备不仅可访问指定 LAN
                网段，还可将互联网流量经家庭本地宽带直出公网。
              </li>
              <li>直出公网流量不会经过上游代理节点，且会占用家庭宽带上行并暴露家庭出口 IP。</li>
              <li>网关侧仍会严格阻断回环、元数据及路由器/面板管理地址。</li>
            </ul>
          </div>

          <label className="flex items-start gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={exitConfirmChecked}
              onChange={(e) => setExitConfirmChecked(e.target.checked)}
              data-testid="ra-exit-confirm-checkbox"
            />
            <span>我已知晓上述风险，确需为该端点放开「经网关本地宽带直出公网」权限。</span>
          </label>

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              className="pp-btn"
              onClick={() => {
                setExitConfirmIdx(null);
                setExitConfirmChecked(false);
              }}
            >
              取消（保持仅内网）
            </button>
            <button
              type="button"
              className="pp-btn pp-btn-primary"
              disabled={!exitConfirmChecked}
              onClick={() => {
                if (exitConfirmIdx !== null) {
                  updateEndpoint(exitConfirmIdx, { scope: "lan_direct_exit" });
                }
                setExitConfirmIdx(null);
                setExitConfirmChecked(false);
              }}
              data-testid="ra-exit-confirm-submit"
            >
              确认放开 lan_direct_exit
            </button>
          </div>
        </div>
      </Modal>

      {/* ==================== MODAL: One-Time Plaintext Device Token (Strictly Zero-Leak) ==================== */}
      <Modal
        open={oneTimeReveal !== null}
        title="设备专属订阅令牌（仅单次展示）"
        onClose={closeOneTimeReveal}
        maxWidth="max-w-xl"
      >
        {oneTimeReveal && (
          <div className="space-y-3.5 text-xs" data-testid="ra-one-time-token-modal">
            <div
              className="rounded-lg p-3 flex items-start gap-2"
              style={{
                background: "var(--warning-soft)",
                color: "var(--warning-ink)",
                border: "1px solid var(--warning)",
              }}
            >
              <AlertTriangle size={15} className="shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <div className="font-semibold">关闭后不再显示，请立即导入客户端</div>
                <div>
                  系统仅在服务端保存该令牌的不可逆哈希；弹窗关闭或离开页面后内存中的明文将立即清空，遗失后请撤销旧令牌并重新签发。
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px]" style={{ color: "var(--text-secondary)" }}>
              <span className="pp-chip mono">设备：{oneTimeReveal.device_id}</span>
              <span className="pp-chip mono">目标：{oneTimeReveal.target}</span>
              <span className="pp-chip mono">ID：{oneTimeReveal.token_id}</span>
              <span>过期：{formatDateTimeShort(oneTimeReveal.expires_at)}</span>
            </div>

            {/* Section 1: Clean credential-free subscription URL */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="font-semibold">
                  ① 洁净设备订阅 URL（不含凭据 · 适用 {oneTimeReveal.target === "surge" ? "Surge" : "Mihomo / Clash"}）
                </span>
                <button
                  type="button"
                  className="pp-btn !py-1 !px-2.5 text-xs"
                  onClick={() => void handleCopyModalSecret(oneTimeReveal.clean_subscription_url, "url")}
                  data-testid="ra-copy-clean-url"
                >
                  {modalCopied === "url" ? <Check size={12} /> : <Copy size={12} />}
                  {modalCopied === "url" ? "已复制洁净 URL" : "复制洁净 URL"}
                </button>
              </div>
              <div
                className="rounded-lg p-2.5 mono text-[11px] break-all select-all"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                data-testid="ra-clean-url-value"
              >
                {oneTimeReveal.clean_subscription_url}
              </div>
            </div>

            {/* Section 2: One-time plaintext token */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="font-semibold">② 单次明文令牌（独立复制，关闭后不可再查）</span>
                <button
                  type="button"
                  className="pp-btn pp-btn-primary !py-1 !px-2.5 text-xs"
                  onClick={() => void handleCopyModalSecret(oneTimeReveal.token, "token")}
                  data-testid="ra-copy-plaintext-token"
                >
                  {modalCopied === "token" ? <Check size={12} /> : <Copy size={12} />}
                  {modalCopied === "token" ? "已复制令牌" : "复制明文令牌"}
                </button>
              </div>
              <div
                className="rounded-lg p-2.5 mono text-[11px] break-all select-all"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                data-testid="ra-plaintext-token-value"
              >
                {oneTimeReveal.token}
              </div>
            </div>

            {/* Section 3: Recommended Authorization: Bearer header example */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="font-semibold">③ 推荐认证请求头（Authorization: Bearer）</span>
                <button
                  type="button"
                  className="pp-btn !py-1 !px-2.5 text-xs"
                  onClick={() => void handleCopyModalSecret(oneTimeReveal.authorization_header, "header")}
                  data-testid="ra-copy-auth-header"
                >
                  {modalCopied === "header" ? <Check size={12} /> : <Copy size={12} />}
                  {modalCopied === "header" ? "已复制请求头" : "复制请求头"}
                </button>
              </div>
              <div
                className="rounded-lg p-2.5 mono text-[11px] break-all select-all"
                style={{ background: "var(--surface-2)", border: "1px solid var(--border)" }}
                data-testid="ra-auth-header-value"
              >
                {oneTimeReveal.authorization_header}
              </div>
              <div
                className="rounded-md px-2.5 py-2 text-[11px]"
                style={{ background: "var(--surface-2)", color: "var(--text-secondary)" }}
                data-testid="ra-zero-url-plaintext-note"
              >
                推荐在客户端使用上方链接并配置 <span className="mono">Authorization: Bearer</span> 请求头；若客户端仅支持 URL 传参，请自行在本地拼接。
              </div>
            </div>

            <div className="flex justify-end pt-2">
              <button
                type="button"
                className="pp-btn pp-btn-primary"
                onClick={closeOneTimeReveal}
                data-testid="ra-close-token-modal-btn"
              >
                我已保存并关闭
              </button>
            </div>
          </div>
        )}
      </Modal>
    </section>
  );
}
