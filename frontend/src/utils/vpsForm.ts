import type { CDTScope, VPSProvider } from "../types";

export interface VpsFormState {
  name: string;
  node_name: string;
  provider: VPSProvider;
  veid: string;
  api_key: string;
  api_hash: string;
  api_host: string;
  cdt_scope: CDTScope;
  quota_gb: number;
  fuse_enabled: boolean;
  fuse_region: string;
  fuse_instance_id: string;
  fuse_threshold_pct: number;
  warn_threshold_pct: number;
  enabled: boolean;
}

// Free monthly outbound allowance; the two region pools are independent.
export const CDT_FREE_GB: Record<CDTScope, number> = { overseas: 200, mainland: 20 };

export const EMPTY_VPS_FORM: VpsFormState = {
  name: "",
  node_name: "",
  provider: "kiwivm",
  veid: "",
  api_key: "",
  api_hash: "",
  api_host: "",
  cdt_scope: "overseas",
  quota_gb: CDT_FREE_GB.overseas,
  fuse_enabled: false,
  fuse_region: "",
  fuse_instance_id: "",
  fuse_threshold_pct: 95,
  warn_threshold_pct: 80,
  enabled: true,
};

export function providerUsesApiKey(provider: VPSProvider): boolean {
  return provider !== "dstatus";
}

export function providerUsesApiHash(provider: VPSProvider): boolean {
  return provider === "solusvm" || provider === "aliyun_cdt";
}

export function providerUsesApiHost(provider: VPSProvider): boolean {
  return provider === "solusvm" || provider === "nezha" || provider === "dstatus";
}

export function providerUsesVeid(provider: VPSProvider): boolean {
  return provider === "kiwivm" || provider === "nezha" || provider === "dstatus";
}

/**
 * Reset provider-specific credentials and endpoint identifiers whenever the
 * user switches provider so stale keys cannot be sent to another provider.
 */
export function applyVpsProviderChange(form: VpsFormState, nextProvider: VPSProvider): VpsFormState {
  if (form.provider === nextProvider) return form;
  return {
    ...form,
    provider: nextProvider,
    api_key: "",
    api_hash: "",
    api_host: "",
    veid: "",
  };
}

function cdtPayload(f: VpsFormState): Record<string, unknown> {
  if (f.provider !== "aliyun_cdt") return {};
  return {
    cdt_scope: f.cdt_scope,
    quota_gb: f.quota_gb,
    fuse_enabled: f.fuse_enabled,
    fuse_region: f.fuse_region.trim(),
    fuse_instance_id: f.fuse_instance_id.trim(),
    fuse_threshold_pct: f.fuse_threshold_pct || 95,
  };
}

function providerScopedFields(f: VpsFormState): Record<string, unknown> {
  const fields: Record<string, unknown> = {
    ...cdtPayload(f),
  };
  if (providerUsesVeid(f.provider)) {
    fields.veid = f.veid.trim();
  }
  if (providerUsesApiHost(f.provider)) {
    fields.api_host = f.api_host.trim();
  }
  const key = f.api_key.trim();
  if (providerUsesApiKey(f.provider) && key) {
    fields.api_key = key;
  }
  const hash = f.api_hash.trim();
  if (providerUsesApiHash(f.provider) && hash) {
    fields.api_hash = hash;
  }
  return fields;
}

export function buildVpsTestPayload(f: VpsFormState, editingVpsId: string | null): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    provider: f.provider,
    ...providerScopedFields(f),
  };
  if (editingVpsId) {
    payload.id = editingVpsId;
  }
  return payload;
}

export function buildVpsSavePayload(f: VpsFormState): Record<string, unknown> {
  return {
    name: f.name.trim(),
    node_name: f.node_name,
    provider: f.provider,
    warn_threshold_pct: Number(f.warn_threshold_pct) || 80,
    enabled: f.enabled,
    ...providerScopedFields(f),
  };
}
