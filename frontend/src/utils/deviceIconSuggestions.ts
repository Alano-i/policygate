import type { DeviceIconCatalogItem, DeviceIconCatalogResponse, DeviceIconCatalogSource } from "../types";
import type { Device } from "./deviceCenter";

export const ICON_SUGGESTION_LIMIT = 8;

export interface IconSuggestionRequest {
  source: DeviceIconCatalogSource;
  q: string;
  limit: number;
}

/** Catalog lookup for the current device or container, or null when it only has an address as its name. */
export function iconSuggestionRequest(device: Device | null): IconSuggestionRequest | null {
  const name = device?.name?.trim() ?? "";
  if (!device || !name || name === device.ip || name.toLowerCase() === device.mac?.toLowerCase()) return null;
  // Names that are nothing but an address or separators would match unrelated icons.
  if (/^[\d.:/\s_-]+$/.test(name) || /^[\da-f]{0,4}(:[\da-f]{0,4}){2,7}$/i.test(name)) return null;
  return { source: device.kind === "container" ? "app" : "all", q: name, limit: ICON_SUGGESTION_LIMIT };
}

/**
 * Loads suggestions. Resolves to null when the caller is no longer current, so a
 * late response is dropped, and to an empty list when the optional lookup fails.
 */
export async function loadIconSuggestions(
  request: IconSuggestionRequest,
  fetchCatalog: (request: IconSuggestionRequest) => Promise<DeviceIconCatalogResponse>,
  isCurrent: () => boolean,
): Promise<DeviceIconCatalogItem[] | null> {
  let items: DeviceIconCatalogItem[] = [];
  try {
    items = (await fetchCatalog(request)).items ?? [];
  } catch {
    // Suggestions are optional; the main catalog reports its own errors.
  }
  return isCurrent() ? items.slice(0, request.limit) : null;
}
