/** Positions in the filtered list are distinct from the policy's original indices. */
export function pageOf(position: number, size: number) {
  return Math.floor(Math.max(0, position) / size) + 1;
}

export function pageSlice<T>(rows: T[], requested: number, size: number) {
  const pages = pageOf(rows.length - 1, size);
  const page = Math.max(1, Math.min(pages, requested));
  const start = (page - 1) * size;
  return { page, pages, start, rows: rows.slice(start, start + size) };
}

export const compactQuery = "(max-width: 1023px)";

export function enqueueToast<T extends { kind: string; text: string }>(items: T[], item: T): T[] {
  if (items.some(other => other.kind === item.kind && other.text === item.text)) return items;
  return [...items, item].slice(-4);
}

export function retryDelay(failures: number) {
  return Math.min(30000, 1500 * 2 ** Math.min(failures, 5));
}

export function syncOutcome(result: { ok: boolean; changed: boolean; auto_published: boolean; auto_publish_error?: string | null; error?: string }) {
  if (!result.ok) return { label: "拉取失败", error: result.error || "同步失败，请重试" };
  if (result.auto_publish_error) return { label: "自动发布失败", error: result.auto_publish_error };
  if (result.auto_published) return { label: "已自动发布", error: "" };
  return { label: result.changed ? "待发布" : "无变化", error: "" };
}

/** Device picker and manual entries use the same key, including a bare host address. */
export function hostCidr(value: string) {
  const address = value.trim().toLowerCase();
  if (address.includes("/") || !address) return address;
  return address + (address.includes(":") ? "/128" : "/32");
}
