/** A result belongs only to the most recent request, even if abort arrives late. */
export function requestGate() {
  let sequence = 0;
  let controller: AbortController | undefined;
  let currentKey = "";
  function cancel() {
    sequence++;
    controller?.abort();
    controller = undefined;
  }
  return {
    cancel,
    begin(key: string) {
      cancel();
      const id = sequence;
      currentKey = key;
      controller = new AbortController();
      return { signal: controller.signal, current: () => sequence === id && currentKey === key };
    },
  };
}

export function previewKey(draft: number, live: string | undefined, settings: number | undefined,
  remote: boolean, router: boolean) {
  return JSON.stringify([draft, live, settings, remote, router]);
}

export function capabilityState(supported: boolean | undefined, configured: boolean) {
  if (supported === true) return "supported";
  if (configured) return "configured";
  return supported === false ? "locked" : "unknown";
}

export function validLink(url?: string, legacy = false) {
  if (!url || /[<>]|%3[ce]/i.test(url)) return false;
  try {
    const link = new URL(url);
    if (!/^https?:$/.test(link.protocol)) return false;
    const token = legacy
      ? decodeURIComponent(link.pathname.match(/\/([^/]+)\/share\/file\/proxy-config$/)?.[1] ?? "")
      : link.searchParams.get("token")?.trim();
    return Boolean(token && !/^(token|masked|redacted|placeholder|null|undefined)$/i.test(token) &&
      !/[<>*\s•…]/.test(token));
  } catch { return false; }
}
