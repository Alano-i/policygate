/**
 * Normalize manual route-trace input (IPv4, IPv6, domain, or pasted URL)
 * into a clean target host/IP suitable for /api/diagnostics/trace.
 */
export function normalizeTraceTarget(input: string): string {
  let value = (input ?? "").trim();
  if (!value) return "";

  // Strip URL scheme (http://, https://, etc.) or protocol-relative prefix (//)
  value = value.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
  if (value.startsWith("//")) {
    value = value.slice(2);
  }

  // Strip path, query, and fragment
  value = (value.split(/[/?#]/)[0] ?? "").trim();
  if (!value) return "";

  // Strip optional userinfo (user:pass@)
  const atIndex = value.lastIndexOf("@");
  if (atIndex !== -1) {
    value = value.slice(atIndex + 1).trim();
  }
  if (!value) return "";

  // Bracketed IPv6, with or without :port (e.g. [2606:4700:4700::1111]:443)
  if (value.startsWith("[")) {
    const closeIndex = value.indexOf("]");
    if (closeIndex > 1) {
      return value.slice(1, closeIndex).trim().toLowerCase();
    }
    return value.slice(1).replace(/\]+$/, "").trim().toLowerCase();
  }

  // Distinguish bare IPv6 (>= 2 colons) from host:port (single colon)
  const firstColon = value.indexOf(":");
  if (firstColon !== -1) {
    const secondColon = value.indexOf(":", firstColon + 1);
    if (secondColon !== -1) {
      return value.toLowerCase();
    }
    const hostPart = value.slice(0, firstColon).trim();
    const portPart = value.slice(firstColon + 1).trim();
    if (/^\d*$/.test(portPart)) {
      value = hostPart;
    }
  }

  return value.replace(/\.+$/, "").toLowerCase();
}
