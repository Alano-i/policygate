/**
 * Pure display helpers for semi-masking proxy node server hosts, endpoints, SNI, and labels.
 * Preserves a minimal prefix/suffix cue and port while hiding full IPs and domains.
 */

const MASK = "•••";

function stripIpv6Brackets(value: string): string {
  if (value.startsWith("[") && value.endsWith("]")) {
    return value.slice(1, -1).trim();
  }
  return value;
}

function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

function maskIpv4(value: string): string {
  const parts = value.split(".");
  return `${parts[0]}.${MASK}.${MASK}.${parts[3]}`;
}

function isIpv6Address(value: string): boolean {
  return value.includes(":");
}

function splitHostPort(raw: string): { host: string; port: string } {
  const bracketMatch = /^\[([^\]]+)\]:(\d+)$/.exec(raw);
  if (bracketMatch) {
    return { host: bracketMatch[1].trim(), port: bracketMatch[2] };
  }
  if (raw.includes(":") && raw.indexOf(":") === raw.lastIndexOf(":")) {
    const idx = raw.lastIndexOf(":");
    const candidateHost = raw.slice(0, idx).trim();
    const candidatePort = raw.slice(idx + 1).trim();
    if (candidateHost && /^\d+$/.test(candidatePort)) {
      return { host: candidateHost, port: candidatePort };
    }
  }
  return { host: raw, port: "" };
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Semi-mask a server hostname, IPv4 address, or IPv6 address (including IPv4-mapped IPv6).
 * Strips surrounding brackets and any combined `:port` before masking.
 */
export function maskServerHost(host: string): string {
  const raw = (host ?? "").trim();
  if (!raw || raw === "-") return raw;

  const { host: parsedHost } = splitHostPort(raw);
  const inner = stripIpv6Brackets(parsedHost);
  if (!inner) return raw;

  if (isValidIpv4(inner)) {
    return maskIpv4(inner);
  }

  if (isIpv6Address(inner)) {
    const segments = inner.split(":").filter(Boolean);
    if (segments.length === 0) return MASK;

    const lastRaw = segments[segments.length - 1];
    const maskedLast = isValidIpv4(lastRaw)
      ? maskIpv4(lastRaw)
      : lastRaw.includes(".")
      ? maskServerHost(lastRaw)
      : lastRaw;

    if (segments.length >= 2) {
      return `${segments[0]}:${MASK}:${maskedLast}`;
    }
    return `${MASK}:${maskedLast}`;
  }

  const normalized = inner.replace(/\.+$/, "");
  const labels = normalized.split(".").filter(Boolean);
  if (labels.length >= 2) {
    const firstChar = Array.from(labels[0])[0] ?? "";
    return `${firstChar}${MASK}.${MASK}`;
  }

  const single = labels[0] ?? inner;
  const chars = Array.from(single);
  if (chars.length >= 3) {
    return `${chars[0]}${MASK}${chars[chars.length - 1]}`;
  }
  return MASK;
}

/**
 * Format an unmasked server endpoint (wrapping bare IPv6 hosts in brackets when a port is present).
 */
export function formatServerEndpoint(host: string, port?: string | number | null): string {
  const raw = (host ?? "").trim();
  if (!raw || raw === "-") return raw || "-";

  const parsed = splitHostPort(raw);
  const effectivePort =
    port !== undefined && port !== null && String(port).trim() !== ""
      ? String(port).trim()
      : parsed.port;

  if (!effectivePort) return raw;

  const inner = stripIpv6Brackets(parsed.host);
  return isIpv6Address(inner) ? `[${inner}]:${effectivePort}` : `${inner}:${effectivePort}`;
}

/**
 * Semi-mask a server endpoint (`host` + optional `port`, or pre-combined `host:port` / `[ipv6]:port`).
 */
export function maskServerEndpoint(host: string, port?: string | number | null): string {
  const raw = (host ?? "").trim();
  if (!raw || raw === "-") return raw || "-";

  const parsed = splitHostPort(raw);
  const effectiveHost = parsed.host;
  const effectivePort =
    port !== undefined && port !== null && String(port).trim() !== ""
      ? String(port).trim()
      : parsed.port;

  const inner = stripIpv6Brackets(effectiveHost);
  const maskedHost = maskServerHost(effectiveHost);
  if (!effectivePort) {
    return maskedHost;
  }
  return isIpv6Address(inner) ? `[${maskedHost}]:${effectivePort}` : `${maskedHost}:${effectivePort}`;
}

/**
 * Semi-mask a TLS SNI hostname.
 */
export function maskSni(sni: string): string {
  return maskServerHost(sni);
}

/**
 * Replace any embedded raw server host/endpoint or SNI inside a displayed node label or tooltip
 * (for example auto-generated nameless import tags like `trojan-shop.example.org:443`).
 * Leaves custom labels that do not contain the node's host or SNI unchanged.
 */
export function maskNodeLabel(
  label: string,
  server?: string | null,
  sni?: string | null
): string {
  if (!label) return label;

  const replacements = new Map<string, { needle: string; replacement: string }>();

  const register = (needle: string, replacement: string) => {
    const key = needle.toLowerCase();
    if (!key || key === replacement.toLowerCase()) return;
    if (!replacements.has(key)) {
      replacements.set(key, { needle, replacement });
    }
  };

  const addSource = (value?: string | null) => {
    const raw = (value ?? "").trim();
    if (!raw || raw === "-") return;

    const { host, port } = splitHostPort(raw);
    const bareHost = stripIpv6Brackets(host);
    if (!bareHost || bareHost === "-") return;
    if (!bareHost.includes(".") && !bareHost.includes(":") && bareHost.length < 4) return;

    const maskedHost = maskServerHost(bareHost);
    if (port) {
      register(raw, maskServerEndpoint(bareHost, port));
    }
    if (isIpv6Address(bareHost)) {
      register(`[${bareHost}]`, `[${maskedHost}]`);
    }
    register(bareHost, maskedHost);
  };

  addSource(server);
  addSource(sni);

  if (replacements.size === 0) return label;

  const ordered = Array.from(replacements.values()).sort(
    (a, b) => b.needle.length - a.needle.length
  );

  let out = label;
  for (const { needle, replacement } of ordered) {
    out = out.replace(new RegExp(escapeRegExp(needle), "gi"), replacement);
  }
  return out;
}
