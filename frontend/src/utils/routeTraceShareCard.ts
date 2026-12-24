import type { RouteHop, RouteTraceResult } from "../types";
import {
  angularDistanceRad,
  buildGlobeRoute,
  clamp,
  clipRingToHemisphere,
  computeInitialCamera,
  createCameraBasis,
  interpolateGreatCircle,
  latLngToVec3,
  projectVec3,
  RAD2DEG,
  type GlobeRoute,
  type GlobeWaypoint,
  type LatLng,
  type Vec3,
} from "./globeProjection.ts";
import { hopNetwork, maskTraceText } from "./routeTrace.ts";
import { maskServerHost } from "./serverMask.ts";
import { getWorldInlandWaterRings, getWorldLandRings } from "./worldLandData.ts";

export type ShareCardLayout = "landscape" | "portrait";

export interface ShareCardOptions {
  maskSensitive: boolean;
  generatedAt?: Date;
}

export interface ShareCardSpec {
  readonly width: number;
  readonly height: number;
  readonly dpr: number;
}

export const SHARE_CARD_SPECS: Record<ShareCardLayout, ShareCardSpec> = {
  landscape: { width: 1200, height: 675, dpr: 2 },
  portrait: { width: 720, height: 1280, dpr: 2 },
};

export const SHARE_CARD_BRAND = {
  name: "PolicyGate",
  subtitleZh: "统一网关控制与策略中心",
  subtitleEn: "ROUTE TRACE · DIRECT EGRESS",
  egressNote: "网关直出探测",
  repoUrl: "github.com/jsl9208/policygate",
} as const;

export interface ShareCardHop {
  ttl: number;
  ip: string;
  asn: string;
  location: string;
  rttMs: number | null;
  rttLabel: string;
  masked: boolean;
  isBackbone: boolean;
  isOrigin: boolean;
  isDestination: boolean;
}

export interface ShareCardCrossing {
  /** Render the crossing divider right after `hops[afterIndex]` (before `hops[afterIndex + 1]`). */
  afterIndex: number;
  deltaMs: number;
  label: string;
}

export interface ShareCardHeadline {
  kind: "route" | "single_city" | "target";
  originCity?: string;
  destCity?: string;
  text: string;
}

export interface ShareCardModel {
  brand: typeof SHARE_CARD_BRAND;
  headline: ShareCardHeadline;
  targetIpDisplay: string;
  protocolLabel: string;
  reached: boolean;
  statusLabel: string;
  backboneTags: string[];
  totalRawHops: number;
  totalPublicHops: number;
  hopsSummaryBadge: string;
  finalLatencyMs: number | null;
  finalLatencyLabel: string;
  distanceKm: number | null;
  distanceNote: string;
  geoDegraded: boolean;
  globeRoute: GlobeRoute;
  originWaypoint: GlobeWaypoint | null;
  destWaypoint: GlobeWaypoint | null;
  originCityLabel: string;
  destCityLabel: string;
  originFlankTitle: string;
  destFlankTitle: string;
  originCoordLabel: string;
  destCoordLabel: string;
  timestamp: string;
  hops: ShareCardHop[];
  crossing: ShareCardCrossing | null;
  maskSensitive: boolean;
}

// ---------------------------------------------------------------------------
// Pure Utility Helpers (IP Filtering, Masking, Haversine, Selection)
// ---------------------------------------------------------------------------

const EARTH_RADIUS_KM = 6371;
const DEG2RAD = Math.PI / 180;
const MASK_DOTS = "•••";
const MAX_DISPLAY_HOPS = 6;

function stripIpDecoration(raw: string): { ip: string; hasZone: boolean } {
  let value = (raw ?? "").trim();
  if (value.startsWith("[") && value.endsWith("]")) {
    value = value.slice(1, -1).trim();
  }
  const zoneIdx = value.indexOf("%");
  if (zoneIdx >= 0) {
    return { ip: value.slice(0, zoneIdx).trim(), hasZone: true };
  }
  return { ip: value, hasZone: false };
}

function parseIpv4Octets(value: string): [number, number, number, number] | null {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIpv6Hextets(value: string): number[] | null {
  if (!value.includes(":")) return null;
  const lower = value.toLowerCase();
  const doubleColonParts = lower.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowTrailingIpv4: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (allowTrailingIpv4 && i === tokens.length - 1 && tok.includes(".")) {
        const octets = parseIpv4Octets(tok);
        if (!octets) return null;
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const all = parseSide(doubleColonParts[0], true);
    return all && all.length === 8 ? all : null;
  }

  const left = parseSide(doubleColonParts[0], false);
  const right = parseSide(doubleColonParts[1], true);
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function unmapIpv4FromHextets(hextets: readonly number[]): [number, number, number, number] | null {
  if (
    hextets.length === 8 &&
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    return [
      (hextets[6] >> 8) & 0xff,
      hextets[6] & 0xff,
      (hextets[7] >> 8) & 0xff,
      hextets[7] & 0xff,
    ];
  }
  return null;
}

function formatCanonicalIpv6(hextets: readonly number[]): string {
  // RFC 5952 longest zero-run compression
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart < 0) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return hextets.map((h) => h.toString(16)).join(":");
  }
  const left = hextets
    .slice(0, bestStart)
    .map((h) => h.toString(16))
    .join(":");
  const right = hextets
    .slice(bestStart + bestLen)
    .map((h) => h.toString(16))
    .join(":");
  return `${left}::${right}`;
}

/**
 * Normalizes an IPv4/IPv6 string and unmaps IPv4-mapped IPv6 addresses
 * (both dotted-quad `::ffff:58.41.12.34` and hex `::ffff:c0a8:101`).
 */
export function normalizeIpAddress(raw: string | undefined): string {
  const { ip } = stripIpDecoration(raw ?? "");
  if (!ip) return "";

  const v4 = parseIpv4Octets(ip);
  if (v4) {
    return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
  }

  const v6 = parseIpv6Hextets(ip);
  if (v6) {
    const mapped = unmapIpv4FromHextets(v6);
    if (mapped) {
      return `${mapped[0]}.${mapped[1]}.${mapped[2]}.${mapped[3]}`;
    }
    return formatCanonicalIpv6(v6);
  }

  return ip;
}

function isNonPublicIpv4Octets([a, b, c]: [number, number, number, number]): boolean {
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay anycast
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  return false;
}

function isNonPublicIpv6Hextets(hextets: readonly number[]): boolean {
  const h0 = hextets[0];
  const h1 = hextets[1];
  // Match gateway/internal/routetrace/target.go: public IPv6 must be inside global unicast 2000::/3
  if ((h0 & 0xe000) !== 0x2000) return true;
  if (h0 === 0x2001 && h1 <= 0x01ff) return true; // 2001::/23 IETF protocol assignments
  if (h0 === 0x2001 && h1 === 0x0db8) return true; // 2001:db8::/32 documentation
  if (h0 === 0x2002) return true; // 2002::/16 6to4
  if (h0 === 0x3fff && h1 <= 0x0fff) return true; // 3fff::/20 documentation
  return false;
}

/**
 * Returns true if the given IP is private, CGNAT, loopback, link-local,
 * documentation, benchmarking, multicast, scoped, or otherwise non-public.
 * Mirrors `gateway/internal/routetrace/target.go`'s `public(ip)` rules after unmapping.
 */
export function isPrivateOrReservedIp(raw: string | undefined): boolean {
  const { ip, hasZone } = stripIpDecoration(raw ?? "");
  if (!ip || ip === "*" || hasZone) return true;

  const v4 = parseIpv4Octets(ip);
  if (v4) {
    return isNonPublicIpv4Octets(v4);
  }

  const v6 = parseIpv6Hextets(ip);
  if (v6) {
    const mapped = unmapIpv4FromHextets(v6);
    if (mapped) {
      return isNonPublicIpv4Octets(mapped);
    }
    return isNonPublicIpv6Hextets(v6);
  }

  return true;
}

/**
 * Masks the subscriber/local-egress first public hop IP while preserving ISP prefix cues:
 * - IPv4 (including unmapped IPv4-mapped IPv6): `58.41.12.34` -> `58.41.•••.•••`
 * - IPv6: `240e:390:abcd::1` -> `240e:390:•••`
 */
export function maskFirstPublicHopIp(raw: string): string {
  const normalized = normalizeIpAddress(raw);
  if (!normalized) return normalized;

  const v4 = parseIpv4Octets(normalized);
  if (v4) {
    return `${v4[0]}.${v4[1]}.${MASK_DOTS}.${MASK_DOTS}`;
  }

  const v6 = parseIpv6Hextets(normalized);
  if (v6) {
    return `${v6[0].toString(16)}:${v6[1].toString(16)}:${MASK_DOTS}`;
  }

  return maskServerHost(normalized);
}

/**
 * Independent spherical Haversine distance in kilometers.
 */
export function haversineDistanceKm(a: LatLng, b: LatLng): number {
  const dLat = (b.lat - a.lat) * DEG2RAD;
  const dLng = (b.lng - a.lng) * DEG2RAD;
  const lat1 = a.lat * DEG2RAD;
  const lat2 = b.lat * DEG2RAD;
  const sinHalfLat = Math.sin(dLat / 2);
  const sinHalfLng = Math.sin(dLng / 2);
  const h = sinHalfLat * sinHalfLat + Math.cos(lat1) * Math.cos(lat2) * sinHalfLng * sinHalfLng;
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(Math.max(0, h))));
}

export function formatCoordPair(lat: number, lng: number): string {
  const latDir = lat >= 0 ? "N" : "S";
  const lngDir = lng >= 0 ? "E" : "W";
  return `${Math.abs(lat).toFixed(2)}°${latDir}, ${Math.abs(lng).toFixed(2)}°${lngDir}`;
}

export function formatShareTimestamp(date: Date): string {
  const yyyy = date.getFullYear();
  const mm = String(date.getMonth() + 1).padStart(2, "0");
  const dd = String(date.getDate()).padStart(2, "0");
  const hh = String(date.getHours()).padStart(2, "0");
  const min = String(date.getMinutes()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${min}`;
}

export function formatShareCardFilename(layout: ShareCardLayout, generatedAt = new Date()): string {
  const yyyy = generatedAt.getFullYear();
  const mm = String(generatedAt.getMonth() + 1).padStart(2, "0");
  const dd = String(generatedAt.getDate()).padStart(2, "0");
  const hh = String(generatedAt.getHours()).padStart(2, "0");
  const min = String(generatedAt.getMinutes()).padStart(2, "0");
  return `policygate-trace-${layout}-${yyyy}${mm}${dd}-${hh}${min}.png`;
}

/**
 * Parses and validates a strict numeric 32-bit ASN (with optional `AS` prefix).
 * Rejects non-numeric dirty strings (e.g. `gw.lan` or embedded IPs) to prevent metadata leaks.
 */
function parseStrictAsnDigits(raw: string | undefined): string {
  const stripped = (raw ?? "").trim().replace(/^AS/i, "").trim();
  if (!/^\d+$/.test(stripped)) return "";
  const num = Number(stripped);
  if (!Number.isSafeInteger(num) || num <= 0 || num > 4294967295) return "";
  return String(num);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hopMatchesBackboneTags(hop: RouteHop, backboneTags: readonly string[]): boolean {
  if (backboneTags.length === 0) return false;
  const asn = parseStrictAsnDigits(hop.asn);
  const ip = normalizeIpAddress(hop.ip);
  const ispText = `${hop.isp ?? ""} ${hop.owner ?? ""}`.toLowerCase();

  for (const rawTag of backboneTags) {
    const tag = rawTag.toLowerCase();
    if (tag.includes("cn2") || tag.includes("4809")) {
      if (asn === "4809" || ip.startsWith("59.43.") || ispText.includes("cn2")) return true;
    }
    if (tag.includes("9929") || tag.includes("cuii") || tag.includes("a网")) {
      if (asn === "9929" || asn === "10099" || ispText.includes("9929") || ispText.includes("cuii")) {
        return true;
      }
    }
    if (tag.includes("cmin2") || tag.includes("58807")) {
      if (asn === "58807" || ispText.includes("cmin2")) return true;
    }
    if (tag.includes("cmi") || tag.includes("58453")) {
      if (asn === "58453" || ispText.includes("cmi")) return true;
    }
    if (tag.includes("4837") || tag.includes("169")) {
      if (asn === "4837") return true;
    }
    if (tag.includes("163") || tag.includes("4134")) {
      if (asn === "4134") return true;
    }
    if (tag.includes("cernet") || tag.includes("4538")) {
      if (asn === "4538") return true;
    }
    const explicitAsn = /\bas(\d+)\b/i.exec(rawTag);
    if (explicitAsn && asn === explicitAsn[1]) return true;
    const asciiTokens = rawTag
      .split(/[\s/·-]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s.length >= 3 && /^[a-z0-9]+$/.test(s));
    for (const token of asciiTokens) {
      if (ispText.includes(token)) return true;
    }
  }
  return false;
}

function hasValidGeo(hop: RouteHop): hop is RouteHop & { lat: number; lng: number } {
  return (
    typeof hop.lat === "number" &&
    typeof hop.lng === "number" &&
    Number.isFinite(hop.lat) &&
    Number.isFinite(hop.lng) &&
    !(hop.lat === 0 && hop.lng === 0) &&
    hop.lat >= -90 &&
    hop.lat <= 90 &&
    hop.lng >= -180 &&
    hop.lng <= 180
  );
}

function crossesPacificOrOcean(a: LatLng, b: LatLng, distKm: number): boolean {
  const rawLngDiff = Math.abs(b.lng - a.lng);
  if (rawLngDiff > 180) return true; // crosses 180° antimeridian (Pacific)
  if (distKm >= 4000) return true; // trans-oceanic / intercontinental span
  return false;
}

function classifyDistanceNote(waypoints: readonly GlobeWaypoint[], totalDistanceKm: number): string {
  if (waypoints.length < 2) return "";
  for (let i = 0; i + 1 < waypoints.length; i++) {
    const a = waypoints[i];
    const b = waypoints[i + 1];
    if (Math.abs(b.lng - a.lng) > 180) {
      return "跨太平洋";
    }
  }
  if (totalDistanceKm >= 5500) {
    return "跨洲直连";
  }
  const firstCountry = waypoints[0].country.trim();
  const lastCountry = waypoints[waypoints.length - 1].country.trim();
  if (firstCountry && lastCountry && firstCountry !== lastCountry) {
    return "跨境直连";
  }
  return totalDistanceKm < 80 ? "同城直连" : "国内直连";
}

function selectRepresentativeHops(
  publicHops: readonly RouteHop[],
  backboneTags: readonly string[],
): RouteHop[] {
  const n = publicHops.length;
  if (n <= MAX_DISPLAY_HOPS) {
    return [...publicHops];
  }

  const chosen = new Set<number>([0, n - 1]);
  const isBb = publicHops.map((h) => hopMatchesBackboneTags(h, backboneTags));
  const scores = new Map<number, number>();

  const bump = (idx: number, pts: number) => {
    if (idx <= 0 || idx >= n - 1) return;
    scores.set(idx, (scores.get(idx) ?? 0) + pts);
  };

  for (let i = 1; i < n; i++) {
    const prev = publicHops[i - 1];
    const cur = publicHops[i];
    const prevAsn = parseStrictAsnDigits(prev.asn);
    const curAsn = parseStrictAsnDigits(cur.asn);
    const prevCountry = (prev.country ?? "").trim();
    const curCountry = (cur.country ?? "").trim();
    const prevCity = (prev.city ?? "").trim();
    const curCity = (cur.city ?? "").trim();

    // Large latency jump pair (preserve both exit hop before jump and entry hop after jump)
    if (
      typeof prev.rtt_ms === "number" &&
      typeof cur.rtt_ms === "number" &&
      cur.rtt_ms - prev.rtt_ms >= 30
    ) {
      bump(i, 120);
      bump(i - 1, 95);
    }

    // Country switch
    if (prevCountry && curCountry && prevCountry !== curCountry) {
      bump(i, 90);
      bump(i - 1, 45);
    }

    // Backbone entry / exit transitions
    if (!isBb[i - 1] && isBb[i]) {
      bump(i, 85);
    } else if (isBb[i - 1] && !isBb[i]) {
      bump(i, 75);
      bump(i - 1, 35);
    }

    // ASN change
    if (prevAsn && curAsn && prevAsn !== curAsn) {
      bump(i, 70);
    }

    // City change
    if (prevCity && curCity && prevCity !== curCity) {
      bump(i, 45);
    }
  }

  const ranked = [...scores.entries()]
    .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0] - b[0]))
    .map(([idx]) => idx);

  for (const idx of ranked) {
    if (chosen.size >= MAX_DISPLAY_HOPS) break;
    chosen.add(idx);
  }

  // Uniformly backfill remaining slots by maximizing minimum index gap
  while (chosen.size < MAX_DISPLAY_HOPS) {
    let bestIdx = -1;
    let bestGap = -1;
    for (let i = 1; i < n - 1; i++) {
      if (chosen.has(i)) continue;
      let minGap = Infinity;
      for (const c of chosen) {
        minGap = Math.min(minGap, Math.abs(i - c));
      }
      if (minGap > bestGap) {
        bestGap = minGap;
        bestIdx = i;
      }
    }
    if (bestIdx < 0) break;
    chosen.add(bestIdx);
  }

  return [...chosen].sort((a, b) => a - b).map((idx) => publicHops[idx]);
}

function detectMajorCrossing(selectedRawHops: readonly RouteHop[]): ShareCardCrossing | null {
  let best: ShareCardCrossing | null = null;

  for (let i = 0; i + 1 < selectedRawHops.length; i++) {
    const prev = selectedRawHops[i];
    const next = selectedRawHops[i + 1];
    if (
      typeof prev.rtt_ms !== "number" ||
      typeof next.rtt_ms !== "number" ||
      !Number.isFinite(prev.rtt_ms) ||
      !Number.isFinite(next.rtt_ms)
    ) {
      continue;
    }

    const deltaMs = next.rtt_ms - prev.rtt_ms;
    if (deltaMs < 30) continue;

    const prevCountry = (prev.country ?? "").trim();
    const nextCountry = (next.country ?? "").trim();
    const countryChanged = Boolean(prevCountry && nextCountry && prevCountry !== nextCountry);
    const hasGeo = hasValidGeo(prev) && hasValidGeo(next);
    const distKm = hasGeo ? haversineDistanceKm(prev, next) : 0;

    if (!countryChanged && distKm < 1500) continue;

    const isOcean = hasGeo ? crossesPacificOrOcean(prev, next, distKm) : deltaMs >= 90;
    const prefix = isOcean ? "跨洋跃迁" : "跨境跃迁";
    const candidate: ShareCardCrossing = {
      afterIndex: i,
      deltaMs: Number(deltaMs.toFixed(1)),
      label: `${prefix} +${deltaMs.toFixed(1)} ms`,
    };

    if (!best || candidate.deltaMs > best.deltaMs) {
      best = candidate;
    }
  }

  return best;
}

function formatShareRtt(ms: number): string {
  if (ms < 0.01) return "< 0.01 ms";
  return `${ms.toFixed(ms < 1 ? 2 : 1)} ms`;
}

function formatShareHopLocation(hop: RouteHop): string {
  const country = (hop.country ?? "").trim();
  const city = (hop.city ?? "").trim();
  const province = (hop.province ?? "").trim();
  const place = city || province;
  const network = (hop.isp || hop.owner || "").trim();
  return [...new Set([country, place, network].filter(Boolean))].join(" · ");
}

function normalizeHostComparable(value: string): string {
  return value.trim().replace(/\.$/, "").toLowerCase();
}

/**
 * Pure data-preparation pipeline for rendering PolicyGate route-trace share cards.
 * Filters private/timeout hops, selects up to 6 key public hops, applies optional
 * privacy masking, computes spherical distance and dynamic headings/crossings.
 */
export function buildShareCardModel(
  result: RouteTraceResult,
  options: ShareCardOptions = { maskSensitive: true },
): ShareCardModel {
  const maskSensitive = options.maskSensitive;
  const generatedAt = options.generatedAt ?? new Date();

  const rawHops = [...(result.hops ?? [])].sort((a, b) => a.ttl - b.ttl);
  const publicHops = rawHops.filter((hop) => Boolean(hop.ip) && !isPrivateOrReservedIp(hop.ip));

  const firstPublicRawIp = publicHops.length > 0 ? (publicHops[0].ip ?? "").trim() : "";
  const firstPublicIp = firstPublicRawIp ? normalizeIpAddress(firstPublicRawIp) : "";
  const maskedFirstPublicIp = firstPublicIp ? maskFirstPublicHopIp(firstPublicIp) : "";
  const normalizedResolvedIp = result.resolved_ip ? normalizeIpAddress(result.resolved_ip) : "";

  // Unified text sanitizer covering target host, resolved IP (raw & normalized), and first public hop IP
  const sanitizeDisplayText = (text: string): string => {
    if (!maskSensitive || !text) return text;
    let out = maskTraceText(text, result.target, result.resolved_ip, true);
    if (normalizedResolvedIp && normalizedResolvedIp !== result.resolved_ip) {
      out = maskTraceText(out, undefined, normalizedResolvedIp, true);
    }
    if (firstPublicIp && maskedFirstPublicIp) {
      const needles = [...new Set([firstPublicRawIp, firstPublicIp, `[${firstPublicIp}]`].filter(Boolean))].sort(
        (a, b) => b.length - a.length,
      );
      for (const needle of needles) {
        if (needle.toLowerCase() === maskedFirstPublicIp.toLowerCase()) continue;
        out = out.replace(new RegExp(escapeRegExp(needle), "gi"), maskedFirstPublicIp);
      }
    }
    return out;
  };

  const backboneTags = [
    ...new Set(
      (result.backbone_tags ?? [])
        .map((t) => sanitizeDisplayText(t.trim()))
        .filter(Boolean),
    ),
  ].slice(0, 2);

  // Build geographic route strictly from public hops when geo is not degraded
  const globeRoute: GlobeRoute = buildGlobeRoute(result.geo_degraded ? [] : publicHops);

  const waypoints = globeRoute.waypoints;
  const originWaypoint = waypoints.length > 0 ? waypoints[0] : null;
  const destWaypoint = waypoints.length >= 2 ? waypoints[waypoints.length - 1] : null;

  // Total spherical distance via independent Haversine calculation
  let distanceKm: number | null = null;
  let distanceNote = "";
  if (waypoints.length >= 2) {
    let totalKm = 0;
    for (let i = 0; i + 1 < waypoints.length; i++) {
      totalKm += haversineDistanceKm(waypoints[i], waypoints[i + 1]);
    }
    distanceKm = Math.round(totalKm);
    distanceNote = classifyDistanceNote(waypoints, totalKm);
  }

  // Target IP / host display
  const rawTargetAddress = (normalizedResolvedIp || result.resolved_ip || result.target || "").trim();
  const targetIpDisplay = rawTargetAddress
    ? maskSensitive
      ? maskServerHost(rawTargetAddress)
      : rawTargetAddress
    : "—";

  // Pre-sanitized city & flank titles so Canvas renderers never consume raw waypoint strings
  const originCityLabel = originWaypoint ? sanitizeDisplayText(originWaypoint.label) : "";
  const destCityLabel = destWaypoint ? sanitizeDisplayText(destWaypoint.label) : "";
  const formatFlankTitle = (wp: GlobeWaypoint | null, safeCity: string): string => {
    if (!wp) return "";
    const safeCountry = sanitizeDisplayText(wp.country);
    return [safeCountry, safeCity]
      .filter((v, idx, arr) => Boolean(v) && arr.indexOf(v) === idx)
      .join(" · ");
  };
  const originFlankTitle = formatFlankTitle(originWaypoint, originCityLabel);
  const destFlankTitle = formatFlankTitle(destWaypoint, destCityLabel);

  // Dynamic geographic headline (never personal node names)
  let headline: ShareCardHeadline;
  if (originWaypoint && destWaypoint) {
    if (originCityLabel && destCityLabel && originCityLabel !== destCityLabel) {
      headline = {
        kind: "route",
        originCity: originCityLabel,
        destCity: destCityLabel,
        text: `${originCityLabel} → ${destCityLabel}`,
      };
    } else {
      const single = originCityLabel || destCityLabel || targetIpDisplay;
      headline = {
        kind: originCityLabel || destCityLabel ? "single_city" : "target",
        originCity: originCityLabel || destCityLabel || undefined,
        text: single,
      };
    }
  } else if (originWaypoint) {
    headline = {
      kind: originCityLabel ? "single_city" : "target",
      originCity: originCityLabel || undefined,
      text: originCityLabel || targetIpDisplay,
    };
  } else {
    headline = {
      kind: "target",
      text: targetIpDisplay,
    };
  }

  // Final hop latency from raw trace tail (or last responding public hop when tail timed out)
  const lastRawHop = rawHops[rawHops.length - 1];
  const finalLatencyMs =
    lastRawHop?.ip && typeof lastRawHop.rtt_ms === "number" && Number.isFinite(lastRawHop.rtt_ms)
      ? lastRawHop.rtt_ms
      : null;
  const finalLatencyLabel = finalLatencyMs !== null ? formatShareRtt(finalLatencyMs) : "--";

  // Select up to 6 key public hops
  const selectedRaw = selectRepresentativeHops(publicHops, backboneTags);
  const crossing = detectMajorCrossing(selectedRaw);

  const normTarget = normalizeHostComparable(result.target ?? "");

  const hops: ShareCardHop[] = selectedRaw.map((hop, idx) => {
    const isOrigin = idx === 0;
    const rawIp = normalizeIpAddress(hop.ip);
    const isDestination =
      idx === selectedRaw.length - 1 &&
      (result.reached || (normalizedResolvedIp !== "" && rawIp === normalizedResolvedIp));
    const matchesTarget =
      (normalizedResolvedIp !== "" && rawIp === normalizedResolvedIp) ||
      (hop.hostname != null && normTarget !== "" && normalizeHostComparable(hop.hostname) === normTarget);
    const matchesFirstPublic = Boolean(firstPublicIp && rawIp === firstPublicIp);

    let displayIp = rawIp;
    let masked = false;
    if (maskSensitive && rawIp) {
      if (matchesTarget || isDestination) {
        displayIp = maskServerHost(rawIp);
        masked = displayIp !== rawIp;
      } else if (matchesFirstPublic) {
        displayIp = maskedFirstPublicIp;
        masked = displayIp !== rawIp;
      }
    }

    const asnDigits = parseStrictAsnDigits(hop.asn);
    const asnFormatted = asnDigits ? `AS${asnDigits}` : "";

    const rawLoc = formatShareHopLocation(hop) || hopNetwork(hop);
    const maskedLoc = sanitizeDisplayText(rawLoc);
    const location = maskedLoc || (isDestination && result.reached ? "目的节点" : result.geo_degraded ? "" : "—");

    const rttMs =
      typeof hop.rtt_ms === "number" && Number.isFinite(hop.rtt_ms) && hop.rtt_ms >= 0
        ? hop.rtt_ms
        : null;

    return {
      ttl: hop.ttl,
      ip: displayIp || "—",
      asn: asnFormatted,
      location,
      rttMs,
      rttLabel: rttMs !== null ? formatShareRtt(rttMs) : "--",
      masked,
      isBackbone: hopMatchesBackboneTags(hop, backboneTags),
      isOrigin,
      isDestination,
    };
  });

  const totalRawHops = rawHops.length;
  const totalPublicHops = publicHops.length;
  const hopsSummaryBadge =
    hops.length === 0
      ? "无公网跳点"
      : totalPublicHops <= MAX_DISPLAY_HOPS && hops.length === totalPublicHops
      ? `共 ${hops.length} 跳`
      : `${hops.length} / ${totalRawHops} 跳精选`;

  const protocolLabel =
    result.protocol.toUpperCase() + (result.port ? ` · ${result.port}` : "");

  return {
    brand: SHARE_CARD_BRAND,
    headline,
    targetIpDisplay,
    protocolLabel,
    reached: Boolean(result.reached),
    statusLabel: result.reached ? "已到达" : "未到达",
    backboneTags,
    totalRawHops,
    totalPublicHops,
    hopsSummaryBadge,
    finalLatencyMs,
    finalLatencyLabel,
    distanceKm,
    distanceNote,
    geoDegraded: Boolean(result.geo_degraded),
    globeRoute,
    originWaypoint,
    destWaypoint,
    originCityLabel,
    destCityLabel,
    originFlankTitle,
    destFlankTitle,
    originCoordLabel: originWaypoint ? formatCoordPair(originWaypoint.lat, originWaypoint.lng) : "",
    destCoordLabel: destWaypoint ? formatCoordPair(destWaypoint.lat, destWaypoint.lng) : "",
    timestamp: formatShareTimestamp(generatedAt),
    hops,
    crossing,
    maskSensitive,
  };
}

// ---------------------------------------------------------------------------
// Canvas 2D Offline Vector & 3D Globe Rendering Engine ("深空星轨")
// ---------------------------------------------------------------------------

const FONT_SANS =
  '-apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif';
const FONT_MONO =
  'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "PingFang SC", "Hiragino Sans GB", monospace';

function fontSans(size: number, weight: number | string = 500): string {
  return `${weight} ${size}px ${FONT_SANS}`;
}

function fontMono(size: number, weight: number | string = 500): string {
  return `${weight} ${size}px ${FONT_MONO}`;
}

function roundRectPath(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
): void {
  const rad = Math.max(0, Math.min(r, w / 2, h / 2));
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

function truncateText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (maxWidth <= 10 || ctx.measureText(text).width <= maxWidth) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ctx.measureText(`${text.slice(0, mid)}…`).width <= maxWidth) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  return lo > 0 ? `${text.slice(0, lo)}…` : "…";
}

function drawPolicyGateLogo(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  size: number,
): void {
  ctx.save();
  ctx.translate(x, y);
  const s = size / 128;

  roundRectPath(ctx, 0, 0, size, size, size * 0.25);
  const tileBg = ctx.createLinearGradient(0, 0, size, size);
  tileBg.addColorStop(0, "#14223a");
  tileBg.addColorStop(1, "#09101d");
  ctx.fillStyle = tileBg;
  ctx.fill();
  ctx.strokeStyle = "rgba(96, 178, 255, 0.36)";
  ctx.lineWidth = Math.max(1, size * 0.024);
  ctx.stroke();

  ctx.scale(s, s);

  const shieldGrad = ctx.createLinearGradient(24, 17, 104, 111);
  shieldGrad.addColorStop(0, "#4ea8ff");
  shieldGrad.addColorStop(0.55, "#338ced");
  shieldGrad.addColorStop(1, "#1f6fd4");
  ctx.fillStyle = shieldGrad;
  ctx.beginPath();
  ctx.moveTo(64, 17);
  ctx.lineTo(104, 32);
  ctx.lineTo(104, 59);
  ctx.bezierCurveTo(104, 82, 90, 99, 64, 111);
  ctx.bezierCurveTo(38, 99, 24, 82, 24, 59);
  ctx.lineTo(24, 32);
  ctx.closePath();
  ctx.fill();

  ctx.fillStyle = "#0b1323";
  ctx.beginPath();
  ctx.moveTo(64, 29);
  ctx.lineTo(93, 40);
  ctx.lineTo(93, 59);
  ctx.bezierCurveTo(93, 76, 83, 89, 64, 99);
  ctx.bezierCurveTo(45, 89, 35, 76, 35, 59);
  ctx.lineTo(35, 40);
  ctx.closePath();
  ctx.fill();

  ctx.fillStyle = "#ffffff";
  ctx.beginPath();
  ctx.moveTo(46, 74);
  ctx.lineTo(46, 56);
  ctx.arc(64, 56, 18, Math.PI, 0, false);
  ctx.lineTo(82, 74);
  ctx.lineTo(71, 74);
  ctx.lineTo(71, 56);
  ctx.arc(64, 56, 7, 0, Math.PI, true);
  ctx.lineTo(57, 74);
  ctx.closePath();
  ctx.fill();

  const dotGlow = ctx.createRadialGradient(64, 83, 1, 64, 83, 12);
  dotGlow.addColorStop(0, "rgba(89, 222, 180, 0.55)");
  dotGlow.addColorStop(1, "rgba(89, 222, 180, 0)");
  ctx.fillStyle = dotGlow;
  ctx.beginPath();
  ctx.arc(64, 83, 12, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = "#59deb4";
  ctx.beginPath();
  ctx.arc(64, 83, 6.2, 0, Math.PI * 2);
  ctx.fill();

  ctx.restore();
}

function drawShieldCheckIcon(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  size: number,
  strokeColor: string,
  fillColor?: string,
): void {
  ctx.save();
  ctx.translate(cx, cy);
  const r = size * 0.5;
  ctx.beginPath();
  ctx.moveTo(0, -r);
  ctx.lineTo(r * 0.84, -r * 0.62);
  ctx.lineTo(r * 0.84, r * 0.08);
  ctx.bezierCurveTo(r * 0.84, r * 0.56, r * 0.45, r * 0.86, 0, r * 1.04);
  ctx.bezierCurveTo(-r * 0.45, r * 0.86, -r * 0.84, r * 0.56, -r * 0.84, r * 0.08);
  ctx.lineTo(-r * 0.84, -r * 0.62);
  ctx.closePath();
  if (fillColor) {
    ctx.fillStyle = fillColor;
    ctx.fill();
  }
  ctx.strokeStyle = strokeColor;
  ctx.lineWidth = Math.max(1.2, size * 0.11);
  ctx.lineJoin = "round";
  ctx.stroke();

  ctx.beginPath();
  ctx.moveTo(-r * 0.34, r * 0.02);
  ctx.lineTo(-r * 0.08, r * 0.28);
  ctx.lineTo(r * 0.38, -r * 0.24);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.stroke();
  ctx.restore();
}

function drawRepoMark(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  size: number,
  color: string,
): void {
  ctx.save();
  ctx.translate(cx, cy);
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineWidth = Math.max(1.2, size * 0.12);
  ctx.lineCap = "round";
  const r = size * 0.14;
  ctx.beginPath();
  ctx.moveTo(-size * 0.22, -size * 0.28);
  ctx.lineTo(-size * 0.22, size * 0.28);
  ctx.stroke();
  ctx.beginPath();
  ctx.moveTo(size * 0.22, -size * 0.16);
  ctx.bezierCurveTo(size * 0.22, size * 0.12, -size * 0.22, 0.02 * size, -size * 0.22, size * 0.24);
  ctx.stroke();
  for (const [nx, ny] of [
    [-size * 0.22, -size * 0.3],
    [-size * 0.22, size * 0.3],
    [size * 0.22, -size * 0.2],
  ] as const) {
    ctx.beginPath();
    ctx.arc(nx, ny, r, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.restore();
}

function drawPill(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  text: string,
  opts: {
    font: string;
    textColor: string;
    bgColor: string;
    borderColor?: string;
    height: number;
    padX: number;
    radius?: number;
    dotColor?: string;
    dotGlowColor?: string;
  },
): number {
  ctx.save();
  ctx.font = opts.font;
  const textW = ctx.measureText(text).width;
  const dotSpace = opts.dotColor ? 13 : 0;
  const w = Math.ceil(textW + opts.padX * 2 + dotSpace);
  const r = opts.radius ?? opts.height / 2;

  roundRectPath(ctx, x, y, w, opts.height, r);
  ctx.fillStyle = opts.bgColor;
  ctx.fill();

  if (opts.borderColor) {
    ctx.strokeStyle = opts.borderColor;
    ctx.lineWidth = 1;
    ctx.stroke();
  }

  const midY = y + opts.height / 2;
  if (opts.dotColor) {
    const dx = x + opts.padX + 3.5;
    if (opts.dotGlowColor) {
      const g = ctx.createRadialGradient(dx, midY, 0.5, dx, midY, 7);
      g.addColorStop(0, opts.dotGlowColor);
      g.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(dx, midY, 7, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.fillStyle = opts.dotColor;
    ctx.beginPath();
    ctx.arc(dx, midY, 3.2, 0, Math.PI * 2);
    ctx.fill();
  }

  ctx.fillStyle = opts.textColor;
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.fillText(text, x + opts.padX + dotSpace, midY + 0.5);
  ctx.restore();
  return w;
}

function drawMaskedIp(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  ip: string,
  font: string,
  normalColor: string,
  maskColor: string,
  maxWidth?: number,
): number {
  ctx.save();
  ctx.font = font;
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  const display = maxWidth ? truncateText(ctx, ip, maxWidth) : ip;
  let cursor = x;
  const parts = display.split(/(•+)/);
  for (const part of parts) {
    if (!part) continue;
    ctx.fillStyle = part.startsWith("•") ? maskColor : normalColor;
    ctx.fillText(part, cursor, y);
    cursor += ctx.measureText(part).width;
  }
  ctx.restore();
  return cursor - x;
}

// ---------------------------------------------------------------------------
// Cached 3D Earth Geometry & Sculpted Orbital Globe Renderer
// ---------------------------------------------------------------------------

interface StaticWorld3D {
  landRings: readonly (readonly Vec3[])[];
  waterRings: readonly (readonly Vec3[])[];
  graticuleLines: readonly { points: readonly Vec3[]; kind: "normal" | "equator" | "dateline" }[];
  fineGraticuleLines: readonly (readonly Vec3[])[];
}

let cachedWorld3D: StaticWorld3D | null = null;

function getStaticWorld3D(): StaticWorld3D {
  if (cachedWorld3D) return cachedWorld3D;
  const landRings = getWorldLandRings().map((ring) =>
    ring.map(([lng, lat]) => latLngToVec3(lat, lng)),
  );
  const waterRings = getWorldInlandWaterRings().map((ring) =>
    ring.map(([lng, lat]) => latLngToVec3(lat, lng)),
  );

  const graticuleLines: { points: Vec3[]; kind: "normal" | "equator" | "dateline" }[] = [];
  for (const lat of [-60, -30, 0, 30, 60]) {
    const pts: Vec3[] = [];
    for (let lng = -180; lng <= 180; lng += 3) {
      pts.push(latLngToVec3(lat, lng));
    }
    graticuleLines.push({ points: pts, kind: lat === 0 ? "equator" : "normal" });
  }
  for (let lng = -180; lng < 180; lng += 30) {
    const pts: Vec3[] = [];
    for (let lat = -84; lat <= 84; lat += 3) {
      pts.push(latLngToVec3(lat, lng));
    }
    graticuleLines.push({ points: pts, kind: lng === -180 ? "dateline" : "normal" });
  }

  // Finer 15° intermediate graticules subtly revealed only when zoomed in on regional routes
  const fineGraticuleLines: Vec3[][] = [];
  for (const lat of [-75, -45, -15, 15, 45, 75]) {
    const pts: Vec3[] = [];
    for (let lng = -180; lng <= 180; lng += 3) {
      pts.push(latLngToVec3(lat, lng));
    }
    fineGraticuleLines.push(pts);
  }
  for (let lng = -165; lng < 180; lng += 30) {
    const pts: Vec3[] = [];
    for (let lat = -84; lat <= 84; lat += 3) {
      pts.push(latLngToVec3(lat, lng));
    }
    fineGraticuleLines.push(pts);
  }

  cachedWorld3D = { landRings, waterRings, graticuleLines, fineGraticuleLines };
  return cachedWorld3D;
}

export interface ShareGlobeCalloutRect {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface ShareGlobeCalloutBounds {
  minX: number;
  maxX: number;
  minY: number;
  maxY: number;
}

export interface ShareGlobeCalloutAnchor {
  x: number;
  y: number;
  width: number;
  height: number;
  /** Exclusion radius around (x, y) protecting the glowing waypoint beacon core. */
  dotRadius?: number;
}

export interface ShareGlobeApexAnchor {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ShareGlobeCalloutObstacle {
  x: number;
  y: number;
  radius?: number;
}

export interface ShareGlobeCalloutInput {
  origin: ShareGlobeCalloutAnchor | null;
  destination: ShareGlobeCalloutAnchor | null;
  apex: ShareGlobeApexAnchor | null;
  /** Additional beacon dots (e.g. intermediate transit waypoints) whose cores must remain uncovered. */
  obstacles?: readonly ShareGlobeCalloutObstacle[];
  bounds: ShareGlobeCalloutBounds;
  /** Minimum clear AABB gap (px) enforced between any two callout pills. Default: 8. */
  minGap?: number;
}

export interface ShareGlobeCalloutLayout {
  origin: ShareGlobeCalloutRect | null;
  destination: ShareGlobeCalloutRect | null;
  apex: ShareGlobeCalloutRect | null;
}

export const SHARE_GLOBE_CALLOUT_BOUNDS: Record<ShareCardLayout, ShareGlobeCalloutBounds> = {
  landscape: { minX: 34, maxX: 556, minY: 104, maxY: 596 },
  portrait: { minX: 36, maxX: 684, minY: 204, maxY: 658 },
};

const SHARE_GLOBE_ZOOM_SPAN_MAX_DEG = 42;
const SHARE_GLOBE_ZOOM_SPAN_MIN_DEG = 4;
const SHARE_GLOBE_ZOOM_MAX = 2.6;
const SHARE_GLOBE_ZOOM_SINGLE_CITY_EPS_DEG = 0.1;

/**
 * Pure helper computing smooth interior map-projection zoom for the fixed-aperture share globe.
 * - Long-haul routes (`spanDeg >= 42°`, e.g. Shanghai -> Los Angeles) stay at `1.0×`.
 * - Single-city / empty traces stay at `1.0×`.
 * - Regional/short-haul routes smoothly zoom up to `2.6×` so Natural Earth 110m coastlines stay crisp.
 */
export function computeShareGlobeZoom(waypoints: readonly LatLng[]): number {
  const valid = waypoints.filter(
    (wp) =>
      wp != null &&
      typeof wp.lat === "number" &&
      typeof wp.lng === "number" &&
      Number.isFinite(wp.lat) &&
      Number.isFinite(wp.lng),
  );
  if (valid.length < 2) return 1;

  let maxSpanDeg = 0;
  for (let i = 0; i < valid.length; i++) {
    for (let j = i + 1; j < valid.length; j++) {
      const deg = angularDistanceRad(valid[i], valid[j]) * RAD2DEG;
      if (deg > maxSpanDeg) maxSpanDeg = deg;
    }
  }

  if (
    maxSpanDeg < SHARE_GLOBE_ZOOM_SINGLE_CITY_EPS_DEG ||
    maxSpanDeg >= SHARE_GLOBE_ZOOM_SPAN_MAX_DEG
  ) {
    return 1;
  }

  const t = clamp(
    (SHARE_GLOBE_ZOOM_SPAN_MAX_DEG - maxSpanDeg) /
      (SHARE_GLOBE_ZOOM_SPAN_MAX_DEG - SHARE_GLOBE_ZOOM_SPAN_MIN_DEG),
    0,
    1,
  );
  const eased = 1 - Math.pow(1 - t, 1.15);
  const zoom = 1 + (SHARE_GLOBE_ZOOM_MAX - 1) * eased;
  return Number(clamp(zoom, 1, SHARE_GLOBE_ZOOM_MAX).toFixed(3));
}

function rectsOverlap(a: ShareGlobeCalloutRect, b: ShareGlobeCalloutRect, pad = 0): boolean {
  return !(
    a.right + pad <= b.left ||
    b.right + pad <= a.left ||
    a.bottom + pad <= b.top ||
    b.bottom + pad <= a.top
  );
}

function rectOverlapArea(a: ShareGlobeCalloutRect, b: ShareGlobeCalloutRect, pad = 0): number {
  const ox = Math.min(a.right + pad, b.right) - Math.max(a.left - pad, b.left);
  const oy = Math.min(a.bottom + pad, b.bottom) - Math.max(a.top - pad, b.top);
  return ox > 0 && oy > 0 ? ox * oy : 0;
}

function makeClampedCalloutRect(
  rawLeft: number,
  rawTop: number,
  width: number,
  height: number,
  bounds: ShareGlobeCalloutBounds,
): ShareGlobeCalloutRect {
  const maxLeft = Math.max(bounds.minX, bounds.maxX - width);
  const maxTop = Math.max(bounds.minY, bounds.maxY - height);
  const left = clamp(Math.round(rawLeft), bounds.minX, maxLeft);
  const top = clamp(Math.round(rawTop), bounds.minY, maxTop);
  return { left, top, right: left + width, bottom: top + height };
}

function makeDotBox(x: number, y: number, radius: number): ShareGlobeCalloutRect {
  return { left: x - radius, top: y - radius, right: x + radius, bottom: y + radius };
}

function placeSingleCallout(
  candidates: readonly (readonly [number, number])[],
  width: number,
  height: number,
  placed: readonly ShareGlobeCalloutRect[],
  dotBoxes: readonly ShareGlobeCalloutRect[],
  bounds: ShareGlobeCalloutBounds,
  minGap: number,
  dotPad: number,
): ShareGlobeCalloutRect {
  const isClear = (rect: ShareGlobeCalloutRect, checkDots: boolean): boolean => {
    if (placed.some((p) => rectsOverlap(rect, p, minGap))) return false;
    if (checkDots && dotBoxes.some((d) => rectsOverlap(rect, d, dotPad))) return false;
    return true;
  };

  // Stage 1: Ordered natural aesthetic candidates
  for (let i = 0; i < candidates.length; i++) {
    const [rawLeft, rawTop] = candidates[i];
    const rect = makeClampedCalloutRect(rawLeft, rawTop, width, height, bounds);
    if (isClear(rect, true)) {
      return rect;
    }
  }

  const pref = makeClampedCalloutRect(
    candidates[0]?.[0] ?? bounds.minX,
    candidates[0]?.[1] ?? bounds.minY,
    width,
    height,
    bounds,
  );
  const maxLeft = Math.max(bounds.minX, bounds.maxX - width);
  const maxTop = Math.max(bounds.minY, bounds.maxY - height);

  // Stage 2a: Concentric radial search around preferred placement
  let bestRect: ShareGlobeCalloutRect | null = null;
  let bestDist = Infinity;
  let foundRingRadius = Infinity;
  for (let rad = 6; rad <= 180; rad += 6) {
    if (rad > foundRingRadius + 12) break;
    for (let step = 0; step < 24; step++) {
      const ang = (step / 24) * Math.PI * 2;
      const rect = makeClampedCalloutRect(
        pref.left + Math.cos(ang) * rad,
        pref.top + Math.sin(ang) * rad,
        width,
        height,
        bounds,
      );
      if (!isClear(rect, true)) continue;
      const d = Math.hypot(rect.left - pref.left, rect.top - pref.top);
      if (d < bestDist) {
        bestDist = d;
        bestRect = rect;
        if (!Number.isFinite(foundRingRadius)) foundRingRadius = rad;
      }
    }
  }
  if (bestRect) return bestRect;

  // Stage 2b: Exhaustive bounded grid scan (strict pills + dots)
  for (let y = bounds.minY; y <= maxTop; y += 6) {
    for (let x = bounds.minX; x <= maxLeft; x += 6) {
      const rect: ShareGlobeCalloutRect = { left: x, top: y, right: x + width, bottom: y + height };
      if (!isClear(rect, true)) continue;
      const d = Math.hypot(x - pref.left, y - pref.top);
      if (d < bestDist) {
        bestDist = d;
        bestRect = rect;
      }
    }
  }
  if (bestRect) return bestRect;

  // Stage 2c: Relaxed dot clearance while strictly preserving pill-to-pill >= minGap
  let bestScore = Infinity;
  for (let y = bounds.minY; y <= maxTop; y += 6) {
    for (let x = bounds.minX; x <= maxLeft; x += 6) {
      const rect: ShareGlobeCalloutRect = { left: x, top: y, right: x + width, bottom: y + height };
      if (!isClear(rect, false)) continue;
      let dotPenalty = 0;
      for (let i = 0; i < dotBoxes.length; i++) {
        dotPenalty += rectOverlapArea(rect, dotBoxes[i], dotPad);
      }
      const score = dotPenalty * 1000 + Math.hypot(x - pref.left, y - pref.top);
      if (score < bestScore) {
        bestScore = score;
        bestRect = rect;
      }
    }
  }
  return bestRect ?? pref;
}

/**
 * Pure zero-leader-line callout layout solver with strict AABB collision avoidance.
 * - Long-haul horizontal/diagonal routes (`dist >= 170 px`): classic centered-below city pills + top arc badge.
 * - Short/medium-haul horizontal routes: origin & destination hug opposite outer sides, apex floats above route peak.
 * - Vertical / steep-diagonal routes: upper pill above top dot, lower pill below bottom dot, apex yields to open side or top.
 * Guarantees 0 pill-to-pill overlap (>= minGap, default 8 px), beacon core clearance, and strict bounds containment.
 */
export function layoutShareGlobeCallouts(input: ShareGlobeCalloutInput): ShareGlobeCalloutLayout {
  const { origin, destination, apex, bounds } = input;
  const minGap = Math.max(0, input.minGap ?? 8);
  const dotPad = 2;

  const dotBoxes: ShareGlobeCalloutRect[] = [];
  if (origin) dotBoxes.push(makeDotBox(origin.x, origin.y, origin.dotRadius ?? 11));
  if (destination) dotBoxes.push(makeDotBox(destination.x, destination.y, destination.dotRadius ?? 12));
  if (input.obstacles) {
    for (let i = 0; i < input.obstacles.length; i++) {
      const obs = input.obstacles[i];
      dotBoxes.push(makeDotBox(obs.x, obs.y, obs.radius ?? 9));
    }
  }

  const placed: ShareGlobeCalloutRect[] = [];
  let originRect: ShareGlobeCalloutRect | null = null;
  let destRect: ShareGlobeCalloutRect | null = null;
  let apexRect: ShareGlobeCalloutRect | null = null;

  // Single-endpoint or empty case
  if (!origin || !destination) {
    const single = origin ?? destination;
    if (single) {
      const r = (single.dotRadius ?? 11) + 4;
      const singleRect = placeSingleCallout(
        [
          [single.x - single.width / 2, single.y + r],
          [single.x - single.width / 2, single.y - r - single.height],
          [single.x + r, single.y - single.height / 2],
          [single.x - r - single.width, single.y - single.height / 2],
        ],
        single.width,
        single.height,
        placed,
        dotBoxes,
        bounds,
        minGap,
        dotPad,
      );
      placed.push(singleRect);
      if (origin) originRect = singleRect;
      else destRect = singleRect;
    }

    if (apex) {
      apexRect = placeSingleCallout(
        [
          [apex.x - apex.width / 2, apex.y - apex.height - 14],
          [apex.x - apex.width / 2, apex.y + 14],
          [apex.x + 18, apex.y - apex.height / 2],
          [apex.x - apex.width - 18, apex.y - apex.height / 2],
        ],
        apex.width,
        apex.height,
        placed,
        dotBoxes,
        bounds,
        minGap,
        dotPad,
      );
    }

    return { origin: originRect, destination: destRect, apex: apexRect };
  }

  const dx = destination.x - origin.x;
  const dy = destination.y - origin.y;
  const dist = Math.hypot(dx, dy);
  const isLongHaul = dist >= 170;
  const isVertical = Math.abs(dy) > Math.abs(dx) * 1.1;

  if (isVertical) {
    const originIsUpper = origin.y <= destination.y;
    const upper = originIsUpper ? origin : destination;
    const lower = originIsUpper ? destination : origin;
    const upperOnRight = upper.x >= lower.x;
    const upperR = (upper.dotRadius ?? (originIsUpper ? 11 : 12)) + 4;
    const lowerR = (lower.dotRadius ?? (originIsUpper ? 12 : 11)) + 4;

    const upperRect = placeSingleCallout(
      [
        [upper.x - upper.width / 2, upper.y - upperR - upper.height],
        [
          upperOnRight ? upper.x - 18 : upper.x - upper.width + 18,
          upper.y - upperR - upper.height,
        ],
        [
          upperOnRight ? upper.x + upperR : upper.x - upperR - upper.width,
          upper.y - upper.height / 2,
        ],
        [
          upperOnRight ? upper.x - upperR - upper.width : upper.x + upperR,
          upper.y - upper.height / 2,
        ],
        [upper.x - upper.width / 2, upper.y - upperR - upper.height - 12],
        [upper.x - upper.width / 2, upper.y + upperR],
      ],
      upper.width,
      upper.height,
      placed,
      dotBoxes,
      bounds,
      minGap,
      dotPad,
    );
    placed.push(upperRect);

    const lowerRect = placeSingleCallout(
      [
        [lower.x - lower.width / 2, lower.y + lowerR],
        [
          upperOnRight ? lower.x - lower.width + 18 : lower.x - 18,
          lower.y + lowerR,
        ],
        [
          upperOnRight ? lower.x - lowerR - lower.width : lower.x + lowerR,
          lower.y - lower.height / 2,
        ],
        [
          upperOnRight ? lower.x + lowerR : lower.x - lowerR - lower.width,
          lower.y - lower.height / 2,
        ],
        [lower.x - lower.width / 2, lower.y + lowerR + 12],
        [lower.x - lower.width / 2, lower.y - lowerR - lower.height],
      ],
      lower.width,
      lower.height,
      placed,
      dotBoxes,
      bounds,
      minGap,
      dotPad,
    );
    placed.push(lowerRect);

    if (originIsUpper) {
      originRect = upperRect;
      destRect = lowerRect;
    } else {
      originRect = lowerRect;
      destRect = upperRect;
    }

    if (apex) {
      const routeMidX = (origin.x + destination.x) / 2;
      const routeMidY = (origin.y + destination.y) / 2;
      const boundsMidX = (bounds.minX + bounds.maxX) / 2;
      const sideOffset = clamp(Math.round(Math.abs(dx) * 0.22) + 14, 20, 34);
      const preferRightSide = routeMidX <= boundsMidX + 12;
      const rightX = routeMidX + sideOffset;
      const leftX = routeMidX - sideOffset - apex.width;
      const firstSideX = preferRightSide ? rightX : leftX;
      const secondSideX = preferRightSide ? leftX : rightX;

      apexRect = placeSingleCallout(
        [
          [firstSideX, routeMidY - apex.height / 2],
          [secondSideX, routeMidY - apex.height / 2],
          [firstSideX, routeMidY + 8],
          [firstSideX, routeMidY - apex.height - 8],
          [secondSideX, routeMidY + 8],
          [secondSideX, routeMidY - apex.height - 8],
          [upper.x - apex.width / 2, upperRect.top - minGap - apex.height - 2],
          [lower.x - apex.width / 2, lowerRect.bottom + minGap + 2],
        ],
        apex.width,
        apex.height,
        placed,
        dotBoxes,
        bounds,
        minGap,
        dotPad,
      );
    }

    return { origin: originRect, destination: destRect, apex: apexRect };
  }

  // Horizontal / diagonal routes (long-haul classic vs short/medium-haul outer hugging)
  const buildHorizontalCandidates = (
    anchor: ShareGlobeCalloutAnchor,
    isLeft: boolean,
    defaultDotR: number,
  ): [number, number][] => {
    const r = (anchor.dotRadius ?? defaultDotR) + 4;
    const { x, y, width: w, height: h } = anchor;

    if (isLongHaul) {
      return [
        [x - w / 2, y + r],
        [isLeft ? x - w + 26 : x - 26, y + r],
        [isLeft ? x - r - w : x + r, y - h / 2],
        [x - w / 2, y - r - h],
        [isLeft ? x - w + 26 : x - 26, y - r - h],
        [isLeft ? x - 26 : x - w + 26, y + r],
        [isLeft ? x - 26 : x - w + 26, y - r - h],
      ];
    }

    const outerX = isLeft ? x - r - w : x + r;
    const innerX = isLeft ? x + r : x - r - w;
    return [
      [outerX, y - h / 2],
      [outerX, y + 5],
      [outerX, y - h - 5],
      [outerX, y + r],
      [outerX, y - r - h],
      [isLeft ? x - w + 18 : x - 18, y + r],
      [x - w / 2, y + r],
      [isLeft ? x - w + 18 : x - 18, y - r - h],
      [x - w / 2, y - r - h],
      [innerX, y - h / 2],
    ];
  };

  const originIsLeft = origin.x <= destination.x;
  originRect = placeSingleCallout(
    buildHorizontalCandidates(origin, originIsLeft, 11),
    origin.width,
    origin.height,
    placed,
    dotBoxes,
    bounds,
    minGap,
    dotPad,
  );
  placed.push(originRect);

  destRect = placeSingleCallout(
    buildHorizontalCandidates(destination, !originIsLeft, 12),
    destination.width,
    destination.height,
    placed,
    dotBoxes,
    bounds,
    minGap,
    dotPad,
  );
  placed.push(destRect);

  if (apex) {
    if (isLongHaul) {
      apexRect = placeSingleCallout(
        [
          [apex.x - apex.width / 2, apex.y - apex.height - 14],
          [apex.x - apex.width / 2, apex.y - apex.height - 22],
          [apex.x - apex.width / 2, apex.y - apex.height - 32],
          [apex.x - apex.width / 2, apex.y + 14],
          [apex.x + 18, apex.y - apex.height / 2],
          [apex.x - apex.width - 18, apex.y - apex.height / 2],
        ],
        apex.width,
        apex.height,
        placed,
        dotBoxes,
        bounds,
        minGap,
        dotPad,
      );
    } else {
      const routeTopY = Math.min(apex.y, origin.y, destination.y);
      const routeBottomY = Math.max(origin.y, destination.y);
      apexRect = placeSingleCallout(
        [
          [apex.x - apex.width / 2, routeTopY - apex.height - 18],
          [apex.x - apex.width / 2, routeTopY - apex.height - 26],
          [apex.x - apex.width / 2, routeTopY - apex.height - 36],
          [apex.x - apex.width / 2, routeTopY - apex.height - 48],
          [apex.x - apex.width / 2, routeBottomY + 20],
          [apex.x - apex.width / 2, routeBottomY + 34],
          [apex.x + 18, routeTopY - apex.height - 18],
          [apex.x - apex.width - 18, routeTopY - apex.height - 18],
        ],
        apex.width,
        apex.height,
        placed,
        dotBoxes,
        bounds,
        minGap,
        dotPad,
      );
    }
  }

  return { origin: originRect, destination: destRect, apex: apexRect };
}

function renderOrbitalGlobe(
  ctx: CanvasRenderingContext2D,
  model: ShareCardModel,
  cx: number,
  cy: number,
  radius: number,
  bounds: ShareGlobeCalloutBounds,
): void {
  const waypoints = model.globeRoute.waypoints;
  const camera =
    waypoints.length > 0
      ? computeInitialCamera(waypoints)
      : { lat: 28, lng: 122, zoom: 1 };

  const zoom = computeShareGlobeZoom(waypoints);
  const projR = radius * zoom;
  const basis = createCameraBasis(camera.lat, camera.lng);
  const world = getStaticWorld3D();

  // 1. Multi-stop atmospheric Rayleigh scattering corona (fixed outer globe aperture)
  const corona = ctx.createRadialGradient(cx, cy, radius * 0.86, cx, cy, radius * 1.32);
  corona.addColorStop(0, "rgba(56, 189, 248, 0.34)");
  corona.addColorStop(0.42, "rgba(51, 140, 237, 0.14)");
  corona.addColorStop(0.75, "rgba(18, 52, 110, 0.05)");
  corona.addColorStop(1, "rgba(0, 0, 0, 0)");
  ctx.fillStyle = corona;
  ctx.beginPath();
  ctx.arc(cx, cy, radius * 1.32, 0, Math.PI * 2);
  ctx.fill();

  // 2. Precision orbital vernier compass ring (fixed outer globe aperture)
  ctx.save();
  const orbitR = radius * 1.075;
  ctx.strokeStyle = "rgba(125, 195, 255, 0.22)";
  ctx.lineWidth = 1;
  ctx.setLineDash([2, 6]);
  ctx.beginPath();
  ctx.arc(cx, cy, orbitR, 0, Math.PI * 2);
  ctx.stroke();
  ctx.setLineDash([]);

  ctx.strokeStyle = "rgba(148, 210, 255, 0.34)";
  for (let deg = 0; deg < 360; deg += 15) {
    const rad = deg * DEG2RAD;
    const major = deg % 45 === 0;
    const r0 = orbitR - (major ? 4.5 : 2.2);
    const r1 = orbitR + (major ? 4.5 : 2.2);
    ctx.lineWidth = major ? 1.2 : 0.75;
    ctx.beginPath();
    ctx.moveTo(cx + Math.cos(rad) * r0, cy + Math.sin(rad) * r0);
    ctx.lineTo(cx + Math.cos(rad) * r1, cy + Math.sin(rad) * r1);
    ctx.stroke();
  }
  ctx.restore();

  // 3. Sphere interior (circularly clipped at fixed globeR, map projected at projR = globeR * zoom)
  ctx.save();
  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.clip();

  const oceanGrad = ctx.createRadialGradient(
    cx - radius * 0.34,
    cy - radius * 0.32,
    radius * 0.05,
    cx + radius * 0.06,
    cy + radius * 0.08,
    radius * 1.12,
  );
  oceanGrad.addColorStop(0, "#1b3d6c");
  oceanGrad.addColorStop(0.54, "#0e2242");
  oceanGrad.addColorStop(1, "#061022");
  ctx.fillStyle = oceanGrad;
  ctx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

  const specGrad = ctx.createRadialGradient(
    cx - radius * 0.36,
    cy - radius * 0.34,
    0,
    cx - radius * 0.28,
    cy - radius * 0.28,
    radius * 0.68,
  );
  specGrad.addColorStop(0, "rgba(125, 211, 252, 0.16)");
  specGrad.addColorStop(1, "rgba(255, 255, 255, 0)");
  ctx.fillStyle = specGrad;
  ctx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

  // Graticule lines (projected at projR)
  const strokeGraticulePath = (points: readonly Vec3[]) => {
    ctx.beginPath();
    let pen = false;
    for (let i = 0; i < points.length; i++) {
      const v = points[i];
      const z = basis.cx * v.x + basis.cy * v.y + basis.cz * v.z;
      if (z >= 0) {
        const x = cx + (basis.ex * v.x + basis.ey * v.y) * projR;
        const y = cy - (basis.nx * v.x + basis.ny * v.y + basis.nz * v.z) * projR;
        if (!pen) {
          ctx.moveTo(x, y);
          pen = true;
        } else {
          ctx.lineTo(x, y);
        }
      } else {
        pen = false;
      }
    }
    ctx.stroke();
  };

  if (zoom > 1.35) {
    const fineAlpha = Math.min(1, (zoom - 1.35) / 0.5) * 0.08;
    ctx.save();
    ctx.strokeStyle = `rgba(125, 188, 248, ${fineAlpha.toFixed(3)})`;
    ctx.lineWidth = 0.65;
    for (let i = 0; i < world.fineGraticuleLines.length; i++) {
      strokeGraticulePath(world.fineGraticuleLines[i]);
    }
    ctx.restore();
  }

  for (const line of world.graticuleLines) {
    ctx.save();
    if (line.kind === "equator") {
      ctx.strokeStyle = "rgba(125, 196, 255, 0.25)";
      ctx.lineWidth = 1.05;
    } else if (line.kind === "dateline") {
      ctx.strokeStyle = "rgba(89, 222, 180, 0.30)";
      ctx.lineWidth = 0.95;
      ctx.setLineDash([4, 4]);
    } else {
      ctx.strokeStyle = "rgba(125, 188, 248, 0.125)";
      ctx.lineWidth = 0.7;
    }
    strokeGraticulePath(line.points);
    ctx.restore();
  }

  // Clipped Natural Earth 110m landmasses + Caspian Sea cutout (projected at projR)
  const landGrad = ctx.createRadialGradient(
    cx - radius * 0.28,
    cy - radius * 0.26,
    radius * 0.08,
    cx,
    cy,
    radius * 1.05,
  );
  landGrad.addColorStop(0, "#2d5484");
  landGrad.addColorStop(1, "#183154");

  const allCoastStrokes: [number, number][][] = [];
  ctx.fillStyle = landGrad;
  ctx.beginPath();
  for (let rIdx = 0; rIdx < world.landRings.length; rIdx++) {
    const clipped = clipRingToHemisphere(world.landRings[rIdx], basis);
    for (let pIdx = 0; pIdx < clipped.polygons.length; pIdx++) {
      const poly = clipped.polygons[pIdx];
      if (poly.length < 3) continue;
      ctx.moveTo(cx + poly[0][0] * projR, cy - poly[0][1] * projR);
      for (let k = 1; k < poly.length; k++) {
        ctx.lineTo(cx + poly[k][0] * projR, cy - poly[k][1] * projR);
      }
      ctx.closePath();
    }
    for (let sIdx = 0; sIdx < clipped.strokes.length; sIdx++) {
      allCoastStrokes.push(clipped.strokes[sIdx]);
    }
  }
  ctx.fill();

  if (world.waterRings.length > 0) {
    ctx.fillStyle = "#0e2242";
    ctx.beginPath();
    for (let rIdx = 0; rIdx < world.waterRings.length; rIdx++) {
      const clipped = clipRingToHemisphere(world.waterRings[rIdx], basis);
      for (let pIdx = 0; pIdx < clipped.polygons.length; pIdx++) {
        const poly = clipped.polygons[pIdx];
        if (poly.length < 3) continue;
        ctx.moveTo(cx + poly[0][0] * projR, cy - poly[0][1] * projR);
        for (let k = 1; k < poly.length; k++) {
          ctx.lineTo(cx + poly[k][0] * projR, cy - poly[k][1] * projR);
        }
        ctx.closePath();
      }
      for (let sIdx = 0; sIdx < clipped.strokes.length; sIdx++) {
        allCoastStrokes.push(clipped.strokes[sIdx]);
      }
    }
    ctx.fill();
  }

  const traceCoasts = () => {
    ctx.beginPath();
    for (let sIdx = 0; sIdx < allCoastStrokes.length; sIdx++) {
      const stroke = allCoastStrokes[sIdx];
      if (stroke.length < 2) continue;
      ctx.moveTo(cx + stroke[0][0] * projR, cy - stroke[0][1] * projR);
      for (let k = 1; k < stroke.length; k++) {
        ctx.lineTo(cx + stroke[k][0] * projR, cy - stroke[k][1] * projR);
      }
    }
    ctx.stroke();
  };

  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  ctx.strokeStyle = "rgba(56, 189, 248, 0.25)";
  ctx.lineWidth = 2.8;
  traceCoasts();
  ctx.strokeStyle = "rgba(148, 214, 255, 0.84)";
  ctx.lineWidth = 1.05;
  traceCoasts();

  const limbGrad = ctx.createRadialGradient(cx, cy, radius * 0.56, cx, cy, radius);
  limbGrad.addColorStop(0, "rgba(0, 0, 0, 0)");
  limbGrad.addColorStop(0.82, "rgba(3, 8, 20, 0.42)");
  limbGrad.addColorStop(1, "rgba(56, 189, 248, 0.26)");
  ctx.fillStyle = limbGrad;
  ctx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

  // Pre-project waypoints at projR (used both for comet clearance and beacon/callout layout)
  const projectedWps = waypoints.map((wp) => {
    const p = projectVec3(latLngToVec3(wp.lat, wp.lng), basis, projR, cx, cy, 0);
    const insideAperture = zoom <= 1 || Math.hypot(p.x - cx, p.y - cy) <= radius - 3;
    return { wp, ...p, visible: p.visible && insideAperture };
  });

  // 4. Render SLERP Great-Circle Arcs inside the circular globe clip (when 2+ waypoints exist)
  const segments = model.globeRoute.segments;
  let longestSegApex: { x: number; y: number } | null = null;
  let longestSegKm = -1;
  let routeMinY = Infinity;

  if (waypoints.length > 0 && segments.length > 0) {
    const traceProjected = (pts: readonly { x: number; y: number; visible: boolean }[]) => {
      ctx.beginPath();
      let down = false;
      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        if (p.visible) {
          if (!down) {
            ctx.moveTo(p.x, p.y);
            down = true;
          } else {
            ctx.lineTo(p.x, p.y);
          }
        } else {
          down = false;
        }
      }
      ctx.stroke();
    };

    // Scale radial arc lift gently with zoom so magnified arcs stay sleek inside the globe aperture
    const maxArcLift = zoom > 1 ? 0.145 / zoom : 0.145;

    for (let sIdx = 0; sIdx < segments.length; sIdx++) {
      const seg = segments[sIdx];
      const segKm = haversineDistanceKm(seg.from, seg.to);
      const arcPts = interpolateGreatCircle(seg.from, seg.to, 88, maxArcLift);
      const surfacePts = arcPts.map((pt) => projectVec3(pt, basis, projR, cx, cy, 0));
      const elevatedPts = arcPts.map((pt) => projectVec3(pt, basis, projR, cx, cy, pt.altitude));

      for (let i = 0; i < elevatedPts.length; i++) {
        if (elevatedPts[i].visible && elevatedPts[i].y < routeMinY) {
          routeMinY = elevatedPts[i].y;
        }
      }

      ctx.save();
      ctx.lineCap = "round";
      ctx.lineJoin = "round";

      // Ground track dashed shadow
      ctx.strokeStyle = "rgba(56, 189, 248, 0.28)";
      ctx.lineWidth = 2.1;
      ctx.setLineDash([4, 4]);
      traceProjected(surfacePts);
      ctx.setLineDash([]);

      // Outer & mid glow
      ctx.strokeStyle = "rgba(56, 189, 248, 0.22)";
      ctx.lineWidth = 13;
      traceProjected(elevatedPts);

      ctx.strokeStyle = "rgba(56, 189, 248, 0.44)";
      ctx.lineWidth = 6.0;
      traceProjected(elevatedPts);

      // Core gradient ribbon
      const firstVis = elevatedPts.find((p) => p.visible);
      const lastVis = [...elevatedPts].reverse().find((p) => p.visible);
      if (firstVis && lastVis && Math.hypot(lastVis.x - firstVis.x, lastVis.y - firstVis.y) > 2) {
        const arcGrad = ctx.createLinearGradient(firstVis.x, firstVis.y, lastVis.x, lastVis.y);
        arcGrad.addColorStop(0, sIdx === 0 ? "#59deb4" : "#38bdf8");
        arcGrad.addColorStop(0.5, "#38bdf8");
        arcGrad.addColorStop(1, "#7dd3fc");
        ctx.strokeStyle = arcGrad;
      } else {
        ctx.strokeStyle = "#38bdf8";
      }
      ctx.lineWidth = 3.0;
      traceProjected(elevatedPts);

      // Specular filament
      ctx.strokeStyle = "rgba(236, 252, 255, 0.92)";
      ctx.lineWidth = 1.05;
      traceProjected(elevatedPts);

      // Mid-segment directional chevron
      const midIdx = Math.floor(elevatedPts.length * 0.52);
      const pPrev = elevatedPts[Math.max(0, midIdx - 3)];
      const pMid = elevatedPts[midIdx];
      const pNext = elevatedPts[Math.min(elevatedPts.length - 1, midIdx + 3)];
      if (
        firstVis &&
        lastVis &&
        pPrev?.visible &&
        pMid?.visible &&
        pNext?.visible &&
        Math.hypot(lastVis.x - firstVis.x, lastVis.y - firstVis.y) > 48
      ) {
        const angle = Math.atan2(pNext.y - pPrev.y, pNext.x - pPrev.x);
        ctx.save();
        ctx.translate(pMid.x, pMid.y);
        ctx.rotate(angle);
        ctx.fillStyle = "#38bdf8";
        ctx.strokeStyle = "rgba(236, 252, 255, 0.95)";
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(7.5, 0);
        ctx.lineTo(-5.5, -5.2);
        ctx.lineTo(-2.5, 0);
        ctx.lineTo(-5.5, 5.2);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
        ctx.restore();
      }

      // Track longest visible segment for apex badge & frozen comet highlight
      const apexPt = elevatedPts[Math.floor(elevatedPts.length * 0.5)];
      if (segKm > longestSegKm && apexPt?.visible) {
        longestSegKm = segKm;
        longestSegApex = { x: apexPt.x, y: apexPt.y };

        const cometPt = elevatedPts[Math.floor(elevatedPts.length * 0.74)];
        const nearWaypoint =
          cometPt != null &&
          projectedWps.some(
            (w) => w.visible && Math.hypot(w.x - cometPt.x, w.y - cometPt.y) < 18,
          );
        if (cometPt?.visible && !nearWaypoint) {
          const cometHalo = ctx.createRadialGradient(cometPt.x, cometPt.y, 1, cometPt.x, cometPt.y, 14);
          cometHalo.addColorStop(0, "rgba(125, 211, 252, 0.85)");
          cometHalo.addColorStop(1, "rgba(0, 0, 0, 0)");
          ctx.fillStyle = cometHalo;
          ctx.beginPath();
          ctx.arc(cometPt.x, cometPt.y, 14, 0, Math.PI * 2);
          ctx.fill();

          ctx.fillStyle = "#ffffff";
          ctx.beginPath();
          ctx.arc(cometPt.x, cometPt.y, 3.3, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      ctx.restore();
    }
  }

  ctx.restore(); // End circular globe clip before Fresnel rim, beacons & external callout pills

  // 5. Crisp Fresnel horizon rim
  ctx.save();
  ctx.strokeStyle = "rgba(116, 196, 255, 0.52)";
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();

  if (waypoints.length === 0) return;

  // 6. Waypoint Beacons (rendered after clip restore so outer halos breathe cleanly)
  for (const item of projectedWps) {
    if (!item.visible) continue;
    const { wp, x, y } = item;
    if (y < routeMinY) routeMinY = y;

    ctx.save();
    if (wp.isStart && !wp.isEnd) {
      const oGlow = ctx.createRadialGradient(x, y, 2, x, y, 20);
      oGlow.addColorStop(0, "rgba(52, 211, 153, 0.58)");
      oGlow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = oGlow;
      ctx.beginPath();
      ctx.arc(x, y, 20, 0, Math.PI * 2);
      ctx.fill();

      ctx.strokeStyle = "rgba(52, 211, 153, 0.5)";
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.arc(x, y, 10.5, 0, Math.PI * 2);
      ctx.stroke();

      ctx.fillStyle = "#34d399";
      ctx.beginPath();
      ctx.arc(x, y, 5.4, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "#ecfdf5";
      ctx.lineWidth = 2.2;
      ctx.stroke();
    } else if (wp.isEnd) {
      const dColor = model.reached ? "#38bdf8" : "#fbb315";
      const dGlowColor = model.reached ? "rgba(56, 189, 248, 0.65)" : "rgba(251, 179, 21, 0.55)";
      const dGlow = ctx.createRadialGradient(x, y, 2, x, y, 24);
      dGlow.addColorStop(0, dGlowColor);
      dGlow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = dGlow;
      ctx.beginPath();
      ctx.arc(x, y, 24, 0, Math.PI * 2);
      ctx.fill();

      ctx.strokeStyle = dColor;
      ctx.globalAlpha = 0.28;
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.arc(x, y, 17, 0, Math.PI * 2);
      ctx.stroke();

      ctx.globalAlpha = 0.65;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(x, y, 11, 0, Math.PI * 2);
      ctx.stroke();
      ctx.globalAlpha = 1;

      ctx.fillStyle = dColor;
      ctx.beginPath();
      ctx.arc(x, y, 5.8, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "#f0f9ff";
      ctx.lineWidth = 2.2;
      ctx.stroke();
    } else {
      // Intermediate transit city node (e.g. Tokyo in Shanghai -> Tokyo -> Osaka)
      const mGlow = ctx.createRadialGradient(x, y, 1, x, y, 14);
      mGlow.addColorStop(0, "rgba(125, 211, 252, 0.62)");
      mGlow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = mGlow;
      ctx.beginPath();
      ctx.arc(x, y, 14, 0, Math.PI * 2);
      ctx.fill();

      ctx.strokeStyle = "rgba(186, 230, 253, 0.65)";
      ctx.lineWidth = 1.1;
      ctx.beginPath();
      ctx.arc(x, y, 7.6, 0, Math.PI * 2);
      ctx.stroke();

      ctx.fillStyle = "#38bdf8";
      ctx.beginPath();
      ctx.arc(x, y, 4.1, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = "#f0f9ff";
      ctx.lineWidth = 1.7;
      ctx.stroke();
    }
    ctx.restore();
  }

  // 7. Zero-Leader-Line, Collision-Free Arc Apex Badge + Origin & Destination City Pills
  const titleFont = fontSans(12.5, 600);
  const subFont = fontMono(10.5, 500);
  const apexFont = fontMono(11.5, 600);
  const pillPadX = 10;
  const pillDotW = 12;
  const pillH = 27;

  interface CityPillSpec {
    title: string;
    titleW: number;
    sub?: string;
    accent: string;
    anchor: ShareGlobeCalloutAnchor;
  }

  const measureCityPill = (
    x: number,
    y: number,
    rawLabel: string,
    sub: string | undefined,
    accent: string,
    dotRadius: number,
  ): CityPillSpec => {
    const title = rawLabel.length > 8 ? `${rawLabel.slice(0, 7)}…` : rawLabel;
    ctx.save();
    ctx.font = titleFont;
    const titleW = ctx.measureText(title).width;
    ctx.font = subFont;
    const subW = sub ? ctx.measureText(sub).width + 8 : 0;
    ctx.restore();
    const width = Math.ceil(pillPadX * 2 + pillDotW + titleW + subW);
    return {
      title,
      titleW,
      sub,
      accent,
      anchor: { x, y, width, height: pillH, dotRadius },
    };
  };

  const firstProj = projectedWps[0];
  const lastProj = projectedWps.length >= 2 ? projectedWps[projectedWps.length - 1] : null;
  const sameCitySinglePoint =
    Boolean(firstProj && lastProj) &&
    model.destCityLabel === model.originCityLabel &&
    Math.hypot(lastProj!.x - firstProj!.x, lastProj!.y - firstProj!.y) <= 20;
  const hasDestPill = Boolean(lastProj?.visible && model.destCityLabel && !sameCitySinglePoint);

  const originPillSpec =
    firstProj?.visible && model.originCityLabel
      ? measureCityPill(
          firstProj.x,
          firstProj.y,
          model.originCityLabel,
          hasDestPill ? "起点" : model.finalLatencyMs !== null ? model.finalLatencyLabel : undefined,
          "#34d399",
          11,
        )
      : null;

  const destPillSpec =
    hasDestPill && lastProj
      ? measureCityPill(
          lastProj.x,
          lastProj.y,
          model.destCityLabel,
          model.finalLatencyMs !== null ? model.finalLatencyLabel : undefined,
          model.reached ? "#38bdf8" : "#fbb315",
          12,
        )
      : null;

  let apexText = "";
  let apexAnchor: ShareGlobeApexAnchor | null = null;
  if (longestSegApex && model.distanceKm !== null && model.distanceKm > 0) {
    const distStr = `${model.distanceKm.toLocaleString("en-US")} km`;
    const primaryTag = model.backboneTags[0] ?? "";
    const shortTag = primaryTag.replace(/^电信\s+|^联通\s+|^移动\s+/, "");
    apexText = shortTag ? `${shortTag} · ${distStr}` : distStr;

    ctx.save();
    ctx.font = apexFont;
    const bw = Math.ceil(ctx.measureText(apexText).width + 20);
    ctx.restore();
    const bh = 24;
    const peakY = Number.isFinite(routeMinY)
      ? Math.min(longestSegApex.y, routeMinY)
      : longestSegApex.y;
    apexAnchor = {
      x: longestSegApex.x,
      y: zoom > 1 ? peakY : longestSegApex.y,
      width: bw,
      height: bh,
    };
  }

  const intermediateObstacles: ShareGlobeCalloutObstacle[] = [];
  for (let i = 0; i < projectedWps.length; i++) {
    const item = projectedWps[i];
    if (!item.visible || item.wp.isStart || item.wp.isEnd) continue;
    intermediateObstacles.push({ x: item.x, y: item.y, radius: 9 });
  }

  const layout = layoutShareGlobeCallouts({
    origin: originPillSpec?.anchor ?? null,
    destination: destPillSpec?.anchor ?? null,
    apex: apexAnchor,
    obstacles: intermediateObstacles,
    bounds,
    minGap: 8,
  });

  // Render Arc Apex Badge (no leader line)
  if (layout.apex && apexText) {
    const { left: bx, top: by } = layout.apex;
    const bw = layout.apex.right - layout.apex.left;
    const bh = layout.apex.bottom - layout.apex.top;

    ctx.save();
    roundRectPath(ctx, bx, by, bw, bh, 12);
    ctx.fillStyle = "rgba(8, 19, 38, 0.90)";
    ctx.fill();
    ctx.strokeStyle = "rgba(96, 188, 255, 0.45)";
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.font = apexFont;
    ctx.fillStyle = "#bae6fd";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(apexText, bx + bw / 2, by + bh / 2 + 0.5);
    ctx.restore();
  }

  // Render Origin & Destination City Pills (zero leader lines)
  const drawCityPill = (spec: CityPillSpec | null, rect: ShareGlobeCalloutRect | null) => {
    if (!spec || !rect) return;
    const boxW = rect.right - rect.left;
    const boxH = rect.bottom - rect.top;

    ctx.save();
    roundRectPath(ctx, rect.left, rect.top, boxW, boxH, 8);
    ctx.fillStyle = "rgba(7, 15, 29, 0.88)";
    ctx.fill();
    ctx.strokeStyle = "rgba(116, 190, 255, 0.36)";
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.fillStyle = spec.accent;
    ctx.beginPath();
    ctx.arc(rect.left + pillPadX + 3.5, rect.top + boxH / 2, 3.2, 0, Math.PI * 2);
    ctx.fill();

    ctx.font = titleFont;
    ctx.fillStyle = "#f1f7ff";
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    ctx.fillText(spec.title, rect.left + pillPadX + pillDotW, rect.top + boxH / 2 + 0.5);

    if (spec.sub) {
      ctx.font = subFont;
      ctx.fillStyle = "#7dd3fc";
      ctx.fillText(
        spec.sub,
        rect.left + pillPadX + pillDotW + spec.titleW + 7,
        rect.top + boxH / 2 + 0.5,
      );
    }
    ctx.restore();
  };

  drawCityPill(originPillSpec, layout.origin);
  drawCityPill(destPillSpec, layout.destination);
}

// ---------------------------------------------------------------------------
// Shared Orbital Chrome Drawing Helpers
// ---------------------------------------------------------------------------

function drawOrbitalBackdrop(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  opts: {
    nebulaX: number;
    nebulaY: number;
    nebulaR: number;
    accentX: number;
    accentY: number;
    accentR: number;
    starCount: number;
    seed: number;
    excludeRect?: { x: number; y: number; w: number; h: number };
    frameInset: number;
    frameRadius: number;
  },
): void {
  const bg = ctx.createLinearGradient(0, 0, w, h);
  bg.addColorStop(0, "#050b16");
  bg.addColorStop(0.45, "#071326");
  bg.addColorStop(1, "#030711");
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  const mainGlow = ctx.createRadialGradient(
    opts.nebulaX,
    opts.nebulaY,
    28,
    opts.nebulaX,
    opts.nebulaY,
    opts.nebulaR,
  );
  mainGlow.addColorStop(0, "rgba(38, 132, 235, 0.24)");
  mainGlow.addColorStop(0.5, "rgba(21, 76, 152, 0.10)");
  mainGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
  ctx.fillStyle = mainGlow;
  ctx.fillRect(0, 0, w, h);

  const secGlow = ctx.createRadialGradient(
    opts.accentX,
    opts.accentY,
    10,
    opts.accentX,
    opts.accentY,
    opts.accentR,
  );
  secGlow.addColorStop(0, "rgba(56, 189, 248, 0.14)");
  secGlow.addColorStop(0.55, "rgba(89, 222, 180, 0.04)");
  secGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
  ctx.fillStyle = secGlow;
  ctx.fillRect(0, 0, w, h);

  const inset = opts.frameInset;
  ctx.save();
  ctx.strokeStyle = "rgba(130, 185, 255, 0.032)";
  ctx.lineWidth = 1;
  const gridStep = 40;
  ctx.beginPath();
  for (let gx = gridStep; gx < w; gx += gridStep) {
    ctx.moveTo(gx + 0.5, inset + 2);
    ctx.lineTo(gx + 0.5, h - inset - 2);
  }
  for (let gy = gridStep; gy < h; gy += gridStep) {
    ctx.moveTo(inset + 2, gy + 0.5);
    ctx.lineTo(w - inset - 2, gy + 0.5);
  }
  ctx.stroke();
  ctx.restore();

  ctx.save();
  let seed = opts.seed;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const ex = opts.excludeRect;
  for (let i = 0; i < opts.starCount; i++) {
    const x = rand() * w;
    const y = rand() * h;
    if (y < 96) continue;
    if (ex && x > ex.x && x < ex.x + ex.w && y > ex.y && y < ex.y + ex.h) continue;
    const r = 0.55 + rand() * 1.15;
    const alpha = 0.14 + rand() * 0.44;
    ctx.fillStyle =
      rand() > 0.72 ? `rgba(147, 216, 255, ${alpha})` : `rgba(226, 238, 255, ${alpha})`;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.restore();

  ctx.save();
  roundRectPath(ctx, inset, inset, w - inset * 2, h - inset * 2, opts.frameRadius);
  const frameGrad = ctx.createLinearGradient(0, inset, 0, h - inset);
  frameGrad.addColorStop(0, "rgba(134, 200, 255, 0.28)");
  frameGrad.addColorStop(0.35, "rgba(76, 148, 232, 0.14)");
  frameGrad.addColorStop(1, "rgba(56, 118, 200, 0.18)");
  ctx.strokeStyle = frameGrad;
  ctx.lineWidth = 1;
  ctx.stroke();

  const glintPad = Math.round(w * 0.13);
  const topGlint = ctx.createLinearGradient(glintPad, inset, w - glintPad, inset);
  topGlint.addColorStop(0, "rgba(125, 211, 252, 0)");
  topGlint.addColorStop(0.5, "rgba(186, 230, 253, 0.52)");
  topGlint.addColorStop(1, "rgba(125, 211, 252, 0)");
  ctx.strokeStyle = topGlint;
  ctx.lineWidth = 1.4;
  ctx.beginPath();
  ctx.moveTo(glintPad, inset + 0.5);
  ctx.lineTo(w - glintPad, inset + 0.5);
  ctx.stroke();
  ctx.restore();

  const retPad = inset + 14;
  const drawReticle = (rx: number, ry: number) => {
    ctx.save();
    ctx.strokeStyle = "rgba(125, 195, 255, 0.28)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(rx - 5, ry);
    ctx.lineTo(rx + 5, ry);
    ctx.moveTo(rx, ry - 5);
    ctx.lineTo(rx, ry + 5);
    ctx.stroke();
    ctx.restore();
  };
  drawReticle(retPad, retPad);
  drawReticle(w - retPad, retPad);
  drawReticle(retPad, h - retPad);
  drawReticle(w - retPad, h - retPad);
}

function drawGlassPanelFrame(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  radius = 20,
): void {
  ctx.save();
  ctx.shadowColor = "rgba(0, 4, 14, 0.68)";
  ctx.shadowBlur = 40;
  ctx.shadowOffsetX = 0;
  ctx.shadowOffsetY = 14;
  roundRectPath(ctx, x, y, w, h, radius);
  const panelGrad = ctx.createLinearGradient(x, y, x, y + h);
  panelGrad.addColorStop(0, "rgba(14, 26, 48, 0.86)");
  panelGrad.addColorStop(0.55, "rgba(9, 18, 34, 0.90)");
  panelGrad.addColorStop(1, "rgba(7, 13, 26, 0.94)");
  ctx.fillStyle = panelGrad;
  ctx.fill();
  ctx.restore();

  ctx.save();
  roundRectPath(ctx, x, y, w, h, radius);
  const borderGrad = ctx.createLinearGradient(x, y, x, y + h);
  borderGrad.addColorStop(0, "rgba(142, 206, 255, 0.38)");
  borderGrad.addColorStop(0.3, "rgba(88, 166, 255, 0.16)");
  borderGrad.addColorStop(1, "rgba(56, 128, 224, 0.22)");
  ctx.strokeStyle = borderGrad;
  ctx.lineWidth = 1.1;
  ctx.stroke();

  const innerGlint = ctx.createLinearGradient(x + 28, y + 1, x + w - 28, y + 1);
  innerGlint.addColorStop(0, "rgba(186, 230, 253, 0)");
  innerGlint.addColorStop(0.5, "rgba(186, 230, 253, 0.34)");
  innerGlint.addColorStop(1, "rgba(186, 230, 253, 0)");
  ctx.strokeStyle = innerGlint;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(x + 28, y + 1);
  ctx.lineTo(x + w - 28, y + 1);
  ctx.stroke();
  ctx.restore();
}

function drawBackboneBadgesRightAligned(
  ctx: CanvasRenderingContext2D,
  rightX: number,
  y: number,
  tags: readonly string[],
  opts: { height: number; fontSize: number; padX: number },
): number {
  if (tags.length === 0) return 0;
  let cursorRight = rightX;
  let totalWidth = 0;

  // Render right-to-left so primary badge (tags[0]) sits rightmost or prominently
  const ordered = [...tags].reverse();
  for (let i = 0; i < ordered.length; i++) {
    const label = ordered[i];
    const isPrimary = i === ordered.length - 1;
    const fz = tags.length > 1 ? opts.fontSize - 1 : opts.fontSize;
    const padX = tags.length > 1 ? Math.max(11, opts.padX - 3) : opts.padX;

    ctx.save();
    ctx.font = fontSans(fz, 700);
    const w = Math.ceil(ctx.measureText(label).width + padX * 2);
    const x = cursorRight - w;

    if (isPrimary) {
      ctx.shadowColor = "rgba(51, 140, 237, 0.48)";
      ctx.shadowBlur = 18;
      roundRectPath(ctx, x, y, w, opts.height, 10);
      const grad = ctx.createLinearGradient(x, y, x + w, y + opts.height);
      grad.addColorStop(0, "#3394f8");
      grad.addColorStop(1, "#1e6cd6");
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.strokeStyle = "rgba(186, 230, 253, 0.55)";
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.fillStyle = "#ffffff";
    } else {
      roundRectPath(ctx, x, y, w, opts.height, 10);
      ctx.fillStyle = "rgba(51, 140, 237, 0.18)";
      ctx.fill();
      ctx.strokeStyle = "rgba(96, 178, 255, 0.46)";
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.fillStyle = "#bfe3ff";
    }

    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, x + w / 2, y + opts.height / 2 + 0.5);
    ctx.restore();

    cursorRight = x - 8;
    totalWidth += w + (i > 0 ? 8 : 0);
  }
  return totalWidth;
}

function drawHeadline(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  headline: ShareCardHeadline,
  baseFontSize: number,
  maxWidth: number,
): void {
  ctx.save();
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";

  const isTarget = headline.kind === "target";
  let fz = baseFontSize;
  const makeFont = (s: number) => (isTarget ? fontMono(s, 700) : fontSans(s, 700));
  ctx.font = makeFont(fz);
  while (fz > 18 && ctx.measureText(headline.text).width > maxWidth) {
    fz -= 2;
    ctx.font = makeFont(fz);
  }

  if (headline.kind === "route" && headline.originCity && headline.destCity) {
    const origin = headline.originCity;
    const arrow = " → ";
    const dest = headline.destCity;
    if (ctx.measureText(`${origin}${arrow}${dest}`).width <= maxWidth) {
      let cursor = x;
      ctx.fillStyle = "#f8fbff";
      ctx.fillText(origin, cursor, y);
      cursor += ctx.measureText(origin).width;
      ctx.fillStyle = "#5cc8ff";
      ctx.fillText(arrow, cursor, y);
      cursor += ctx.measureText(arrow).width;
      ctx.fillStyle = "#f8fbff";
      ctx.fillText(dest, cursor, y);
      ctx.restore();
      return;
    }
  }

  if (isTarget) {
    drawMaskedIp(ctx, x, y, headline.text, makeFont(fz), "#f8fbff", "#5fa3e8", maxWidth);
  } else {
    ctx.fillStyle = "#f8fbff";
    ctx.fillText(truncateText(ctx, headline.text, maxWidth), x, y);
  }
  ctx.restore();
}

function drawStatusPill(
  ctx: CanvasRenderingContext2D,
  rightX: number,
  y: number,
  reached: boolean,
  label: string,
  height: number,
  fontSize: number,
): number {
  ctx.save();
  const font = fontSans(fontSize, 600);
  ctx.font = font;
  const padX = height >= 26 ? 11 : 10;
  const w = Math.ceil(ctx.measureText(label).width + padX * 2 + 13);
  drawPill(ctx, rightX - w, y, label, {
    font,
    textColor: reached ? "#6ee7b7" : "#fde68a",
    bgColor: reached ? "rgba(16, 185, 129, 0.15)" : "rgba(245, 158, 11, 0.16)",
    borderColor: reached ? "rgba(52, 211, 153, 0.44)" : "rgba(251, 191, 36, 0.44)",
    height,
    padX,
    dotColor: reached ? "#34d399" : "#fbb315",
    dotGlowColor: reached ? "rgba(52, 211, 153, 0.72)" : "rgba(251, 179, 21, 0.65)",
  });
  ctx.restore();
  return w;
}

function drawEgressNoteBar(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  egressNote: string,
  timestamp: string,
): void {
  ctx.save();
  ctx.font = fontSans(11.5, 500);
  const textW = ctx.measureText(egressNote).width;
  const pillW = Math.ceil(textW + 38);
  roundRectPath(ctx, x, y, pillW, 30, 15);
  ctx.fillStyle = "rgba(12, 26, 48, 0.84)";
  ctx.fill();
  ctx.strokeStyle = "rgba(89, 222, 180, 0.34)";
  ctx.lineWidth = 1;
  ctx.stroke();

  drawShieldCheckIcon(ctx, x + 17, y + 15, 13, "#59deb4", "rgba(89, 222, 180, 0.15)");

  ctx.fillStyle = "#c9f3e5";
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.fillText(egressNote, x + 30, y + 15.5);

  ctx.font = fontMono(11.5, 500);
  ctx.fillStyle = "#7a98bc";
  ctx.fillText(timestamp, x + pillW + 14, y + 15.5);
  ctx.restore();
}

function drawKpiStrip(
  ctx: CanvasRenderingContext2D,
  model: ShareCardModel,
  ix: number,
  kpiY: number,
  iw: number,
  kpiH: number,
  variant: ShareCardLayout,
): void {
  ctx.save();
  roundRectPath(ctx, ix, kpiY, iw, kpiH, 14);
  ctx.fillStyle = "rgba(5, 11, 22, 0.69)";
  ctx.fill();
  ctx.strokeStyle = "rgba(116, 180, 245, 0.18)";
  ctx.lineWidth = 1;
  ctx.stroke();

  const col1W = variant === "landscape" ? 178 : Math.round(iw * 0.326);
  const col2W = variant === "landscape" ? 148 : Math.round(iw * 0.26);
  const c1x = ix;
  const c2x = ix + col1W;
  const c3x = ix + col1W + col2W;
  const padL = 18;
  const lblSize = 11;
  const numSize = 25;
  const unitSize = 12.5;

  ctx.strokeStyle = "rgba(116, 180, 245, 0.14)";
  ctx.beginPath();
  ctx.moveTo(Math.round(c2x) + 0.5, kpiY + 14);
  ctx.lineTo(Math.round(c2x) + 0.5, kpiY + kpiH - 14);
  ctx.moveTo(Math.round(c3x) + 0.5, kpiY + 14);
  ctx.lineTo(Math.round(c3x) + 0.5, kpiY + kpiH - 14);
  ctx.stroke();

  ctx.textBaseline = "middle";
  ctx.textAlign = "left";

  // KPI 1: 终跳延迟
  ctx.font = fontSans(lblSize, 500);
  ctx.fillStyle = "#7c9bbf";
  ctx.fillText("终跳延迟", c1x + padL, kpiY + 21);

  if (model.finalLatencyMs !== null) {
    const valStr =
      model.finalLatencyMs < 0.01
        ? "<0.01"
        : Number(model.finalLatencyMs.toFixed(model.finalLatencyMs < 1 ? 2 : 1)).toFixed(
            model.finalLatencyMs < 1 ? 2 : 1,
          );
    ctx.font = fontMono(numSize, 700);
    const valW = ctx.measureText(valStr).width;
    const rttGrad = ctx.createLinearGradient(c1x + padL, kpiY + 34, c1x + padL + valW, kpiY + 62);
    rttGrad.addColorStop(0, "#7dd3fc");
    rttGrad.addColorStop(1, "#59deb4");
    ctx.fillStyle = rttGrad;
    ctx.fillText(valStr, c1x + padL, kpiY + 51);

    ctx.font = fontMono(unitSize, 600);
    ctx.fillStyle = "#8cb4dc";
    ctx.fillText("ms", c1x + padL + valW + 5, kpiY + 54);
  } else {
    ctx.font = fontMono(numSize, 700);
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("--", c1x + padL, kpiY + 51);
  }

  // KPI 2: 总跳数
  ctx.font = fontSans(lblSize, 500);
  ctx.fillStyle = "#7c9bbf";
  ctx.fillText("总跳数", c2x + padL, kpiY + 21);

  const hopNumStr = `${model.totalRawHops}`;
  ctx.font = fontMono(numSize, 700);
  const hopNumW = ctx.measureText(hopNumStr).width;
  ctx.fillStyle = "#f1f6fc";
  ctx.fillText(hopNumStr, c2x + padL, kpiY + 51);

  ctx.font = fontSans(unitSize + 0.5, 500);
  ctx.fillStyle = "#8caad0";
  ctx.fillText("跳", c2x + padL + hopNumW + 6, kpiY + 53);

  // KPI 3: 球面距离 (2+ cities) OR graceful fallback (single city / offline)
  if (model.distanceKm !== null) {
    ctx.font = fontSans(lblSize, 500);
    ctx.fillStyle = "#7c9bbf";
    ctx.fillText("球面距离", c3x + padL, kpiY + 21);
    const distLblW = ctx.measureText("球面距离").width;

    if (model.distanceNote) {
      ctx.font = fontSans(lblSize - 1, 500);
      ctx.fillStyle = "#5685b8";
      ctx.fillText(`· ${model.distanceNote}`, c3x + padL + distLblW + 6, kpiY + 21);
    }

    const distValStr = model.distanceKm.toLocaleString("en-US");
    ctx.font = fontMono(numSize, 700);
    const distValW = ctx.measureText(distValStr).width;
    ctx.fillStyle = "#f1f6fc";
    ctx.fillText(distValStr, c3x + padL, kpiY + 51);

    ctx.font = fontMono(unitSize, 600);
    ctx.fillStyle = "#8cb4dc";
    ctx.fillText("km", c3x + padL + distValW + 5, kpiY + 54);
  } else if (model.originWaypoint) {
    ctx.font = fontSans(lblSize, 500);
    ctx.fillStyle = "#7c9bbf";
    ctx.fillText("探测协议", c3x + padL, kpiY + 21);
    const lblW = ctx.measureText("探测协议").width;
    ctx.font = fontSans(lblSize - 1, 500);
    ctx.fillStyle = "#5685b8";
    ctx.fillText("· 同城直连", c3x + padL + lblW + 6, kpiY + 21);

    ctx.font = fontMono(numSize - 5, 700);
    ctx.fillStyle = "#f1f6fc";
    ctx.fillText(model.protocolLabel, c3x + padL, kpiY + 51);
  } else {
    ctx.font = fontSans(lblSize, 500);
    ctx.fillStyle = "#7c9bbf";
    ctx.fillText("地理坐标", c3x + padL, kpiY + 21);

    ctx.font = fontSans(numSize - 6, 600);
    ctx.fillStyle = "#cbd5e1";
    ctx.fillText(model.geoDegraded ? "离线模式" : model.protocolLabel, c3x + padL, kpiY + 51);
  }

  ctx.restore();
}

function drawHopLedger(
  ctx: CanvasRenderingContext2D,
  model: ShareCardModel,
  ix: number,
  tblY: number,
  iw: number,
  tblH: number,
  variant: ShareCardLayout,
): void {
  const ir = ix + iw;
  const hops = model.hops;

  ctx.save();
  roundRectPath(ctx, ix, tblY, iw, tblH, 14);
  ctx.fillStyle = "rgba(5, 11, 22, 0.63)";
  ctx.fill();
  ctx.strokeStyle = "rgba(116, 180, 245, 0.16)";
  ctx.lineWidth = 1;
  ctx.stroke();

  if (hops.length === 0) {
    ctx.font = fontSans(13, 500);
    ctx.fillStyle = "#7c9bbf";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText("本次探测暂无可展示的公网跳点", ix + iw / 2, tblY + tblH / 2);
    ctx.restore();
    return;
  }

  ctx.save();
  roundRectPath(ctx, ix, tblY, iw, tblH, 14);
  ctx.clip();

  const rowH = Math.min(62, tblH / Math.max(hops.length, 1));
  const peakRtt = Math.max(1, ...hops.map((h) => h.rttMs ?? 0));

  // Highlight contiguous backbone corridor spans (supports any ASN matched by backbone_tags)
  let runStart = -1;
  for (let i = 0; i <= hops.length; i++) {
    const active = i < hops.length && hops[i].isBackbone;
    if (active && runStart < 0) {
      runStart = i;
    } else if (!active && runStart >= 0) {
      const bandY = tblY + runStart * rowH;
      const bandH = (i - runStart) * rowH;
      const bandGrad = ctx.createLinearGradient(ix, bandY, ix + iw, bandY);
      bandGrad.addColorStop(0, "rgba(51, 140, 237, 0.14)");
      bandGrad.addColorStop(0.65, "rgba(51, 140, 237, 0.06)");
      bandGrad.addColorStop(1, "rgba(51, 140, 237, 0.02)");
      ctx.fillStyle = bandGrad;
      ctx.fillRect(ix, bandY, iw, bandH);

      ctx.fillStyle = "#38bdf8";
      ctx.fillRect(ix, bandY + 1, variant === "portrait" ? 3.5 : 3, bandH - 2);
      runStart = -1;
    }
  }

  // Row separators
  const sepLeft = ix + 34;
  const sepRight = variant === "portrait" ? ir - 16 : ir - 12;
  for (let i = 1; i < hops.length; i++) {
    const sy = tblY + i * rowH;
    const isCrossingLine = model.crossing !== null && model.crossing.afterIndex === i - 1;
    ctx.save();
    if (isCrossingLine) {
      ctx.strokeStyle = "rgba(56, 189, 248, 0.36)";
      ctx.setLineDash([5, 4]);
    } else {
      ctx.strokeStyle = "rgba(116, 175, 240, 0.10)";
    }
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(sepLeft, sy + 0.5);
    ctx.lineTo(sepRight, sy + 0.5);
    ctx.stroke();
    ctx.restore();
  }

  // Continuous vertical transit spine
  const spineX = variant === "portrait" ? ix + 20 : ix + 18;
  if (hops.length >= 2) {
    const firstMidY = tblY + rowH / 2;
    const lastMidY = tblY + (hops.length - 1) * rowH + rowH / 2;
    const spineGrad = ctx.createLinearGradient(spineX, firstMidY, spineX, lastMidY);
    spineGrad.addColorStop(0, "#34d399");
    spineGrad.addColorStop(0.35, "#38bdf8");
    spineGrad.addColorStop(0.75, "#338ced");
    spineGrad.addColorStop(1, model.reached ? "#7dd3fc" : "#fbb315");
    ctx.strokeStyle = spineGrad;
    ctx.lineWidth = variant === "portrait" ? 2.1 : 2;
    ctx.beginPath();
    ctx.moveTo(spineX, firstMidY);
    ctx.lineTo(spineX, lastMidY);
    ctx.stroke();
  }

  const isPortrait = variant === "portrait";
  const ttlX = ix + (isPortrait ? 34 : 31);
  const ttlW = isPortrait ? 34 : 32;
  const ttlH = isPortrait ? 21 : 20;
  const ipX = ix + (isPortrait ? 78 : 73);
  const ipMaxW = isPortrait ? 122 : 108;
  const asnX = ix + (isPortrait ? 206 : 186);
  const locX = ix + (isPortrait ? 286 : 258);
  const rttRight = ir - (isPortrait ? 16 : 14);
  const barW = isPortrait ? 86 : 68;
  const locMaxW = rttRight - barW - 14 - locX;

  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i];
    const ry = tblY + i * rowH;
    const midY = ry + rowH / 2;

    const dotColor = hop.isOrigin
      ? "#34d399"
      : hop.isDestination
      ? model.reached
        ? "#7dd3fc"
        : "#fbb315"
      : hop.isBackbone
      ? "#38bdf8"
      : "#60a5fa";

    ctx.save();
    if (hop.isDestination || hop.isOrigin) {
      ctx.fillStyle = hop.isOrigin
        ? "rgba(52, 211, 153, 0.28)"
        : model.reached
        ? "rgba(56, 189, 248, 0.30)"
        : "rgba(251, 179, 21, 0.28)";
      ctx.beginPath();
      ctx.arc(spineX, midY, isPortrait ? 7.8 : 7.5, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.fillStyle = dotColor;
    ctx.beginPath();
    ctx.arc(spineX, midY, hop.isDestination ? 4.2 : 3.4, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = "#081224";
    ctx.lineWidth = 1.5;
    ctx.stroke();
    ctx.restore();

    // TTL pill
    ctx.save();
    roundRectPath(ctx, ttlX, midY - ttlH / 2, ttlW, ttlH, 6);
    ctx.fillStyle = hop.isBackbone ? "rgba(51, 140, 237, 0.23)" : "rgba(26, 42, 68, 0.74)";
    ctx.fill();
    ctx.font = fontMono(isPortrait ? 11.5 : 11, 700);
    ctx.fillStyle = hop.isBackbone ? "#7dd3fc" : "#9db8d9";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(`#${hop.ttl}`, ttlX + ttlW / 2, midY + 0.5);
    ctx.restore();

    // Monospace IP
    drawMaskedIp(
      ctx,
      ipX,
      midY + 0.5,
      hop.ip,
      fontMono(isPortrait ? 13 : 12.5, 600),
      hop.isBackbone || hop.isDestination ? "#f0f7ff" : "#d0e1f5",
      "#5b95d4",
      ipMaxW,
    );

    // ASN chip (if present)
    if (hop.asn) {
      ctx.save();
      const asnFont = fontMono(isPortrait ? 11 : 10.5, 600);
      ctx.font = asnFont;
      const asnText = truncateText(ctx, hop.asn, isPortrait ? 66 : 62);
      const asnW = Math.ceil(ctx.measureText(asnText).width + (isPortrait ? 13 : 12));
      const asnH = isPortrait ? 21 : 20;
      roundRectPath(ctx, asnX, midY - asnH / 2, asnW, asnH, 6);
      if (hop.isBackbone) {
        ctx.fillStyle = "rgba(56, 189, 248, 0.18)";
        ctx.fill();
        ctx.strokeStyle = "rgba(56, 189, 248, 0.45)";
        ctx.lineWidth = 0.95;
        ctx.stroke();
        ctx.fillStyle = "#7dd3fc";
      } else {
        ctx.fillStyle = "rgba(30, 48, 76, 0.75)";
        ctx.fill();
        ctx.strokeStyle = "rgba(116, 168, 224, 0.21)";
        ctx.lineWidth = 0.95;
        ctx.stroke();
        ctx.fillStyle = "#9ab5d6";
      }
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(asnText, asnX + asnW / 2, midY + 0.5);
      ctx.restore();
    }

    // Location & ISP (omitted cleanly when empty in offline mode)
    if (hop.location) {
      ctx.save();
      ctx.font = fontSans(isPortrait ? 12.5 : 12, hop.isBackbone ? 500 : 400);
      ctx.fillStyle = hop.isBackbone ? "#e2f0ff" : "#9eb7d7";
      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.fillText(truncateText(ctx, hop.location, Math.max(40, locMaxW)), locX, midY + 0.5);
      ctx.restore();
    }

    // Right-aligned Latency & Progress Bar
    const barH = isPortrait ? 3.8 : 3.5;
    const barX = rttRight - barW;
    const barY = midY + 10.5;
    const rttMs = hop.rttMs;
    const isLow = rttMs !== null && rttMs < 30;
    const isHigh = rttMs !== null && rttMs >= 180;

    ctx.save();
    ctx.font = fontMono(isPortrait ? 13 : 12.5, 700);
    ctx.fillStyle =
      rttMs === null
        ? "#64748b"
        : isLow
        ? "#59deb4"
        : isHigh
        ? "#fbbf24"
        : hop.isDestination
        ? "#7dd3fc"
        : "#e6f2ff";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    ctx.fillText(hop.rttLabel, rttRight, midY - 4.5);

    roundRectPath(ctx, barX, barY, barW, barH, 2);
    ctx.fillStyle = "rgba(116, 175, 240, 0.16)";
    ctx.fill();

    if (rttMs !== null) {
      const ratio = Math.max(0.055, Math.min(1, rttMs / peakRtt));
      const fillW = Math.max(5, Math.round(barW * ratio));
      roundRectPath(ctx, barX, barY, fillW, barH, 2);
      if (isLow) {
        ctx.fillStyle = "#34d399";
      } else if (isHigh) {
        const bGrad = ctx.createLinearGradient(barX, barY, barX + fillW, barY);
        bGrad.addColorStop(0, "#f59e0b");
        bGrad.addColorStop(1, "#fb7185");
        ctx.fillStyle = bGrad;
      } else {
        const bGrad = ctx.createLinearGradient(barX, barY, barX + fillW, barY);
        bGrad.addColorStop(0, "#338ced");
        bGrad.addColorStop(1, "#59deb4");
        ctx.fillStyle = bGrad;
      }
      ctx.fill();
    }
    ctx.restore();
  }

  // Dynamic major crossing pill on the dashed divider (only when detected)
  if (model.crossing && model.crossing.afterIndex + 1 < hops.length) {
    const crossY = tblY + (model.crossing.afterIndex + 1) * rowH;
    ctx.save();
    ctx.font = fontMono(isPortrait ? 10 : 9.5, 600);
    const crossW = Math.ceil(ctx.measureText(model.crossing.label).width + (isPortrait ? 16 : 14));
    const crossH = isPortrait ? 18 : 17;
    const preferredX = isPortrait ? Math.round(ix + (iw - crossW) / 2) : ix + 286;
    const crossX = Math.min(rttRight - barW - crossW - 10, preferredX);
    roundRectPath(ctx, crossX, crossY - crossH / 2, crossW, crossH, crossH / 2);
    ctx.fillStyle = "#0b203f";
    ctx.fill();
    ctx.strokeStyle = "rgba(56, 189, 248, 0.50)";
    ctx.lineWidth = 0.95;
    ctx.stroke();
    ctx.fillStyle = "#7dd3fc";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(model.crossing.label, crossX + crossW / 2, crossY + 0.5);
    ctx.restore();
  }

  ctx.restore(); // end table clip
  ctx.restore();
}

// ---------------------------------------------------------------------------
// Layout Renderers: Landscape (1200×675 @2×) & Portrait 9:16 (720×1280 @2×)
// ---------------------------------------------------------------------------

function renderLandscapeCard(ctx: CanvasRenderingContext2D, model: ShareCardModel): void {
  const { width: W, height: H } = SHARE_CARD_SPECS.landscape;

  drawOrbitalBackdrop(ctx, W, H, {
    nebulaX: 304,
    nebulaY: 348,
    nebulaR: 430,
    accentX: 1080,
    accentY: 90,
    accentR: 340,
    starCount: 92,
    seed: 420891,
    excludeRect: { x: 575, y: 34, w: 590, h: 610 },
    frameInset: 14,
    frameRadius: 22,
  });

  // Top-Left PolicyGate Brand Lockup
  drawPolicyGateLogo(ctx, 40, 36, 44);
  ctx.save();
  ctx.font = fontSans(23, 700);
  ctx.fillStyle = "#f4f9ff";
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.fillText(model.brand.name, 96, 50);

  ctx.font = fontSans(11.5, 400);
  ctx.fillStyle = "#88a7cc";
  ctx.fillText(model.brand.subtitleZh, 96, 70);

  // Subtle top-right coordinate readout on the left globe stage
  if (model.originCoordLabel) {
    ctx.textAlign = "right";
    ctx.font = fontMono(10, 500);
    ctx.fillStyle = "rgba(130, 174, 224, 0.62)";
    ctx.fillText(model.originCoordLabel, 546, model.destCoordLabel ? 49 : 58);
    if (model.destCoordLabel) {
      ctx.fillStyle = "rgba(92, 152, 218, 0.52)";
      ctx.fillText(`→ ${model.destCoordLabel}`, 546, 65);
    }
  }
  ctx.restore();

  // Left Hero Stage: Sculpted 3D Earth
  renderOrbitalGlobe(ctx, model, 300, 348, 210, SHARE_GLOBE_CALLOUT_BOUNDS.landscape);

  // Bottom-Left Single Minimal Egress Note + Timestamp
  drawEgressNoteBar(ctx, 40, 611, model.brand.egressNote, model.timestamp);

  // Right Floating Glass Telemetry Panel
  const px = 576;
  const py = 34;
  const pw = 586;
  const ph = 607;
  drawGlassPanelFrame(ctx, px, py, pw, ph, 20);

  const ix = px + 26;
  const ir = px + pw - 26;
  const iw = ir - ix; // 534px

  // Header Eyebrow + Status Pill
  ctx.save();
  ctx.font = fontMono(10.5, 600);
  ctx.fillStyle = "#5cb4ff";
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.fillText(model.brand.subtitleEn, ix, py + 28);
  ctx.restore();

  drawStatusPill(ctx, ir, py + 16, model.reached, model.statusLabel, 24, 11.5);

  // Main Geographic Route Headline + 0-2 Backbone Badges
  const badgesW = drawBackboneBadgesRightAligned(ctx, ir, py + 48, model.backboneTags, {
    height: 32,
    fontSize: 13.5,
    padX: 15,
  });
  const headlineMaxW = badgesW > 0 ? iw - badgesW - 14 : iw;
  drawHeadline(ctx, ix, py + 64, model.headline, 28, headlineMaxW);

  // Target IP (omitted when already shown as the main headline) + Protocol + 路由追踪 chips
  const subRowY = py + 94;
  ctx.save();
  let chipCursorX = ix;
  if (!(model.headline.kind === "target" && model.headline.text === model.targetIpDisplay)) {
    const ipChipFont = fontMono(12, 600);
    ctx.font = ipChipFont;
    const ipText = truncateText(ctx, model.targetIpDisplay, 190);
    const ipW = Math.ceil(ctx.measureText(ipText).width + 20);
    roundRectPath(ctx, chipCursorX, subRowY, ipW, 24, 7);
    ctx.fillStyle = "rgba(25, 45, 78, 0.65)";
    ctx.fill();
    ctx.strokeStyle = "rgba(116, 178, 242, 0.24)";
    ctx.lineWidth = 1;
    ctx.stroke();
    drawMaskedIp(ctx, chipCursorX + 10, subRowY + 12.5, ipText, ipChipFont, "#dcebff", "#5fa3e8");
    chipCursorX += ipW + 8;
  }

  const protoW = drawPill(ctx, chipCursorX, subRowY, model.protocolLabel, {
    font: fontMono(11.5, 600),
    textColor: "#a7c4e4",
    bgColor: "rgba(20, 35, 60, 0.6)",
    borderColor: "rgba(116, 178, 242, 0.2)",
    height: 24,
    padX: 10,
    radius: 7,
  });

  drawPill(ctx, chipCursorX + protoW + 8, subRowY, "路由追踪", {
    font: fontSans(11, 500),
    textColor: "#8caad0",
    bgColor: "rgba(18, 32, 54, 0.5)",
    borderColor: "rgba(116, 178, 242, 0.16)",
    height: 24,
    padX: 9,
    radius: 7,
  });
  ctx.restore();

  // 3-Column KPI Strip
  drawKpiStrip(ctx, model, ix, py + 132, iw, 78, "landscape");

  // Hop Ledger Section Header
  const secTitleY = py + 231;
  ctx.save();
  ctx.font = fontSans(12.5, 600);
  ctx.fillStyle = "#d8e7fa";
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.fillText("关键跳点明细", ix + 2, secTitleY);

  drawPill(ctx, ix + 86, secTitleY - 10, model.hopsSummaryBadge, {
    font: fontMono(10, 600),
    textColor: "#8ec5fc",
    bgColor: "rgba(51, 140, 237, 0.14)",
    borderColor: "rgba(56, 189, 248, 0.25)",
    height: 20,
    padX: 8,
    radius: 6,
  });
  ctx.restore();

  // 6-Hop Route Table
  drawHopLedger(ctx, model, ix, py + 250, iw, 306, "landscape");

  // Clean Right-Aligned Repository Badge Only
  const footY = py + ph - 25;
  ctx.save();
  ctx.font = fontMono(11.5, 500);
  const repoW = ctx.measureText(model.brand.repoUrl).width;
  drawRepoMark(ctx, ir - repoW - 11, footY, 13, "#60a5fa");
  ctx.fillStyle = "#9bc1ea";
  ctx.textBaseline = "middle";
  ctx.textAlign = "right";
  ctx.fillText(model.brand.repoUrl, ir, footY + 0.5);
  ctx.restore();
}

function renderPortraitCard(ctx: CanvasRenderingContext2D, model: ShareCardModel): void {
  const { width: W, height: H } = SHARE_CARD_SPECS.portrait;

  const L = 36;
  const R = W - 36;
  const CW = R - L; // 648px

  const panelY = 740;
  const panelH = 466;

  drawOrbitalBackdrop(ctx, W, H, {
    nebulaX: W * 0.5,
    nebulaY: 434,
    nebulaR: 390,
    accentX: W * 0.84,
    accentY: 120,
    accentR: 280,
    starCount: 118,
    seed: 731942,
    excludeRect: { x: L, y: panelY, w: CW, h: panelH },
    frameInset: 14,
    frameRadius: 22,
  });

  // Band 1 — Brand Masthead (36px horizontal inset)
  drawPolicyGateLogo(ctx, L, 36, 40);
  ctx.save();
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.font = fontSans(21, 700);
  ctx.fillStyle = "#f4f9ff";
  ctx.fillText(model.brand.name, L + 52, 48);

  ctx.font = fontSans(11, 400);
  ctx.fillStyle = "#88a7cc";
  ctx.fillText(model.brand.subtitleZh, L + 52, 67);

  ctx.textAlign = "right";
  ctx.font = fontMono(10, 600);
  ctx.fillStyle = "#5cb4ff";
  ctx.fillText(model.brand.subtitleEn, R, 57);

  const ruleGrad = ctx.createLinearGradient(L, 92, R, 92);
  ruleGrad.addColorStop(0, "rgba(116, 184, 248, 0.28)");
  ruleGrad.addColorStop(0.5, "rgba(116, 184, 248, 0.14)");
  ruleGrad.addColorStop(1, "rgba(116, 184, 248, 0.26)");
  ctx.fillStyle = ruleGrad;
  ctx.fillRect(L, 92, CW, 1);
  ctx.restore();

  // Band 2 — Route Headline + Backbone Badges + Chips + Status
  const badgesW = drawBackboneBadgesRightAligned(ctx, R, 116, model.backboneTags, {
    height: 32,
    fontSize: 13,
    padX: 14,
  });
  const headlineMaxW = badgesW > 0 ? CW - badgesW - 16 : CW;
  drawHeadline(ctx, L, 132, model.headline, 31, headlineMaxW);

  const chipY = 164;
  ctx.save();
  let pChipX = L;
  if (!(model.headline.kind === "target" && model.headline.text === model.targetIpDisplay)) {
    const ipChipFont = fontMono(12, 600);
    ctx.font = ipChipFont;
    const ipText = truncateText(ctx, model.targetIpDisplay, 210);
    const ipW = Math.ceil(ctx.measureText(ipText).width + 20);
    roundRectPath(ctx, pChipX, chipY, ipW, 25, 7);
    ctx.fillStyle = "rgba(25, 45, 78, 0.68)";
    ctx.fill();
    ctx.strokeStyle = "rgba(116, 178, 242, 0.26)";
    ctx.lineWidth = 1;
    ctx.stroke();
    drawMaskedIp(ctx, pChipX + 10, chipY + 13, ipText, ipChipFont, "#dcebff", "#5fa3e8");
    pChipX += ipW + 8;
  }

  const protoW = drawPill(ctx, pChipX, chipY, model.protocolLabel, {
    font: fontMono(11.5, 600),
    textColor: "#a7c4e4",
    bgColor: "rgba(20, 35, 60, 0.62)",
    borderColor: "rgba(116, 178, 242, 0.22)",
    height: 25,
    padX: 10,
    radius: 7,
  });

  drawPill(ctx, pChipX + protoW + 8, chipY, "路由追踪", {
    font: fontSans(11, 500),
    textColor: "#8caad0",
    bgColor: "rgba(18, 32, 54, 0.52)",
    borderColor: "rgba(116, 178, 242, 0.16)",
    height: 25,
    padX: 9,
    radius: 7,
  });
  ctx.restore();

  drawStatusPill(ctx, R, chipY, model.reached, model.statusLabel, 25, 11.5);

  // Band 3 — Full-Width Hero 3D Earth + Symmetrical Dual-Column Coordinate Strip Below
  const globeCx = W * 0.5;
  const globeCy = 434;
  const globeR = 202;

  renderOrbitalGlobe(ctx, model, globeCx, globeCy, globeR, SHARE_GLOBE_CALLOUT_BOUNDS.portrait);

  const hasOriginCoord = Boolean(model.originWaypoint && model.originFlankTitle);
  const hasDestCoord = Boolean(model.destWaypoint && model.destFlankTitle);
  if (hasOriginCoord || hasDestCoord) {
    const coordY = 670;
    const coordH = 54;
    const coordMidX = W * 0.5;
    const coordPadX = 16;

    ctx.save();
    roundRectPath(ctx, L, coordY, CW, coordH, 14);
    const coordBg = ctx.createLinearGradient(L, coordY, R, coordY);
    coordBg.addColorStop(0, "rgba(10, 22, 42, 0.72)");
    coordBg.addColorStop(0.5, "rgba(7, 15, 30, 0.64)");
    coordBg.addColorStop(1, "rgba(10, 22, 42, 0.72)");
    ctx.fillStyle = coordBg;
    ctx.fill();
    ctx.strokeStyle = "rgba(116, 180, 245, 0.18)";
    ctx.lineWidth = 1;
    ctx.stroke();

    if (hasOriginCoord && hasDestCoord) {
      // Subtle center divider with directional route cue
      ctx.strokeStyle = "rgba(116, 180, 245, 0.14)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(coordMidX + 0.5, coordY + 10);
      ctx.lineTo(coordMidX + 0.5, coordY + 19);
      ctx.moveTo(coordMidX + 0.5, coordY + coordH - 19);
      ctx.lineTo(coordMidX + 0.5, coordY + coordH - 10);
      ctx.stroke();

      ctx.font = fontMono(12, 700);
      ctx.fillStyle = "rgba(92, 200, 255, 0.72)";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("→", coordMidX, coordY + coordH / 2 + 0.5);
    }

    if (hasOriginCoord) {
      const ox = L + coordPadX;
      ctx.fillStyle = "#34d399";
      ctx.beginPath();
      ctx.arc(ox + 3.5, coordY + 16, 3, 0, Math.PI * 2);
      ctx.fill();

      ctx.textAlign = "left";
      ctx.textBaseline = "middle";
      ctx.font = fontMono(9.5, 700);
      ctx.fillStyle = "#59deb4";
      ctx.fillText("ORIGIN", ox + 11, coordY + 16.5);
      const lblW = ctx.measureText("ORIGIN").width;

      if (model.originCoordLabel) {
        ctx.font = fontMono(10.5, 500);
        ctx.fillStyle = "#7698be";
        ctx.fillText(`· ${model.originCoordLabel}`, ox + 11 + lblW + 6, coordY + 16.5);
      }

      ctx.font = fontSans(14.5, 600);
      ctx.fillStyle = "#e8f3ff";
      const maxTitleW = hasDestCoord ? coordMidX - ox - 22 : CW - coordPadX * 2;
      ctx.fillText(truncateText(ctx, model.originFlankTitle, maxTitleW), ox, coordY + 37.5);
    }

    if (hasDestCoord) {
      const dx = R - coordPadX;
      const destAccent = model.reached ? "#5cc8ff" : "#fbbf24";
      const destDot = model.reached ? "#38bdf8" : "#fbb315";

      ctx.fillStyle = destDot;
      ctx.beginPath();
      ctx.arc(dx - 3.5, coordY + 16, 3, 0, Math.PI * 2);
      ctx.fill();

      ctx.textAlign = "right";
      ctx.textBaseline = "middle";
      ctx.font = fontMono(9.5, 700);
      ctx.fillStyle = destAccent;
      ctx.fillText("DESTINATION", dx - 11, coordY + 16.5);
      const lblW = ctx.measureText("DESTINATION").width;

      if (model.destCoordLabel) {
        ctx.font = fontMono(10.5, 500);
        ctx.fillStyle = "#7698be";
        ctx.fillText(`${model.destCoordLabel} ·`, dx - 11 - lblW - 6, coordY + 16.5);
      }

      ctx.font = fontSans(14.5, 600);
      ctx.fillStyle = "#e8f3ff";
      const maxTitleW = hasOriginCoord ? dx - coordMidX - 22 : CW - coordPadX * 2;
      ctx.fillText(truncateText(ctx, model.destFlankTitle, maxTitleW), dx, coordY + 37.5);
    }
    ctx.restore();
  }

  // Band 4 — Floating Dark-Glass Telemetry Console (648px wide, 608px inner width)
  const px = L;
  const py = panelY;
  const pw = CW;
  const ph = panelH;
  drawGlassPanelFrame(ctx, px, py, pw, ph, 20);

  const ix = px + 20;
  const ir = px + pw - 20;
  const iw = ir - ix; // 608px

  drawKpiStrip(ctx, model, ix, py + 20, iw, 78, "portrait");

  const secTitleY = py + 118;
  ctx.save();
  ctx.font = fontSans(13, 600);
  ctx.fillStyle = "#dcecff";
  ctx.textBaseline = "middle";
  ctx.textAlign = "left";
  ctx.fillText("关键跳点明细", ix + 2, secTitleY);

  drawPill(ctx, ix + 90, secTitleY - 10, model.hopsSummaryBadge, {
    font: fontMono(10, 600),
    textColor: "#8ec5fc",
    bgColor: "rgba(51, 140, 237, 0.14)",
    borderColor: "rgba(56, 189, 248, 0.26)",
    height: 20,
    padX: 8,
    radius: 6,
  });
  ctx.restore();

  drawHopLedger(ctx, model, ix, py + 138, iw, 308, "portrait");

  // Band 5 — Clean Single-Row Footer
  const footPillY = 1224;
  drawEgressNoteBar(ctx, L, footPillY, model.brand.egressNote, model.timestamp);

  ctx.save();
  const footMidY = footPillY + 15;
  ctx.font = fontMono(11.5, 500);
  const repoW = ctx.measureText(model.brand.repoUrl).width;
  drawRepoMark(ctx, R - repoW - 11, footMidY, 13, "#60a5fa");
  ctx.fillStyle = "#9bc1ea";
  ctx.textBaseline = "middle";
  ctx.textAlign = "right";
  ctx.fillText(model.brand.repoUrl, R, footMidY + 0.5);
  ctx.restore();
}

/**
 * Renders the 2× Retina PolicyGate route-trace share card onto the target canvas.
 */
export function renderRouteTraceShareCard(
  canvas: HTMLCanvasElement,
  model: ShareCardModel,
  layout: ShareCardLayout,
): void {
  const spec = SHARE_CARD_SPECS[layout];
  const pixelW = spec.width * spec.dpr;
  const pixelH = spec.height * spec.dpr;
  if (canvas.width !== pixelW || canvas.height !== pixelH) {
    canvas.width = pixelW;
    canvas.height = pixelH;
  }

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  ctx.setTransform(spec.dpr, 0, 0, spec.dpr, 0, 0);
  ctx.clearRect(0, 0, spec.width, spec.height);

  if (layout === "portrait") {
    renderPortraitCard(ctx, model);
  } else {
    renderLandscapeCard(ctx, model);
  }
}
