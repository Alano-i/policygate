import type { RouteHop } from "../types";

export const DEG2RAD = Math.PI / 180;
export const RAD2DEG = 180 / Math.PI;
export const EARTH_RADIUS_KM = 6371;
export const MIN_CAMERA_LAT = -75;
export const MAX_CAMERA_LAT = 75;
export const MIN_CAMERA_ZOOM = 0.85;
export const MAX_CAMERA_ZOOM = 2.6;

export interface LatLng {
  lat: number;
  lng: number;
}

export interface Vec3 {
  x: number;
  y: number;
  z: number;
}

export interface ProjectedPoint {
  x: number;
  y: number;
  z: number;
  visible: boolean;
}

export interface GreatCirclePoint {
  lat: number;
  lng: number;
  altitude: number;
  t: number;
  x: number;
  y: number;
  z: number;
}

export interface CameraState {
  lat: number;
  lng: number;
  zoom: number;
}

export interface CameraBasis {
  // Right (East) unit vector
  ex: number;
  ey: number;
  // Up (North) unit vector
  nx: number;
  ny: number;
  nz: number;
  // Forward (Viewer) unit vector
  cx: number;
  cy: number;
  cz: number;
}

export interface GlobeWaypoint {
  id: number;
  lat: number;
  lng: number;
  ttls: number[];
  hopIndices: number[];
  minRttMs: number | null;
  maxRttMs: number | null;
  city: string;
  province: string;
  country: string;
  label: string;
  location: string;
  asns: string[];
  isps: string[];
  isStart: boolean;
  isEnd: boolean;
}

export interface GlobeSegment {
  index: number;
  fromIndex: number;
  toIndex: number;
  from: GlobeWaypoint;
  to: GlobeWaypoint;
  distanceKm: number;
  crossesAntimeridian: boolean;
}

export interface GlobeRoute {
  waypoints: GlobeWaypoint[];
  segments: GlobeSegment[];
  hopIndexToWaypoint: Map<number, number>;
  ttlToWaypoint: Map<number, number>;
  filteredOutlierCount: number;
}

export interface ClippedHemisphereRing {
  /** Closed 2D polygon rings in unit-disk camera coords (x right, y up), stitched along z=0 horizon. */
  polygons: [number, number][][];
  /** Visible open or closed coastline polylines in unit-disk camera coords (excluding artificial horizon arcs). */
  strokes: [number, number][][];
}

export function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export function normalizeLng(lng: number): number {
  let wrapped = ((lng + 180) % 360 + 360) % 360 - 180;
  if (wrapped === -180 && lng > 0) wrapped = 180;
  return wrapped;
}

export function shortestLngDelta(fromLng: number, toLng: number): number {
  let diff = normalizeLng(toLng) - normalizeLng(fromLng);
  if (diff > 180) diff -= 360;
  if (diff < -180) diff += 360;
  return diff;
}

export function hasValidCoords(
  hop: Pick<RouteHop, "lat" | "lng"> | null | undefined,
): hop is { lat: number; lng: number } {
  if (!hop) return false;
  const { lat, lng } = hop;
  if (typeof lat !== "number" || typeof lng !== "number") return false;
  if (!Number.isFinite(lat) || !Number.isFinite(lng)) return false;
  if (lat < -90 || lat > 90 || lng < -180 || lng > 180) return false;
  if (lat === 0 && lng === 0) return false;
  return true;
}

/**
 * Convert geographic coordinates (degrees) to a 3D unit vector on the Earth sphere.
 * +X = (0°, 0°), +Y = (0°, 90°E), +Z = North Pole (90°N).
 */
export function latLngToVec3(lat: number, lng: number): Vec3 {
  const phi = lat * DEG2RAD;
  const lam = lng * DEG2RAD;
  const cosPhi = Math.cos(phi);
  return {
    x: cosPhi * Math.cos(lam),
    y: cosPhi * Math.sin(lam),
    z: Math.sin(phi),
  };
}

export function vec3ToLatLng(v: Vec3): LatLng {
  const len = Math.hypot(v.x, v.y, v.z) || 1;
  const lat = Math.asin(clamp(v.z / len, -1, 1)) * RAD2DEG;
  const lng = Math.atan2(v.y, v.x) * RAD2DEG;
  return { lat, lng: normalizeLng(lng) };
}

export function createCameraBasis(centerLat: number, centerLng: number): CameraBasis {
  const phi0 = centerLat * DEG2RAD;
  const lam0 = centerLng * DEG2RAD;
  const sinPhi0 = Math.sin(phi0);
  const cosPhi0 = Math.cos(phi0);
  const sinLam0 = Math.sin(lam0);
  const cosLam0 = Math.cos(lam0);
  return {
    ex: -sinLam0,
    ey: cosLam0,
    nx: -sinPhi0 * cosLam0,
    ny: -sinPhi0 * sinLam0,
    nz: cosPhi0,
    cx: cosPhi0 * cosLam0,
    cy: cosPhi0 * sinLam0,
    cz: sinPhi0,
  };
}

/**
 * Pure 3D orthographic projection of a point on (or slightly above) the unit sphere.
 * Screen +X is right (East), screen +Y is down (South), +Z points toward the viewer.
 */
export function projectPoint(
  lat: number,
  lng: number,
  centerLat: number,
  centerLng: number,
  radius: number,
  cx: number,
  cy: number,
  altitude = 0,
): ProjectedPoint {
  const phi = lat * DEG2RAD;
  const dLam = (lng - centerLng) * DEG2RAD;
  const phi0 = centerLat * DEG2RAD;

  const cosPhi = Math.cos(phi);
  const sinPhi = Math.sin(phi);
  const cosPhi0 = Math.cos(phi0);
  const sinPhi0 = Math.sin(phi0);
  const cosDLam = Math.cos(dLam);

  const x3 = cosPhi * Math.sin(dLam);
  const y3 = cosPhi0 * sinPhi - sinPhi0 * cosPhi * cosDLam;
  const z3 = sinPhi0 * sinPhi + cosPhi0 * cosPhi * cosDLam;

  const scale = 1 + Math.max(0, altitude);
  const visible =
    altitude > 0
      ? z3 >= 0 || scale * scale * (x3 * x3 + y3 * y3) >= 1
      : z3 >= 0;

  return {
    x: cx + x3 * radius * scale,
    y: cy - y3 * radius * scale,
    z: z3 * scale,
    visible,
  };
}

export function projectVec3(
  v: Vec3,
  basis: CameraBasis,
  radius: number,
  cx: number,
  cy: number,
  altitude = 0,
): ProjectedPoint {
  const x3 = basis.ex * v.x + basis.ey * v.y;
  const y3 = basis.nx * v.x + basis.ny * v.y + basis.nz * v.z;
  const z3 = basis.cx * v.x + basis.cy * v.y + basis.cz * v.z;

  const scale = 1 + Math.max(0, altitude);
  const visible =
    altitude > 0
      ? z3 >= 0 || scale * scale * (x3 * x3 + y3 * y3) >= 1
      : z3 >= 0;

  return {
    x: cx + x3 * radius * scale,
    y: cy - y3 * radius * scale,
    z: z3 * scale,
    visible,
  };
}

/**
 * Angular separation in radians between two geographic points on the unit sphere.
 */
export function angularDistanceRad(from: LatLng, to: LatLng): number {
  const a = latLngToVec3(from.lat, from.lng);
  const b = latLngToVec3(to.lat, to.lng);
  return Math.acos(clamp(a.x * b.x + a.y * b.y + a.z * b.z, -1, 1));
}

export function greatCircleDistanceKm(from: LatLng, to: LatLng): number {
  return angularDistanceRad(from, to) * EARTH_RADIUS_KM;
}

/**
 * Great-circle distance in kilometers using the Haversine formula
 * (mean Earth radius = 6371 km).
 */
export function haversineKm(a: LatLng, b: LatLng): number {
  const dLat = (b.lat - a.lat) * DEG2RAD;
  const dLng = shortestLngDelta(a.lng, b.lng) * DEG2RAD;
  const lat1 = a.lat * DEG2RAD;
  const lat2 = b.lat * DEG2RAD;
  const sinDLat = Math.sin(dLat * 0.5);
  const sinDLng = Math.sin(dLng * 0.5);
  const h = sinDLat * sinDLat + Math.cos(lat1) * Math.cos(lat2) * sinDLng * sinDLng;
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(Math.max(0, h))));
}

/**
 * 3D spherical linear interpolation (SLERP) along the shortest great-circle arc.
 * Automatically crosses the 180° antimeridian over the Pacific when that path is shorter,
 * and supports smooth radial altitude lift (`sin(pi * t)`) for 3D arc curvature.
 */
export function interpolateGreatCircle(
  from: LatLng,
  to: LatLng,
  steps = 48,
  maxLift = 0.085,
): GreatCirclePoint[] {
  const count = Math.max(1, Math.floor(steps));
  const v0 = latLngToVec3(from.lat, from.lng);
  const v1 = latLngToVec3(to.lat, to.lng);
  const dot = clamp(v0.x * v1.x + v0.y * v1.y + v0.z * v1.z, -1, 1);
  const omega = Math.acos(dot);

  if (omega < 1e-6) {
    return [
      { lat: from.lat, lng: normalizeLng(from.lng), altitude: 0, t: 0, ...v0 },
      { lat: to.lat, lng: normalizeLng(to.lng), altitude: 0, t: 1, ...v1 },
    ];
  }

  // Scale lift gently with arc length so short hops stay sleek and trans-oceanic routes soar.
  const effectiveLift =
    maxLift <= 0 ? 0 : Math.min(maxLift, Math.max(maxLift * 0.16, (omega / Math.PI) * maxLift * 1.55));

  // Antipodal fallback: construct an orthogonal great-circle axis to avoid sin(omega) ~ 0.
  let ortho: Vec3 | null = null;
  if (omega > Math.PI - 1e-5) {
    const ref: Vec3 = Math.abs(v0.z) < 0.9 ? { x: 0, y: 0, z: 1 } : { x: 1, y: 0, z: 0 };
    const cx = v0.y * ref.z - v0.z * ref.y;
    const cy = v0.z * ref.x - v0.x * ref.z;
    const cz = v0.x * ref.y - v0.y * ref.x;
    const len = Math.hypot(cx, cy, cz) || 1;
    ortho = { x: cx / len, y: cy / len, z: cz / len };
  }

  const sinOmega = Math.sin(omega);
  const points: GreatCirclePoint[] = [];

  for (let i = 0; i <= count; i++) {
    const t = i / count;
    let vx: number;
    let vy: number;
    let vz: number;

    if (ortho) {
      const angle = t * Math.PI;
      const cosA = Math.cos(angle);
      const sinA = Math.sin(angle);
      vx = cosA * v0.x + sinA * ortho.x;
      vy = cosA * v0.y + sinA * ortho.y;
      vz = cosA * v0.z + sinA * ortho.z;
    } else {
      const w0 = Math.sin((1 - t) * omega) / sinOmega;
      const w1 = Math.sin(t * omega) / sinOmega;
      vx = w0 * v0.x + w1 * v1.x;
      vy = w0 * v0.y + w1 * v1.y;
      vz = w0 * v0.z + w1 * v1.z;
    }

    const len = Math.hypot(vx, vy, vz) || 1;
    vx /= len;
    vy /= len;
    vz /= len;

    const geo = vec3ToLatLng({ x: vx, y: vy, z: vz });
    const altitude = effectiveLift > 0 && i > 0 && i < count ? Math.sin(Math.PI * t) * effectiveLift : 0;

    points.push({
      lat: geo.lat,
      lng: geo.lng,
      altitude,
      t,
      x: vx,
      y: vy,
      z: vz,
    });
  }

  return points;
}

function uniqueNonEmpty(values: readonly (string | undefined)[]): string[] {
  const out: string[] = [];
  for (const raw of values) {
    const trimmed = (raw ?? "").trim();
    if (trimmed && !out.includes(trimmed)) {
      out.push(trimmed);
    }
  }
  return out;
}

function buildWaypointLocation(country: string, province: string, city: string): { label: string; location: string } {
  const parts = uniqueNonEmpty([country, province, city]);
  const label = city.trim() || province.trim() || country.trim() || "坐标点";
  return {
    label,
    location: parts.join(" · ") || label,
  };
}

const OUTLIER_MIN_LEG_KM = 800;
const OUTLIER_MIN_DETOUR_KM = 1500;
const OUTLIER_LIGHT_SPEED_KM_PER_MS = 160;
const OUTLIER_OUTBOUND_RTT_MARGIN_MS = 5;
const OUTLIER_DETOUR_RTT_MARGIN_MS = 8;

interface MutableCluster {
  anchorLat: number;
  anchorLng: number;
  latSum: number;
  lngSinSum: number;
  lngCosSum: number;
  count: number;
  ttls: number[];
  hopIndices: number[];
  minRttMs: number | null;
  maxRttMs: number | null;
  city: string;
  province: string;
  country: string;
  asns: string[];
  isps: string[];
}

function clusterCoords(cluster: MutableCluster): LatLng {
  return {
    lat: cluster.latSum / cluster.count,
    lng: normalizeLng(Math.atan2(cluster.lngSinSum, cluster.lngCosSum) * RAD2DEG),
  };
}

function mergeAdjacentClusters(clusters: MutableCluster[], clusterThresholdDeg: number): void {
  for (let i = 1; i < clusters.length; ) {
    const prev = clusters[i - 1];
    const curr = clusters[i];
    const prevPos = clusterCoords(prev);
    const currPos = clusterCoords(curr);
    const distDeg = Math.hypot(
      currPos.lat - prevPos.lat,
      shortestLngDelta(prevPos.lng, currPos.lng),
    );
    if (distDeg < clusterThresholdDeg) {
      prev.latSum += curr.latSum;
      prev.lngSinSum += curr.lngSinSum;
      prev.lngCosSum += curr.lngCosSum;
      prev.count += curr.count;
      prev.ttls.push(...curr.ttls);
      prev.hopIndices.push(...curr.hopIndices);
      if (curr.minRttMs !== null) {
        prev.minRttMs = prev.minRttMs === null ? curr.minRttMs : Math.min(prev.minRttMs, curr.minRttMs);
      }
      if (curr.maxRttMs !== null) {
        prev.maxRttMs = prev.maxRttMs === null ? curr.maxRttMs : Math.max(prev.maxRttMs, curr.maxRttMs);
      }
      if (!prev.city && curr.city) prev.city = curr.city;
      if (!prev.province && curr.province) prev.province = curr.province;
      if (!prev.country && curr.country) prev.country = curr.country;
      for (const asn of curr.asns) {
        if (!prev.asns.includes(asn)) prev.asns.push(asn);
      }
      for (const isp of curr.isps) {
        if (!prev.isps.includes(isp)) prev.isps.push(isp);
      }
      clusters.splice(i, 1);
    } else {
      i += 1;
    }
  }
}

/**
 * Filter valid-coordinate hops, cluster consecutive hops within `clusterThresholdDeg`
 * (default 0.05°) into city waypoints, and iteratively discard intermediate GeoIP
 * backtrack outliers that violate the physical speed-of-light RTT lower bound.
 */
export function buildGlobeRoute(
  hops: readonly RouteHop[],
  clusterThresholdDeg = 0.05,
): GlobeRoute {
  const clusters: MutableCluster[] = [];

  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i];
    if (!hasValidCoords(hop)) continue;

    const lat = hop.lat;
    const lng = normalizeLng(hop.lng);
    const prev = clusters[clusters.length - 1];
    const distDeg = prev
      ? Math.hypot(lat - prev.anchorLat, shortestLngDelta(prev.anchorLng, lng))
      : Infinity;

    let target: MutableCluster;
    if (prev && distDeg < clusterThresholdDeg) {
      target = prev;
      target.latSum += lat;
      target.lngSinSum += Math.sin(lng * DEG2RAD);
      target.lngCosSum += Math.cos(lng * DEG2RAD);
      target.count += 1;
    } else {
      target = {
        anchorLat: lat,
        anchorLng: lng,
        latSum: lat,
        lngSinSum: Math.sin(lng * DEG2RAD),
        lngCosSum: Math.cos(lng * DEG2RAD),
        count: 1,
        ttls: [],
        hopIndices: [],
        minRttMs: null,
        maxRttMs: null,
        city: "",
        province: "",
        country: "",
        asns: [],
        isps: [],
      };
      clusters.push(target);
    }

    target.ttls.push(hop.ttl);
    target.hopIndices.push(i);

    if (typeof hop.rtt_ms === "number" && Number.isFinite(hop.rtt_ms) && hop.rtt_ms >= 0) {
      target.minRttMs = target.minRttMs === null ? hop.rtt_ms : Math.min(target.minRttMs, hop.rtt_ms);
      target.maxRttMs = target.maxRttMs === null ? hop.rtt_ms : Math.max(target.maxRttMs, hop.rtt_ms);
    }

    const city = (hop.city ?? "").trim();
    const province = (hop.province ?? "").trim();
    const country = (hop.country ?? "").trim();
    if (!target.city && city) target.city = city;
    if (!target.province && province) target.province = province;
    if (!target.country && country) target.country = country;

    const asn = (hop.asn ?? "").trim().replace(/^AS/i, "");
    if (asn && !target.asns.includes(asn)) target.asns.push(asn);

    const isp = (hop.isp || hop.owner || "").trim();
    if (isp && !target.isps.includes(isp)) target.isps.push(isp);
  }

  // Iteratively filter intermediate backtrack waypoints that violate the physical
  // speed-of-light RTT lower bound (never removing start or end waypoints).
  let filteredOutlierCount = 0;
  const maxIterations = Math.max(0, clusters.length - 2);

  for (let iter = 0; iter < maxIterations && clusters.length >= 3; iter++) {
    let bestIdx = -1;
    let bestViolationMs = 0;
    let bestDetourKm = 0;

    for (let i = 1; i < clusters.length - 1; i++) {
      const a = clusters[i - 1];
      const b = clusters[i];
      const c = clusters[i + 1];

      if (
        a.minRttMs === null ||
        a.minRttMs <= 0 ||
        b.minRttMs === null ||
        b.minRttMs <= 0 ||
        c.minRttMs === null ||
        c.minRttMs <= 0
      ) {
        continue;
      }

      const posA = clusterCoords(a);
      const posB = clusterCoords(b);
      const posC = clusterCoords(c);
      const dAB = haversineKm(posA, posB);
      const dBC = haversineKm(posB, posC);
      const dAC = haversineKm(posA, posC);
      const detour = dAB + dBC - dAC;

      if (dAB < OUTLIER_MIN_LEG_KM || dBC < OUTLIER_MIN_LEG_KM || detour < OUTLIER_MIN_DETOUR_KM) {
        continue;
      }

      const outboundViolationMs =
        dAB / OUTLIER_LIGHT_SPEED_KM_PER_MS - OUTLIER_OUTBOUND_RTT_MARGIN_MS - (b.minRttMs - a.minRttMs);
      const detourViolationMs =
        detour / OUTLIER_LIGHT_SPEED_KM_PER_MS - OUTLIER_DETOUR_RTT_MARGIN_MS - (c.minRttMs - a.minRttMs);

      if (outboundViolationMs <= 0 && detourViolationMs <= 0) {
        continue;
      }

      const violationMs = Math.max(outboundViolationMs, detourViolationMs);
      if (
        bestIdx === -1 ||
        detour > bestDetourKm ||
        (detour === bestDetourKm && violationMs > bestViolationMs)
      ) {
        bestIdx = i;
        bestViolationMs = violationMs;
        bestDetourKm = detour;
      }
    }

    if (bestIdx === -1) break;
    clusters.splice(bestIdx, 1);
    filteredOutlierCount += 1;
    mergeAdjacentClusters(clusters, clusterThresholdDeg);
  }

  const hopIndexToWaypoint = new Map<number, number>();
  const ttlToWaypoint = new Map<number, number>();

  const waypoints: GlobeWaypoint[] = clusters.map((cluster, idx) => {
    const { lat, lng } = clusterCoords(cluster);
    const { label, location } = buildWaypointLocation(cluster.country, cluster.province, cluster.city);

    for (const hopIdx of cluster.hopIndices) {
      hopIndexToWaypoint.set(hopIdx, idx);
    }
    for (const ttl of cluster.ttls) {
      ttlToWaypoint.set(ttl, idx);
    }

    return {
      id: idx,
      lat,
      lng,
      ttls: cluster.ttls,
      hopIndices: cluster.hopIndices,
      minRttMs: cluster.minRttMs,
      maxRttMs: cluster.maxRttMs,
      city: cluster.city,
      province: cluster.province,
      country: cluster.country,
      label,
      location,
      asns: cluster.asns,
      isps: cluster.isps,
      isStart: idx === 0,
      isEnd: idx === clusters.length - 1,
    };
  });

  const segments: GlobeSegment[] = [];
  for (let i = 0; i + 1 < waypoints.length; i++) {
    const from = waypoints[i];
    const to = waypoints[i + 1];
    const distanceKm = greatCircleDistanceKm(from, to);
    const rawLngDiff = Math.abs(normalizeLng(to.lng) - normalizeLng(from.lng));
    segments.push({
      index: i,
      fromIndex: i,
      toIndex: i + 1,
      from,
      to,
      distanceKm,
      crossesAntimeridian: rawLngDiff > 180,
    });
  }

  return {
    waypoints,
    segments,
    hopIndexToWaypoint,
    ttlToWaypoint,
    filteredOutlierCount,
  };
}

/**
 * Compute an optimal initial camera orientation and zoom level by averaging
 * 3D unit vectors of unique waypoint coordinates and matching zoom to angular spread.
 */
export function computeInitialCamera(waypoints: readonly LatLng[]): CameraState {
  if (waypoints.length === 0) {
    return { lat: 25, lng: 115, zoom: 1 };
  }

  // Spatially deduplicate revisited cities (e.g., SH -> LA -> VAN -> LA) so a
  // return leg does not skew the sphere centroid away from the origin.
  const unique: LatLng[] = [];
  for (const wp of waypoints) {
    if (!Number.isFinite(wp.lat) || !Number.isFinite(wp.lng)) continue;
    const duplicate = unique.some(
      (u) => Math.hypot(u.lat - wp.lat, shortestLngDelta(u.lng, wp.lng)) < 0.1,
    );
    if (!duplicate) {
      unique.push({ lat: wp.lat, lng: normalizeLng(wp.lng) });
    }
  }

  if (unique.length === 0) {
    return { lat: 25, lng: 115, zoom: 1 };
  }

  if (unique.length === 1) {
    return {
      lat: clamp(unique[0].lat, MIN_CAMERA_LAT, MAX_CAMERA_LAT),
      lng: unique[0].lng,
      zoom: 1.15,
    };
  }

  let sx = 0;
  let sy = 0;
  let sz = 0;
  const vecs = unique.map((p) => {
    const v = latLngToVec3(p.lat, p.lng);
    sx += v.x;
    sy += v.y;
    sz += v.z;
    return v;
  });

  const meanLen = Math.hypot(sx, sy, sz);
  let center: LatLng;
  let sphericalCenter: LatLng | null = null;
  if (meanLen < 1e-4) {
    // Near-antipodal fallback: aim at midpoint along the first great-circle leg.
    const arc = interpolateGreatCircle(unique[0], unique[unique.length - 1], 2, 0);
    center = arc[1] ?? unique[0];
  } else {
    sphericalCenter = vec3ToLatLng({ x: sx / meanLen, y: sy / meanLen, z: sz / meanLen });
    // Gently moderate polar lift for wide east-west intercontinental spans so
    // temperate routes (e.g. Shanghai -> Los Angeles / Frankfurt) show natural
    // great-circle curvature and richer coastlines rather than mostly Arctic ocean.
    const meanGeoLat = unique.reduce((acc, p) => acc + p.lat, 0) / unique.length;
    const moderatedLat = sphericalCenter.lat * 0.65 + meanGeoLat * 0.35;
    center = { lat: moderatedLat, lng: sphericalCenter.lng };
  }

  const normalizeCandidate = (cand: LatLng): LatLng => ({
    lat: clamp(cand.lat, MIN_CAMERA_LAT, MAX_CAMERA_LAT),
    lng: normalizeLng(cand.lng),
  });

  const minVisibleDepth = (cand: LatLng): number => {
    const cv = latLngToVec3(cand.lat, cand.lng);
    let minZ = Infinity;
    for (const v of vecs) {
      const z = v.x * cv.x + v.y * cv.y + v.z * cv.z;
      if (z < minZ) minZ = z;
    }
    return minZ;
  };

  let bestCenter = normalizeCandidate(center);
  let bestMinZ = minVisibleDepth(bestCenter);

  // If clustered domestic hops skew the centroid so any waypoint falls on the
  // back hemisphere (minZ <= 0), evaluate unbiased spherical midpoint candidates
  // (unmoderated centroid, start-to-end midpoint, and farthest-pair midpoint)
  // and adopt the one that maximizes the minimum visibility depth across all waypoints.
  if (bestMinZ <= 0) {
    const candidates: LatLng[] = [];
    if (sphericalCenter) {
      candidates.push(normalizeCandidate(sphericalCenter));
    }
    const startEndMid = interpolateGreatCircle(unique[0], unique[unique.length - 1], 2, 0)[1];
    if (startEndMid) {
      candidates.push(normalizeCandidate(startEndMid));
    }
    let minDot = Infinity;
    let farA = 0;
    let farB = unique.length - 1;
    for (let i = 0; i < vecs.length; i++) {
      for (let j = i + 1; j < vecs.length; j++) {
        const dot = vecs[i].x * vecs[j].x + vecs[i].y * vecs[j].y + vecs[i].z * vecs[j].z;
        if (dot < minDot) {
          minDot = dot;
          farA = i;
          farB = j;
        }
      }
    }
    const farthestMid = interpolateGreatCircle(unique[farA], unique[farB], 2, 0)[1];
    if (farthestMid) {
      candidates.push(normalizeCandidate(farthestMid));
    }

    for (const cand of candidates) {
      const z = minVisibleDepth(cand);
      if (z > bestMinZ) {
        bestMinZ = z;
        bestCenter = cand;
      }
    }
  }

  const clampedLat = bestCenter.lat;
  const centerVec = latLngToVec3(clampedLat, bestCenter.lng);

  // Maximum angular radius (radians) from the camera center to any waypoint.
  let maxRadiusRad = 0;
  for (const v of vecs) {
    const angle = Math.acos(clamp(v.x * centerVec.x + v.y * centerVec.y + v.z * centerVec.z, -1, 1));
    if (angle > maxRadiusRad) maxRadiusRad = angle;
  }

  // Keep trans-oceanic routes (maxRadiusRad >= ~0.60 rad) at a full-globe 1.0x view,
  // and gently zoom in on tight regional routes (e.g., Shanghai -> Tokyo / Singapore)
  // while keeping Earth's horizon silhouette unmistakable.
  let zoom = 1.0;
  if (maxRadiusRad < 0.22) {
    zoom = 1.38;
  } else if (maxRadiusRad < 0.42) {
    // Smooth interpolation from 1.38 down to 1.12
    const t = (maxRadiusRad - 0.22) / 0.2;
    zoom = 1.38 - t * 0.26;
  } else if (maxRadiusRad < 0.65) {
    // Smooth interpolation from 1.12 down to 1.0
    const t = (maxRadiusRad - 0.42) / 0.23;
    zoom = 1.12 - t * 0.12;
  }

  return {
    lat: clampedLat,
    lng: bestCenter.lng,
    zoom: Number(clamp(zoom, MIN_CAMERA_ZOOM, MAX_CAMERA_ZOOM).toFixed(2)),
  };
}

/**
 * Exact 3D hemisphere clipping for a CCW spherical ring against the orthographic
 * horizon plane (z = 0). Produces closed horizon-stitched polygons for solid land fill
 * and open/closed visible polyline chains for crisp coastlines without horizon artifacts.
 */
export function clipRingToHemisphere(
  ringVecs: readonly Vec3[],
  basis: CameraBasis,
): ClippedHemisphereRing {
  const n = ringVecs.length;
  if (n < 3) return { polygons: [], strokes: [] };

  const EPS = 1e-7;
  const xs = new Float64Array(n);
  const ys = new Float64Array(n);
  const zs = new Float64Array(n);

  let allFront = true;
  let allBack = true;

  for (let i = 0; i < n; i++) {
    const v = ringVecs[i];
    const x = basis.ex * v.x + basis.ey * v.y;
    const y = basis.nx * v.x + basis.ny * v.y + basis.nz * v.z;
    let z = basis.cx * v.x + basis.cy * v.y + basis.cz * v.z;
    // Simulation of Simplicity: nudge exact-zero vertices slightly forward so every crossing is transverse.
    if (Math.abs(z) < EPS) z = EPS;
    xs[i] = x;
    ys[i] = y;
    zs[i] = z;
    if (z > 0) allBack = false;
    else allFront = false;
  }

  if (allBack) return { polygons: [], strokes: [] };

  if (allFront) {
    const poly: [number, number][] = new Array(n);
    for (let i = 0; i < n; i++) {
      poly[i] = [xs[i], ys[i]];
    }
    return {
      polygons: [poly],
      strokes: [[...poly, poly[0]]],
    };
  }

  // Find a starting index that is strictly behind the horizon so every visible chain is complete.
  let startIdx = 0;
  for (let i = 0; i < n; i++) {
    if (zs[i] < 0) {
      startIdx = i;
      break;
    }
  }

  interface Chain {
    points: [number, number][];
    entryAngle: number;
    exitAngle: number;
  }

  const chains: Chain[] = [];
  let currentPoints: [number, number][] | null = null;
  let currentEntryAngle = 0;

  const normAngle = (x: number, y: number): number => {
    const a = Math.atan2(y, x);
    return a < 0 ? a + Math.PI * 2 : a;
  };

  for (let step = 0; step < n; step++) {
    const i0 = (startIdx + step) % n;
    const i1 = (i0 + 1) % n;
    const z0 = zs[i0];
    const z1 = zs[i1];

    if (z0 < 0 && z1 > 0) {
      // Entering visible hemisphere
      const t = z0 / (z0 - z1);
      let ix = xs[i0] + t * (xs[i1] - xs[i0]);
      let iy = ys[i0] + t * (ys[i1] - ys[i0]);
      const len = Math.hypot(ix, iy) || 1;
      ix /= len;
      iy /= len;
      currentEntryAngle = normAngle(ix, iy);
      currentPoints = [
        [ix, iy],
        [xs[i1], ys[i1]],
      ];
    } else if (z0 > 0 && z1 > 0) {
      currentPoints?.push([xs[i1], ys[i1]]);
    } else if (z0 > 0 && z1 < 0) {
      // Exiting visible hemisphere
      const t = z0 / (z0 - z1);
      let ix = xs[i0] + t * (xs[i1] - xs[i0]);
      let iy = ys[i0] + t * (ys[i1] - ys[i0]);
      const len = Math.hypot(ix, iy) || 1;
      ix /= len;
      iy /= len;
      if (currentPoints) {
        currentPoints.push([ix, iy]);
        chains.push({
          points: currentPoints,
          entryAngle: currentEntryAngle,
          exitAngle: normAngle(ix, iy),
        });
        currentPoints = null;
      }
    }
  }

  if (chains.length === 0) return { polygons: [], strokes: [] };

  const strokes = chains.map((c) => c.points);

  // Stitch chains along the horizon circle (CCW in (x right, y up) order).
  interface HorizonEvent {
    angle: number;
    kind: "entry" | "exit";
    chainIdx: number;
  }

  const events: HorizonEvent[] = [];
  for (let i = 0; i < chains.length; i++) {
    events.push({ angle: chains[i].entryAngle, kind: "entry", chainIdx: i });
    events.push({ angle: chains[i].exitAngle, kind: "exit", chainIdx: i });
  }
  events.sort((a, b) => a.angle - b.angle);

  // Pair each exit with the next CCW entry around the horizon circle.
  const nextChain = new Int32Array(chains.length).fill(-1);
  const usedEntry = new Uint8Array(chains.length);
  const totalEvents = events.length;

  for (let i = 0; i < totalEvents; i++) {
    const ev = events[i];
    if (ev.kind !== "exit") continue;
    for (let offset = 1; offset <= totalEvents; offset++) {
      const cand = events[(i + offset) % totalEvents];
      if (cand.kind === "entry" && !usedEntry[cand.chainIdx]) {
        nextChain[ev.chainIdx] = cand.chainIdx;
        usedEntry[cand.chainIdx] = 1;
        break;
      }
    }
  }

  const visited = new Uint8Array(chains.length);
  const polygons: [number, number][][] = [];
  const ARC_STEP = 3.5 * DEG2RAD;

  for (let start = 0; start < chains.length; start++) {
    if (visited[start]) continue;
    const poly: [number, number][] = [];
    let cur = start;
    let guard = 0;

    while (cur >= 0 && !visited[cur] && guard <= chains.length) {
      visited[cur] = 1;
      guard += 1;
      const chain = chains[cur];
      for (let p = 0; p < chain.points.length; p++) {
        poly.push(chain.points[p]);
      }

      const nxt = nextChain[cur];
      if (nxt < 0) break;

      const a0 = chain.exitAngle;
      const a1 = chains[nxt].entryAngle;
      let sweep = a1 - a0;
      if (sweep < 0) sweep += Math.PI * 2;

      const arcSteps = Math.max(1, Math.ceil(sweep / ARC_STEP));
      for (let s = 1; s < arcSteps; s++) {
        const theta = a0 + (sweep * s) / arcSteps;
        poly.push([Math.cos(theta), Math.sin(theta)]);
      }

      cur = nxt;
      if (cur === start) break;
    }

    if (poly.length >= 3) {
      polygons.push(poly);
    }
  }

  return { polygons, strokes };
}
