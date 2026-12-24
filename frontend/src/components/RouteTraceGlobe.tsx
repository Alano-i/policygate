import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import { Minus, Plus, RotateCcw } from "lucide-react";
import {
  clamp,
  clipRingToHemisphere,
  computeInitialCamera,
  createCameraBasis,
  interpolateGreatCircle,
  latLngToVec3,
  MAX_CAMERA_LAT,
  MAX_CAMERA_ZOOM,
  MIN_CAMERA_LAT,
  MIN_CAMERA_ZOOM,
  normalizeLng,
  projectVec3,
  shortestLngDelta,
  type CameraState,
  type GlobeRoute,
  type GlobeWaypoint,
  type GreatCirclePoint,
  type Vec3,
} from "../utils/globeProjection";
import { formatRTT, maskTraceText } from "../utils/routeTrace";
import { getWorldInlandWaterRings, getWorldLandRings } from "../utils/worldLandData";

export interface RouteTraceGlobeProps {
  route: GlobeRoute;
  target?: string;
  resolvedIp?: string;
  maskTarget?: boolean;
  compact?: boolean;
  activeWaypointId: number | null;
  pinnedWaypointId: number | null;
  onHoverWaypoint: (id: number | null) => void;
  onTogglePinWaypoint: (id: number | null) => void;
}

interface GlobePalette {
  backdrop: string;
  haloInner: string;
  haloMid: string;
  oceanLight: string;
  oceanMid: string;
  oceanDeep: string;
  limbShade: string;
  rimStroke: string;
  graticule: string;
  equator: string;
  landFill: string;
  waterFill: string;
  coastStroke: string;
  arcShadow: string;
  arcGlow: string;
  arcCoreStart: string;
  arcCoreEnd: string;
  arcActiveGlow: string;
  arcActiveCore: string;
  cometCore: string;
  cometGlow: string;
  startFill: string;
  startRing: string;
  midFill: string;
  midRing: string;
  endFill: string;
  endRing: string;
  endPulse: string;
  activeHalo: string;
  labelBg: string;
  labelBorder: string;
  labelText: string;
  labelStrongText: string;
  controlBg: string;
  controlBorder: string;
  controlText: string;
}

const DARK_PALETTE: GlobePalette = {
  backdrop:
    "radial-gradient(ellipse 88% 78% at 50% 48%, rgba(20, 44, 78, 0.42) 0%, rgba(11, 16, 25, 0.94) 70%, rgba(8, 12, 19, 0.99) 100%)",
  haloInner: "rgba(56, 189, 248, 0.24)",
  haloMid: "rgba(51, 140, 237, 0.08)",
  oceanLight: "#152a47",
  oceanMid: "#0c182c",
  oceanDeep: "#060c17",
  limbShade: "rgba(3, 7, 16, 0.44)",
  rimStroke: "rgba(96, 178, 255, 0.38)",
  graticule: "rgba(125, 179, 238, 0.11)",
  equator: "rgba(125, 179, 238, 0.2)",
  landFill: "#1a2f4b",
  waterFill: "#0c182c",
  coastStroke: "rgba(116, 172, 234, 0.56)",
  arcShadow: "rgba(56, 189, 248, 0.16)",
  arcGlow: "rgba(56, 189, 248, 0.26)",
  arcCoreStart: "#38bdf8",
  arcCoreEnd: "#22d3ee",
  arcActiveGlow: "rgba(125, 211, 252, 0.44)",
  arcActiveCore: "#bae6fd",
  cometCore: "#e0f2fe",
  cometGlow: "rgba(56, 189, 248, 0.65)",
  startFill: "#34d399",
  startRing: "#ecfdf5",
  midFill: "#38bdf8",
  midRing: "#0b1628",
  endFill: "#38bdf8",
  endRing: "#f0f9ff",
  endPulse: "rgba(56, 189, 248, 0.55)",
  activeHalo: "rgba(125, 211, 252, 0.42)",
  labelBg: "rgba(8, 15, 28, 0.82)",
  labelBorder: "rgba(116, 172, 234, 0.34)",
  labelText: "#d5e7fb",
  labelStrongText: "#f4f9ff",
  controlBg: "rgba(13, 21, 35, 0.8)",
  controlBorder: "rgba(125, 175, 230, 0.24)",
  controlText: "#dceafc",
};

const LIGHT_PALETTE: GlobePalette = {
  backdrop:
    "radial-gradient(ellipse 88% 78% at 50% 48%, rgba(224, 240, 255, 0.65) 0%, rgba(243, 247, 252, 0.96) 74%, rgba(238, 243, 249, 1) 100%)",
  haloInner: "rgba(37, 125, 224, 0.16)",
  haloMid: "rgba(37, 125, 224, 0.05)",
  oceanLight: "#f0f7ff",
  oceanMid: "#d9ecfe",
  oceanDeep: "#bad8f8",
  limbShade: "rgba(37, 125, 224, 0.13)",
  rimStroke: "rgba(37, 125, 224, 0.38)",
  graticule: "rgba(37, 125, 224, 0.14)",
  equator: "rgba(37, 125, 224, 0.24)",
  landFill: "#f8fafd",
  waterFill: "#d9ecfe",
  coastStroke: "rgba(37, 125, 224, 0.54)",
  arcShadow: "rgba(29, 110, 201, 0.15)",
  arcGlow: "rgba(37, 125, 224, 0.22)",
  arcCoreStart: "#257de0",
  arcCoreEnd: "#0284c7",
  arcActiveGlow: "rgba(37, 125, 224, 0.36)",
  arcActiveCore: "#1d6ec9",
  cometCore: "#ffffff",
  cometGlow: "rgba(37, 125, 224, 0.72)",
  startFill: "#0aac23",
  startRing: "#ffffff",
  midFill: "#257de0",
  midRing: "#ffffff",
  endFill: "#1d6ec9",
  endRing: "#ffffff",
  endPulse: "rgba(37, 125, 224, 0.45)",
  activeHalo: "rgba(37, 125, 224, 0.28)",
  labelBg: "rgba(255, 255, 255, 0.9)",
  labelBorder: "rgba(37, 125, 224, 0.24)",
  labelText: "#1f3a5c",
  labelStrongText: "#0f2544",
  controlBg: "rgba(255, 255, 255, 0.86)",
  controlBorder: "rgba(37, 125, 224, 0.22)",
  controlText: "#1e3a5f",
};

interface StaticWorldCache {
  landRings: readonly (readonly Vec3[])[];
  waterRings: readonly (readonly Vec3[])[];
  graticuleLines: readonly { points: readonly Vec3[]; equator: boolean }[];
}

let cachedWorld: StaticWorldCache | null = null;

function getStaticWorld(): StaticWorldCache {
  if (cachedWorld) return cachedWorld;
  const landRings = getWorldLandRings().map((ring) =>
    ring.map(([lng, lat]) => latLngToVec3(lat, lng)),
  );
  const waterRings = getWorldInlandWaterRings().map((ring) =>
    ring.map(([lng, lat]) => latLngToVec3(lat, lng)),
  );

  const graticuleLines: { points: Vec3[]; equator: boolean }[] = [];
  // Parallels every 30°
  for (const lat of [-60, -30, 0, 30, 60]) {
    const pts: Vec3[] = [];
    for (let lng = -180; lng <= 180; lng += 4) {
      pts.push(latLngToVec3(lat, lng));
    }
    graticuleLines.push({ points: pts, equator: lat === 0 });
  }
  // Meridians every 30°
  for (let lng = -180; lng < 180; lng += 30) {
    const pts: Vec3[] = [];
    for (let lat = -84; lat <= 84; lat += 4) {
      pts.push(latLngToVec3(lat, lng));
    }
    graticuleLines.push({ points: pts, equator: false });
  }

  cachedWorld = { landRings, waterRings, graticuleLines };
  return cachedWorld;
}

function readIsDarkTheme(): boolean {
  if (typeof document === "undefined") return false;
  return document.documentElement.dataset.theme === "dark";
}

function formatHopSpan(ttls: readonly number[]): string {
  if (ttls.length === 0) return "";
  if (ttls.length === 1) return `第 ${ttls[0]} 跳`;
  const minTtl = ttls[0];
  const maxTtl = ttls[ttls.length - 1];
  if (maxTtl - minTtl + 1 === ttls.length) {
    return `第 ${minTtl}–${maxTtl} 跳`;
  }
  return `第 ${ttls.join("、")} 跳`;
}

function formatLatencyRange(minMs: number | null, maxMs: number | null): string {
  if (minMs === null) return "—";
  if (maxMs === null || Math.abs(maxMs - minMs) < 0.05) return formatRTT(minMs);
  return `${formatRTT(minMs)} – ${formatRTT(maxMs)}`;
}

function sanitizeDisplay(text: string, maskTarget: boolean, target?: string, resolvedIp?: string): string {
  return maskTraceText(text, target, resolvedIp, maskTarget);
}

interface ProjectedWaypointScreen {
  wp: GlobeWaypoint;
  x: number;
  y: number;
  z: number;
  visible: boolean;
}

interface LabelBox {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

function boxesOverlap(a: LabelBox, b: LabelBox, pad = 4): boolean {
  return !(
    a.right + pad < b.left ||
    a.left - pad > b.right ||
    a.bottom + pad < b.top ||
    a.top - pad > b.bottom
  );
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

export function RouteTraceGlobe({
  route,
  target,
  resolvedIp,
  maskTarget = false,
  compact = false,
  activeWaypointId,
  pinnedWaypointId,
  onHoverWaypoint,
  onTogglePinWaypoint,
}: RouteTraceGlobeProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const [isDark, setIsDark] = useState<boolean>(readIsDarkTheme);
  const [size, setSize] = useState<{ width: number; height: number }>({
    width: compact ? 480 : 420,
    height: compact ? 220 : 350,
  });
  const [dragging, setDragging] = useState(false);
  const [hoverHit, setHoverHit] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [inViewport, setInViewport] = useState(true);
  const [pageVisible, setPageVisible] = useState(() =>
    typeof document === "undefined" ? true : !document.hidden,
  );

  const initialCamera = useMemo(() => computeInitialCamera(route.waypoints), [route.waypoints]);
  const [cameraUi, setCameraUi] = useState<CameraState>(initialCamera);

  const cameraRef = useRef<CameraState>(initialCamera);
  const animTargetRef = useRef<{
    from: CameraState;
    to: CameraState;
    startTs: number;
    durationMs: number;
  } | null>(null);
  const projectedWaypointsRef = useRef<ProjectedWaypointScreen[]>([]);
  const dragRef = useRef<{
    pointerId: number;
    startX: number;
    startY: number;
    lastX: number;
    lastY: number;
    moved: boolean;
  } | null>(null);

  const arcPolylines = useMemo<readonly (readonly GreatCirclePoint[])[]>(
    () => route.segments.map((seg) => interpolateGreatCircle(seg.from, seg.to, 56, 0.085)),
    [route.segments],
  );

  const waypointVecs = useMemo<readonly Vec3[]>(
    () => route.waypoints.map((wp) => latLngToVec3(wp.lat, wp.lng)),
    [route.waypoints],
  );

  const inspectedId = activeWaypointId ?? pinnedWaypointId;

  // Reset camera whenever route waypoints change
  useEffect(() => {
    cameraRef.current = initialCamera;
    animTargetRef.current = null;
    setCameraUi(initialCamera);
  }, [initialCamera]);

  // Observe document dark/light theme changes reactively
  useEffect(() => {
    if (typeof document === "undefined") return;
    setIsDark(readIsDarkTheme());
    const observer = new MutationObserver(() => setIsDark(readIsDarkTheme()));
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => observer.disconnect();
  }, []);

  // Observe prefers-reduced-motion
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setReducedMotion(mq.matches);
    sync();
    mq.addEventListener?.("change", sync);
    return () => mq.removeEventListener?.("change", sync);
  }, []);

  // Measure container size with ResizeObserver
  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      const width = Math.max(180, Math.round(rect.width));
      const height = Math.max(180, Math.round(rect.height));
      setSize((prev) => (prev.width === width && prev.height === height ? prev : { width, height }));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Pause continuous RAF rendering when the globe scrolls out of the viewport
  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (entry) setInViewport(entry.isIntersecting);
      },
      { threshold: 0 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  // Pause continuous RAF rendering when the browser tab is hidden
  useEffect(() => {
    if (typeof document === "undefined") return;
    const sync = () => setPageVisible(!document.hidden);
    sync();
    document.addEventListener("visibilitychange", sync);
    return () => document.removeEventListener("visibilitychange", sync);
  }, []);

  const getBaseRadius = useCallback(
    (w: number, h: number) => (compact ? Math.min(w * 0.43, h * 0.45) : Math.min(w, h) * 0.43),
    [compact],
  );

  const renderFrame = useCallback(
    (nowMs: number) => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      const { width, height } = size;
      const dpr = Math.min(typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1, 2.5);
      const pixelW = Math.round(width * dpr);
      const pixelH = Math.round(height * dpr);
      if (canvas.width !== pixelW || canvas.height !== pixelH) {
        canvas.width = pixelW;
        canvas.height = pixelH;
      }

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const palette = isDark ? DARK_PALETTE : LIGHT_PALETTE;
      const cam = cameraRef.current;
      const cx = width * 0.5;
      const cy = height * 0.5;
      const radius = getBaseRadius(width, height) * cam.zoom;
      const basis = createCameraBasis(cam.lat, cam.lng);
      const world = getStaticWorld();

      // 1. Soft atmospheric outer rim glow
      const haloGrad = ctx.createRadialGradient(cx, cy, radius * 0.9, cx, cy, radius * 1.18);
      haloGrad.addColorStop(0, palette.haloInner);
      haloGrad.addColorStop(0.55, palette.haloMid);
      haloGrad.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = haloGrad;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.18, 0, Math.PI * 2);
      ctx.fill();

      // 2. Sphere interior (clipped to disk)
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.clip();

      // 2a. Ocean radial sphere lighting
      const oceanGrad = ctx.createRadialGradient(
        cx - radius * 0.3,
        cy - radius * 0.28,
        radius * 0.08,
        cx,
        cy,
        radius * 1.04,
      );
      oceanGrad.addColorStop(0, palette.oceanLight);
      oceanGrad.addColorStop(0.58, palette.oceanMid);
      oceanGrad.addColorStop(1, palette.oceanDeep);
      ctx.fillStyle = oceanGrad;
      ctx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

      // 2b. Graticule (parallels & meridians on front hemisphere)
      ctx.lineWidth = 0.75;
      for (const line of world.graticuleLines) {
        ctx.strokeStyle = line.equator ? palette.equator : palette.graticule;
        ctx.beginPath();
        let penDown = false;
        for (let i = 0; i < line.points.length; i++) {
          const v = line.points[i];
          const z = basis.cx * v.x + basis.cy * v.y + basis.cz * v.z;
          if (z >= 0) {
            const x = cx + (basis.ex * v.x + basis.ey * v.y) * radius;
            const y = cy - (basis.nx * v.x + basis.ny * v.y + basis.nz * v.z) * radius;
            if (!penDown) {
              ctx.moveTo(x, y);
              penDown = true;
            } else {
              ctx.lineTo(x, y);
            }
          } else {
            penDown = false;
          }
        }
        ctx.stroke();
      }

      // 2c. Clipped Natural Earth 110m land fills + crisp coastlines
      const allCoastStrokes: [number, number][][] = [];
      ctx.fillStyle = palette.landFill;
      ctx.beginPath();
      for (let rIdx = 0; rIdx < world.landRings.length; rIdx++) {
        const clipped = clipRingToHemisphere(world.landRings[rIdx], basis);
        for (let pIdx = 0; pIdx < clipped.polygons.length; pIdx++) {
          const poly = clipped.polygons[pIdx];
          if (poly.length < 3) continue;
          ctx.moveTo(cx + poly[0][0] * radius, cy - poly[0][1] * radius);
          for (let k = 1; k < poly.length; k++) {
            ctx.lineTo(cx + poly[k][0] * radius, cy - poly[k][1] * radius);
          }
          ctx.closePath();
        }
        for (let sIdx = 0; sIdx < clipped.strokes.length; sIdx++) {
          allCoastStrokes.push(clipped.strokes[sIdx]);
        }
      }
      ctx.fill();

      // Inland water cutout (Caspian Sea)
      if (world.waterRings.length > 0) {
        ctx.fillStyle = palette.waterFill;
        ctx.beginPath();
        for (let rIdx = 0; rIdx < world.waterRings.length; rIdx++) {
          const clipped = clipRingToHemisphere(world.waterRings[rIdx], basis);
          for (let pIdx = 0; pIdx < clipped.polygons.length; pIdx++) {
            const poly = clipped.polygons[pIdx];
            if (poly.length < 3) continue;
            ctx.moveTo(cx + poly[0][0] * radius, cy - poly[0][1] * radius);
            for (let k = 1; k < poly.length; k++) {
              ctx.lineTo(cx + poly[k][0] * radius, cy - poly[k][1] * radius);
            }
            ctx.closePath();
          }
          for (let sIdx = 0; sIdx < clipped.strokes.length; sIdx++) {
            allCoastStrokes.push(clipped.strokes[sIdx]);
          }
        }
        ctx.fill();
      }

      // Crisp coastline outlines (visible segments only — no artificial horizon border)
      ctx.strokeStyle = palette.coastStroke;
      ctx.lineWidth = isDark ? 0.9 : 0.95;
      ctx.lineJoin = "round";
      ctx.beginPath();
      for (let sIdx = 0; sIdx < allCoastStrokes.length; sIdx++) {
        const stroke = allCoastStrokes[sIdx];
        if (stroke.length < 2) continue;
        ctx.moveTo(cx + stroke[0][0] * radius, cy - stroke[0][1] * radius);
        for (let k = 1; k < stroke.length; k++) {
          ctx.lineTo(cx + stroke[k][0] * radius, cy - stroke[k][1] * radius);
        }
      }
      ctx.stroke();

      // 2d. Spherical limb shadow for subtle 3D curvature depth
      const limbGrad = ctx.createRadialGradient(cx, cy, radius * 0.62, cx, cy, radius);
      limbGrad.addColorStop(0, "rgba(0, 0, 0, 0)");
      limbGrad.addColorStop(1, palette.limbShade);
      ctx.fillStyle = limbGrad;
      ctx.fillRect(cx - radius - 2, cy - radius - 2, radius * 2 + 4, radius * 2 + 4);

      ctx.restore();

      // 3. Crisp Fresnel rim edge
      ctx.strokeStyle = palette.rimStroke;
      ctx.lineWidth = 1.15;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.stroke();

      // 4. Great-circle arcs (ground shadow + glow + core + directional chevron + comet)
      ctx.lineCap = "round";
      ctx.lineJoin = "round";

      for (let segIdx = 0; segIdx < arcPolylines.length; segIdx++) {
        const arc = arcPolylines[segIdx];
        const seg = route.segments[segIdx];
        const isHighlighted =
          inspectedId !== null && (seg.fromIndex === inspectedId || seg.toIndex === inspectedId);

        // 4a. Subtle ground-track shadow on surface (altitude = 0)
        ctx.strokeStyle = palette.arcShadow;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        let pen = false;
        for (let i = 0; i < arc.length; i++) {
          const p = projectVec3(arc[i], basis, radius, cx, cy, 0);
          if (p.visible) {
            if (!pen) {
              ctx.moveTo(p.x, p.y);
              pen = true;
            } else {
              ctx.lineTo(p.x, p.y);
            }
          } else {
            pen = false;
          }
        }
        ctx.stroke();

        // Project elevated arc points once
        const elevated = arc.map((pt) => projectVec3(pt, basis, radius, cx, cy, pt.altitude));

        const strokeElevated = () => {
          ctx.beginPath();
          let down = false;
          for (let i = 0; i < elevated.length; i++) {
            const p = elevated[i];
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

        // 4b. Luminous outer glow pass
        ctx.strokeStyle = isHighlighted ? palette.arcActiveGlow : palette.arcGlow;
        ctx.lineWidth = isHighlighted ? 7.5 : 5.5;
        strokeElevated();

        // 4c. Crisp luminous core line
        const firstVis = elevated.find((p) => p.visible);
        const lastVis = [...elevated].reverse().find((p) => p.visible);
        if (firstVis && lastVis && Math.hypot(lastVis.x - firstVis.x, lastVis.y - firstVis.y) > 2) {
          const coreGrad = ctx.createLinearGradient(firstVis.x, firstVis.y, lastVis.x, lastVis.y);
          coreGrad.addColorStop(0, isHighlighted ? palette.arcActiveCore : palette.arcCoreStart);
          coreGrad.addColorStop(1, isHighlighted ? palette.arcActiveCore : palette.arcCoreEnd);
          ctx.strokeStyle = coreGrad;
        } else {
          ctx.strokeStyle = isHighlighted ? palette.arcActiveCore : palette.arcCoreStart;
        }
        ctx.lineWidth = isHighlighted ? 2.75 : 2.05;
        strokeElevated();

        // 4d. Crisp directional chevron near segment midpoint for clear outbound direction
        const midIdx = Math.floor(elevated.length * 0.54);
        const pPrev = elevated[Math.max(0, midIdx - 2)];
        const pMid = elevated[midIdx];
        const pNext = elevated[Math.min(elevated.length - 1, midIdx + 2)];
        if (
          firstVis &&
          lastVis &&
          pPrev?.visible &&
          pMid?.visible &&
          pNext?.visible &&
          Math.hypot(lastVis.x - firstVis.x, lastVis.y - firstVis.y) > 36
        ) {
          const dx = pNext.x - pPrev.x;
          const dy = pNext.y - pPrev.y;
          const segLen = Math.hypot(dx, dy);
          if (segLen > 1) {
            const angle = Math.atan2(dy, dx);
            const arrowLen = isHighlighted ? 6.5 : 5.2;
            ctx.save();
            ctx.translate(pMid.x, pMid.y);
            ctx.rotate(angle);
            ctx.strokeStyle = isHighlighted ? palette.arcActiveCore : palette.arcCoreEnd;
            ctx.lineWidth = isHighlighted ? 2 : 1.65;
            ctx.beginPath();
            ctx.moveTo(-arrowLen, -arrowLen * 0.62);
            ctx.lineTo(0, 0);
            ctx.lineTo(-arrowLen, arrowLen * 0.62);
            ctx.stroke();
            ctx.restore();
          }
        }
      }

      // 4e. Gentle animated packet comet gliding along the full outbound path
      if (!reducedMotion && arcPolylines.length > 0) {
        const cycleProgress = ((nowMs % 3600) / 3600) * arcPolylines.length;
        const segIdx = Math.min(arcPolylines.length - 1, Math.floor(cycleProgress));
        const localT = cycleProgress - segIdx;
        const arc = arcPolylines[segIdx];
        const sampleIdx = Math.min(arc.length - 1, Math.round(localT * (arc.length - 1)));
        const pt = arc[sampleIdx];
        const proj = projectVec3(pt, basis, radius, cx, cy, pt.altitude);
        if (proj.visible) {
          const cometGlow = ctx.createRadialGradient(proj.x, proj.y, 0.5, proj.x, proj.y, 9);
          cometGlow.addColorStop(0, palette.cometGlow);
          cometGlow.addColorStop(1, "rgba(0, 0, 0, 0)");
          ctx.fillStyle = cometGlow;
          ctx.beginPath();
          ctx.arc(proj.x, proj.y, 9, 0, Math.PI * 2);
          ctx.fill();

          ctx.fillStyle = palette.cometCore;
          ctx.beginPath();
          ctx.arc(proj.x, proj.y, 2.3, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // 5. Project waypoints and render markers
      const projectedWaypoints: ProjectedWaypointScreen[] = route.waypoints.map((wp, idx) => {
        const proj = projectVec3(waypointVecs[idx], basis, radius, cx, cy, 0);
        return { wp, x: proj.x, y: proj.y, z: proj.z, visible: proj.visible };
      });
      projectedWaypointsRef.current = projectedWaypoints;

      const drawOrder = [...projectedWaypoints].sort((a, b) => {
        const score = (item: ProjectedWaypointScreen) => {
          if (item.wp.id === inspectedId) return 4;
          if (item.wp.isEnd) return 3;
          if (item.wp.isStart) return 2;
          return 1;
        };
        return score(a) - score(b);
      });

      const pulsePhase = reducedMotion ? 0.35 : (nowMs % 2400) / 2400;

      for (const item of drawOrder) {
        if (!item.visible) continue;
        const { wp, x, y, z } = item;
        const limbAlpha = z < 0.12 ? clamp(z / 0.12, 0.25, 1) : 1;
        const isActive = wp.id === inspectedId;

        ctx.save();
        ctx.globalAlpha = limbAlpha;

        // Active / hovered outer spotlight halo
        if (isActive) {
          ctx.fillStyle = palette.activeHalo;
          ctx.beginPath();
          ctx.arc(x, y, 12.5, 0, Math.PI * 2);
          ctx.fill();
        }

        // Destination breathing sonar beacon
        if (wp.isEnd) {
          const pulseRadius = 5.5 + pulsePhase * 12.5;
          const pulseAlpha = (1 - pulsePhase) * 0.72 * limbAlpha;
          ctx.strokeStyle = palette.endPulse;
          ctx.lineWidth = 1.6;
          ctx.globalAlpha = pulseAlpha;
          ctx.beginPath();
          ctx.arc(x, y, pulseRadius, 0, Math.PI * 2);
          ctx.stroke();

          // Crisp static outer target ring
          ctx.globalAlpha = limbAlpha * 0.88;
          ctx.strokeStyle = palette.endFill;
          ctx.lineWidth = 1.3;
          ctx.beginPath();
          ctx.arc(x, y, isActive ? 9.5 : 7.8, 0, Math.PI * 2);
          ctx.stroke();
        }

        ctx.globalAlpha = limbAlpha;
        const dotR = wp.isEnd ? (isActive ? 5.2 : 4.5) : wp.isStart ? (isActive ? 5 : 4.2) : isActive ? 4.6 : 3.4;
        const fill = wp.isStart ? palette.startFill : wp.isEnd ? palette.endFill : palette.midFill;
        const ring = wp.isStart ? palette.startRing : wp.isEnd ? palette.endRing : palette.midRing;

        ctx.fillStyle = fill;
        ctx.beginPath();
        ctx.arc(x, y, dotR, 0, Math.PI * 2);
        ctx.fill();

        ctx.strokeStyle = ring;
        ctx.lineWidth = wp.isStart || wp.isEnd || isActive ? 1.7 : 1.3;
        ctx.stroke();

        ctx.restore();
      }

      // 6. Crisp collision-free city labels on canvas
      const fontSize = compact ? 10.5 : 11.5;
      ctx.font = `500 ${fontSize}px -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif`;
      ctx.textBaseline = "middle";

      const placedBoxes: LabelBox[] = [];
      // Reserve top-right camera control cluster so labels never hide behind buttons
      placedBoxes.push({
        left: width - 116,
        top: 0,
        right: width,
        bottom: 40,
      });
      // Reserve bottom-left route badge so labels stay clear of the legend strip
      placedBoxes.push({
        left: 0,
        top: height - 36,
        right: Math.min(width, 210),
        bottom: height,
      });

      const labelCandidates = [...projectedWaypoints]
        .filter((item) => item.visible && item.z > 0.06)
        .sort((a, b) => {
          const rank = (item: ProjectedWaypointScreen) => {
            if (item.wp.id === inspectedId) return 0;
            if (item.wp.isEnd) return 1;
            if (item.wp.isStart) return 2;
            return 3 + item.wp.id * 0.01;
          };
          return rank(a) - rank(b);
        });

      const labeledDots: { x: number; y: number }[] = [];

      for (const item of labelCandidates) {
        // Deduplicate spatially identical revisited cities (e.g., LA transit + LA endpoint)
        if (labeledDots.some((d) => Math.hypot(d.x - item.x, d.y - item.y) < 14)) {
          continue;
        }
        const rawLabel = sanitizeDisplay(item.wp.label, maskTarget, target, resolvedIp);
        if (!rawLabel) continue;
        const text = rawLabel.length > 10 ? `${rawLabel.slice(0, 9)}…` : rawLabel;
        const isPriority = item.wp.id === inspectedId || item.wp.isStart || item.wp.isEnd;

        ctx.font = `${isPriority ? 600 : 500} ${fontSize}px -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif`;
        const metrics = ctx.measureText(text);
        const padX = 6;
        const boxW = Math.ceil(metrics.width) + padX * 2;
        const boxH = compact ? 18 : 20;

        // Prefer placing label outward away from globe center so arcs remain uncluttered
        const dxCenter = item.x - cx;
        const dyCenter = item.y - cy;
        const preferRight = dxCenter >= 0;
        const preferTop = dyCenter <= 0;

        const offsets: [number, number][] = [
          [preferRight ? 10 : -boxW - 10, preferTop ? -boxH - 6 : 8],
          [-boxW / 2, preferTop ? -boxH - 10 : 12],
          [preferRight ? 11 : -boxW - 11, -boxH / 2],
          [preferRight ? -boxW - 11 : 11, -boxH / 2],
          [-boxW / 2, preferTop ? 12 : -boxH - 10],
        ];

        let chosen: LabelBox | null = null;
        for (const [ox, oy] of offsets) {
          const left = Math.round(item.x + ox);
          const top = Math.round(item.y + oy);
          const box: LabelBox = { left, top, right: left + boxW, bottom: top + boxH };
          if (box.left < 6 || box.right > width - 6 || box.top < 6 || box.bottom > height - 6) {
            continue;
          }
          if (placedBoxes.some((other) => boxesOverlap(box, other, 4))) {
            continue;
          }
          chosen = box;
          break;
        }

        if (!chosen) continue;
        placedBoxes.push(chosen);
        labeledDots.push({ x: item.x, y: item.y });

        ctx.save();
        ctx.fillStyle = palette.labelBg;
        ctx.strokeStyle = item.wp.id === inspectedId ? palette.arcCoreStart : palette.labelBorder;
        ctx.lineWidth = item.wp.id === inspectedId ? 1.25 : 0.9;
        drawRoundedRect(ctx, chosen.left, chosen.top, boxW, boxH, 6);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = isPriority ? palette.labelStrongText : palette.labelText;
        ctx.fillText(text, chosen.left + padX, chosen.top + boxH * 0.52);
        ctx.restore();
      }
    },
    [arcPolylines, compact, getBaseRadius, inspectedId, isDark, maskTarget, reducedMotion, resolvedIp, route.segments, route.waypoints, size, target, waypointVecs],
  );

  // Animation loop: drives smooth button transitions & subtle destination pulse / comet.
  // Pauses cleanly when scrolled offscreen or when the browser tab is hidden.
  const canAnimate = inViewport && pageVisible;
  useEffect(() => {
    if (!canAnimate) return;
    let rafId = 0;
    let active = true;

    const tick = (now: number) => {
      if (!active) return;

      const anim = animTargetRef.current;
      if (anim) {
        const elapsed = Math.min(1, (now - anim.startTs) / anim.durationMs);
        const eased = 1 - Math.pow(1 - elapsed, 3);
        const nextCam: CameraState = {
          lat: anim.from.lat + (anim.to.lat - anim.from.lat) * eased,
          lng: normalizeLng(anim.from.lng + shortestLngDelta(anim.from.lng, anim.to.lng) * eased),
          zoom: anim.from.zoom + (anim.to.zoom - anim.from.zoom) * eased,
        };
        cameraRef.current = nextCam;
        if (elapsed >= 1) {
          cameraRef.current = anim.to;
          animTargetRef.current = null;
          setCameraUi(anim.to);
        }
      }

      renderFrame(now);

      if (!reducedMotion || animTargetRef.current !== null) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    rafId = window.requestAnimationFrame(tick);
    return () => {
      active = false;
      window.cancelAnimationFrame(rafId);
    };
  }, [canAnimate, reducedMotion, renderFrame]);

  const animateCameraTo = useCallback(
    (targetCam: CameraState) => {
      const clampedTarget: CameraState = {
        lat: clamp(targetCam.lat, MIN_CAMERA_LAT, MAX_CAMERA_LAT),
        lng: normalizeLng(targetCam.lng),
        zoom: Number(clamp(targetCam.zoom, MIN_CAMERA_ZOOM, MAX_CAMERA_ZOOM).toFixed(2)),
      };
      if (reducedMotion || !canAnimate) {
        cameraRef.current = clampedTarget;
        animTargetRef.current = null;
        setCameraUi(clampedTarget);
        if (canAnimate) renderFrame(performance.now());
        return;
      }
      animTargetRef.current = {
        from: { ...cameraRef.current },
        to: clampedTarget,
        startTs: performance.now(),
        durationMs: 240,
      };
      setCameraUi(clampedTarget);
    },
    [canAnimate, reducedMotion, renderFrame],
  );

  const handleZoom = (factor: number) => {
    const cur = animTargetRef.current ? animTargetRef.current.to : cameraRef.current;
    animateCameraTo({ ...cur, zoom: cur.zoom * factor });
  };

  const handleReset = () => {
    animateCameraTo(initialCamera);
    if (pinnedWaypointId !== null) onTogglePinWaypoint(null);
  };

  const hitTestWaypoint = useCallback(
    (clientX: number, clientY: number): GlobeWaypoint | null => {
      const canvas = canvasRef.current;
      if (!canvas) return null;
      const rect = canvas.getBoundingClientRect();
      const x = clientX - rect.left;
      const y = clientY - rect.top;

      let best: { wp: GlobeWaypoint; dist: number } | null = null;
      for (const item of projectedWaypointsRef.current) {
        if (!item.visible) continue;
        const dist = Math.hypot(item.x - x, item.y - y);
        if (dist <= 18) {
          // Prefer endpoint or active waypoint when two waypoints share exact coordinates
          const tieBias = item.wp.isEnd ? -0.5 : 0;
          if (!best || dist + tieBias < best.dist) {
            best = { wp: item.wp, dist: dist + tieBias };
          }
        }
      }
      return best?.wp ?? null;
    },
    [],
  );

  const handlePointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 && e.pointerType === "mouse") return;
    if ((e.target as Element | null)?.closest('[role="toolbar"]')) return;
    animTargetRef.current = null;
    e.currentTarget.setPointerCapture(e.pointerId);
    dragRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      lastX: e.clientX,
      lastY: e.clientY,
      moved: false,
    };
    setDragging(true);
  };

  const handlePointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (drag && drag.pointerId === e.pointerId) {
      const dx = e.clientX - drag.lastX;
      const dy = e.clientY - drag.lastY;
      drag.lastX = e.clientX;
      drag.lastY = e.clientY;
      if (!drag.moved && Math.hypot(e.clientX - drag.startX, e.clientY - drag.startY) > 4) {
        drag.moved = true;
      }
      const radius = Math.max(60, getBaseRadius(size.width, size.height) * cameraRef.current.zoom);
      const degPerPx = 105 / radius;
      const nextCam: CameraState = {
        lat: clamp(cameraRef.current.lat + dy * degPerPx, MIN_CAMERA_LAT, MAX_CAMERA_LAT),
        lng: normalizeLng(cameraRef.current.lng - dx * degPerPx),
        zoom: cameraRef.current.zoom,
      };
      cameraRef.current = nextCam;
      renderFrame(performance.now());
      return;
    }

    if ((e.target as Element | null)?.closest('[role="toolbar"]')) {
      setHoverHit(false);
      if (activeWaypointId !== null) onHoverWaypoint(null);
      return;
    }

    const hit = hitTestWaypoint(e.clientX, e.clientY);
    setHoverHit(hit !== null);
    const nextId = hit ? hit.id : null;
    if (nextId !== activeWaypointId) {
      onHoverWaypoint(nextId);
    }
  };

  const handlePointerUp = (e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== e.pointerId) return;
    const wasDrag = drag.moved;
    dragRef.current = null;
    setDragging(false);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    if (wasDrag) {
      setCameraUi({ ...cameraRef.current });
      return;
    }
    const hit = hitTestWaypoint(e.clientX, e.clientY);
    if (hit) {
      onTogglePinWaypoint(pinnedWaypointId === hit.id ? null : hit.id);
    } else if (pinnedWaypointId !== null) {
      onTogglePinWaypoint(null);
    }
  };

  const handlePointerLeave = () => {
    if (!dragRef.current) {
      setHoverHit(false);
      if (activeWaypointId !== null) onHoverWaypoint(null);
    }
  };

  // Compute floating tooltip screen position from live camera for inspected waypoint
  const inspectedWaypoint =
    inspectedId !== null && inspectedId >= 0 && inspectedId < route.waypoints.length
      ? route.waypoints[inspectedId]
      : null;

  const tooltipLayout = useMemo(() => {
    if (!inspectedWaypoint) return null;
    const cam = cameraRef.current;
    const basis = createCameraBasis(cam.lat, cam.lng);
    const cx = size.width * 0.5;
    const cy = size.height * 0.5;
    const radius = getBaseRadius(size.width, size.height) * cam.zoom;
    const proj = projectVec3(
      waypointVecs[inspectedWaypoint.id],
      basis,
      radius,
      cx,
      cy,
      0,
    );

    const cardW = Math.min(220, size.width - 20);
    const cardH = 84;
    if (!proj.visible) {
      return {
        left: 10,
        top: Math.max(10, size.height - cardH - 10),
        backside: true,
      };
    }

    const preferLeft = proj.x > size.width * 0.54;
    const rawLeft = preferLeft ? proj.x - cardW - 14 : proj.x + 14;
    const rawTop = proj.y - cardH * 0.5;
    return {
      left: Math.round(clamp(rawLeft, 10, Math.max(10, size.width - cardW - 10))),
      top: Math.round(clamp(rawTop, 10, Math.max(10, size.height - cardH - 10))),
      backside: false,
    };
  }, [getBaseRadius, inspectedWaypoint, size.height, size.width, waypointVecs, cameraUi]);

  const palette = isDark ? DARK_PALETTE : LIGHT_PALETTE;
  const firstWp = route.waypoints[0];
  const lastWp = route.waypoints[route.waypoints.length - 1];
  const originName = firstWp ? sanitizeDisplay(firstWp.label, maskTarget, target, resolvedIp) : "";
  const destName = lastWp ? sanitizeDisplay(lastWp.label, maskTarget, target, resolvedIp) : "";
  const routeBadge =
    route.waypoints.length > 1 && originName && destName
      ? `${originName} → ${destName}`
      : originName || "地理定位";

  const canZoomIn = cameraUi.zoom < MAX_CAMERA_ZOOM - 0.01;
  const canZoomOut = cameraUi.zoom > MIN_CAMERA_ZOOM + 0.01;

  return (
    <div
      ref={containerRef}
      role="region"
      aria-label={`去程路由离线地球航线图，共 ${route.waypoints.length} 个地理航点`}
      data-testid="route-trace-globe"
      className={`relative w-full overflow-hidden rounded-xl border border-[var(--border)] select-none ${
        compact ? "h-[220px]" : "h-[260px] sm:h-[300px] lg:h-[340px] xl:h-[380px]"
      }`}
      style={{ background: palette.backdrop }}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerCancel={handlePointerUp}
      onPointerLeave={handlePointerLeave}
    >
      <canvas
        ref={canvasRef}
        aria-label="交互式 3D 路由地球画布，可拖拽旋转视角"
        className={`block h-full w-full touch-none ${
          dragging ? "cursor-grabbing" : hoverHit ? "cursor-pointer" : "cursor-grab"
        }`}
      />

      {/* Top-right lightweight camera controls (no wheel hijack) */}
      <div
        role="toolbar"
        aria-label="地球视角控制"
        className="absolute top-2.5 right-2.5 z-10 flex items-center gap-1 rounded-lg p-1 backdrop-blur-md"
        style={{
          background: palette.controlBg,
          border: `1px solid ${palette.controlBorder}`,
          color: palette.controlText,
        }}
      >
        <button
          type="button"
          aria-label="放大地球视角"
          title="放大"
          disabled={!canZoomIn}
          onClick={() => handleZoom(1.24)}
          className="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md transition hover:bg-black/10 disabled:cursor-not-allowed disabled:opacity-35 [[data-theme=dark]_&]:hover:bg-white/10"
        >
          <Plus size={13} />
        </button>
        <button
          type="button"
          aria-label="缩小地球视角"
          title="缩小"
          disabled={!canZoomOut}
          onClick={() => handleZoom(1 / 1.24)}
          className="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-md transition hover:bg-black/10 disabled:cursor-not-allowed disabled:opacity-35 [[data-theme=dark]_&]:hover:bg-white/10"
        >
          <Minus size={13} />
        </button>
        <span className="h-3.5 w-px opacity-25" style={{ background: palette.controlText }} />
        <button
          type="button"
          aria-label="重置视角"
          title="重置视角"
          onClick={handleReset}
          className="inline-flex h-6 cursor-pointer items-center gap-1 rounded-md px-1.5 text-[11px] font-medium transition hover:bg-black/10 [[data-theme=dark]_&]:hover:bg-white/10"
        >
          <RotateCcw size={11} />
          <span className="hidden sm:inline">重置</span>
        </button>
      </div>

      {/* Bottom-left restrained route badge */}
      <div
        data-testid="globe-route-badge"
        className="pointer-events-none absolute bottom-2.5 left-2.5 z-10 flex max-w-[calc(100%-1.25rem)] items-center gap-1.5 rounded-md px-2 py-1 text-[11px] backdrop-blur-md"
        style={{
          background: palette.controlBg,
          border: `1px solid ${palette.controlBorder}`,
          color: palette.controlText,
        }}
      >
        <span
          className="h-1.5 w-1.5 shrink-0 rounded-full"
          style={{ background: palette.arcCoreStart }}
        />
        <span className="min-w-0 max-w-[180px] truncate font-medium">{routeBadge}</span>
        <span className="shrink-0 opacity-65 tabular-nums">· {route.waypoints.length} 航点</span>
      </div>

      {/* Hover / pinned waypoint info overlay */}
      {!dragging && inspectedWaypoint && tooltipLayout && (
        <div
          role="status"
          data-testid="globe-waypoint-tooltip"
          className="pointer-events-none absolute z-20 max-w-[220px] space-y-1 rounded-lg px-2.5 py-2 text-[11px] shadow-lg backdrop-blur-md transition-[left,top] duration-100"
          style={{
            left: tooltipLayout.left,
            top: tooltipLayout.top,
            background: isDark ? "rgba(13, 22, 36, 0.92)" : "rgba(255, 255, 255, 0.95)",
            border: `1px solid ${isDark ? "rgba(96, 178, 255, 0.34)" : "rgba(37, 125, 224, 0.28)"}`,
            color: "var(--text-primary)",
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <strong className="truncate text-[12px] font-semibold">
              {sanitizeDisplay(inspectedWaypoint.location, maskTarget, target, resolvedIp)}
            </strong>
            <span
              className="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
              style={{
                background: inspectedWaypoint.isStart
                  ? "var(--good-soft)"
                  : inspectedWaypoint.isEnd
                  ? "var(--accent-soft)"
                  : "var(--chip)",
                color: inspectedWaypoint.isStart
                  ? "var(--good-ink)"
                  : inspectedWaypoint.isEnd
                  ? "var(--accent)"
                  : "var(--text-secondary)",
              }}
            >
              {inspectedWaypoint.isStart && inspectedWaypoint.isEnd
                ? "单城"
                : inspectedWaypoint.isStart
                ? "起点"
                : inspectedWaypoint.isEnd
                ? "终点"
                : "途经"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[var(--text-secondary)] tabular-nums">
            <span>{formatHopSpan(inspectedWaypoint.ttls)}</span>
            <span>延迟 {formatLatencyRange(inspectedWaypoint.minRttMs, inspectedWaypoint.maxRttMs)}</span>
            {tooltipLayout.backside && <span className="text-[10px] opacity-75">（背面）</span>}
          </div>
          {(inspectedWaypoint.asns.length > 0 || inspectedWaypoint.isps.length > 0) && (
            <div className="truncate text-[10.5px] text-[var(--text-secondary)]">
              {[
                ...inspectedWaypoint.asns.map((asn) =>
                  sanitizeDisplay(`AS${asn}`, maskTarget, target, resolvedIp),
                ),
                ...inspectedWaypoint.isps.map((isp) =>
                  sanitizeDisplay(isp, maskTarget, target, resolvedIp),
                ),
              ].join(" · ")}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
