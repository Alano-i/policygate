import {
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent,
  type ReactNode,
} from "react";
import { Globe, Focus, MapPin } from "lucide-react";
import { getWorldLandRings, getWorldInlandWaterRings } from "../utils/worldLandData";
import {
  clamp,
  interpolateGreatCircle,
  angularDistanceRad,
  shortestLngDelta,
  normalizeLng,
  type LatLng,
  type CameraState,
} from "../utils/globeProjection";
import {
  cameraFor,
  computeBearingTether,
  flagSrc,
  placeBearings,
  isPinVisible,
  projectFlight,
  intersects,
  type BearingTether,
  type DashboardMap,
} from "../utils/dashboardGeo";
import { computeArcTelemetry, energy, rateLabel, type ExitTraffic } from "../utils/dashboardTraffic";
import { bytes, ms, stripLeadingFlagEmoji } from "../utils/dashboardFormat";

type Context = CanvasRenderingContext2D;
type Frame = {
  w: number;
  h: number;
  cx: number;
  cy: number;
  r: number;
  inset: number;
  dpr: number;
  meter: number[];
  controls: number[];
};
type ColorStops = [number, string][];
let cloudCache: Float32Array | undefined;

// Sample the local coastline mask on the sphere so dots compress toward the horizon.
const rad = Math.PI / 180;
function generator(s: number) {
  return () => (s = (Math.imul(1664525, s) + 1013904223) >>> 0) / 4294967296;
}
function landMask() {
  const c = document.createElement("canvas");
  c.width = 3600;
  c.height = 1800;
  const ctx = c.getContext("2d", { willReadFrequently: true })!;
  for (const [rings, color] of [
    [getWorldLandRings(), "white"],
    [getWorldInlandWaterRings(), "black"],
  ] as const) {
    ctx.fillStyle = color;
    for (const ring of rings) {
      ctx.beginPath();
      ring.forEach(([lon, lat]) => ctx.lineTo((lon + 180) * 10, (90 - lat) * 10));
      ctx.fill();
    }
  }
  const pixels = ctx.getImageData(0, 0, c.width, c.height).data;
  return (lat: number, lng: number) =>
    pixels[(Math.floor((90 - lat) * 10) * 3600 + Math.floor(((lng + 540) % 360) * 10)) * 4] > 120;
}

function grid(ctx: Context, proj: (p: number, a: number) => number[], color: string, spacing: number) {
  ctx.lineWidth = 0.65;
  ctx.strokeStyle = color;
  for (let j = -180; j < 180; j += spacing) {
    for (let k = 0; k < 2; k++) {
      if (k && Math.abs(j) >= 90) continue;
      ctx.beginPath();
      let gap = true;
      for (let t = -180; t <= 180; t += 0.75) {
        if (!k && Math.abs(t) > 90) continue;
        const [x, y, z] = k ? proj(j, t) : proj(t, j);
        if (z > 0) gap ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
        gap = z <= 0;
      }
      ctx.stroke();
    }
  }
}
function glow(ctx: Context, x: number, y: number, r: number, stops: ColorStops) {
  const g = ctx.createRadialGradient(x, y, 0, x, y, r);
  for (const [s, color] of stops) g.addColorStop(s, color);
  ctx.fillStyle = g;
  ctx.fillRect(x - r, y - r, r * 2, r * 2);
}
function dot(ctx: Context, x: number, y: number, r: number, color: string) {
  ctx.beginPath();
  ctx.arc(x, y, r, 0, 2 * Math.PI);
  ctx.fillStyle = color;
  ctx.fill();
}
// Geographic North is +Z. Project every surface sample, POP and flight in
// the same camera basis. Screen Y increases downwards.
function unitVector(lat: number, lng: number) {
  const c = Math.cos(lat * rad);
  return [c * Math.cos(lng * rad), c * Math.sin(lng * rad), Math.sin(lat * rad)];
}
// Everything from this point to hit testing is in local CSS pixels. The
// backing stores alone use device pixels. Leave room for the side controls
// when present, and fit the same circle to the whole scene on narrow screens.
type Layout = Omit<Frame, "cy" | "r">;
function measureLayout(panorama: HTMLElement): Layout | null {
  const scene = panorama.querySelector(".geoScene")!;
  const { left, top, width: w, height: h } = scene.getBoundingClientRect();
  if (!w || !h) return null;
  function bounds(node: Element) {
    const b = node.getBoundingClientRect();
    return [b.left - left, b.top - top, b.right - left, b.bottom - top];
  }
  const rail = bounds(panorama.parentElement!.querySelector(".rail.left")!);
  const inset = rail[1] < h ? rail[2] + 10 : 0;
  return {
    w,
    h,
    cx: w / 2,
    inset,
    dpr: window.devicePixelRatio,
    meter: bounds(panorama.querySelector(".ping")!),
    controls: bounds(panorama.querySelector(".switch")!),
  };
}
function sameBox(a: number[], b: number[]) {
  return a.length === b.length && a.every((v, i) => Math.abs(v - b[i]) < 0.1);
}
function sameLayout(a: Layout | null, b: Layout | null) {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    Math.abs(a.w - b.w) < 0.1 &&
    Math.abs(a.h - b.h) < 0.1 &&
    Math.abs(a.cx - b.cx) < 0.1 &&
    Math.abs(a.inset - b.inset) < 0.1 &&
    a.dpr === b.dpr &&
    sameBox(a.meter, b.meter) &&
    sameBox(a.controls, b.controls)
  );
}
function projectionFrame(layout: Layout, zoom: number): Frame {
  const { w, h, cx, inset } = layout;
  const space = cx - inset,
    side = Math.min(w, h);
  const railPad = w < 580 ? 0 : clamp((space - 440) * 0.25, 0, 56);
  const globalR = Math.min((w < 580 ? 0.66 : 0.79) * side, space * 0.98 - railPad, 660);
  const focusR = Math.min(0.89 * side, space - railPad * 0.5, 720);
  const r = globalR + (focusR - globalR) * zoom;
  const globalY = w < 580 ? globalR + 32 : Math.max(globalR + 42, 0.51 * h + 0.43 * globalR);
  const cy = globalY * (1 - zoom) + 0.58 * h * zoom;
  return { ...layout, r, cy };
}
function cameraBasis({ lat, lng }: LatLng) {
  const a = lat * rad,
    b = lng * rad;
  const sa = Math.sin(a),
    ca = Math.cos(a),
    sin = Math.sin(b),
    cos = Math.cos(b);
  return [-sin, cos, 0, sa * cos, sa * sin, -ca, ca * cos, ca * sin, sa];
}
function project([x, y, z]: number[], camera: Frame, m: number[]) {
  const u = x * m[0] + y * m[1],
    v = x * m[3] + y * m[4] + z * m[5],
    depth = x * m[6] + y * m[7] + z * m[8];
  const scale = camera.r;
  return [camera.cx + scale * u, camera.cy + scale * v, depth];
}
function greatCircle(from: LatLng, to: LatLng) {
  const angle = angularDistanceRad(from, to);
  if (angle < 1e-6) return [];
  const crest = Math.min(0.031, 0.015 + 0.009 * angle);
  return interpolateGreatCircle(from, to, Math.max(40, Math.ceil(angle * 102)), 0).map(({ lat, lng, t }) => ({
    lat,
    lng,
    lift: crest * Math.sin(Math.PI * t) ** 2,
  }));
}
// Precompute the geographic samples once. During drag the rasterizer only
// needs dot products, the hidden hemisphere test and a tiny coverage kernel.
function surfaceCloud() {
  const land = landMask(),
    rng = generator(914),
    data: number[] = [];
  function add(p: number, a: number, r: number, alpha: number, type: number) {
    data.push(...unitVector(p, a), r, alpha, type);
  }
  for (let lat = -89; lat < 89; lat += 0.36) {
    const step = 0.36 / Math.cos(lat * rad);
    for (let lon = -180; lon < 180; lon += step) {
      const j = rng();
      if (land(lat, lon)) {
        add(lat, lon, 1.06 + 0.16 * j, Math.min(0.98, 0.36 + 0.5 * j + Math.sin(lon * rad * 14) * 0.13), 0);
        if (j > 0.962) add(lat, lon, 0.7, 0.97, 3);
      } else if (j < 0.24) add(lat, lon, 0.53, 0.4, 1);
    }
  }
  for (const ring of getWorldLandRings()) {
    for (let i = 1; i < ring.length; i++) {
      const [x1, y1] = ring[i - 1],
        [x2, y2] = ring[i];
      if (Math.abs(x1 - x2) > 180) continue;
      for (let t = 0; t < 1; t += 0.24) add(y1 + t * (y2 - y1), x1 + t * (x2 - x1), 0.54, 0.58, 2);
    }
  }
  return new Float32Array(data);
}
function pointLayer() {
  const verts = (cloudCache ??= surfaceCloud());
  const plate = document.createElement("canvas");
  const pctx = plate.getContext("2d")!;
  const cold = [
    [79, 173, 255, 1],
    [24, 117, 208, 1],
    [121, 202, 255, 1],
    [159, 231, 255, 1],
  ];
  const day = [
    [62, 124, 196, 1],
    [109, 167, 231, 0.65],
    [45, 114, 191, 0.77],
    [245, 253, 255, 0.88],
  ];
  let img: ImageData;
  return function draw(ctx: Context, { r, cx, cy }: Frame, basis: number[], dark: boolean, dpr: number) {
    const { width: w, height: h } = ctx.canvas;
    if (img?.width !== w || img.height !== h) {
      plate.width = w;
      plate.height = h;
      img = pctx.createImageData(w, h);
    }
    const out = img.data,
      palette = dark ? cold : day;
    out.fill(0);
    const [ax, ay, , bx, by, bz, fx, fy, fz] = basis;
    const s = r * dpr,
      x0 = cx * dpr,
      y0 = cy * dpr,
      dotScale = dpr * Math.max(0.53, r / 418);
    for (let i = 0; i < verts.length; i += 6) {
      const x = verts[i],
        y = verts[i + 1],
        z = verts[i + 2],
        depth = fx * x + fy * y + fz * z;
      if (depth < 0) continue;
      const v = y0 + s * (bx * x + by * y + bz * z) - 0.5;
      if (v > h + 5 || v < -5) continue;
      const u = x0 + s * (ax * x + ay * y) - 0.5;
      const type = verts[i + 5],
        col = palette[type];
      const radius = verts[i + 3] * dotScale * (type === 0 ? Math.max(0.32, Math.sqrt(depth)) : 1);
      const scale = verts[i + 4] * 255 * col[3];
      const edge = (radius + 0.5) ** 2,
        inv = 0.5 / Math.max(0.5, radius);
      const start = Math.max(0, Math.ceil(u - radius - 0.5)),
        end = Math.min(w - 1, u + radius + 0.5);
      for (let j = Math.max(0, Math.ceil(v - radius - 0.5)); j <= Math.min(h - 1, v + radius + 0.5); j++) {
        const row = edge - (j - v) ** 2;
        for (let k = start; k <= end; k++) {
          const a = scale * Math.min(1, (row - (k - u) ** 2) * inv),
            idx = (j * w + k) * 4;
          if (a <= 0 || (type !== 3 && a <= out[idx + 3])) continue;
          if (type === 3 && a < out[idx + 3] && a < 80) continue;
          out[idx] = col[0];
          out[idx + 1] = col[1];
          out[idx + 2] = col[2];
          out[idx + 3] = a;
        }
      }
    }
    pctx.putImageData(img, 0, 0);
    ctx.drawImage(plate, 0, 0, w / dpr, h / dpr);
  };
}
function sky(ctx: Context, dark: boolean, { cx, cy, r, w, h }: Frame) {
  const scale = r / 418;
  const rng = generator(720);
  const haze: ColorStops = dark
    ? [
        [0, "#00285e"],
        [0.73, "#064696"],
        [0.79, "#092558"],
        [0.89, "#07193886"],
        [1, "#00081000"],
      ]
    : [
        [0, "#6eaeff"],
        [0.66, "#7cbcff"],
        [0.74, "#b6d9ff"],
        [0.85, "#d5e8ff85"],
        [1, "#deeeff00"],
      ];
  glow(ctx, cx, cy, r * 1.37, haze);
  for (let i = 0; i < (w * h) / 600; i++) {
    const x = rng() * w,
      y = rng() * h,
      size = rng() ** 6;
    if ((x - cx) ** 2 + (y - cy) ** 2 < r * r) continue;
    if (size > 0.92 && dark)
      glow(ctx, x, y, 6, [
        [0, "#418fff60"],
        [1, "#0c3f9200"],
      ]);
    dot(ctx, x, y, 0.25 + size * 0.65, dark ? (size > 0.6 ? "#b2d9ffaa" : "#77b3ec66") : "#76aff550");
  }
  for (const [ra, rb, rot] of [
    [695, 245, -0.47],
    [610, 295, 0.55],
    [650, 287, -0.61],
  ]) {
    ctx.beginPath();
    ctx.ellipse(cx, cy - 75 * scale, ra * scale, rb * scale, rot, 0, 2 * Math.PI);
    ctx.strokeStyle = dark ? "#579bf835" : "#739ed333";
    ctx.lineWidth = 0.8;
    ctx.stroke();
  }
  for (let i = -90; i < 90; i++) {
    const maj = i % 10 === 0;
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(i * rad);
    ctx.fillStyle = dark ? (maj ? "#66bcff95" : "#69aaff55") : maj ? "#4797e6ab" : "#599aea75";
    ctx.fillRect(0, -r - 20 * scale, maj ? 1.2 : 0.75, maj ? 7 * scale : 3 * scale);
    ctx.restore();
  }
}
function globeCanvas(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext("2d")!;
  const cloud = pointLayer();
  const backdrop = document.createElement("canvas"),
    base = backdrop.getContext("2d")!;
  let lastKey = "";
  function shading(camera: Frame, dark: boolean) {
    const { cx, cy, r, w, h, dpr } = camera;
    const key = [w, h, cx, cy, r, dark, dpr].join();
    if (lastKey === key) return;
    lastKey = key;
    const width = Math.round(w * dpr),
      height = Math.round(h * dpr);
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = backdrop.width = width;
      canvas.height = backdrop.height = height;
    }
    // A fractional CSS box can round differently on each axis. Keep the
    // bitmap pitch exactly 1/dpr even at fractional browser zoom.
    canvas.style.width = width / dpr + "px";
    canvas.style.height = height / dpr + "px";
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    base.setTransform(dpr, 0, 0, dpr, 0, 0);
    base.clearRect(0, 0, width / dpr, height / dpr);
    sky(base, dark, camera);
    base.save();
    base.beginPath();
    base.arc(cx, cy, r, 0, 2 * Math.PI);
    base.lineWidth = dark ? 2.8 : 3.6;
    base.strokeStyle = dark ? "#7acfff" : "#ffffff";
    base.shadowColor = dark ? "#1b85ff" : "#529af7";
    base.shadowBlur = 11 * dpr;
    for (let i = 0; i < (dark ? 4 : 2); i++) base.stroke();
    base.shadowBlur = 0;
    base.clip();
    const ocean: ColorStops = dark
      ? [
          [0, "#030c1a"],
          [0.48, "#031124"],
          [0.74, "#051d42"],
          [0.9, "#072b5a"],
          [0.97, "#1057a9"],
          [0.994, "#228aff"],
          [1, "#9eeaff"],
        ]
      : [
          [0, "#f7fbff"],
          [0.32, "#ecf6ff"],
          [0.65, "#d2e9ff"],
          [0.85, "#acd5ff"],
          [0.95, "#97caff"],
          [0.992, "#cbf0ff"],
          [1, "#ffffff"],
        ];
    glow(base, cx, cy, r, ocean);
    glow(
      base,
      cx - r * 0.26,
      cy - r * 0.87,
      r * 0.82,
      dark
        ? [
            [0, "#096bd47c"],
            [1, "#072c5800"],
          ]
        : [
            [0, "#fcffffbe"],
            [0.8, "#efffff1a"],
            [1, "#edfbff00"],
          ],
    );
    base.restore();
  }
  return function render(camera: Frame, basis: number[], dark: boolean) {
    const { cx, cy, r, dpr } = camera;
    shading(camera, dark);
    ctx.clearRect(0, 0, canvas.width / dpr, canvas.height / dpr);
    ctx.drawImage(backdrop, 0, 0, canvas.width / dpr, canvas.height / dpr);
    ctx.save();
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, 2 * Math.PI);
    ctx.clip();
    grid(ctx, (p, a) => project(unitVector(p, a), camera, basis), dark ? "#5ba5ff4a" : "#569ae35c", 10);
    cloud(ctx, camera, basis, dark, dpr);
    ctx.restore();
    ctx.save();
    ctx.translate(cx - r * 0.25, cy - r * Math.sqrt(1 - 0.25 * 0.25));
    ctx.rotate(-0.25);
    ctx.scale(r / 418, r / 418);
    ctx.globalCompositeOperation = dark ? "lighter" : "screen";
    glow(ctx, 0, 0, 75, [
      [0, "#8df6ff80"],
      [0.18, "#289aff45"],
      [1, "#2453f500"],
    ]);
    ctx.scale(1, 0.08);
    glow(ctx, 0, 0, 114, [
      [0, "#f6ffffb0"],
      [0.45, "#178aff40"],
      [1, "#108aff00"],
    ]);
    ctx.restore();
  };
}

interface GlobeProps {
  map: DashboardMap;
  traffic: Map<string, ExitTraffic>;
  revealRef: React.RefObject<(id: string) => void>;
  dark: boolean;
  paused: boolean;
  highlight: string;
  showOriginSetup: boolean;
  onHover: (id: string) => void;
  onSelect: (id: string) => void;
  children: ReactNode;
}

function labelPosition(
  name: string,
  x: number,
  y: number,
  local: boolean,
  frame: Frame,
  taken: number[][],
  scale: number,
  textScale: number,
  live: boolean,
) {
  const width = Math.max(live ? 140 : 62, Array.from(name).length * 17 + 6) * textScale,
    half = (local ? 13 : live ? (frame.w < 580 ? 28 : 32) : 23) * textScale;
  const choices = [
    [52, 32],
    [-52, -36],
    [50, -36],
    [-50, 36],
    [38, 0],
    [-38, 0],
    [54, 69],
    [-54, -69],
    [28, 54],
    [-28, 54],
    [22, -75],
    [-22, -75],
    [84, -42],
    [-84, 42],
  ];
  if (local) choices.unshift([-62, -57], [-32, -65], [-18, -69]);
  for (const [dx, dy] of choices) {
    const sign = Math.sign(dx),
      tx = dx + sign * 8;
    const l = x + tx * scale,
      mid = y + dy * scale;
    const box = [l + (sign < 0 ? -width : 0), mid - half, l + (sign > 0 ? width : 0), mid + half];
    if (
      box[0] < frame.inset + 1 ||
      box[2] > frame.w - frame.inset - 1 ||
      box[1] < 1 ||
      box[3] > frame.h * 0.94 ||
      taken.some((b) => intersects(box, b))
    )
      continue;
    taken.push(box);
    return {
      path: `M0 0L${sign * Math.min(Math.abs(dx) - 10, Math.abs(dy) * 0.88)} ${dy}H${dx}`,
      transform: `translate(${tx} ${dy}) scale(${textScale / scale})`,
      anchor: sign < 0 ? "end" : "start",
    } as const;
  }
  // When both sides are occupied (often between the gateway and the
  // readout), fit a centred label above or below the point.
  const margin = frame.inset + width / 2 + 4;
  if (margin > frame.cx) return;
  for (const dy of [1, -1, -1.55, 1.55, -2, -2.6, -3]) {
    const offset = dy * (half + (frame.w < 580 ? 18 : 28) * scale);
    for (const shift of [0, -1 / 6, 1 / 6, -1 / 3, 1 / 3, -0.5, 0.5]) {
      const mid = clamp(x + shift * width, margin, frame.w - margin);
      const box = [mid - width / 2, y + offset - half, mid + width / 2, y + offset + half];
      if (box[1] < 2 || box[3] > frame.h * 0.94 || taken.some((b) => intersects(box, b))) continue;
      taken.push(box);
      const tx = (mid - x) / scale;
      return {
        path: `M0 0L${tx} ${(offset - Math.sign(dy) * half) / scale}`,
        transform: `translate(${tx} ${offset / scale}) scale(${textScale / scale})`,
        anchor: "middle",
      } as const;
    }
  }
}

function line(points: number[][]) {
  return points.map(([x, y], i) => (i ? "L" : "M") + x.toFixed(2) + " " + y.toFixed(2)).join("");
}

// A single dashed stroke repeats at exactly 1/n of the projected path.
// Keep the animation period fixed and change playback speed without seeking.
function Beam({
  d,
  direction,
  count,
  speed,
  quiet,
  length,
}: {
  d: string;
  direction: "down" | "up";
  count: number;
  speed: number;
  quiet: boolean;
  length: number;
}) {
  const ref = useRef<SVGGElement>(null);
  const down = direction === "down";
  useLayoutEffect(() => {
    const animations = ref.current!.getAnimations({ subtree: true }).filter(
      (a) => a instanceof CSSAnimation && a.animationName === "pgd-comet",
    );
    // The last path is the persistent head. Newly mounted tails inherit its phase.
    const head = animations[animations.length - 1];
    for (const a of animations) {
      if (a !== head && a.startTime == null) {
        a.playbackRate = head.playbackRate;
        if (head.startTime != null) a.startTime = head.startTime;
        else a.currentTime = head.currentTime;
      }
      a.updatePlaybackRate(speed);
    }
  }, [speed, quiet]);
  const segments = quiet ? [0.01] : [1, 0.58, 0.24, 0.01];
  return (
    <g
      ref={ref}
      className={"trail" + (quiet ? " keepAlive" : "")}
      data-direction={direction}
      data-particles={count}
    >
      {segments.map((fraction) => {
        const size = length * fraction * (down ? 1 : 0.55);
        return (
          <path
            key={fraction}
            d={d}
            className="spark"
            pathLength={100}
            strokeWidth={quiet ? 3.4 : (down ? 4.6 : 3) * (1 - 0.4 * fraction)}
            opacity={1 - Math.sqrt(fraction) * 0.74}
            strokeDasharray={size + " " + (100 / count - size)}
            style={{ "--pgd-tail": (down ? 0 : size) + "px" } as React.CSSProperties}
          />
        );
      })}
    </g>
  );
}

type Arc = ReturnType<typeof computeArcTelemetry>;
function Beacon({ arc, local, power, warn }: { arc: Arc; local: boolean; power: number; warn: boolean }) {
  const tier = local ? (power > 0 ? 1 : 0) : arc.tier;
  const wave = useRef<SVGCircleElement>(null);
  useLayoutEffect(() => {
    for (const animation of wave.current?.getAnimations() ?? []) {
      animation.updatePlaybackRate(0.6 + 0.4 * power);
    }
  }, [tier, power]);
  return (
    <>
      <circle r={15} fill="transparent" />
      {local && <circle className="coreGlow" r={15 + power * 8} opacity={0.13 + power * 0.32} />}
      {tier > 0 && (
        <g className="orbits" fill="none" stroke={warn ? "var(--pgd-amber)" : "var(--pgd-line)"}>
          <circle className="innerRing" r={10} strokeWidth={1.25} />
          {tier > 1 && (
            <>
              <circle r={15} opacity={0.64} strokeWidth={0.8} />
              <circle r={17} opacity={0.86} strokeWidth={2.8} strokeDasharray="0.9 3.55" />
            </>
          )}
          {tier === 3 && <circle className="ripple" ref={wave} r={18} strokeWidth={0.85} />}
        </g>
      )}
      <circle r={local ? 6 : tier ? 5 : 3.6} stroke="white" strokeWidth={1.6} className="lamp" />
    </>
  );
}

type Anchor = { id: string; x: number; y: number; bearing: boolean };
type ChipSize = { w: number; h: number };

function hudPosition({ x, y }: Anchor, frame: Frame, endpoint: number[], chip?: number[]) {
  const { w, h, inset, meter, controls } = frame;
  const compact = w < 580;
  const width = Math.min(compact ? 230 : 278, w - 2 * inset - 12);
  const height = compact ? 100 : 126;
  const gap = compact ? 10 : 22;
  const xs = [
    endpoint[2] + gap,
    endpoint[0] - gap - width,
    x + gap,
    x - gap - width,
    x - width / 2,
    inset + 6,
    w - inset - width - 6,
  ];
  const ys = [y - height / 2, y + (chip ? 30 : gap), y - height - gap, 6, meter[1] - height - 6];
  let best = Infinity,
    left = inset + 6,
    top = 6;
  for (const tx of xs)
    for (const ty of ys) {
      const l = clamp(tx, inset + 6, w - inset - width - 6);
      const t = clamp(ty, 6, h * 0.86 - height - 6);
      const box = [l - 5, t - 5, l + width + 5, t + height + 5];
      if (intersects(box, meter) || intersects(box, controls)) continue;
      const score =
        Math.hypot(l + width / 2 - x, (t + height / 2 - y) * (chip ? 1.7 : 1)) +
        (intersects(box, chip ?? [x - 12, y - 12, x + 12, y + 12]) ? 2000 : 0) +
        (intersects(box, endpoint) ? 1000 : 0) +
        (chip && (l - x) * (endpoint[0] - x) < 0 ? 200 : 0);
      if (score < best) {
        best = score;
        left = l;
        top = t;
      }
    }
  return { left, top, width, height };
}

function FlightLayer({
  map,
  frame,
  view,
  highlight,
  traffic,
  revealRef,
  onReveal,
  onHover,
  onSelect,
  located,
}: Pick<GlobeProps, "map" | "highlight" | "traffic" | "revealRef" | "onHover" | "onSelect"> & {
  frame: Frame;
  view: LatLng;
  located: string;
  onReveal: (id: string, point: LatLng) => void;
}) {
  const [anchor, setAnchor] = useState<Anchor>();
  const bearingNodes = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [chipSizes, setChipSizes] = useState<Record<string, ChipSize>>({});
  const places = useMemo(() => {
    const pins = map.pops.flatMap((p, i) =>
      p.point
        ? [
            {
              ...p,
              point: p.point,
              name: stripLeadingFlagEmoji(p.name),
              tone: p.primary ? "primary" : "alt" + (i % 2),
              samples: map.origin ? greatCircle(map.origin, p.point) : [],
            },
          ]
        : [],
    );
    if (map.origin)
      pins.unshift({
        id: "gateway",
        point: map.origin,
        code: "",
        name: "本地网关",
        primary: false,
        nodes: [],
        tone: "local",
        samples: [],
      });
    return pins;
  }, [map]);
  const { w, h, r, cx, cy, meter, controls } = frame;
  const scale = Math.min(1.15, Math.max(0.55, r / 418)),
    textScale = Math.max(0.72, scale);
  const projected = useMemo(
    () =>
      places.map((p) => {
        const route = projectFlight(p.samples, p.point, view, frame);
        const { x, y } = route,
          pad = 17 * scale;
        const box = [x - pad, y - pad, x + pad, y + pad];
        const visible = isPinVisible(route, frame);
        return { ...p, ...route, visible, box, d: line(route.front) };
      }),
    [places, frame, view],
  );
  const routes = projected.map((p) => {
    const live = traffic.get(p.id);
    return { ...p, live, arc: computeArcTelemetry(live) };
  });
  const pins = routes.filter((p) => p.visible);
  const hidden = routes
    .filter((p) => !p.visible && p.id !== "gateway")
    .sort((a, b) => Number(b.primary) - Number(a.primary) || Number(!!b.live) - Number(!!a.live));
  const taken = [meter, controls, ...pins.map((p) => p.box)];
  const markers = placeBearings(hidden, frame, taken);
  const markerKey = markers
    .map(({ id }) => {
      const p = hidden.find((item) => item.id === id);
      const val = p?.live
        ? p.live.totalBps >= 1024
          ? bytes(p.live.totalBps, true)
          : rateLabel(p.live)
        : ms(p?.delay);
      return `${id}:${p?.name ?? ""}:${val}`;
    })
    .join("|");
  useLayoutEffect(() => {
    setChipSizes((prev) => {
      let changed = false;
      const next: Record<string, ChipSize> = {};
      for (const { id } of markers) {
        const el = bearingNodes.current.get(id);
        if (!el) continue;
        const measured = { w: el.offsetWidth, h: el.offsetHeight };
        if (!measured.w || !measured.h) continue;
        next[id] = measured;
        const old = prev[id];
        if (!old || Math.abs(old.w - measured.w) > 0.5 || Math.abs(old.h - measured.h) > 0.5) changed = true;
      }
      if (!changed && Object.keys(prev).length === Object.keys(next).length) return prev;
      return next;
    });
  }, [markerKey, w < 580]);
  useImperativeHandle(revealRef, () => (id: string) => {
    const p = hidden.find((p) => p.id === id);
    if (p) onReveal(id, p.point);
  });

  const events = (id: string, bearing = false) => ({
    "data-route": id,
    onMouseEnter: (e: React.MouseEvent) => {
      onHover(id);
      const rect = e.currentTarget.closest(".flight")!.getBoundingClientRect();
      setAnchor({ id, x: e.clientX - rect.left, y: e.clientY - rect.top, bearing });
    },
    onMouseLeave: () => {
      onHover("");
      setAnchor(undefined);
    },
  });
  const emphasis = (id: string) =>
    !highlight || highlight === "gateway"
      ? id === located
        ? " focused"
        : ""
      : id === highlight || id === "gateway"
        ? " focused"
        : " faded";
  const total = [...traffic.values()].reduce((sum, s) => sum + s.smooth.totalBps, 0);
  const ghost = hidden.find((p) => p.id === highlight);
  const continuation = ghost && ghost.z < 0 ? line(ghost.back) : "";
  const hud =
    anchor && highlight === anchor.id && highlight !== "gateway"
      ? routes.find((p) => p.id === highlight)
      : undefined;
  const flag = hud && flagSrc(hud.code);
  const defaultChipH = w < 580 ? 23 : 26;
  const resolvedBoxes = markers.map((m) => {
    const measured = chipSizes[m.id];
    const cw = measured?.w ?? Math.min(m.width, w < 580 ? 104 : 114);
    const ch = measured?.h ?? defaultChipH;
    return {
      id: m.id,
      size: { w: cw, h: ch },
      box: [m.x - cw / 2 - 2, m.y - ch / 2 - 2, m.x + cw / 2 + 2, m.y + ch / 2 + 2],
    };
  });
  const tethers = markers
    .map((m, idx) => {
      const p = hidden.find((item) => item.id === m.id)!;
      const otherBoxes = resolvedBoxes.filter((_, j) => j !== idx).map((item) => item.box);
      const geom = computeBearingTether(m, p.theta, frame, resolvedBoxes[idx].size, otherBoxes);
      return geom ? { id: m.id, tone: p.tone, ...geom } : null;
    })
    .filter((item): item is BearingTether & { id: string; tone: string } => !!item);
  for (const { box } of markers) taken.push(box);
  for (const { front } of routes) {
    for (const [x, y] of front) taken.push([x - 5, y - 5, x + 5, y + 5]);
  }
  return (
    <div className="flight">
      <svg width="100%" height="100%" viewBox={`0 0 ${w} ${h}`}>
        <defs>
          <clipPath id="pgd-hemisphere">
            <circle cx={cx} cy={cy} r={r} />
          </clipPath>
        </defs>
        <circle className="earth-disc" cx={cx} cy={cy} r={r} fill="transparent" />
        <g clipPath="url(#pgd-hemisphere)" fill="none" strokeLinecap="round" strokeLinejoin="round">
          {routes.map(({ d, id, tone, arc, samples }) => {
            if (!d) return null;
            const length = Math.max(5, 15 - samples.length * 0.045);
            return (
              <g
                key={id}
                {...events(id)}
                onClick={() => onSelect(id)}
                data-tone={tone}
                className={"flightPath" + emphasis(id)}
                stroke="var(--pgd-line)"
              >
                <path d={d} stroke="transparent" strokeWidth={14} pointerEvents="stroke" />
                <path d={d} className="airglow" strokeWidth={arc.width * 3.5} opacity={arc.glow} />
                <path d={d} className="arc" strokeWidth={arc.width} opacity={arc.opacity} />
                {arc.core > 0 && (
                  <path d={d} stroke="white" strokeWidth={1.1} opacity={arc.core} pointerEvents="none" />
                )}
                {arc.down > 0 && (
                  <Beam
                    d={d}
                    direction="down"
                    count={arc.down}
                    speed={arc.speed}
                    quiet={arc.keepAlive}
                    length={length}
                  />
                )}
                {arc.up > 0 && (
                  <Beam
                    d={d}
                    direction="up"
                    count={arc.up}
                    speed={arc.speed * 1.17}
                    quiet={false}
                    length={length}
                  />
                )}
              </g>
            );
          })}
        </g>
        {ghost && (
          <g
            className="ghost"
            data-tone={ghost.tone}
            stroke="var(--pgd-line)"
            fill="none"
            pointerEvents="none"
          >
            {continuation && (
              <>
                <path
                  d={continuation}
                  stroke="var(--pgd-bg)"
                  strokeWidth={3}
                  strokeDasharray="4 5"
                  opacity={0.42}
                />
                <path d={continuation} strokeWidth={1.7} strokeDasharray="4 5" opacity={0.42} />
              </>
            )}
            <g className="reticle" transform={`translate(${ghost.x} ${ghost.y})`}>
              <circle r={10} strokeDasharray="3 3" />
              <path d="M-15 0h10 M5 0h10 M0 -15v10 M0 5v10" />
              <circle r={2} fill="var(--pgd-line)" />
            </g>
          </g>
        )}
        {tethers.length > 0 && (
          <g className="bearingTethers" pointerEvents="none">
            {tethers.map((t, idx) => (
              <g
                key={t.id}
                className={"bearingTether" + emphasis(t.id)}
                data-tone={t.tone}
                data-bearing-tether={t.id}
              >
                {t.d && (
                  <>
                    <defs>
                      <linearGradient
                        id={`pgd-tether-${idx}`}
                        data-tone={t.tone}
                        gradientUnits="userSpaceOnUse"
                        x1={t.ax}
                        y1={t.ay}
                        x2={t.ex}
                        y2={t.ey}
                      >
                        <stop offset="0%" stopColor="var(--pgd-line)" stopOpacity="0.95" />
                        <stop offset="50%" stopColor="var(--pgd-line)" stopOpacity="0.68" />
                        <stop offset="100%" stopColor="var(--pgd-line)" stopOpacity="0.36" />
                      </linearGradient>
                    </defs>
                    <path
                      className="tetherGlow"
                      d={t.d}
                      fill="none"
                      stroke={`url(#pgd-tether-${idx})`}
                      strokeWidth={3}
                      strokeLinecap="round"
                    />
                    <path
                      className="tetherLine"
                      d={t.d}
                      fill="none"
                      stroke={`url(#pgd-tether-${idx})`}
                      strokeWidth={1}
                      strokeLinecap="round"
                    />
                  </>
                )}
                <circle className="tetherHalo" cx={t.ax} cy={t.ay} r={5.4} fill="var(--pgd-line)" />
                <circle
                  className="tetherRing"
                  cx={t.ax}
                  cy={t.ay}
                  r={4.2}
                  fill="none"
                  stroke="var(--pgd-line)"
                  strokeWidth={0.75}
                />
                <circle className="tetherDot" cx={t.ax} cy={t.ay} r={2.5} fill="var(--pgd-line)" />
                <circle className="tetherCore" cx={t.ax} cy={t.ay} r={0.95} fill="#ffffff" />
              </g>
            ))}
          </g>
        )}
        {pins
          .map(({ id, x, y, z, name, tone, delay, live, arc, nodes }) => {
            const local = id === "gateway";
            const label = labelPosition(name, x, y, local, frame, taken, scale, textScale, !!live);
            const power = energy(local ? total : (live?.smooth.totalBps ?? 0));
            const warn = (delay ?? 0) >= 300 || nodes.some((n) => !n.alive && n.last_tested_at);
            return (
              <g
                key={id}
                {...events(id)}
                onClick={() => onSelect(id)}
                className={"geoTag" + emphasis(id)}
                data-tone={tone}
                data-depth={z}
                role="button"
                aria-label={name}
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(id);
                  }
                }}
                transform={`translate(${x} ${y}) scale(${scale})`}
                fill="var(--pgd-line)"
              >
                <Beacon arc={arc} local={local} power={power} warn={warn} />
                {label && (
                  <>
                    <path className="leader" d={label.path} stroke="var(--pgd-leader)" fill="none" />
                    <g className="annotation" transform={label.transform} textAnchor={label.anchor}>
                      <text className="cityName" y={local ? 5 : live ? -10 : -1}>
                        {name}
                      </text>
                      {!local && (
                        <text className="cityVal" y={live ? 9 : 19}>
                          {ms(delay)}
                        </text>
                      )}
                      {live && (
                        <text className="cityRate" y={27}>
                          {rateLabel(live, true)}
                        </text>
                      )}
                    </g>
                  </>
                )}
              </g>
            );
          })
          .reverse()}
      </svg>
      {markers.map(({ id, x, y, width }) => {
        const p = hidden.find((item) => item.id === id)!;
        const metric = p.live
          ? p.live.totalBps >= 1024
            ? bytes(p.live.totalBps, true)
            : rateLabel(p.live)
          : ms(p.delay);
        return (
          <button
            key={id}
            ref={(node) => {
              if (node) bearingNodes.current.set(id, node);
              else bearingNodes.current.delete(id);
            }}
            {...events(id, true)}
            className={"bearing" + emphasis(id)}
            data-tone={p.tone}
            style={{ left: x, top: y, maxWidth: width }}
            onClick={() => {
              setAnchor(undefined);
              onReveal(id, p.point);
            }}
          >
            {p.live && <i className="bearingPulse" aria-hidden="true" />}
            <span className="bearingGlyph" aria-hidden="true">
              <svg
                className="bearingArrow"
                viewBox="0 0 12 12"
                width="11"
                height="11"
                style={{ transform: `rotate(${p.theta}rad)` }}
              >
                <path
                  d="M2.15 6h7.15"
                  stroke="currentColor"
                  strokeWidth="1.25"
                  strokeLinecap="round"
                  opacity="0.82"
                />
                <path
                  d="M5.75 2.75 9.75 6 5.75 9.25"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.35"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </span>
            <b className="bearingName">{p.name}</b>
            <span className="bearingSep" aria-hidden="true" />
            <span className="bearingVal">{metric}</span>
          </button>
        );
      })}
      {anchor && hud && (
        <div
          role="tooltip"
          className="routeHud"
          data-tone={hud.tone}
          style={hudPosition(anchor, frame, hud.box, markers.find((m) => m.id === hud.id)?.box)}
        >
          <div>
            {flag ? <img className="flag" src={flag} alt="" /> : hud.code}
            <b>{hud.name}</b>
            {hud.primary && <small>主力</small>}
            <span>{ms(hud.delay)}</span>
          </div>
          {hud.live ? (
            <>
              <div className="hudRates">
                <span>↓ {bytes(hud.live.downBps, true)}</span>
                <span>↑ {bytes(hud.live.upBps, true)}</span>
                <span>{hud.live.activeConns} 连接</span>
              </div>
              <div className="hudHosts">{hud.live.topHosts.slice(0, 2).join(" · ")}</div>
            </>
          ) : (
            <div className="hudHosts">当前静默待机 · 0 条活跃连接</div>
          )}
          <small>{anchor.bearing ? "点击平滑旋转至正面" : "点击查看出口详情与连接"}</small>
        </div>
      )}
    </div>
  );
}

type Drag = { pointer: number; x: number; y: number; start: CameraState; drag: boolean };
export function DashboardGlobe({ map, paused, dark, showOriginSetup, children, ...events }: GlobeProps) {
  const root = useRef<HTMLDivElement>(null),
    canvas = useRef<HTMLCanvasElement>(null);
  const painter = useRef<ReturnType<typeof globeCanvas>>();
  const gesture = useRef<Drag>(),
    animation = useRef(0),
    blockClick = useRef(false);
  const [layout, setLayout] = useState<Layout | null>(null);
  const [located, setLocated] = useState("");
  const [focus, setFocus] = useState(false);
  const [dragging, setDragging] = useState(false);
  const home = useMemo(() => cameraFor(map, focus), [map, focus]);
  const destinationRef = useRef<CameraState | null>(null);
  const [camera, setCamera] = useState<CameraState | null>(null);
  const view = camera ?? home;
  const frame = useMemo(() => layout && projectionFrame(layout, view.zoom), [layout, view.zoom]);
  const basis = useMemo(() => cameraBasis({ lat: view.lat, lng: view.lng }), [view.lat, view.lng]);
  const canFocus = map.pops.some((p) => p.primary && p.point);
  useLayoutEffect(() => {
    const el = root.current!;
    const resize = () => {
      const next = measureLayout(el);
      setLayout((prev) => (sameLayout(prev, next) ? prev : next));
    };
    const observer = new ResizeObserver(resize);
    for (const sel of [".geoScene", ".rail.left", ".ping", ".panorama .switch"])
      observer.observe(el.parentElement!.querySelector(sel)!);
    let density: MediaQueryList;
    function watch(event?: MediaQueryListEvent) {
      density = matchMedia(`(resolution: ${devicePixelRatio}dppx)`);
      density.addEventListener("change", watch, { once: true });
      if (event) resize();
    }
    watch();
    return () => {
      observer.disconnect();
      density.removeEventListener("change", watch);
    };
  }, []);
  // Focus moves the meter without changing its size.
  useLayoutEffect(() => {
    const next = measureLayout(root.current!);
    setLayout((prev) => (sameLayout(prev, next) ? prev : next));
  }, [focus]);
  useLayoutEffect(() => {
    if (!frame) return;
    painter.current ??= globeCanvas(canvas.current!);
    painter.current(frame, basis, dark);
  }, [frame, basis, dark]);
  useLayoutEffect(() => () => cancelAnimationFrame(animation.current), []);
  useLayoutEffect(() => {
    if (!canFocus) setFocus(false);
    if (paused && animation.current) {
      cancelAnimationFrame(animation.current);
      animation.current = 0;
      setCamera(destinationRef.current);
    }
  }, [canFocus, paused]);
  function reveal(id: string, point: LatLng) {
    if (!frame) return;
    // The camera centre sits below the main readout. Aim above it.
    const { cy, h, r } = projectionFrame(frame, 0);
    const offset = Math.asin(clamp((cy - h * 0.38) / r, 0, 0.8)) / rad;
    events.onHover("");
    setLocated(id);
    flyTo({ lat: clamp(point.lat - offset, -70, 70), lng: point.lng, zoom: 0 }, false);
  }
  function reset(next = focus) {
    setLocated("");
    flyTo(null, next);
  }
  function flyTo(target: CameraState | null, next: boolean) {
    cancelAnimationFrame(animation.current);
    destinationRef.current = target;
    setFocus(next);
    if (paused) {
      animation.current = 0;
      setCamera(target);
      return;
    }
    const destination = target ?? cameraFor(map, next),
      start = performance.now();
    const delta = shortestLngDelta(view.lng, destination.lng);
    function tween(now: number) {
      const t = Math.max(0, Math.min(1, (now - start) / 520)),
        f = 1 - (1 - t) ** 3;
      if (t === 1) {
        setCamera(target);
        animation.current = 0;
        return;
      }
      setCamera({
        lat: view.lat + (destination.lat - view.lat) * f,
        lng: view.lng + delta * f,
        zoom: view.zoom + (destination.zoom - view.zoom) * f,
      });
      animation.current = requestAnimationFrame(tween);
    }
    setCamera(view);
    animation.current = requestAnimationFrame(tween);
  }
  function onSphere(e: React.MouseEvent) {
    const b = canvas.current!.getBoundingClientRect();
    return frame && Math.hypot(e.clientX - b.left - frame.cx, e.clientY - b.top - frame.cy) <= frame.r;
  }
  function down(e: PointerEvent) {
    if (!e.isPrimary || e.button !== 0) return;
    blockClick.current = false;
    if ((e.target as Element).closest(".switch, .bearing") || !onSphere(e)) return;
    cancelAnimationFrame(animation.current);
    animation.current = 0;
    gesture.current = { pointer: e.pointerId, x: e.clientX, y: e.clientY, start: view, drag: false };
  }
  function move(e: PointerEvent) {
    const g = gesture.current;
    if (!g || !frame || g.pointer !== e.pointerId) return;
    const dx = e.clientX - g.x,
      dy = e.clientY - g.y;
    if (!g.drag) {
      if (Math.hypot(dx, dy) < 5) return;
      g.drag = blockClick.current = true;
      events.onHover("");
      setLocated("");
      setDragging(true);
      if (e.buttons) e.currentTarget.setPointerCapture(e.pointerId);
    }
    const degree = 1 / (frame.r * rad);
    setCamera({
      ...g.start,
      lng: normalizeLng(g.start.lng - dx * degree),
      lat: Math.max(-70, Math.min(70, g.start.lat + dy * degree)),
    });
  }
  function finish(e: PointerEvent) {
    if (gesture.current?.pointer !== e.pointerId) return;
    if (e.type === "pointerup") move(e);
    setDragging(false);
    gesture.current = undefined;
  }
  return (
    <div
      ref={root}
      className={"panorama" + (dragging ? " dragging" : "") + (focus ? " zoomed" : "")}
      onPointerDown={down}
      onPointerMove={move}
      onPointerUp={finish}
      onPointerCancel={finish}
      onLostPointerCapture={(e) => {
        if (e.target === e.currentTarget) finish(e);
      }}
      onPointerLeave={(e) => {
        if (!gesture.current?.drag) finish(e);
      }}
      onClickCapture={(e) => {
        if (blockClick.current && e.detail) {
          e.preventDefault();
          e.stopPropagation();
        }
      }}
      onDoubleClick={(e) => {
        if (!blockClick.current && !(e.target as Element).closest("button,[data-route]") && onSphere(e))
          reset();
      }}
    >
      <div className="geoScene">
        <canvas ref={canvas} aria-hidden="true" />
        {frame && (
          <FlightLayer {...events} frame={frame} view={view} map={map} located={located} onReveal={reveal} />
        )}
      </div>
      {children}
      <div className="switch">
        <button aria-pressed={!focus} onClick={() => reset(false)}>
          <Globe size={15} />
          全球
        </button>
        <button aria-pressed={focus} disabled={!canFocus} onClick={() => reset(true)}>
          <Focus size={15} />
          聚焦出口
        </button>
        {showOriginSetup && (
          <button className="setupOrigin" onClick={() => events.onSelect("gateway")}>
            <MapPin size={14} />
            设置起点
          </button>
        )}
      </div>
    </div>
  );
}
