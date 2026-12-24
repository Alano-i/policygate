import { useLayoutEffect, useMemo, useRef, useState, type PointerEvent, type ReactNode } from "react";
import { Globe, Focus, MapPin } from "lucide-react";
import { getWorldLandRings, getWorldInlandWaterRings } from "../utils/worldLandData";
import {
  interpolateGreatCircle,
  angularDistanceRad,
  shortestLngDelta,
  normalizeLng,
  type LatLng,
  type CameraState,
} from "../utils/globeProjection";
import { cameraFor, type DashboardMap } from "../utils/dashboardGeo";
import { ms, stripLeadingFlagEmoji } from "../utils/dashboardFormat";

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
function projectionFrame(layout: Layout, zoom: number): Frame {
  const { w, h, cx, inset } = layout;
  const space = cx - inset,
    side = Math.min(w, h);
  const globalR = Math.min(0.79 * side, space * 0.98);
  const focusR = Math.min(0.89 * side, space);
  const r = globalR + (focusR - globalR) * zoom;
  const cy = (0.51 * h + 0.43 * globalR) * (1 - zoom) + 0.58 * h * zoom;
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
function project([x, y, z]: number[], camera: Frame, m: number[], lift = 0) {
  const u = x * m[0] + y * m[1],
    v = x * m[3] + y * m[4] + z * m[5],
    depth = x * m[6] + y * m[7] + z * m[8];
  // Fade altitude to sea level at the limb before it can protrude.
  const scale = camera.r * (1 + Math.min(lift, depth * depth * 0.38));
  return [camera.cx + scale * u, camera.cy + scale * v, depth];
}
function greatCircle(from: LatLng, to: LatLng) {
  const angle = angularDistanceRad(from, to);
  if (angle < 1e-6) return [];
  const crest = Math.min(0.031, 0.015 + 0.009 * angle);
  return interpolateGreatCircle(from, to, Math.max(40, Math.ceil(angle * 102)), 0).map(({ x, y, z, t }) => ({
    v: [x, y, z],
    lift: crest * Math.sin(Math.PI * t) ** 2,
  }));
}
function routePath(
  samples: ReturnType<typeof greatCircle>,
  camera: Frame,
  basis: number[],
  keepClear: number[][],
) {
  let d = "",
    pen = false;
  for (const { v, lift } of samples) {
    const [x, y, z] = project(v, camera, basis, lift);
    if (z < 0) {
      pen = false;
      continue;
    }
    keepClear.push([x - 5, y - 5, x + 5, y + 5]);
    d += (pen ? "L" : "M") + x.toFixed(2) + " " + y.toFixed(2);
    pen = true;
  }
  return d;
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
  dark: boolean;
  paused: boolean;
  highlight: string;
  showOriginSetup: boolean;
  onHover: (id: string) => void;
  onSelect: (id: string) => void;
  children: ReactNode;
}

function intersects(a: number[], b: number[]) {
  return a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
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
) {
  const width = Math.max(62, Array.from(name).length * 17 + 6) * textScale,
    half = (local ? 13 : 23) * textScale;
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
  if (local) choices.unshift([-62, -57]);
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
}

function FlightLayer({
  map,
  frame,
  basis,
  highlight,
  onHover,
  onSelect,
}: Pick<GlobeProps, "map" | "highlight" | "onHover" | "onSelect"> & { frame: Frame; basis: number[] }) {
  const places = useMemo(() => {
    const { origin } = map;
    const pins = map.pops.flatMap((p, i) =>
      p.point
        ? [
            {
              id: p.id,
              point: p.point,
              name: stripLeadingFlagEmoji(p.name),
              delay: p.delay,
              tone: p.primary ? "primary" : "alt" + (i % 3),
              samples: origin ? greatCircle(origin, p.point) : [],
            },
          ]
        : [],
    );
    if (origin)
      pins.unshift({ id: "gateway", point: origin, name: "本地网关", delay: null, tone: "local", samples: [] });
    return pins;
  }, [map]);
  const { w, h, r, cx, cy, meter, controls, inset } = frame;
  const scale = Math.min(1.15, Math.max(0.55, r / 418)),
    textScale = Math.max(0.7, scale);
  const taken = [meter, controls];
  const events = (id: string) => ({
    "data-route": id,
    onMouseEnter: () => onHover(id),
    onMouseLeave: () => onHover(""),
    onClick: () => onSelect(id),
  });
  const emphasis = (id: string) =>
    !highlight || highlight === "gateway" ? "" : id === highlight || id === "gateway" ? " focused" : " faded";
  const paths = places.map(({ samples, id, tone }, i) => {
    if (!samples.length) return null;
    const d = routePath(samples, frame, basis, taken);
    if (!d) return null;
    const length = Math.max(8, 24 - samples.length * 0.07);
    return (
      <g
        key={id}
        {...events(id)}
        data-tone={tone}
        className={"flightPath" + emphasis(id)}
        stroke="var(--pgd-line)"
        strokeWidth={2.2}
      >
        <path d={d} stroke="transparent" strokeWidth={14} pointerEvents="stroke" />
        <path d={d} className="airglow" strokeWidth={8} opacity={0.47} />
        <path d={d} className="arc" />
        <g className="trail">
          {[1, 0.67, 0.34, 0.12, 0.012].map((k, j) => (
            <path
              key={j}
              d={d}
              className="spark"
              pathLength={100}
              strokeWidth={[4.4, 3.8, 3.2, 3, 5.2][j]}
              opacity={[0.25, 0.36, 0.7, 1, 1][j]}
              strokeDasharray={`${length * k} ${114 - length * k}`}
              style={
                {
                  "--pgd-tail": length * k + "px",
                  "--pgd-phase": -i * 0.79 + "s",
                  "--pgd-travel": 2 + samples.length / 55 + "s",
                } as React.CSSProperties
              }
            />
          ))}
        </g>
      </g>
    );
  });
  const pins = places.flatMap((p) => {
    const [x, y, z] = project(unitVector(p.point.lat, p.point.lng), frame, basis);
    const pad = 12 * scale,
      box = [x - pad, y - pad, x + pad, y + pad];
    if (
      z < 0 ||
      x < inset + 5 ||
      x > w - inset - 5 ||
      y < 6 ||
      y > h * 0.94 ||
      intersects(meter, box) ||
      intersects(controls, box)
    )
      return [];
    taken.push(box);
    return [{ ...p, x, y }];
  });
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
          {paths}
        </g>
        {pins
          .map(({ id, x, y, name, tone, delay }) => {
            const local = id === "gateway";
            const label = labelPosition(name, x, y, local, frame, taken, scale, textScale);
            return (
              <g
                key={id}
                {...events(id)}
                className={"geoTag" + emphasis(id)}
                data-tone={tone}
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
                <title>
                  {name}
                  {local ? "" : " · " + ms(delay)}
                </title>
                <circle r={15} opacity={0.12} className="ripple" />
                <circle r={10} fillOpacity={0.22} stroke="var(--pgd-line)" opacity={0.8} />
                <circle
                  r={tone === "primary" || local ? 6 : 5}
                  stroke="white"
                  strokeWidth={1.8}
                  className="lamp"
                />
                {label && (
                  <>
                    <path className="leader" d={label.path} stroke="var(--pgd-leader)" fill="none" />
                    <g className="annotation" transform={label.transform} textAnchor={label.anchor}>
                      <text className="cityName" y={local ? 5 : -1}>
                        {name}
                      </text>
                      {!local && (
                        <text className="cityVal" y={19}>
                          {ms(delay)}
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
  const [focus, setFocus] = useState(false);
  const [dragging, setDragging] = useState(false);
  const home = useMemo(() => cameraFor(map, focus), [map, focus]);
  const [camera, setCamera] = useState<CameraState | null>(null);
  const view = camera ?? home;
  const frame = useMemo(() => layout && projectionFrame(layout, view.zoom), [layout, view.zoom]);
  const basis = useMemo(() => cameraBasis({ lat: view.lat, lng: view.lng }), [view.lat, view.lng]);
  const canFocus = map.pops.some((p) => p.primary && p.point);
  useLayoutEffect(() => {
    const el = root.current!;
    const resize = () => setLayout(measureLayout(el));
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
    setLayout(measureLayout(root.current!));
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
      setCamera(null);
    }
  }, [canFocus, paused]);
  function reset(next = focus) {
    cancelAnimationFrame(animation.current);
    setFocus(next);
    if (paused) {
      setCamera(null);
      return;
    }
    const destination = cameraFor(map, next),
      start = performance.now();
    const delta = shortestLngDelta(view.lng, destination.lng);
    function tween(now: number) {
      const t = Math.max(0, Math.min(1, (now - start) / 490)),
        f = t * t * (3 - 2 * t);
      if (t === 1) {
        setCamera(null);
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
    if ((e.target as Element).closest(".switch") || !onSphere(e)) return;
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
      className={
        "panorama" + (dragging ? " dragging" : "") + (focus ? " zoomed" : "")
      }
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
        {frame && <FlightLayer {...events} frame={frame} basis={basis} map={map} />}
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
