export interface LatencyPoint {
  ts: number;
  delay_ms: number | null;
  ok: boolean;
}

export interface ValidLatencyPoint extends LatencyPoint {
  delay_ms: number;
}

export interface PlotPoint {
  x: number;
  y: number;
}

export interface LatencyAxisScale {
  top: number;
  capped: boolean;
}

export interface LatencyBridge {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

export interface LatencySpike {
  ts: number;
  delay_ms: number;
  x: number;
  y: number;
  baselineY: number;
}

export interface LatencyEndpoint {
  ts: number;
  delay_ms: number;
  x: number;
  y: number;
  isSpike: boolean;
}

export interface LatencySeriesGeometry {
  segments: PlotPoint[][];
  bridges: LatencyBridge[];
  spikes: LatencySpike[];
  endpoint: LatencyEndpoint | null;
  isolatedPoints: PlotPoint[];
}

const MAX_CONTINUOUS_GAP_SEC = 2400;
const MAX_BRIDGE_GAP_SEC = 6 * 3600;
const MAX_ISOLATED_SPIKE_RUN = 2;

export function isValidLatencyPoint(p: LatencyPoint): p is ValidLatencyPoint {
  return p.ok && Number.isFinite(p.ts) && p.delay_ms != null && Number.isFinite(p.delay_ms) && p.delay_ms > 0;
}

function roundAxisTop(target: number): number {
  const step = target <= 800 ? 40 : 200;
  return Math.ceil(target / step) * step;
}

export function computeLatencyAxisTop(visibleValues: readonly number[]): LatencyAxisScale {
  const valid = visibleValues.filter((v) => Number.isFinite(v) && v > 0);
  if (valid.length === 0) return { top: 200, capped: false };

  const sorted = [...valid].sort((a, b) => a - b);
  const absMax = sorted[sorted.length - 1];
  const p95 = sorted[Math.floor((sorted.length - 1) * 0.95)];
  const hasOutlierSpike = sorted.length >= 6 && absMax > Math.max(p95, 80) * 1.65;
  const robustTarget = Math.max(p95 * 1.25, 160);
  const target = hasOutlierSpike && robustTarget < absMax ? robustTarget : Math.max(absMax * 1.12, 80);
  const top = roundAxisTop(target);

  return { top, capped: absMax > top };
}

function fmt(n: number): string {
  const rounded = Number(n.toFixed(2));
  return String(Object.is(rounded, -0) ? 0 : rounded);
}

function clamp(v: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, v));
}

// Fritsch-Carlson monotone cubic Hermite spline rendered as SVG cubic Beziers.
export function monotoneCurvePath(pts: readonly PlotPoint[], minY: number, maxY: number): string {
  const n = pts.length;
  if (n < 2 || !pts.every((p) => Number.isFinite(p.x) && Number.isFinite(p.y))) return "";

  const loY = Math.min(minY, maxY);
  const hiY = Math.max(minY, maxY);

  if (n === 2) {
    return `M${fmt(pts[0].x)} ${fmt(clamp(pts[0].y, loY, hiY))} L${fmt(pts[1].x)} ${fmt(clamp(pts[1].y, loY, hiY))}`;
  }

  const dx = new Array<number>(n - 1);
  const d = new Array<number>(n - 1);
  for (let i = 0; i < n - 1; i++) {
    dx[i] = pts[i + 1].x - pts[i].x;
    d[i] = dx[i] > 0 ? (pts[i + 1].y - pts[i].y) / dx[i] : 0;
  }

  const m = new Array<number>(n);
  m[0] = d[0];
  m[n - 1] = d[n - 2];

  for (let i = 1; i < n - 1; i++) {
    if (d[i - 1] * d[i] <= 0) {
      m[i] = 0;
    } else {
      const w1 = 2 * dx[i] + dx[i - 1];
      const w2 = dx[i] + 2 * dx[i - 1];
      m[i] = (w1 + w2) / (w1 / d[i - 1] + w2 / d[i]);
    }
  }

  for (let i = 0; i < n - 1; i++) {
    if (Math.abs(d[i]) < 1e-12) {
      m[i] = 0;
      m[i + 1] = 0;
    } else {
      const alpha = m[i] / d[i];
      const beta = m[i + 1] / d[i];
      const sumSq = alpha * alpha + beta * beta;
      if (sumSq > 9) {
        const tau = 3 / Math.sqrt(sumSq);
        m[i] = tau * alpha * d[i];
        m[i + 1] = tau * beta * d[i];
      }
    }
  }

  const parts = [`M${fmt(pts[0].x)} ${fmt(clamp(pts[0].y, loY, hiY))}`];
  for (let i = 0; i < n - 1; i++) {
    const p0 = pts[i];
    const p1 = pts[i + 1];
    const y1 = clamp(p1.y, loY, hiY);
    if (dx[i] <= 0) {
      parts.push(`L${fmt(p1.x)} ${fmt(y1)}`);
      continue;
    }
    const h = dx[i] / 3;
    const cx1 = p0.x + h;
    const cy1 = clamp(p0.y + m[i] * h, loY, hiY);
    const cx2 = p1.x - h;
    const cy2 = clamp(p1.y - m[i + 1] * h, loY, hiY);
    parts.push(`C${fmt(cx1)} ${fmt(cy1)} ${fmt(cx2)} ${fmt(cy2)} ${fmt(p1.x)} ${fmt(y1)}`);
  }

  return parts.join(" ");
}

export function buildLatencySeriesGeometry(
  points: readonly LatencyPoint[],
  top: number,
  x: (ts: number) => number,
  y: (clampedDelay: number) => number,
): LatencySeriesGeometry {
  const sorted = [...points].sort((a, b) => a.ts - b.ts);
  const validIndices: number[] = [];
  let hasNormalPoint = false;

  for (let i = 0; i < sorted.length; i++) {
    const p = sorted[i];
    if (isValidLatencyPoint(p)) {
      validIndices.push(i);
      if (p.delay_ms <= top) hasNormalPoint = true;
    }
  }

  // Classify transient isolated spikes (<= 2 consecutive >top samples when normal baseline exists)
  // vs sustained high-latency plateaus (>= 3 consecutive >top samples or all samples >top).
  const isolatedSpikeIndices = new Set<number>();
  if (hasNormalPoint) {
    let run: number[] = [];
    let prevSpikeTs: number | null = null;

    const flushRun = () => {
      if (run.length > 0 && run.length <= MAX_ISOLATED_SPIKE_RUN) {
        for (const idx of run) isolatedSpikeIndices.add(idx);
      }
      run = [];
      prevSpikeTs = null;
    };

    for (const idx of validIndices) {
      const p = sorted[idx] as ValidLatencyPoint;
      if (p.delay_ms > top) {
        if (prevSpikeTs !== null && p.ts - prevSpikeTs > MAX_CONTINUOUS_GAP_SEC) {
          flushRun();
        }
        run.push(idx);
        prevSpikeTs = p.ts;
      } else {
        flushRun();
      }
    }
    flushRun();
  }

  const plottedPoints: ValidLatencyPoint[] = [];
  for (const idx of validIndices) {
    if (!isolatedSpikeIndices.has(idx)) {
      plottedPoints.push(sorted[idx] as ValidLatencyPoint);
    }
  }

  const computeBaselineY = (ts: number): number => {
    let prev: ValidLatencyPoint | null = null;
    let next: ValidLatencyPoint | null = null;
    for (const pt of plottedPoints) {
      if (pt.ts <= ts) prev = pt;
      if (pt.ts >= ts && next === null) next = pt;
    }
    if (prev && next) {
      const yPrev = y(Math.min(prev.delay_ms, top));
      const yNext = y(Math.min(next.delay_ms, top));
      if (next.ts > prev.ts) {
        const ratio = (ts - prev.ts) / (next.ts - prev.ts);
        return yPrev + ratio * (yNext - yPrev);
      }
      return yPrev;
    }
    if (prev) return y(Math.min(prev.delay_ms, top));
    if (next) return y(Math.min(next.delay_ms, top));
    return y(top);
  };

  const spikes: LatencySpike[] = [];
  for (const idx of validIndices) {
    if (!isolatedSpikeIndices.has(idx)) continue;
    const p = sorted[idx] as ValidLatencyPoint;
    spikes.push({
      ts: p.ts,
      delay_ms: p.delay_ms,
      x: x(p.ts),
      y: y(top),
      baselineY: computeBaselineY(p.ts),
    });
  }

  const rawSegments: ValidLatencyPoint[][] = [];
  const bridges: LatencyBridge[] = [];
  const bridgedSegIndices = new Set<number>();

  let currentSeg: ValidLatencyPoint[] = [];
  let invalidSincePlotted = 0;
  let lastStepTs: number | null = null;
  let maxStepGapSincePlotted = 0;

  for (let i = 0; i < sorted.length; i++) {
    const point = sorted[i];
    if (!isValidLatencyPoint(point)) {
      if (currentSeg.length > 0 || rawSegments.length > 0) {
        invalidSincePlotted++;
      }
      continue;
    }

    if (isolatedSpikeIndices.has(i)) {
      if (lastStepTs !== null) {
        maxStepGapSincePlotted = Math.max(maxStepGapSincePlotted, point.ts - lastStepTs);
        lastStepTs = point.ts;
      }
      continue;
    }

    if (currentSeg.length === 0) {
      currentSeg = [point];
    } else {
      const prev = currentSeg[currentSeg.length - 1];
      const maxStepGap = Math.max(maxStepGapSincePlotted, point.ts - (lastStepTs ?? prev.ts));
      const totalGap = point.ts - prev.ts;

      if (invalidSincePlotted <= 1 && maxStepGap <= MAX_CONTINUOUS_GAP_SEC) {
        currentSeg.push(point);
      } else {
        const prevSegIndex = rawSegments.length;
        rawSegments.push(currentSeg);
        if (totalGap <= MAX_BRIDGE_GAP_SEC) {
          bridges.push({
            x1: x(prev.ts),
            y1: y(Math.min(prev.delay_ms, top)),
            x2: x(point.ts),
            y2: y(Math.min(point.delay_ms, top)),
          });
          bridgedSegIndices.add(prevSegIndex);
          bridgedSegIndices.add(rawSegments.length);
        }
        currentSeg = [point];
      }
    }

    invalidSincePlotted = 0;
    lastStepTs = point.ts;
    maxStepGapSincePlotted = 0;
  }

  if (currentSeg.length > 0) rawSegments.push(currentSeg);

  const segments: PlotPoint[][] = rawSegments.map((seg) =>
    seg.map((p) => ({
      x: x(p.ts),
      y: y(Math.min(p.delay_ms, top)),
    })),
  );

  const lastPlotted = plottedPoints.length > 0 ? plottedPoints[plottedPoints.length - 1] : null;
  const endpoint: LatencyEndpoint | null = lastPlotted
    ? {
        ts: lastPlotted.ts,
        delay_ms: lastPlotted.delay_ms,
        x: x(lastPlotted.ts),
        y: y(Math.min(lastPlotted.delay_ms, top)),
        isSpike: lastPlotted.delay_ms > top,
      }
    : null;

  const isolatedPoints: PlotPoint[] = [];
  for (let i = 0; i < rawSegments.length; i++) {
    if (rawSegments[i].length !== 1 || bridgedSegIndices.has(i)) continue;
    const p = rawSegments[i][0];
    if (p === lastPlotted) continue;
    isolatedPoints.push({ x: x(p.ts), y: y(Math.min(p.delay_ms, top)) });
  }

  return { segments, bridges, spikes, endpoint, isolatedPoints };
}

export const WAVE_MIN_PEAK_BPS = 64 * 1024;
export const WAVE_LOG_UNIT_BPS = 16 * 1024;

export interface WaveSample {
  down: number;
  up: number;
}

export interface WaveChannelPaths {
  line: string;
  area: string;
  points: PlotPoint[];
}

export interface WavePaths {
  peak: number;
  down: WaveChannelPaths;
  up: WaveChannelPaths;
}

export function smoothWaveSeries(values: readonly number[]): number[] {
  const n = values.length;
  const clean = values.map((v) => (Number.isFinite(v) && v > 0 ? v : 0));
  if (n < 2) return clean;
  if (n === 2) {
    return [0.75 * clean[0] + 0.25 * clean[1], 0.25 * clean[0] + 0.75 * clean[1]];
  }
  return clean.map((v, i) =>
    i === 0
      ? 0.75 * v + 0.25 * clean[1]
      : i === n - 1
        ? 0.25 * clean[n - 2] + 0.75 * v
        : 0.22 * clean[i - 1] + 0.56 * v + 0.22 * clean[i + 1],
  );
}

export function buildWavePaths(
  rates: readonly WaveSample[],
  width = 240,
  height = 60,
): WavePaths {
  const topY = 4;
  const bottomY = height - 1;
  const usableHeight = Math.max(1, bottomY - topY);

  const rawDown = rates.map((r) => (Number.isFinite(r.down) && r.down > 0 ? r.down : 0));
  const rawUp = rates.map((r) => (Number.isFinite(r.up) && r.up > 0 ? r.up : 0));
  const maxRaw = Math.max(0, ...rawDown, ...rawUp);
  const peak = Math.max(WAVE_MIN_PEAK_BPS, maxRaw * 1.12);
  const denom = Math.log1p(peak / WAVE_LOG_UNIT_BPS);

  const mapChannel = (raw: number[]): WaveChannelPaths => {
    const smoothed = smoothWaveSeries(raw);
    const n = smoothed.length;
    const points: PlotPoint[] = smoothed.map((v, i) => {
      const x = n > 1 ? (i * width) / (n - 1) : 0;
      const norm = v > 0 && denom > 0 ? Math.min(1, Math.log1p(v / WAVE_LOG_UNIT_BPS) / denom) : 0;
      return { x, y: bottomY - norm * usableHeight };
    });
    const line = monotoneCurvePath(points, topY, bottomY);
    const area = line ? `${line} V${height} H0 Z` : "";
    return { line, area, points };
  };

  return {
    peak,
    down: mapChannel(rawDown),
    up: mapChannel(rawUp),
  };
}
