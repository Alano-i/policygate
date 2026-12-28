import type {
  DashboardGeoEntry,
  DashboardOrigin,
  DashboardSummaryResponse,
  RuntimeProxyLeaf,
} from "../types";
import {
  angularDistanceRad,
  clamp,
  computeInitialCamera,
  interpolateGreatCircle,
  shortestLngDelta,
  normalizeLng,
  projectPoint,
  type ProjectedPoint,
  hasValidCoords,
  type LatLng,
} from "./globeProjection.ts";

type Place = LatLng & { code: string; name: string };
export type Pop = {
  id: string;
  name: string;
  code: string;
  point?: LatLng;
  nodes: RuntimeProxyLeaf[];
  primary: boolean;
  delay?: number | null;
};
export type DashboardMap = { origin?: LatLng; pops: Pop[] };

// Approximate city and country centres, used only when no measured location exists.
type Row = [string, string, number, number, string];
function dictionary(rows: Row[]) {
  return rows.map(([code, name, lat, lng, aliases]) => ({
    code,
    name,
    lat,
    lng,
    match: new RegExp("(^|[^a-z])(?:" + aliases + ")(?=$|[^a-z])", "i"),
  }));
}
const cities = dictionary([
  ["JP", "东京", 35.68, 139.69, "tokyo|tyo|nrt|hnd"],
  ["JP", "大阪", 34.69, 135.5, "osaka|osa|kix"],
  ["JP", "福冈", 33.59, 130.4, "fukuoka|fuk"],
  ["HK", "香港", 22.32, 114.17, "hong[ -]?kong|hkg"],
  ["SG", "新加坡", 1.35, 103.82, "singapore|sin"],
  ["TW", "台北", 25.03, 121.56, "taipei|tpe|臺北"],
  ["TW", "高雄", 22.63, 120.3, "kaohsiung|khh"],
  ["KR", "首尔", 37.57, 126.98, "seoul|icn|sel"],
  ["KR", "釜山", 35.18, 129.08, "busan|pus"],
  ["US", "洛杉矶", 34.05, -118.24, "los[ -]?angeles|lax|la"],
  ["US", "圣何塞", 37.34, -121.89, "san[ -]?jose|sjc"],
  ["US", "西雅图", 47.61, -122.33, "seattle|sea"],
  ["US", "纽约", 40.71, -74.01, "new[ -]?york|nyc|jfk|ewr"],
  ["US", "达拉斯", 32.78, -96.8, "dallas|dfw"],
  ["US", "芝加哥", 41.88, -87.63, "chicago|ord"],
  ["US", "阿什本", 39.04, -77.49, "ashburn|iad"],
  ["US", "旧金山", 37.77, -122.42, "san[ -]?francisco|sfo|三藩市"],
  ["US", "迈阿密", 25.76, -80.19, "miami|mia"],
  ["US", "亚特兰大", 33.75, -84.39, "atlanta|atl"],
  ["US", "拉斯维加斯", 36.17, -115.14, "las vegas|las"],
  ["US", "波特兰", 45.52, -122.68, "portland|pdx"],
  ["CA", "多伦多", 43.65, -79.38, "toronto|yyz"],
  ["CA", "温哥华", 49.28, -123.12, "vancouver|yvr"],
  ["CA", "蒙特利尔", 45.5, -73.57, "montreal|yul"],
  ["DE", "法兰克福", 50.11, 8.68, "frankfurt|fra"],
  ["DE", "柏林", 52.52, 13.4, "berlin|ber"],
  ["GB", "伦敦", 51.51, -0.13, "london|lhr|lon"],
  ["NL", "阿姆斯特丹", 52.37, 4.9, "amsterdam|ams"],
  ["FR", "巴黎", 48.86, 2.35, "paris|cdg|par"],
  ["CH", "苏黎世", 47.38, 8.54, "zurich|zrh"],
  ["FI", "赫尔辛基", 60.17, 24.94, "helsinki|hel"],
  ["SE", "斯德哥尔摩", 59.33, 18.07, "stockholm|arn"],
  ["IT", "米兰", 45.46, 9.19, "milan|mxp"],
  ["ES", "马德里", 40.42, -3.7, "madrid|mad"],
  ["PL", "华沙", 52.23, 21.01, "warsaw|waw"],
  ["RU", "莫斯科", 55.76, 37.62, "moscow|mow|svo"],
  ["TR", "伊斯坦布尔", 41.01, 28.98, "istanbul|ist"],
  ["AU", "悉尼", -33.87, 151.21, "sydney|syd"],
  ["AU", "墨尔本", -37.81, 144.96, "melbourne|mel"],
  ["NZ", "奥克兰", -36.85, 174.76, "auckland|akl"],
  ["IN", "孟买", 19.08, 72.88, "mumbai|bom"],
  ["IN", "班加罗尔", 12.97, 77.59, "bangalore|blr"],
  ["AE", "迪拜", 25.2, 55.27, "dubai|dxb"],
  ["TH", "曼谷", 13.76, 100.5, "bangkok|bkk"],
  ["MY", "吉隆坡", 3.14, 101.69, "kuala lumpur|kul"],
  ["PH", "马尼拉", 14.6, 120.98, "manila|mnl"],
  ["ID", "雅加达", -6.21, 106.85, "jakarta|cgk"],
  ["VN", "胡志明", 10.82, 106.63, "ho chi minh|sgn"],
  ["BR", "圣保罗", -23.55, -46.63, "s[aã]o paulo|gru"],
  ["ZA", "约翰内斯堡", -26.2, 28.05, "johannesburg|jnb"],
]);
const countries = dictionary([
  ["JP", "日本", 36.2, 138.25, "japan|jpn"],
  ["KR", "韩国", 36.4, 127.8, "korea|kor"],
  ["TW", "台湾", 23.7, 121, "taiwan|twn|臺灣"],
  ["CN", "中国", 35.86, 104.2, "china|chn"],
  ["MO", "澳门", 22.2, 113.55, "macao|macau"],
  ["US", "美国", 39.8, -98.6, "united states|usa"],
  ["CA", "加拿大", 56.1, -106.35, "canada|can"],
  ["GB", "英国", 54, -2, "uk|united kingdom|gbr"],
  ["DE", "德国", 51.2, 10.45, "germany|deu"],
  ["FR", "法国", 46.2, 2.2, "france"],
  ["NL", "荷兰", 52.1, 5.3, "netherlands"],
  ["IT", "意大利", 41.9, 12.6, "italy"],
  ["CH", "瑞士", 46.8, 8.2, "switzerland"],
  ["SE", "瑞典", 60.1, 18.6, "sweden"],
  ["FI", "芬兰", 61.9, 25.7, "finland"],
  ["NO", "挪威", 60.5, 8.5, "norway"],
  ["DK", "丹麦", 56.3, 9.5, "denmark"],
  ["PL", "波兰", 51.9, 19.1, "poland"],
  ["AT", "奥地利", 47.5, 14.55, "austria"],
  ["ES", "西班牙", 40.46, -3.75, "spain"],
  ["IE", "爱尔兰", 53.4, -8.2, "ireland"],
  ["BE", "比利时", 50.5, 4.5, "belgium"],
  ["PT", "葡萄牙", 39.4, -8.2, "portugal"],
  ["UA", "乌克兰", 48.4, 31.2, "ukraine"],
  ["RU", "俄罗斯", 61.5, 105.3, "russia"],
  ["TR", "土耳其", 39, 35.2, "turkey|türkiye"],
  ["IL", "以色列", 31.05, 34.85, "israel"],
  ["AE", "阿联酋", 23.4, 53.85, "uae|united arab emirates"],
  ["IN", "印度", 21, 78, "india"],
  ["TH", "泰国", 15.87, 100.99, "thailand"],
  ["MY", "马来西亚", 4.2, 101.98, "malaysia"],
  ["PH", "菲律宾", 12.88, 121.77, "philippines"],
  ["ID", "印度尼西亚", -0.8, 113.9, "indonesia|印尼"],
  ["VN", "越南", 14.06, 108.28, "vietnam"],
  ["AU", "澳大利亚", -25.27, 133.78, "australia|澳洲"],
  ["NZ", "新西兰", -40.9, 174.89, "new zealand"],
  ["BR", "巴西", -14.2, -51.9, "brazil"],
  ["MX", "墨西哥", 23.63, -102.55, "mexico"],
  ["AR", "阿根廷", -38.4, -63.6, "argentina"],
  ["ZA", "南非", -30.56, 22.94, "south africa"],
  ["EG", "埃及", 26.8, 30.8, "egypt"],
]);
const centres = new Map([...cities, ...countries].map((p) => [p.code, p]));
// These centres are opt-in choices only. Never infer a gateway from a node or locale.
function domestic(rows: [string, number, number][]): DashboardOrigin[] {
  return rows.map(([city, lat, lng]) => ({ country_code: "CN", country: "中国", city, lat, lng }));
}
function presets(...names: string[]): DashboardOrigin[] {
  return names.map((city) => {
    const { code, lat, lng } = cities.find((p) => p.name === city)!;
    return { country_code: code, country: centres.get(code)!.name, city, lat, lng };
  });
}
export const originPresets = {
  华北与东北: domestic([
    ["北京", 39.9, 116.41],
    ["天津", 39.08, 117.2],
    ["石家庄", 38.04, 114.51],
    ["沈阳", 41.81, 123.43],
    ["大连", 38.91, 121.61],
    ["哈尔滨", 45.8, 126.53],
  ]),
  华东: domestic([
    ["上海", 31.23, 121.47],
    ["南京", 32.06, 118.8],
    ["苏州", 31.3, 120.59],
    ["杭州", 30.27, 120.15],
    ["宁波", 29.87, 121.55],
    ["合肥", 31.82, 117.23],
    ["济南", 36.65, 117.12],
    ["青岛", 36.07, 120.38],
    ["福州", 26.07, 119.3],
    ["厦门", 24.48, 118.09],
  ]),
  华中与华南: domestic([
    ["武汉", 30.59, 114.31],
    ["郑州", 34.75, 113.63],
    ["长沙", 28.23, 112.94],
    ["广州", 23.13, 113.26],
    ["深圳", 22.54, 114.06],
    ["南宁", 22.82, 108.37],
  ]),
  西南与西北: domestic([
    ["成都", 30.57, 104.07],
    ["重庆", 29.56, 106.55],
    ["昆明", 25.04, 102.71],
    ["西安", 34.34, 108.94],
    ["乌鲁木齐", 43.83, 87.62],
  ]),
  港台: presets("香港", "台北"),
  亚洲与大洋洲: presets("东京", "大阪", "首尔", "新加坡", "曼谷", "悉尼"),
  北美: presets("洛杉矶", "旧金山", "西雅图", "纽约", "温哥华", "多伦多"),
  欧洲: presets("伦敦", "巴黎", "法兰克福", "阿姆斯特丹"),
};

function findCity(text: string, code?: string) {
  return cities.find((p) => (!code || code === p.code) && (text.includes(p.name) || p.match.test(text)));
}
function countryCode(text: string) {
  const flag = text.match(/[🇦-🇿]{2}/u)?.[0];
  if (flag) return Array.from(flag, (c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 65)).join("");
  const named =
    countries.find((p) => p.match.test(text)) ||
    countries.filter((p) => text.includes(p.name)).sort((a, b) => b.name.length - a.name.length)[0];
  if (named) return named.code;
  return (
    text
      .toUpperCase()
      .split(/[^A-Z]+/)
      .find((part) => centres.has(part)) || ""
  );
}

function hasPoint(entry: DashboardGeoEntry): entry is DashboardGeoEntry & LatLng {
  return hasValidCoords({ lat: entry.lat ?? undefined, lng: entry.lng ?? undefined });
}
export function resolvePlace(name: string, region = "", cache?: DashboardGeoEntry): Place | undefined {
  const code = cache?.country_code?.toUpperCase() || countryCode(cache?.country || "");
  const city = findCity(cache?.city || cache?.province || "", code);
  if (cache && hasPoint(cache)) {
    return {
      code: code || city?.code || countryCode(name),
      name: city?.name || cache.city || cache.province || cache.country || centres.get(code)?.name || name,
      lat: cache.lat,
      lng: cache.lng,
    };
  }
  if (city) return city;
  const fromName = findCity(name, code) || findCity(region, code || countryCode(name));
  if (fromName) return fromName;
  return centres.get(code || countryCode(name) || countryCode(region));
}

export function clusterNodes(
  nodes?: DashboardSummaryResponse["nodes"],
  primary?: DashboardSummaryResponse["primary_exit"],
): DashboardMap {
  if (!nodes) return { pops: [] };
  const regions = new Map<string, string>();
  for (const group of nodes.groups)
    if (group.category === "region") {
      for (const name of group.all) if (!regions.has(name)) regions.set(name, group.name);
    }
  const clustered = new Map<string, Pop>();
  for (const leaf of Object.values(nodes.proxies)) {
    const place = resolvePlace(leaf.name, regions.get(leaf.name), nodes.geo_cache["node:" + leaf.name]);
    const id = place ? `${place.code}:${place.name}` : "unknown";
    let pop = clustered.get(id);
    if (!pop) {
      pop = {
        id,
        code: place?.code || "",
        name: place?.name || "其他地区",
        point: place,
        nodes: [],
        primary: false,
      };
      clustered.set(id, pop);
    }
    pop.nodes.push(leaf);
    if (primary?.node === leaf.name) {
      pop.primary = true;
      pop.delay = primary.delay_ms;
      pop.point = place;
    } else if (!pop.primary && leaf.delay != null && (pop.delay == null || leaf.delay < pop.delay))
      pop.delay = leaf.delay;
  }
  const cached = nodes.geo_cache.__gateway_origin__;
  const origin =
    (cached?.source === "route_trace" || cached?.source === "manual") && hasPoint(cached)
      ? { lat: cached.lat, lng: cached.lng }
      : undefined;
  return { origin, pops: [...clustered.values()].sort((a, b) => Number(b.primary) - Number(a.primary)) };
}

export function cameraFor({ origin, pops }: DashboardMap, focus = false) {
  const primary = pops.find((p) => p.primary)?.point;
  if (focus && primary) return { lat: clamp(primary.lat - 14, -70, 70), lng: primary.lng, zoom: 1 };

  const others = pops.flatMap((p) => (p.point && !p.primary ? [p.point] : []));
  const global = (lat: number, lng: number) => ({ lat: clamp(lat, -28, 34), lng, zoom: 0 });
  if (!primary) {
    if (origin) others.push(origin);
    if (!others.length) return global(20, 120);
    const centre = computeInitialCamera(others);
    return global(centre.lat - 25, centre.lng);
  }

  // Bias the great-circle midpoint slightly toward the other POPs. Without
  // an origin give the primary three times the weight of their whole cluster.
  const anchor = origin ? interpolateGreatCircle(origin, primary, 2, 0)[1] : primary;
  const centre = others.length
    ? interpolateGreatCircle(anchor, computeInitialCamera(others), origin ? 12 : 4, 0)[1]
    : anchor;
  // Aim above the fixed readout, checking depth after both tilt and clamping.
  const view = global(Math.min(centre.lat, anchor.lat) - 30, centre.lng);
  const depth = (point: LatLng, camera: LatLng) => Math.cos(angularDistanceRad(point, camera));
  if (!origin) return depth(primary, view) >= 0.35 ? view : global(primary.lat, primary.lng);
  if (Math.min(depth(primary, view), depth(origin, view)) >= 0.25) return view;

  // Near the poles, clamping the midpoint can favour one end. Balance
  // their depths along the short longitude interval at the allowed latitude.
  const balanced = global(anchor.lat, anchor.lng);
  if (Math.min(depth(primary, balanced), depth(origin, balanced)) < 0.25) {
    const span = shortestLngDelta(origin.lng, primary.lng);
    let lo = 0,
      hi = 1;
    for (let i = 0; i < 24; i++) {
      const t = (lo + hi) / 2;
      balanced.lng = normalizeLng(origin.lng + span * t);
      if (depth(origin, balanced) > depth(primary, balanced)) lo = t;
      else hi = t;
    }
  }
  return balanced;
}

// Static inline artwork. No node-provided text enters the SVG.
function stripes(colors: string[], vertical = false) {
  return colors
    .map((fill, i) =>
      vertical
        ? `<rect x="${8 * i}" width="8" height="16" fill="${fill}"/>`
        : `<rect y="${(16 * i) / colors.length}" width="24" height="${16 / colors.length}" fill="${fill}"/>`,
    )
    .join("");
}
const red = "#df2240",
  white = "#fff",
  blue = "#2445a2";
const drawings: Record<string, string> = {
  cn: '<path fill="#e22431" d="M0 0h24v16H0z"/><path fill="#ffdf38" d="m5 2 1 2.2H8L6.2 5.5 7 8 5 6.4 3 8l.8-2.5L2 4.2h2z"/><path stroke="#ffdf38" stroke-width="1.3" d="M9 2h1m1 2h1m-1 3h1M9 9h1"/>',
  jp: '<circle cx="12" cy="8" r="4.75" fill="#d8123b"/>',
  hk:
    '<path fill="#e51e39" d="M0 0H24V16H0Z"/>' +
    [0, 72, 144, 216, 288]
      .map(
        (a) => '<path transform="rotate(' + a + ' 12 8)" fill="white" d="M12 8Q8 4 13 2.7c-1.8 2 2 2-1 5.3"/>',
      )
      .join(""),
  us: '<path stroke="#cd2848" stroke-width="1.3" d="M0 .6h24M0 3h24M0 5.5h24M0 8h24M0 10.5h24M0 13h24M0 15.4h24"/><path fill="#35468d" d="M0 0h11v8.6H0z"/><path stroke="white" stroke-dasharray=".8 1.3" d="M1 1.6h9M1 3.6h9M1 5.6h9M1 7.6h9"/>',
  sg: '<path fill="#ee2945" d="M0 0h24v8H0z"/><circle cx="5" cy="4" r="3" fill="white"/><circle cx="6.4" cy="4" r="2.8" fill="#ee2945"/><path stroke="#fff" stroke-dasharray="1 1" d="M6 2.6h3M5 4h4M6 5.4h3"/>',
  de: stripes(["#191919", red, "#ffce00"]),
  fr: stripes([blue, white, red], true),
  it: stripes(["#009246", white, red], true),
  nl: stripes([red, white, blue]),
  ru: stripes([white, blue, red]),
  at: stripes([red, white, red]),
  id: stripes([red, white]),
  pl: stripes([white, red]),
  ch: '<path fill="#e51e39" d="M0 0h24v16H0z"/><path stroke="white" stroke-width="3" d="M12 2v12M6 8h12"/>',
  gb: '<path fill="#224594" d="M0 0h24v16H0z"/><path stroke="white" stroke-width="3" d="M0 0l24 16M0 16L24 0"/><path stroke="white" stroke-width="6" d="M12 0v16M0 8h24"/><path stroke="#d3203c" stroke-width="3" d="M12 0v16M0 8h24"/>',
  tw: '<path fill="#eb1836" d="M0 0h24v16H0z"/><path fill="#2445a2" d="M0 0h12v8H0z"/><circle cx="6" cy="4" r="2.4" fill="white"/>',
  kr: '<circle cx="12" cy="8" r="4" fill="#224598"/><path fill="#d3203c" d="M8 8a4 4 0 0 1 8 0q-2 3-4 0t-4 0"/><path stroke="black" stroke-width="2" d="M3 6l3-4M3 10l3 4M18 2l3 4M18 14l3-4"/>',
};
export function flagSrc(code: string) {
  const drawing = drawings[code.toLowerCase()];
  if (typeof drawing !== "string") return;
  return (
    "data:image/svg+xml," +
    encodeURIComponent(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 16"><rect width="24" height="16" fill="white"/>${drawing}</svg>`,
    )
  );
}

// Work in the camera's unit sphere. A chord between adjacent great-circle
// samples crosses z=0 in the same direction as the exact spherical crossing.
export function horizonPoint(a: ProjectedPoint | undefined, b: ProjectedPoint) {
  let { x, y } = b;
  if (a && a.z < 0 !== b.z < 0) {
    const t = a.z / (a.z - b.z);
    x = a.x + t * (b.x - a.x);
    y = a.y + t * (b.y - a.y);
  }
  const theta = Math.hypot(x, y) < 1e-9 ? -Math.PI / 2 : Math.atan2(y, x);
  return { x: Math.cos(theta), y: Math.sin(theta), theta };
}

export function projectFlight(
  samples: (LatLng & { lift: number })[],
  to: LatLng,
  view: LatLng,
  { cx, cy, r }: { cx: number; cy: number; r: number },
) {
  const unit = (p: LatLng) => projectPoint(p.lat, p.lng, view.lat, view.lng, 1, 0, 0);
  const target = unit(to);
  let horizon = horizonPoint(undefined, target);
  let prev: ProjectedPoint | undefined;
  const front: number[][] = [],
    back: number[][] = [];
  for (const sample of samples) {
    const p = unit(sample);
    if (prev && p.visible !== prev.visible) {
      horizon = horizonPoint(prev, p);
      const cut = [cx + r * horizon.x, cy + r * horizon.y];
      front.push(cut);
      back.push(cut);
    }
    // Settle the beams onto the limb. The ghost trace follows the surface.
    const size = r * (1 + (p.visible ? Math.min(sample.lift, p.z * p.z * 0.38) : 0));
    (p.visible ? front : back).push([cx + size * p.x, cy + size * p.y]);
    prev = p;
  }
  return {
    front,
    back,
    x: cx + r * target.x,
    y: cy + r * target.y,
    z: target.z,
    theta: target.visible ? horizonPoint(undefined, target).theta : horizon.theta,
  };
}

export function intersects(a: number[], b: number[]) {
  return a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1];
}

type Bearing = { id: string; theta: number };
type Stage = { w: number; h: number; cx: number; cy: number; r: number; inset: number };

// The meter and controls constrain label placement, never the geographic anchor.
export function isPinVisible(
  { x, y, z }: Pick<ProjectedPoint, "x" | "y" | "z">,
  { w, h, inset }: Pick<Stage, "w" | "h" | "inset">,
) {
  return z >= 0.08 && x >= inset + 5 && x <= w - inset - 5 && y >= 6 && y <= h * 0.92;
}

export function placeBearings(markers: Bearing[], frame: Stage, obstacles: number[][]) {
  const { cx, cy, r, w, h, inset } = frame;
  const compact = w < 580;
  const width = Math.min(compact ? 140 : 158, w - 2 * inset - 12);
  const half = width / 2 + 4;
  const halfH = compact ? 15 : 16;
  const baseOrbit = r + (compact ? 29 : 35);
  const placed: { id: string; angle: number; x: number; y: number; width: number; box: number[] }[] = [];
  // Search alternately on either side of the true bearing. Never stack a
  // chip over another if the available arc is full. All POPs remain in the list.
  for (const { id, theta } of markers) {
    if (placed.length >= 20) break;
    for (let step = 0; step <= 180; step++) {
      const candidate = theta + ((step % 2 ? step + 1 : -step) * Math.PI) / 180;
      const cos = Math.cos(candidate);
      const orbit = baseOrbit + cos * cos * (compact ? 14 : 30);
      const x = clamp(cx + orbit * cos, inset + half, w - inset - half);
      // Place the near edge of the chip cleanly outside the orbital tick ring when space allows.
      const y = clamp(cy + orbit * Math.sin(candidate), 17, h * 0.86 - 17);
      const angle = Math.atan2(y - cy, x - cx);
      if (placed.some((p) => Math.cos(angle - p.angle) > Math.cos(Math.PI / 10) + 1e-9)) continue;
      const box = [x - half, y - halfH, x + half, y + halfH];
      if (obstacles.some((b) => intersects(b, box)) || placed.some((p) => intersects(p.box, box))) continue;
      placed.push({ id, angle, x, y, width, box });
      break;
    }
  }
  return placed;
}

export type BearingTether = {
  ax: number;
  ay: number;
  ex: number;
  ey: number;
  d: string | null;
};

function stadiumEdgeDistance(ux: number, uy: number, width: number, height: number) {
  const halfH = height / 2;
  const straightHalf = Math.max(0, width / 2 - halfH);
  const absUy = Math.abs(uy);
  if (absUy > 1e-6) {
    const tFlat = halfH / absUy;
    if (Math.abs(tFlat * ux) <= straightHalf) return tFlat;
  }
  const b = straightHalf * Math.abs(ux);
  const disc = halfH * halfH - straightHalf * straightHalf * uy * uy;
  return b + Math.sqrt(Math.max(0, disc));
}

function segmentIntersectsBox(ax: number, ay: number, bx: number, by: number, box: number[]) {
  let t0 = 0,
    t1 = 1;
  const dx = bx - ax,
    dy = by - ay;
  const edges = [
    [-dx, ax - box[0]],
    [dx, box[2] - ax],
    [-dy, ay - box[1]],
    [dy, box[3] - ay],
  ];
  for (const [p, q] of edges) {
    if (Math.abs(p) < 1e-9) {
      if (q < 0) return false;
    } else {
      const t = q / p;
      if (p < 0) {
        if (t > t1) return false;
        if (t > t0) t0 = t;
      } else {
        if (t < t0) return false;
        if (t < t1) t1 = t;
      }
    }
  }
  return t0 <= t1;
}

function segmentDistanceToPoint(ax: number, ay: number, bx: number, by: number, px: number, py: number) {
  const dx = bx - ax,
    dy = by - ay;
  const lenSq = dx * dx + dy * dy;
  const t = lenSq < 1e-9 ? 0 : clamp(((px - ax) * dx + (py - ay) * dy) / lenSq, 0, 1);
  return Math.hypot(ax + t * dx - px, ay + t * dy - py);
}

// Always lock the horizon micro-anchor onto the true route limb crossing (theta).
// Connect directly when the hairline stays outside the globe and clears sibling
// capsules; otherwise lift along a gentle exterior curve or hide the hairline
// while keeping the anchor pinned to the true horizon cut point.
export function computeBearingTether(
  marker: { x: number; y: number; angle: number },
  theta: number,
  frame: Stage,
  size: { w: number; h: number },
  otherBoxes: number[][],
): BearingTether | null {
  const { cx, cy, r, w, h, inset } = frame;
  const ax = cx + r * Math.cos(theta);
  const ay = cy + r * Math.sin(theta);
  if (ax < inset + 3 || ax > w - inset - 3 || ay < 3 || ay > h * 0.9) return null;

  const vx = ax - marker.x;
  const vy = ay - marker.y;
  const dist = Math.hypot(vx, vy);
  if (dist < 1e-3) return { ax, ay, ex: ax, ey: ay, d: null };

  const ux = vx / dist;
  const uy = vy / dist;
  const edge = stadiumEdgeDistance(ux, uy, size.w, size.h);
  if (dist <= edge + 3) return { ax, ay, ex: ax, ey: ay, d: null };

  const ex = marker.x + (edge + 0.5) * ux;
  const ey = marker.y + (edge + 0.5) * uy;
  if (
    segmentDistanceToPoint(ax, ay, ex, ey, cx, cy) >= r - 1 &&
    !otherBoxes.some((box) => segmentIntersectsBox(ax, ay, ex, ey, box))
  ) {
    return { ax, ay, ex, ey, d: `M${ax.toFixed(2)} ${ay.toFixed(2)}L${ex.toFixed(2)} ${ey.toFixed(2)}` };
  }

  let sweep = Math.atan2(marker.y - cy, marker.x - cx) - theta;
  while (sweep > Math.PI) sweep -= 2 * Math.PI;
  while (sweep < -Math.PI) sweep += 2 * Math.PI;

  if (Math.abs(sweep) <= Math.PI * 0.55) {
    const midAngle = theta + sweep / 2;
    const cosHalf = Math.max(0.35, Math.cos(sweep / 2));
    const selfInner = [
      marker.x - size.w / 2 + 2,
      marker.y - size.h / 2 + 2,
      marker.x + size.w / 2 - 2,
      marker.y + size.h / 2 - 2,
    ];
    for (const extra of [10, 22, 36]) {
      const rQ = Math.max(r + 16 + extra, (r + 8 + extra) / cosHalf);
      const qx = cx + rQ * Math.cos(midAngle);
      const qy = cy + rQ * Math.sin(midAngle);
      const qvx = qx - marker.x;
      const qvy = qy - marker.y;
      const qDist = Math.hypot(qvx, qvy);
      if (qDist < 1e-3) continue;
      const qux = qvx / qDist;
      const quy = qvy / qDist;
      const qEdge = stadiumEdgeDistance(qux, quy, size.w, size.h);
      if (qDist <= qEdge + 2) continue;
      const cex = marker.x + (qEdge + 0.5) * qux;
      const cey = marker.y + (qEdge + 0.5) * quy;

      const steps = 16;
      let px = ax,
        py = ay,
        ok = true;
      for (let i = 1; i <= steps; i++) {
        const t = i / steps;
        const mt = 1 - t;
        const nx = mt * mt * ax + 2 * mt * t * qx + t * t * cex;
        const ny = mt * mt * ay + 2 * mt * t * qy + t * t * cey;
        if (
          nx < inset + 2 ||
          nx > w - inset - 2 ||
          ny < 2 ||
          ny > h * 0.92 ||
          segmentDistanceToPoint(px, py, nx, ny, cx, cy) < r - 1 ||
          otherBoxes.some((box) => segmentIntersectsBox(px, py, nx, ny, box)) ||
          (i < steps && segmentIntersectsBox(px, py, nx, ny, selfInner))
        ) {
          ok = false;
          break;
        }
        px = nx;
        py = ny;
      }
      if (ok) {
        return {
          ax,
          ay,
          ex: cex,
          ey: cey,
          d: `M${ax.toFixed(2)} ${ay.toFixed(2)}Q${qx.toFixed(2)} ${qy.toFixed(2)} ${cex.toFixed(2)} ${cey.toFixed(2)}`,
        };
      }
    }
  }

  return { ax, ay, ex: ax, ey: ay, d: null };
}

export interface GlobeLayoutMetrics {
  w: number;
  h: number;
  cx: number;
  inset: number;
}

export interface GlobeProjectionMetrics {
  r: number;
  cy: number;
  globalR: number;
  focusR: number;
}

export function computeGlobeProjectionFrame(
  layout: GlobeLayoutMetrics,
  zoom: number,
): GlobeProjectionMetrics {
  const safeW = Number.isFinite(layout.w) ? Math.max(0, layout.w) : 0;
  const safeH = Number.isFinite(layout.h) ? Math.max(0, layout.h) : 0;
  const safeCx = Number.isFinite(layout.cx) ? Math.max(0, layout.cx) : 0;
  const safeInset = Number.isFinite(layout.inset) ? Math.max(0, layout.inset) : 0;
  const space = Math.max(0, safeCx - safeInset);
  const side = Math.max(0, Math.min(safeW, safeH));
  const railPad = safeW < 580 ? 0 : clamp((space - 440) * 0.25, 0, 56);
  const globalR = Math.max(0, Math.min((safeW < 580 ? 0.66 : 0.79) * side, space * 0.98 - railPad, 980));
  const focusR = Math.max(0, Math.min(0.89 * side, space - railPad * 0.5, 1100));
  const r = globalR + (focusR - globalR) * zoom;
  const topClearance = Math.max(42, Math.round(globalR * 0.075));
  const globalY = safeW < 580 ? globalR + 32 : Math.max(globalR + topClearance, 0.51 * safeH + 0.43 * globalR);
  const focusTopClearance = focusR > 0 ? Math.max(36, Math.ceil((27 * focusR) / 418) + 8) : 0;
  const focusY = safeW < 580 ? focusR + 28 : Math.max(focusR + focusTopClearance, 0.58 * safeH);
  const cy = globalY * (1 - zoom) + focusY * zoom;
  return { r, cy, globalR, focusR };
}
