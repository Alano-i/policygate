export type TabId =
  | "overview"
  | "dashboard"
  | "traffic"
  | "connections"
  | "devices"
  | "dns"
  | "rules"
  | "scenes"
  | "nodes"
  | "publish"
  | "settings";

export type RulesViewMode = "visual" | "devices" | "yaml";
export type DnsSubTab = "querylog" | "rewrites";
export type NodesSubTab = "subscriptions" | "manual";

export interface RouteState {
  tab: TabId;
  domain?: string;
  q?: string;
  rulesView?: RulesViewMode;
  rulesTarget?: string;
  dnsTab?: DnsSubTab;
  nodesTab?: NodesSubTab;
}

export interface ParsedRouteResult {
  route: RouteState;
  canonicalUrl: string;
  needsNormalize: boolean;
  isUnknownPath: boolean;
}

export interface HistoryLike {
  pushState(data: unknown, unused: string, url?: string | URL | null): void;
  replaceState(data: unknown, unused: string, url?: string | URL | null): void;
}

export interface LocationLike {
  pathname: string;
  search: string;
  hash?: string;
}

export interface RouterEnv {
  location: LocationLike;
  history: HistoryLike;
  document?: { title: string };
  addEventListener(type: "popstate", listener: () => void): void;
  removeEventListener(type: "popstate", listener: () => void): void;
}

export const DEFAULT_TAB: TabId = "overview";
export const APP_TITLE_SUFFIX = "PolicyGate";

export const TAB_PATHS: Record<TabId, string> = {
  overview: "/",
  dashboard: "/dashboard",
  traffic: "/traffic",
  connections: "/connections",
  devices: "/devices",
  dns: "/dns",
  rules: "/rules",
  scenes: "/scenes",
  nodes: "/nodes",
  publish: "/publish",
  settings: "/settings",
};

export const TAB_TITLES: Record<TabId, string> = {
  overview: "实时总览",
  dashboard: "态势大屏",
  traffic: "流量大盘",
  connections: "实时连接",
  devices: "设备中心",
  dns: "DNS 管理",
  rules: "路由规则工作台",
  scenes: "场景与地区",
  nodes: "节点与订阅",
  publish: "预演与发布",
  settings: "系统设置",
};

const PATH_TO_TAB: Record<string, { tab: TabId; alias?: boolean }> = {
  "/": { tab: "overview" },
  "/dashboard": { tab: "dashboard" },
  "/overview": { tab: "overview", alias: true },
  "/traffic": { tab: "traffic" },
  "/connections": { tab: "connections" },
  "/devices": { tab: "devices" },
  "/dns": { tab: "dns" },
  "/rules": { tab: "rules" },
  "/scenes": { tab: "scenes" },
  "/nodes": { tab: "nodes" },
  "/publish": { tab: "publish" },
  "/settings": { tab: "settings" },
};

function normalizePathname(rawPathname: string): string {
  const trimmed = (rawPathname || "/").trim();
  const collapsed = `/${trimmed}`.replace(/\/+/g, "/");
  if (collapsed.length > 1 && collapsed.endsWith("/")) {
    return collapsed.slice(0, -1);
  }
  return collapsed;
}

export function normalizeRouteState(route: RouteState): RouteState {
  const normalized: RouteState = { tab: route.tab };
  if (route.tab === "connections" && route.q?.trim()) {
    normalized.q = route.q.trim();
  } else if (route.tab === "rules") {
    if (route.rulesView === "devices" || route.rulesView === "yaml") {
      normalized.rulesView = route.rulesView;
    } else {
      if (typeof route.domain === "string" && route.domain.trim()) {
        normalized.domain = route.domain.trim();
      }
      if (typeof route.rulesTarget === "string" && route.rulesTarget.trim()) {
        normalized.rulesTarget = route.rulesTarget.trim();
      }
    }
  } else if (route.tab === "dns") {
    if (route.dnsTab === "rewrites") {
      normalized.dnsTab = "rewrites";
    }
  } else if (route.tab === "nodes") {
    if (route.nodesTab === "subscriptions" || route.nodesTab === "manual") {
      normalized.nodesTab = route.nodesTab;
    }
  }
  return normalized;
}

export function buildRouteUrl(route: RouteState): string {
  const normalized = normalizeRouteState(route);
  const path = TAB_PATHS[normalized.tab];
  const params = new URLSearchParams();

  if (normalized.tab === "connections" && normalized.q) {
    params.set("q", normalized.q);
  } else if (normalized.tab === "rules") {
    if (normalized.rulesView) {
      params.set("view", normalized.rulesView);
    } else {
      if (normalized.domain) {
        params.set("domain", normalized.domain);
      }
      if (normalized.rulesTarget) {
        params.set("to", normalized.rulesTarget);
      }
    }
  } else if (normalized.tab === "dns") {
    if (normalized.dnsTab) {
      params.set("tab", normalized.dnsTab);
    }
  } else if (normalized.tab === "nodes") {
    if (normalized.nodesTab) {
      params.set("tab", normalized.nodesTab);
    }
  }

  const query = params.toString();
  return query ? `${path}?${query}` : path;
}

export function formatPageTitle(tab: TabId): string {
  return `${TAB_TITLES[tab]} - ${APP_TITLE_SUFFIX}`;
}

export function parseRoute(pathname: string, search = ""): ParsedRouteResult {
  const rawPathname = pathname || "/";
  const normalizedPath = normalizePathname(rawPathname);
  const matched = PATH_TO_TAB[normalizedPath.toLowerCase()];
  const isUnknownPath = !matched;
  const tab: TabId = matched ? matched.tab : DEFAULT_TAB;

  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const draft: RouteState = { tab };

  if (!isUnknownPath) {
    if (tab === "connections") {
      draft.q = params.get("q") || undefined;
    } else if (tab === "rules") {
      const view = params.get("view")?.trim().toLowerCase();
      const domain = params.get("domain")?.trim();
      const to = params.get("to")?.trim();
      if (view === "devices" || view === "yaml") {
        draft.rulesView = view;
      } else {
        if (domain) draft.domain = domain;
        if (to) draft.rulesTarget = to;
      }
    } else if (tab === "dns") {
      const subTab = params.get("tab")?.trim().toLowerCase();
      if (subTab === "rewrites") {
        draft.dnsTab = "rewrites";
      }
    } else if (tab === "nodes") {
      const subTab = params.get("tab")?.trim().toLowerCase();
      if (subTab === "subscriptions" || subTab === "manual") {
        draft.nodesTab = subTab;
      }
    }
  }

  const route = normalizeRouteState(draft);
  const canonicalUrl = buildRouteUrl(route);
  const currentUrl = `${rawPathname}${search}`;
  const needsNormalize = isUnknownPath || Boolean(matched?.alias) || currentUrl !== canonicalUrl;

  return {
    route,
    canonicalUrl,
    needsNormalize,
    isUnknownPath,
  };
}

export function createBrowserRouter(env: RouterEnv) {
  const updateTitle = (tab: TabId) => {
    if (env.document) {
      env.document.title = formatPageTitle(tab);
    }
  };

  const readCurrentRoute = (): ParsedRouteResult => {
    return parseRoute(env.location.pathname, env.location.search);
  };

  const syncInitialRoute = (): RouteState => {
    const parsed = readCurrentRoute();
    if (parsed.needsNormalize) {
      env.history.replaceState({ route: parsed.route }, "", parsed.canonicalUrl);
    }
    updateTitle(parsed.route.tab);
    return parsed.route;
  };

  const navigate = (
    next: RouteState,
    options?: { replace?: boolean }
  ): { route: RouteState; url: string; changed: boolean } => {
    const route = normalizeRouteState(next);
    const url = buildRouteUrl(route);
    const currentUrl = `${env.location.pathname || "/"}${env.location.search || ""}`;

    if (url === currentUrl) {
      updateTitle(route.tab);
      return { route, url, changed: false };
    }

    if (options?.replace) {
      env.history.replaceState({ route }, "", url);
    } else {
      env.history.pushState({ route }, "", url);
    }
    updateTitle(route.tab);
    return { route, url, changed: true };
  };

  const subscribe = (onChange: (route: RouteState) => void): (() => void) => {
    const handlePopState = () => {
      const parsed = readCurrentRoute();
      if (parsed.isUnknownPath) {
        env.history.replaceState({ route: parsed.route }, "", parsed.canonicalUrl);
      }
      updateTitle(parsed.route.tab);
      onChange(parsed.route);
    };
    env.addEventListener("popstate", handlePopState);
    return () => env.removeEventListener("popstate", handlePopState);
  };

  return {
    readCurrentRoute,
    syncInitialRoute,
    navigate,
    subscribe,
  };
}
