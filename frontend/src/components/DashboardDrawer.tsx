import { useLayoutEffect, useRef, type ReactNode } from "react";
import { ChevronRight, X } from "lucide-react";
import type { ClashTrafficFrame, DashboardSummaryResponse, DiagnosticsRunResponse } from "../types";
import { buildDiagnosticView, formatDiagnosticSummary, formatDiagnosticTitle } from "../utils/diagnosticsView";
import { bytes, count, duration, gatewayMode, ms, testLabel, trafficLabel } from "../utils/dashboardFormat";
import type { DashboardMap } from "../utils/dashboardGeo";

export const checkStatus = { ok: "正常", warn: "注意", error: "异常", skipped: "跳过" };
const quotaStatus = {
  ok: "正常",
  warn: "偏高",
  critical: "即将耗尽",
  suspended: "暂停",
  error: "异常",
  pending: "等待采集",
  disabled: "未启用",
};
const titles: Record<string, string> = {
  gateway: "核心网关",
  dns: "DNS 服务",
  nodes: "全球节点",
  speed: "实时吞吐",
  quota: "VPS 流量配额",
  checks: "链路健康巡检",
};
type Row = [string, ReactNode];
function Details({ rows }: { rows: Row[] }) {
  return (
    <dl>
      {rows.map(([label, value], i) => (
        <div key={i}>
          <dt>{label}</dt>
          <dd>{value == null || value === "" ? "—" : value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Checks({ result }: { result?: DiagnosticsRunResponse | null }) {
  if (!result) return <p>尚未执行链路巡检</p>;
  return (
    <>
      <p>
        {new Date(result.checked_at).toLocaleString()} · {ms(result.total_latency_ms)}
      </p>
      {result.checks.map((check) => {
        const view = buildDiagnosticView(check);
        const rows: Row[] = [...view.metaChips, ...view.rows].map((v) => [v.label, v.value]);
        return (
          <section key={check.id}>
            <h2>
              {formatDiagnosticTitle(check)}{" "}
              <small data-status={check.status}>{checkStatus[check.status]}</small>
            </h2>
            <p>{formatDiagnosticSummary(check)}</p>
            {rows.length > 0 && <Details rows={rows} />}
            {view.entriesTitle && <h3>{view.entriesTitle}</h3>}
            {view.entries.map((entry) => (
              <p key={entry.id}>
                <b>
                  {entry.title} · {entry.statusText}
                </b>
                <br />
                {[entry.subtitle, entry.detail].filter(Boolean).join(" · ")}
              </p>
            ))}
            {view.emptyNote && <p>{view.emptyNote}</p>}
          </section>
        );
      })}
    </>
  );
}

interface Props {
  selected: string;
  open: (key: string) => void;
  map: DashboardMap;
  data?: DashboardSummaryResponse;
  rate?: ClashTrafficFrame;
  memory?: number | null;
}

export function DashboardDrawer({ selected, open, map, data, rate, memory }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  useLayoutEffect(() => {
    const dialog = ref.current!;
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop = 0;
    dialog.querySelector("button")?.focus({ preventScroll: true });
  }, [selected]);
  const g = data?.gateway,
    t = data?.throughput,
    dns = data?.dns,
    exit = data?.primary_exit;
  const node = selected.startsWith("node:") ? data?.nodes.proxies[selected.slice(5)] : undefined;
  const pop = map.pops.find((p) => p.id === selected || (node && p.nodes.includes(node)));
  const cached = data?.nodes.geo_cache;
  const origin = cached?.__gateway_origin__;
  const link = (key: string, label = titles[key]) => (
    <button key={key} className="related" onClick={() => open(key)}>
      {label}
      <ChevronRight size={16} />
    </button>
  );
  const calibrate = !map.origin && (
    <p>
      本地网关起点尚未校准。在操控台「实时总览」或「节点与订阅」执行一次去程路由追踪，有可用坐标后会自动显示出发弧线。
    </p>
  );
  let content: ReactNode;
  switch (selected) {
    case "gateway":
      content = (
        <>
          <Details
            rows={[
              [
                "运行状态",
                g?.online ? "运行中" : gatewayMode(g) === "—" ? "网关离线" : g?.error || gatewayMode(g),
              ],
              ["内核", [g?.core_name, g?.version].filter(Boolean).join(" ")],
              ["工作模式", gatewayMode(g)],
              ["运行时长", duration(g?.uptime_sec)],
              ["重启次数", g?.restarts],
              ["数据面", g?.dataplane_ready == null ? null : g.dataplane_ready ? "就绪" : "未就绪"],
              ["内存占用", bytes(memory)],
              ["运行配置", g?.has_live ? g.live_short_sha : "尚未发布"],
              ["本地网关", map.origin ? [origin?.country, origin?.city].filter(Boolean).join(" · ") : null],
              ["起点坐标", map.origin && `${map.origin.lat}°, ${map.origin.lng}°`],
            ]}
          />
          {calibrate}
          {link("nodes")}
          {link("speed")}
          {link("checks")}
        </>
      );
      break;
    case "speed":
      content = (
        <>
          <Details
            rows={[
              ["下行速率", bytes(rate?.down, true)],
              ["上行速率", bytes(rate?.up, true)],
              [trafficLabel(t?.today_source), bytes(t?.today_bytes)],
              ["累计下行", bytes(t?.today_download_bytes)],
              ["累计上行", bytes(t?.today_upload_bytes)],
              ["活跃连接", count(t?.active_connections)],
              ["活跃设备", count(t?.active_devices)],
            ]}
          />
          {link("gateway")}
        </>
      );
      break;
    case "dns":
      content = (
        <>
          {dns?.reachable ? (
            <Details
              rows={[
                ["解析服务", dns.effective_provider === "builtin" ? "内置 DNS" : "AdGuard Home"],
                ["监听端口", dns.listen],
                ["版本", dns.version],
                ["查询总数", count(dns.num_dns_queries)],
                ["平均处理", ms(dns.avg_processing_time_ms)],
                ["重写命中", count(dns.num_rewritten)],
                ["重写规则", dns.rewrites_count],
                ["拦截查询", count(dns.num_blocked_filtering)],
                ["缓存条目", dns.cache_entries],
                ["缓存命中率", dns.cache_hit_ratio == null ? null : dns.cache_hit_ratio + "%"],
                ["上游状态", dns.primary_degraded == null ? null : dns.primary_degraded ? "已降级" : "正常"],
              ]}
            />
          ) : (
            <p>{dns?.error || "DNS 服务未启用"}</p>
          )}
          {link("checks")}
        </>
      );
      break;
    case "quota":
      content = (
        <>
          {!data?.vps.monitors?.length && <p>暂未配置 VPS 流量监控</p>}
          {data?.vps.monitors?.map((m) => (
            <section key={m.id}>
              <h2>{m.name}</h2>
              <Details
                rows={[
                  ["节点", m.node_name],
                  ["提供方", m.provider],
                  ["状态", quotaStatus[m.status] + (m.stale ? " · 数据已过期" : "")],
                  ["已用", bytes(m.usage?.used_bytes)],
                  ["总配额", bytes(m.usage?.plan_bytes)],
                  ["可用", bytes(m.usage?.remaining_bytes)],
                  ["使用率", m.usage ? count(m.usage.used_pct) + "%" : null],
                  ["下次重置", m.usage?.next_reset_iso && new Date(m.usage.next_reset_iso).toLocaleString()],
                  ["最近错误", m.last_error],
                ]}
              />
            </section>
          ))}
        </>
      );
      break;
    case "checks":
      content = (
        <>
          <Checks result={data?.diagnostics} />
          {link("gateway")}
          {link("dns")}
        </>
      );
      break;
    case "nodes":
      content = (
        <>
          {calibrate}
          {map.pops.map((p) => link(p.id, `${p.name} · ${p.nodes.length} 节点`))}
          {link("gateway")}
        </>
      );
      break;
    default: {
      if (node) {
        const geo = cached?.[selected];
        const primary = node.name === exit?.node;
        content = (
          <>
            <Details
              rows={[
                ["节点类型", node.type],
                ["可用性", node.alive ? "在线" : node.last_tested_at ? "不可达" : "尚未确认"],
                ["延迟", ms(primary ? exit.delay_ms : node.delay)],
                ["测速目标", testLabel(g?.delay_test_url)],
                ["最近测速", node.last_tested_at && new Date(node.last_tested_at).toLocaleString()],
                ["主力出口", primary ? [exit.group, exit.via].filter(Boolean).join(" → ") || "是" : "否"],
                ["归属地", pop?.name],
                ["坐标来源", geo?.lat != null ? "去程追踪" : pop?.point ? "离线估算" : null],
                ["ASN", geo?.asn],
                ["运营商", geo?.isp],
                ["骨干标签", geo?.backbone_tags?.join(" · ")],
              ]}
            />
            {pop && link(pop.id, pop.name)}
            {link("quota")}
          </>
        );
      } else if (pop) {
        content = (
          <>
            {pop.point && (
              <p>
                {pop.point.lat}°, {pop.point.lng}° ·{" "}
                {pop.nodes.some((n) => cached?.["node:" + n.name]?.lat != null) ? "去程追踪" : "离线估算"}
              </p>
            )}
            {pop.nodes.map((n) => link("node:" + n.name, `${n.name} · ${ms(n.delay)}`))}
            {calibrate}
            {link("nodes")}
            {link("gateway")}
          </>
        );
      } else
        content = (
          <>
            <p>当前节点已不可用</p>
            {link("nodes")}
          </>
        );
    }
  }
  return (
    <dialog
      ref={ref}
      aria-labelledby="pgd-title"
      onClose={() => open("")}
      onClick={(e) => {
        if (e.target === e.currentTarget && e.clientX < e.currentTarget.getBoundingClientRect().left)
          e.currentTarget.close();
      }}
    >
      <div className="heading">
        <h2>{node ? "节点详情" : pop ? "节点分布" : "运行详情"}</h2>
        <button className="close" aria-label="关闭详情" onClick={() => ref.current?.close()}>
          <X size={18} />
        </button>
      </div>
      <h1 id="pgd-title">{node?.name || pop?.name || titles[selected] || "节点详情"}</h1>
      {content}
    </dialog>
  );
}
