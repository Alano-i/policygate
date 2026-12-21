import type { GuideNetworkInfo, GuideNetworkMode } from "../utils/networkingGuideData";

interface TopologyDiagramProps {
  mode: GuideNetworkMode;
  net: GuideNetworkInfo;
}

interface MiniDiagramProps {
  kind: "side_router" | "pbr_return" | "consumer_canary" | "client_only";
  net: GuideNetworkInfo;
}

const FONT =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif';
const MONO = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

function Defs({ idPrefix }: { idPrefix: string }) {
  return (
    <defs>
      <marker
        id={`${idPrefix}-arrow-accent`}
        viewBox="0 0 10 10"
        refX="8.5"
        refY="5"
        markerWidth="6.5"
        markerHeight="6.5"
        orient="auto-start-reverse"
      >
        <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="var(--accent)" />
      </marker>
      <marker
        id={`${idPrefix}-arrow-good`}
        viewBox="0 0 10 10"
        refX="8.5"
        refY="5"
        markerWidth="6.5"
        markerHeight="6.5"
        orient="auto-start-reverse"
      >
        <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="var(--good)" />
      </marker>
      <marker
        id={`${idPrefix}-arrow-muted`}
        viewBox="0 0 10 10"
        refX="8.5"
        refY="5"
        markerWidth="6.5"
        markerHeight="6.5"
        orient="auto-start-reverse"
      >
        <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="var(--text-muted)" />
      </marker>
      <marker
        id={`${idPrefix}-arrow-warn`}
        viewBox="0 0 10 10"
        refX="8.5"
        refY="5"
        markerWidth="6.5"
        markerHeight="6.5"
        orient="auto-start-reverse"
      >
        <path d="M 1 1.5 L 8.5 5 L 1 8.5 z" fill="var(--warning)" />
      </marker>
    </defs>
  );
}

export function NetworkingTopologySvg({ mode, net }: TopologyDiagramProps) {
  if (mode === "client_only") {
    return (
      <svg
        viewBox="0 0 760 250"
        className="w-full h-auto block select-none"
        role="img"
        aria-label="纯客户端订阅拓扑图"
        style={{ fontFamily: FONT }}
      >
        <Defs idPrefix="co" />
        <rect
          x="1"
          y="1"
          width="758"
          height="248"
          rx="12"
          fill="var(--surface-2)"
          stroke="var(--border)"
          strokeWidth="1"
        />

        {/* PolicyGate Panel (Control Plane Only) */}
        <rect
          x="26"
          y="162"
          width="210"
          height="64"
          rx="10"
          fill="var(--accent-soft)"
          stroke="var(--accent)"
          strokeWidth="1.5"
        />
        <text x="131" y="188" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--accent)">
          PolicyGate 控制面
        </text>
        <text x="131" y="209" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
          {net.gatewayIp}:8080/sub
        </text>

        {/* Client Devices */}
        <rect
          x="26"
          y="26"
          width="210"
          height="84"
          rx="10"
          fill="var(--surface-1)"
          stroke="var(--border)"
          strokeWidth="1.5"
        />
        <text x="131" y="53" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--text-primary)">
          手机 / 电脑客户端
        </text>
        <text x="131" y="73" textAnchor="middle" fontSize="11" fill="var(--text-secondary)">
          sing-box / Mihomo / Surge
        </text>
        <text x="131" y="92" textAnchor="middle" fontSize="10.5" fill="var(--text-muted)">
          本地执行分流规则
        </text>

        {/* Subscription Pull Arrow */}
        <line
          x1="131"
          y1="162"
          x2="131"
          y2="114"
          stroke="var(--accent)"
          strokeWidth="1.6"
          strokeDasharray="5 4"
          markerEnd="url(#co-arrow-accent)"
        />
        <rect x="142" y="126" width="102" height="22" rx="6" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="193" y="141" textAnchor="middle" fontSize="10.5" fill="var(--accent)">
          定时拉取订阅
        </text>

        {/* Main Router (Untouched) */}
        <rect
          x="314"
          y="34"
          width="176"
          height="68"
          rx="10"
          fill="var(--surface-1)"
          stroke="var(--border)"
          strokeWidth="1.5"
        />
        <text x="402" y="61" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--text-primary)">
          主路由（零改动）
        </text>
        <text x="402" y="82" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
          {net.lanGatewayIp}
        </text>

        {/* Client -> Main Router */}
        <line
          x1="236"
          y1="68"
          x2="310"
          y2="68"
          stroke="var(--text-muted)"
          strokeWidth="1.8"
          markerEnd="url(#co-arrow-muted)"
        />

        {/* Domestic Exit */}
        <rect
          x="568"
          y="24"
          width="166"
          height="54"
          rx="10"
          fill="var(--good-soft)"
          stroke="var(--good)"
          strokeWidth="1.4"
        />
        <text x="651" y="47" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="var(--good-ink)">
          国内站点直连
        </text>
        <text x="651" y="65" textAnchor="middle" fontSize="10.5" fill="var(--text-secondary)">
          DIRECT 出口
        </text>

        {/* Overseas Proxy Exit */}
        <rect
          x="568"
          y="102"
          width="166"
          height="54"
          rx="10"
          fill="var(--accent-soft)"
          stroke="var(--accent)"
          strokeWidth="1.4"
        />
        <text x="651" y="125" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="var(--accent)">
          海外代理节点
        </text>
        <text x="651" y="143" textAnchor="middle" fontSize="10.5" fill="var(--text-secondary)">
          客户端加密隧道
        </text>

        <path
          d="M 490 54 L 564 54"
          fill="none"
          stroke="var(--good)"
          strokeWidth="1.8"
          markerEnd="url(#co-arrow-good)"
        />
        <path
          d="M 490 82 C 522 82, 522 128, 564 128"
          fill="none"
          stroke="var(--accent)"
          strokeWidth="1.8"
          markerEnd="url(#co-arrow-accent)"
        />

        {/* Summary Note */}
        <rect x="314" y="176" width="420" height="44" rx="8" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="330" y="195" fontSize="11" fontWeight="600" fill="var(--text-primary)">
          特点：不接管局域网流量，故障半径为零
        </text>
        <text x="330" y="211" fontSize="10.5" fill="var(--text-secondary)">
          路由器与未装客户端的设备完全保持原状，适合多端统一订阅管理。
        </text>
      </svg>
    );
  }

  if (mode === "side_router") {
    return (
      <svg
        viewBox="0 0 760 270"
        className="w-full h-auto block select-none"
        role="img"
        aria-label="单网口旁路由拓扑图"
        style={{ fontFamily: FONT }}
      >
        <Defs idPrefix="sr" />
        <rect
          x="1"
          y="1"
          width="758"
          height="268"
          rx="12"
          fill="var(--surface-2)"
          stroke="var(--border)"
          strokeWidth="1"
        />

        {/* LAN Clients */}
        <rect
          x="24"
          y="46"
          width="174"
          height="90"
          rx="10"
          fill="var(--surface-1)"
          stroke="var(--border)"
          strokeWidth="1.5"
        />
        <text x="111" y="73" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--text-primary)">
          局域网终端
        </text>
        <text x="111" y="93" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
          GW: {net.gatewayIp}
        </text>
        <text x="111" y="111" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
          DNS: {net.gatewayIp}
        </text>

        {/* PolicyGate Side Router */}
        <rect
          x="256"
          y="28"
          width="216"
          height="126"
          rx="11"
          fill="var(--accent-soft)"
          stroke="var(--accent)"
          strokeWidth="1.6"
        />
        <text x="364" y="54" textAnchor="middle" fontSize="13.5" fontWeight="700" fill="var(--accent)">
          PolicyGate 旁路由
        </text>
        <text x="364" y="73" textAnchor="middle" fontSize="10.5" fill="var(--text-primary)" style={{ fontFamily: MONO }}>
          LAN: {net.gatewayIp} ({net.lanIface})
        </text>
        <rect x="272" y="84" width="184" height="26" rx="6" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="364" y="101" textAnchor="middle" fontSize="10.5" fill="var(--text-primary)">
          内置 DNS :53 → sing-box :1053
        </text>
        <rect x="272" y="116" width="184" height="26" rx="6" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="364" y="133" textAnchor="middle" fontSize="10.5" fill="var(--text-primary)">
          TProxy :7895 · send_redirects=0
        </text>

        {/* Client -> PolicyGate */}
        <line
          x1="198"
          y1="91"
          x2="252"
          y2="91"
          stroke="var(--accent)"
          strokeWidth="2"
          markerEnd="url(#sr-arrow-accent)"
        />
        <text x="225" y="80" textAnchor="middle" fontSize="10" fill="var(--accent)">
          全流量
        </text>

        {/* Main Router */}
        <rect
          x="546"
          y="46"
          width="190"
          height="90"
          rx="10"
          fill="var(--surface-1)"
          stroke="var(--good)"
          strokeWidth="1.5"
        />
        <text x="641" y="72" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--text-primary)">
          主路由 → 宽带出口
        </text>
        <text x="641" y="92" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
          {net.lanGatewayIp}
        </text>
        <text x="641" y="112" textAnchor="middle" fontSize="10.5" fill="var(--good-ink)">
          直连 & 代理节点均经此出网
        </text>

        {/* PolicyGate -> Main Router */}
        <line
          x1="472"
          y1="74"
          x2="542"
          y2="74"
          stroke="var(--good)"
          strokeWidth="1.9"
          markerEnd="url(#sr-arrow-good)"
        />
        <text x="507" y="64" textAnchor="middle" fontSize="10" fill="var(--good-ink)">
          国内直连
        </text>
        <line
          x1="472"
          y1="108"
          x2="542"
          y2="108"
          stroke="var(--accent)"
          strokeWidth="1.9"
          markerEnd="url(#sr-arrow-accent)"
        />
        <text x="507" y="123" textAnchor="middle" fontSize="10" fill="var(--accent)">
          海外隧道
        </text>

        {/* Bottom Checkpoints */}
        <rect x="24" y="182" width="712" height="66" rx="9" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="42" y="205" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
          关键要点（单网口即可落地）
        </text>
        <text x="42" y="224" fontSize="10.5" fill="var(--text-secondary)">
          1. 宿主机自身默认网关指向主路由 {net.lanGatewayIp}，仅局域网终端（或灰度单机）把网关与 DNS 指向 {net.gatewayIp}。
        </text>
        <text x="42" y="240" fontSize="10.5" fill="var(--text-secondary)">
          2. 宿主机须设 ip_forward=1 与 send_redirects=0；建议关闭主路由 IPv6 RA，避免终端绕开 IPv4 旁路由。
        </text>
      </svg>
    );
  }

  // pbr_return (default)
  return (
    <svg
      viewBox="0 0 760 286"
      className="w-full h-auto block select-none"
      role="img"
      aria-label="多线策略路由 PBR 对称回程拓扑图"
      style={{ fontFamily: FONT }}
    >
      <Defs idPrefix="pbr" />
      <rect
        x="1"
        y="1"
        width="758"
        height="284"
        rx="12"
        fill="var(--surface-2)"
        stroke="var(--border)"
        strokeWidth="1"
      />

      {/* LAN Clients */}
      <rect
        x="22"
        y="46"
        width="162"
        height="88"
        rx="10"
        fill="var(--surface-1)"
        stroke="var(--border)"
        strokeWidth="1.5"
      />
      <text x="103" y="72" textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--text-primary)">
        局域网终端
      </text>
      <text x="103" y="92" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
        GW: {net.lanGatewayIp}
      </text>
      <text x="103" y="110" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
        DNS: {net.gatewayIp}
      </text>

      {/* Main Router */}
      <rect
        x="234"
        y="34"
        width="192"
        height="112"
        rx="10"
        fill="var(--surface-1)"
        stroke="var(--good)"
        strokeWidth="1.6"
      />
      <text x="330" y="59" textAnchor="middle" fontSize="13" fontWeight="700" fill="var(--text-primary)">
        主路由（默认网关）
      </text>
      <text x="330" y="79" textAnchor="middle" fontSize="11" fill="var(--text-secondary)" style={{ fontFamily: MONO }}>
        LAN: {net.lanGatewayIp}
      </text>
      <text x="330" y="97" textAnchor="middle" fontSize="11" fill="var(--accent)" style={{ fontFamily: MONO }}>
        Transit: {net.transitRouterIp}
      </text>
      <rect x="250" y="108" width="160" height="24" rx="6" fill="var(--good-soft)" />
      <text x="330" y="124" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="var(--good-ink)">
        PBR + Exclude NAT
      </text>

      {/* Client -> Main Router */}
      <line
        x1="184"
        y1="90"
        x2="230"
        y2="90"
        stroke="var(--text-muted)"
        strokeWidth="1.9"
        markerEnd="url(#pbr-arrow-muted)"
      />

      {/* PolicyGate Gateway */}
      <rect
        x="504"
        y="28"
        width="234"
        height="124"
        rx="11"
        fill="var(--accent-soft)"
        stroke="var(--accent)"
        strokeWidth="1.6"
      />
      <text x="621" y="53" textAnchor="middle" fontSize="13.5" fontWeight="700" fill="var(--accent)">
        PolicyGate 原生网关
      </text>
      <text x="621" y="72" textAnchor="middle" fontSize="9.8" fill="var(--text-primary)" style={{ fontFamily: MONO }}>
        LAN {net.gatewayIp} · Transit {net.transitGatewayIp}
      </text>
      <rect x="522" y="82" width="198" height="26" rx="6" fill="var(--surface-1)" stroke="var(--border)" />
      <text x="621" y="99" textAnchor="middle" fontSize="10.5" fill="var(--text-primary)">
        TProxy :7895 + 内置 DNS :53
      </text>
      <rect x="522" y="114" width="198" height="26" rx="6" fill="var(--surface-1)" stroke="var(--border)" />
      <text x="621" y="131" textAnchor="middle" fontSize="10.5" fill="var(--text-primary)">
        对称回程 table 90（0x1000）
      </text>

      {/* Main Router <-> PolicyGate Transit */}
      <line
        x1="426"
        y1="68"
        x2="500"
        y2="68"
        stroke="var(--accent)"
        strokeWidth="1.9"
        markerEnd="url(#pbr-arrow-accent)"
      />
      <text x="463" y="58" textAnchor="middle" fontSize="10" fill="var(--accent)">
        PBR 去程
      </text>
      <line
        x1="504"
        y1="108"
        x2="430"
        y2="108"
        stroke="var(--warning)"
        strokeWidth="1.9"
        strokeDasharray="5 3"
        markerEnd="url(#pbr-arrow-warn)"
      />
      <text x="467" y="124" textAnchor="middle" fontSize="10" fill="var(--warning-ink)">
        对称回程
      </text>

      {/* Direct Bypass / Rollback Callout */}
      <rect x="22" y="178" width="714" height="84" rx="9" fill="var(--surface-1)" stroke="var(--border)" />
      <text x="40" y="201" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
        生产推荐：真实终端 IP 可观测 + 低影响面快速回滚
      </text>
      <text x="40" y="221" fontSize="10.5" fill="var(--text-secondary)">
        1. 中转口关闭源 NAT（Exclude NAT），PolicyGate 看到真实终端源 IP；回程经 table 90 原路返回主路由避免非对称丢包。
      </text>
      <text x="40" y="238" fontSize="10.5" fill="var(--text-secondary)">
        2. 网关 DNS 在线（或未改全屋 DHCP DNS）时，停用主路由 PBR 即可秒级直连；若唯一 DNS 指向已停机网关须同步恢复主路由 DNS。
      </text>
      <text x="40" y="254" fontSize="10.5" fill="var(--text-muted)">
        3. 若主路由对中转口发送健康探针，请保持 PBR_PEER_IP={net.transitRouterIp} 对齐主路由中转地址。
      </text>
    </svg>
  );
}

export function RouterMiniDiagramSvg({ kind, net }: MiniDiagramProps) {
  if (kind === "pbr_return") {
    return (
      <svg
        viewBox="0 0 640 102"
        className="w-full h-auto block select-none"
        role="img"
        aria-label="多线策略路由流向简图"
        style={{ fontFamily: FONT }}
      >
        <Defs idPrefix="mpbr" />
        <rect x="1" y="1" width="638" height="100" rx="10" fill="var(--surface-2)" stroke="var(--border)" />
        <rect x="16" y="22" width="136" height="58" rx="8" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="84" y="47" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
          局域网终端
        </text>
        <text x="84" y="65" textAnchor="middle" fontSize="10" fill="var(--text-muted)" style={{ fontFamily: MONO }}>
          GW {net.lanGatewayIp}
        </text>

        <line x1="152" y1="51" x2="196" y2="51" stroke="var(--text-muted)" strokeWidth="1.6" markerEnd="url(#mpbr-arrow-muted)" />

        <rect x="200" y="18" width="176" height="66" rx="8" fill="var(--surface-1)" stroke="var(--good)" strokeWidth="1.4" />
        <text x="288" y="42" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
          主路由 PBR + Exclude NAT
        </text>
        <text x="288" y="60" textAnchor="middle" fontSize="10" fill="var(--accent)" style={{ fontFamily: MONO }}>
          Transit {net.transitRouterIp}
        </text>
        <text x="288" y="75" textAnchor="middle" fontSize="9.5" fill="var(--good-ink)">
          禁 PBR 快速回退直连
        </text>

        <line x1="376" y1="39" x2="438" y2="39" stroke="var(--accent)" strokeWidth="1.7" markerEnd="url(#mpbr-arrow-accent)" />
        <text x="407" y="31" textAnchor="middle" fontSize="9.5" fill="var(--accent)">
          去程
        </text>
        <line x1="442" y1="65" x2="380" y2="65" stroke="var(--warning)" strokeWidth="1.7" strokeDasharray="4 3" markerEnd="url(#mpbr-arrow-warn)" />
        <text x="411" y="79" textAnchor="middle" fontSize="9.5" fill="var(--warning-ink)">
          对称回程
        </text>

        <rect x="442" y="18" width="182" height="66" rx="8" fill="var(--accent-soft)" stroke="var(--accent)" strokeWidth="1.4" />
        <text x="533" y="42" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--accent)">
          PolicyGate 网关
        </text>
        <text x="533" y="60" textAnchor="middle" fontSize="10" fill="var(--text-primary)" style={{ fontFamily: MONO }}>
          {net.transitGatewayIp} / {net.gatewayIp}
        </text>
        <text x="533" y="75" textAnchor="middle" fontSize="9.5" fill="var(--text-secondary)">
          TProxy :7895 · DNS :53
        </text>
      </svg>
    );
  }

  if (kind === "consumer_canary") {
    return (
      <svg
        viewBox="0 0 640 102"
        className="w-full h-auto block select-none"
        role="img"
        aria-label="单设备手动灰度流向简图"
        style={{ fontFamily: FONT }}
      >
        <Defs idPrefix="mcan" />
        <rect x="1" y="1" width="638" height="100" rx="10" fill="var(--surface-2)" stroke="var(--border)" />
        <rect x="16" y="14" width="166" height="34" rx="7" fill="var(--accent-soft)" stroke="var(--accent)" />
        <text x="99" y="35" textAnchor="middle" fontSize="11" fontWeight="600" fill="var(--accent)">
          测试机（手设 GW {net.gatewayIp}）
        </text>
        <rect x="16" y="56" width="166" height="32" rx="7" fill="var(--surface-1)" stroke="var(--border)" />
        <text x="99" y="76" textAnchor="middle" fontSize="10.5" fill="var(--text-secondary)">
          其余全屋设备（原状直连）
        </text>

        <line x1="182" y1="31" x2="246" y2="31" stroke="var(--accent)" strokeWidth="1.7" markerEnd="url(#mcan-arrow-accent)" />
        <rect x="250" y="12" width="166" height="38" rx="8" fill="var(--accent-soft)" stroke="var(--accent)" />
        <text x="333" y="35" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--accent)">
          PolicyGate ({net.gatewayIp})
        </text>

        <line x1="416" y1="31" x2="466" y2="45" stroke="var(--good)" strokeWidth="1.7" markerEnd="url(#mcan-arrow-good)" />
        <line x1="182" y1="72" x2="466" y2="62" stroke="var(--text-muted)" strokeWidth="1.5" strokeDasharray="4 3" markerEnd="url(#mcan-arrow-muted)" />

        <rect x="470" y="22" width="154" height="58" rx="8" fill="var(--surface-1)" stroke="var(--good)" strokeWidth="1.4" />
        <text x="547" y="47" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
          家用硬路由
        </text>
        <text x="547" y="65" textAnchor="middle" fontSize="10" fill="var(--text-muted)" style={{ fontFamily: MONO }}>
          {net.lanGatewayIp}（未改动）
        </text>
      </svg>
    );
  }

  // side_router
  return (
    <svg
      viewBox="0 0 640 102"
      className="w-full h-auto block select-none"
      role="img"
      aria-label="单网口旁路由流向简图"
      style={{ fontFamily: FONT }}
    >
      <Defs idPrefix="msr" />
      <rect x="1" y="1" width="638" height="100" rx="10" fill="var(--surface-2)" stroke="var(--border)" />
      <rect x="16" y="22" width="150" height="58" rx="8" fill="var(--surface-1)" stroke="var(--border)" />
      <text x="91" y="46" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
        局域网终端
      </text>
      <text x="91" y="64" textAnchor="middle" fontSize="10" fill="var(--text-muted)" style={{ fontFamily: MONO }}>
        GW/DNS {net.gatewayIp}
      </text>

      <line x1="166" y1="51" x2="218" y2="51" stroke="var(--accent)" strokeWidth="1.7" markerEnd="url(#msr-arrow-accent)" />

      <rect x="222" y="18" width="196" height="66" rx="8" fill="var(--accent-soft)" stroke="var(--accent)" strokeWidth="1.4" />
      <text x="320" y="42" textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--accent)">
        PolicyGate 旁路由
      </text>
      <text x="320" y="60" textAnchor="middle" fontSize="10" fill="var(--text-primary)" style={{ fontFamily: MONO }}>
        {net.gatewayIp} · TProxy + DNS :53
      </text>
      <text x="320" y="75" textAnchor="middle" fontSize="9.5" fill="var(--text-secondary)">
        宿主机 send_redirects=0
      </text>

      <line x1="418" y1="51" x2="470" y2="51" stroke="var(--good)" strokeWidth="1.7" markerEnd="url(#msr-arrow-good)" />

      <rect x="474" y="22" width="150" height="58" rx="8" fill="var(--surface-1)" stroke="var(--good)" strokeWidth="1.4" />
      <text x="549" y="46" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="var(--text-primary)">
        主路由 → 互联网
      </text>
      <text x="549" y="64" textAnchor="middle" fontSize="10" fill="var(--text-muted)" style={{ fontFamily: MONO }}>
        {net.lanGatewayIp}
      </text>
    </svg>
  );
}
