import type { RouteRule, SniffProtocol } from "../types";

export const protocols: SniffProtocol[] = ["bittorrent", "quic", "tls", "http", "dns", "ssh", "stun", "dtls", "rdp"];

export function conditionDraft(rule?: RouteRule) {
  return {
    addresses: Array.isArray(rule?.ip_cidr) ? rule.ip_cidr.join(", ") : "",
    ports: [rule?.port, rule?.port_range].filter(Array.isArray).flat().join(", "),
    protocols: Array.isArray(rule?.protocol) ? rule.protocol : [],
    network: rule?.network === "tcp" || rule?.network === "udp" ? rule.network : "" as const,
  };
}

export type ConditionDraft = ReturnType<typeof conditionDraft>;

export function conditionLabels(r: RouteRule) {
  return [
    r.ip_cidr?.length && "IP-CIDR",
    (r.port?.length || r.port_range?.length) && "PORT",
    r.protocol?.length && "PROTOCOL",
    typeof r.network === "string" && r.network.toUpperCase(),
  ].filter((label): label is string => Boolean(label));
}

function validAddress(value: string) {
  const [ip, prefix, extra] = value.split("/");
  const v6 = ip.includes(":");
  if (extra !== undefined || (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > (v6 ? 128 : 32)))) return false;
  if (!v6) {
    const bytes = ip.split(".");
    return bytes.length === 4 && bytes.every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255);
  }
  if (!/^[\da-f:.]+$/i.test(ip)) return false;
  try {
    return Boolean(new URL("http://[" + ip + "]").hostname);
  } catch {
    return false;
  }
}

export function applyConditions(rule: RouteRule, draft: ConditionDraft): RouteRule {
  const next = { ...rule };
  delete next.ip_cidr;
  delete next.port;
  delete next.port_range;
  delete next.network;
  delete next.protocol;
  const split = (s: string) => [...new Set(s.split(/[\s,，]+/).filter(Boolean))];
  const addresses = split(draft.addresses);
  if (!addresses.every(validAddress)) throw new Error("请检查 IPv4 或 IPv6 地址及前缀长度");
  if (addresses.length) next.ip_cidr = addresses;
  for (const value of split(draft.ports)) {
    const match = /^(\d{1,5})(?:[:-](\d{1,5}))?$/.exec(value);
    const from = Number(match?.[1]);
    const to = Number(match?.[2]);
    if (!match || from < 1 || from > 65535 || (match[2] && (to <= from || to > 65535))) {
      throw new Error("端口为 1 至 65535 的整数，范围需从小到大，如 6881:6889");
    }
    if (match[2]) (next.port_range ??= []).push(from + ":" + to);
    else (next.port ??= []).push(from);
  }
  if (draft.network && draft.network !== "tcp" && draft.network !== "udp") throw new Error("请选择 TCP 或 UDP");
  if (draft.protocols.some((p) => !protocols.includes(p))) throw new Error("不支持此嗅探协议");
  if (draft.network) next.network = draft.network;
  if (draft.protocols.length) next.protocol = draft.protocols;
  if (!conditionLabels(next).length && !next.geosite && !next.geoip && !next["geoip-lite"] && !next.custom &&
      !next.domain?.length && !next.domain_suffix?.length && !next.domain_keyword?.length) {
    throw new Error("请至少填写一项匹配条件");
  }
  return next;
}
