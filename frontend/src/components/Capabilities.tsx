import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { GatewayCapabilitiesResponse } from "../types";
import { useRequestGate } from "./Guards";

export function useCapabilities() {
  const gate = useRequestGate();
  const [caps, setCaps] = useState<GatewayCapabilitiesResponse | null>(null);
  const [loadingCaps, setLoadingCaps] = useState(true);
  const load = useCallback(async () => {
    const request = gate.begin("kernel");
    setLoadingCaps(true);
    try {
      const next = await api.getGatewayCapabilities(false, request.signal);
      if (request.current()) setCaps(next);
    } catch {
      if (request.current()) setCaps(null);
    } finally {
      if (request.current()) setLoadingCaps(false);
    }
  }, [gate]);
  useEffect(() => { void load(); }, [load]);
  const capabilityNotice = !caps && (loadingCaps
    ? <p role="status">正在读取内核能力…</p>
    : <p className="pp-notice" role="alert">无法确认内核能力，暂不可新增版本限定项。
        <button type="button" className="pp-btn" onClick={load}>重试</button>
      </p>);
  return { caps, loadingCaps, capabilityNotice };
}
