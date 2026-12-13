import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { recheckSession } from "../api/client";
import { retryDelay } from "../utils/viewState";

type State = "disabled" | "connecting" | "connected" | "disconnected";

/** Periodic feeds become live only after a valid sample. Idle log streams need no heartbeat. */
export function useLiveFeed(url: string | null, receive: (raw: string) => boolean, restart = 0, periodic = true) {
  const handler = useRef(receive);
  useLayoutEffect(() => { handler.current = receive; });
  const [state, setState] = useState<State>(url ? "connecting" : "disabled");
  useEffect(() => {
    if (!url) { setState("disabled"); return; }
    let active = true;
    let socket: WebSocket | undefined;
    let retry: number | undefined;
    let timeout: number | undefined;
    let failures = 0;
    function disconnect(event?: CloseEvent) {
      window.clearTimeout(timeout);
      if (!active) return;
      setState("disconnected");
      if (event && [1006, 1008, 4401].includes(event.code)) void recheckSession().catch(() => {});
      retry = window.setTimeout(connect, retryDelay(failures++));
    }
    function connect() {
      if (!active || !url) return;
      try {
        const ws = new WebSocket(url);
        socket = ws;
        const watchdog = () => {
          window.clearTimeout(timeout);
          timeout = window.setTimeout(() => ws.close(), 15000);
        };
        watchdog();
        ws.onopen = () => {
          if (!periodic && active) {
            window.clearTimeout(timeout);
            setState("connected");
          }
        };
        ws.onmessage = ev => {
          if (!active || ws !== socket) return;
          try {
            if (!handler.current(ev.data)) return;
          } catch { return; } // Invalid frames never refresh the heartbeat.
          failures = 0;
          if (periodic) watchdog();
          setState("connected");
        };
        ws.onclose = disconnect;
        ws.onerror = () => ws.close();
      } catch { disconnect(); }
    }
    setState("connecting");
    connect();
    return () => {
      active = false;
      window.clearTimeout(retry);
      window.clearTimeout(timeout);
      socket?.close();
    };
  }, [url, restart, periodic]);
  return url ? state : "disabled";
}
