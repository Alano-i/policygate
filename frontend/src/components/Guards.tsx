import React, { createContext, useContext, useLayoutEffect, useMemo, useRef } from "react";
import { requestGate } from "../utils/requestState";

export function useRequestGate() {
  const gate = useMemo(requestGate, []);
  useLayoutEffect(() => gate.cancel, [gate]);
  return gate;
}

type Guard = "dirty" | "busy";
const Navigation = createContext<Map<symbol, Guard> | null>(null);

export function useNavigation() {
  const guards = useMemo(() => new Map<symbol, Guard>(), []);
  useLayoutEffect(() => {
    const beforeUnload = (event: BeforeUnloadEvent) => {
      if (guards.size) {
        event.preventDefault();
        event.returnValue = true;
      }
    };
    window.addEventListener("beforeunload", beforeUnload);
    return () => window.removeEventListener("beforeunload", beforeUnload);
  }, [guards]);
  return { guards, allow: () => canLeave(guards) };
}

function canLeave(guards: Map<symbol, Guard>) {
  if (Array.from(guards.values()).includes("busy")) return false;
  return !guards.size || confirmDiscard();
}

export const GuardProvider = Navigation.Provider;
export const confirmDiscard = () => window.confirm("有未保存的修改，确定放弃并离开？");

export function useUnsaved(dirty: boolean, busy = false) {
  const guards = useContext(Navigation);
  const id = useRef(Symbol());
  useLayoutEffect(() => {
    const key = id.current;
    if (dirty || busy) guards?.set(key, busy ? "busy" : "dirty");
    return () => { guards?.delete(key); };
  }, [guards, dirty, busy]);
}

export function Skeleton() {
  return <div role="status" className="pp-card p-5 space-y-4">
    <span className="text-sm">正在加载…</span>
    {[70, 95, 45].map((width) => <div key={width} className="rounded h-3 motion-safe:animate-pulse"
      style={{ width: width + "%", background: "var(--surface-2)" }} />)}
  </div>;
}

export class ViewBoundary extends React.Component<React.PropsWithChildren<{ allowReload: () => boolean }>, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }

  render() {
    if (!this.state.failed) return this.props.children;
    return <div role="alert" className="pp-card p-5 space-y-3">
      <p>页面加载失败。请重试，若版本已更新可重新加载页面。</p>
      <button className="pp-btn mr-2" onClick={() => this.setState({ failed: false })}>重试</button>
      <button className="pp-btn" onClick={() => {
        if (this.props.allowReload()) location.reload();
      }}>重新加载页面</button>
    </div>;
  }
}
