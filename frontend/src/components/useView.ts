import { useEffect, useRef, useState } from "react";
import { copyToClipboard } from "../utils/settingsMeta";
import { compactQuery } from "../utils/viewState";
import { useToast } from "./ToastProvider";

export function useCompactView() {
  const [compact, setCompact] = useState(() => window.matchMedia(compactQuery).matches);
  useEffect(() => {
    const media = window.matchMedia(compactQuery);
    const update = () => setCompact(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return compact;
}

export function useCopyFeedback() {
  const { flash } = useToast();
  const [copied, setCopied] = useState("");
  const seq = useRef(0);
  const timer = useRef<number>();
  useEffect(() => () => {
    ++seq.current;
    window.clearTimeout(timer.current);
  }, []);
  async function copy(text: string, key = "copied") {
    const id = ++seq.current;
    window.clearTimeout(timer.current);
    setCopied("");
    try {
      await copyToClipboard(text);
      if (seq.current !== id) return;
      setCopied(key);
      timer.current = window.setTimeout(() => setCopied(""), 2000);
    } catch {
      if (seq.current === id) flash("error", "复制失败，请检查剪贴板权限");
    }
  }
  return { copied, copy };
}
