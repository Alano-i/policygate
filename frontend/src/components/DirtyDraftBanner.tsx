import { ArrowRight } from "lucide-react";

export interface DirtyDraftBannerProps {
  onGoPublish: () => void;
}

export function DirtyDraftBanner({ onGoPublish }: DirtyDraftBannerProps) {
  return (
    <div
      className="fixed pg-dirty-draft-banner left-3 right-3 md:bottom-5 md:left-auto md:right-6 z-20 flex items-center justify-between gap-3 px-4 py-2.5 rounded-xl shadow-lg text-xs pg-glass-bar pg-page-enter"
      style={{
        border: "1px solid var(--warning)",
        boxShadow: "0 10px 28px rgba(0,0,0,0.22), inset 0 1px 0 var(--glass-rim)",
      }}
    >
      <div className="flex items-center gap-2 min-w-0">
        <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ background: "var(--warning)" }} />
        <span className="font-medium truncate">草稿有未发布改动</span>
      </div>
      <button
        type="button"
        className="pp-btn pp-btn-primary !py-1.5 !px-3 text-xs shrink-0"
        onClick={onGoPublish}
      >
        去预演并发布 <ArrowRight size={13} />
      </button>
    </div>
  );
}
