import { useState } from "react";
import { ChevronDown } from "lucide-react";
import { SmoothCollapse } from "./SmoothCollapse";

interface RegionNodesProps {
  primary?: string;
  nodes: string[];
  hitCount: number;
  search: string;
}

export function RegionNodes({ primary, nodes, hitCount, search }: RegionNodesProps) {
  const [expanded, setExpanded] = useState(false);
  const [dismissed, setDismissed] = useState("");
  if (dismissed && dismissed !== search) setDismissed("");
  const auto = hitCount > 0;
  const open = nodes.length > 1 && (auto ? dismissed !== search : expanded);

  if (!nodes.length) {
    return (
      <div className="text-xs italic" style={{ color: "var(--text-muted)" }}>
        暂无匹配节点（生成配置时会自动跳过）
      </div>
    );
  }

  return (
    <div>
      <div className="flex items-center justify-between gap-2">
        <span className={`pp-chip min-w-0 ${auto && nodes[0] === primary ? "pp-chip-scene" : ""}`}>
          <span className="truncate" title={primary}>主 · {primary}</span>
        </span>
        {nodes.length > 1 && (
          <button
            type="button"
            className="inline-flex shrink-0 items-center gap-1 text-xs cursor-pointer hover:opacity-80"
            style={{ color: "var(--accent)" }}
            aria-expanded={open}
            onClick={() => {
              if (auto) setDismissed(open ? search : "");
              else setExpanded(!open);
            }}
          >
            共 {nodes.length} 个 · {open ? "收起" : "查看全部"}
            <ChevronDown size={13} className={`transition-transform ${open ? "rotate-180" : ""}`} />
          </button>
        )}
      </div>
      <SmoothCollapse open={open} lazy>
        <NodeList key={search} primary={primary} nodes={nodes} hitCount={hitCount} />
      </SmoothCollapse>
    </div>
  );
}

function NodeList({ primary, nodes, hitCount }: Omit<RegionNodesProps, "search">) {
  const [filter, setFilter] = useState("");
  const local = nodes.length > 8 ? filter : "";
  const term = local.trim().toLowerCase();

  return (
    <>
      {nodes.length > 8 && (
        <div className="pt-2">
          <input type="search" className="pp-input w-full !py-1 text-xs"
            placeholder={`筛选 ${nodes.length} 个节点...`} value={local}
            onChange={(e) => setFilter(e.target.value)} />
        </div>
      )}
      <div className="pt-2">
        <div className="flex flex-wrap gap-1.5 max-h-44 overflow-y-auto pr-0.5">
          {nodes.map((name, index) => {
            if (term && !name.toLowerCase().includes(term)) return null;
            return (
              <span key={name} title={name}
                className={`pp-chip max-w-full ${index < hitCount ? "pp-chip-scene" : ""}`}
                style={name === primary ? { outline: "2px solid var(--accent)", outlineOffset: "-2px", fontWeight: 600 } : undefined}
              >
                <span className="truncate">{name === primary && "主 · "}{name}</span>
              </span>
            );
          })}
          {term && !nodes.some((name) => name.toLowerCase().includes(term)) && (
            <span className="text-xs" style={{ color: "var(--text-muted)" }}>没有符合筛选的节点</span>
          )}
        </div>
      </div>
    </>
  );
}
