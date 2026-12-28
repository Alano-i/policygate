import type React from "react";
import {
  Activity,
  Globe2,
  MonitorSmartphone,
  Network,
  Rocket,
  Route,
  Server,
  Shield,
  TrendingUp,
} from "lucide-react";
import type { TabId } from "../utils/router";

export type { TabId };

export interface NavItem {
  id: TabId;
  label: string;
  shortLabel: string;
  icon: React.ReactNode;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "实时总览", shortLabel: "总览", icon: <Activity size={16} /> },
  { id: "traffic", label: "流量大盘", shortLabel: "流量", icon: <TrendingUp size={16} /> },
  { id: "connections", label: "实时连接", shortLabel: "连接", icon: <Network size={16} /> },
  { id: "devices", label: "设备中心", shortLabel: "设备", icon: <MonitorSmartphone size={16} /> },
  { id: "dns", label: "DNS 管理", shortLabel: "DNS", icon: <Shield size={16} /> },
  { id: "rules", label: "路由规则工作台", shortLabel: "规则", icon: <Route size={16} /> },
  { id: "scenes", label: "场景与地区", shortLabel: "场景", icon: <Globe2 size={16} /> },
  { id: "nodes", label: "节点与订阅", shortLabel: "节点", icon: <Server size={16} /> },
  { id: "publish", label: "预演与发布", shortLabel: "发布", icon: <Rocket size={16} /> },
];
