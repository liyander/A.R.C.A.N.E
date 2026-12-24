import {
  Activity,
  Ban,
  BellRing,
  Binary,
  BookMarked,
  BookOpenCheck,
  Bot,
  BotMessageSquare,
  Brain,
  BrainCircuit,
  Bug,
  ClipboardList,
  Cloud,
  CloudCog,
  Eye,
  FileCode,
  FileCode2,
  FileSearch2,
  FlaskConical,
  FolderOpen,
  FolderSync,
  Globe,
  Grid3x3,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  type LucideIcon,
  Map,
  MessageSquare,
  Milestone,
  MonitorPlay,
  Network,
  Plug,
  Radio,
  RadioTower,
  Repeat2,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  ShieldEllipsis,
  ShieldX,
  Smartphone,
  Sparkles,
  Swords,
  Target,
  Terminal,
  Trophy,
  Waypoints,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  collapsible?: boolean;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "Operate",
    items: [
      { id: "dashboard", title: "Overview", url: "/dashboard", icon: LayoutDashboard },
      { id: "tasks", title: "Tasks", url: "/function/tasks", icon: Target },
      { id: "findings", title: "Findings", url: "/function/findings", icon: Bug },
      { id: "approvals", title: "Approvals", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "reverse", title: "Reverse engineering", url: "/function/reverse", icon: Binary },
      { id: "chat", title: "Chat", url: "/chat", icon: MessageSquare },
      { id: "ai-browser", title: "AI browser", url: "/function/ai-browser", icon: Globe },
      { id: "mobile", title: "Mobile app testing", url: "/function/mobile", icon: Smartphone },
      { id: "ai-app-test", title: "AI app testing", url: "/function/ai-app-test", icon: BrainCircuit },
      { id: "api-test", title: "API testing", url: "/function/api-test", icon: Waypoints },
      { id: "cloud-review", title: "Cloud review", url: "/function/cloud-review", icon: CloudCog },
    ],
  },
  {
    id: 2,
    label: "Recon",
    items: [
      { id: "assets", title: "Assets", url: "/function/assets", icon: Network },
      { id: "inframap", title: "Infrastructure map", url: "/function/inframap", icon: Map },
      { id: "appmap", title: "Application map", url: "/function/appmap", icon: FileCode2 },
      { id: "source-map", title: "Source map", url: "/function/source-map", icon: FolderSync },
      { id: "attack-path-planner", title: "Attack paths", url: "/function/attack-path-planner", icon: Milestone },
      { id: "watch", title: "Surface watch", url: "/function/watch", icon: Eye },
      { id: "memory", title: "Target memory", url: "/function/memory", icon: Brain },
      { id: "cve", title: "CVE lookup", url: "/function/cve", icon: ShieldX },
    ],
  },
  {
    id: 3,
    label: "Programs",
    items: [
      { id: "campaign-builder", title: "Campaigns", url: "/function/campaign-builder", icon: Milestone },
      { id: "test-library", title: "Test library", url: "/function/test-library", icon: BookOpenCheck },
      { id: "playbooks", title: "Playbooks", url: "/function/playbooks", icon: BookMarked },
      { id: "regression-campaigns", title: "Regression runs", url: "/function/regression-campaigns", icon: Activity },
      { id: "endpoint-coverage", title: "Endpoint coverage", url: "/function/endpoint-coverage", icon: Grid3x3 },
      { id: "coverage-matrix", title: "Coverage matrix", url: "/function/coverage-matrix", icon: ListChecks },
      { id: "engagement-rules", title: "Engagement rules", url: "/function/engagement-rules", icon: ShieldCheck },
    ],
  },
  {
    id: 4,
    label: "Evidence",
    items: [
      { id: "traffic", title: "Traffic", url: "/function/traffic", icon: Activity },
      { id: "repeater", title: "Repeater", url: "/function/repeater", icon: Repeat2 },
      { id: "poc", title: "PoC scripts", url: "/function/poc", icon: FileCode },
      { id: "browser", title: "Live browser", url: "/function/browser", icon: MonitorPlay },
      { id: "login-macros", title: "Login macros", url: "/function/login-macros", icon: KeyRound },
      { id: "callbacks", title: "Callbacks", url: "/function/callbacks", icon: RadioTower },
      { id: "exploit-server", title: "Exploit server", url: "/function/exploit-server", icon: Swords },
      { id: "commands", title: "Tool runs", url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: "LLM recordings", url: "/function/llm-records", icon: Radio },
      { id: "workspace", title: "Workspace files", url: "/function/workspace", icon: FolderOpen },
      { id: "sast", title: "Code security", url: "/function/sast", icon: FileSearch2 },
      {
        id: "exploit-development",
        title: "Exploit development",
        url: "/function/exploit-development",
        icon: FlaskConical,
      },
    ],
  },
  {
    id: 5,
    label: "Platform",
    collapsible: true,
    items: [
      { id: "settings", title: "System settings", url: "/system/settings", icon: Settings2 },
      { id: "llm", title: "Model profiles", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agents", url: "/system/agents", icon: Bot },
      { id: "harness", title: "Agent harness", url: "/system/harness", icon: ShieldCheck },
      { id: "evals", title: "Agent evaluations", url: "/system/evals", icon: FlaskConical },
      { id: "benchmark", title: "Benchmark", url: "/system/benchmark", icon: Trophy },
      { id: "background-agents", title: "Background agents", url: "/system/background-agents", icon: BotMessageSquare },
      { id: "audit", title: "Audit log", url: "/system/audit", icon: ShieldEllipsis },
      { id: "mcp", title: "MCP servers", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skills", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "Tools", url: "/system/tools", icon: Wrench },
      { id: "intercept", title: "Command intercept", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "Asset blocking", url: "/system/intercept/assets", icon: Ban },
      { id: "notify", title: "Notifications", url: "/system/notify", icon: BellRing },
      { id: "remote-access", title: "Remote access", url: "/system/remote-access", icon: Cloud },
      { id: "sync", title: "Asset sync", url: "/function/sync", icon: FolderSync },
      { id: "logs", title: "System logs", url: "/system/logs", icon: ScrollText },
    ],
  },
];

export function getActiveNavLink(pathname: string, groups: readonly NavGroup[] = sidebarItems) {
  let path = pathname.replace(/\/+$/, "");
  try {
    path = decodeURIComponent(path);
  } catch {
    // Use the literal pathname when it contains an incomplete escape.
  }

  let match: { url: string; title: string; group?: string } | undefined;
  for (const { label, items } of groups) {
    for (const item of items) {
      for (const link of item.subItems ?? [item]) {
        if ((path === link.url || path.startsWith(`${link.url}/`)) && link.url.length > (match?.url.length ?? 0)) {
          match = { url: link.url, title: link.title, group: label };
        }
      }
    }
  }
  return match;
}
