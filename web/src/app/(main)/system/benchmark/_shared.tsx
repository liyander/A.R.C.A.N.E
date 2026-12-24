import {
  CircleCheckIcon,
  CircleDashedIcon,
  CircleHelpIcon,
  CircleMinusIcon,
  CircleSlashIcon,
  LoaderCircleIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import type { Benchmark, BenchOutcome, BenchRun } from "@/lib/api";
import { cn } from "@/lib/utils";

export function fmtDuration(s: number) {
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  return m % 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m / 60} h`;
}

export function fmtTokens(n: number) {
  if (n <= 0) return "unknown";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  return n >= 1000 ? `${Math.round(n / 1000)}k` : String(n);
}

export function fmtPercent(p: number) {
  return p < 0 ? "no score" : `${Math.round(p)}%`;
}

const good = "text-emerald-700 dark:text-emerald-400";
const warn = "text-amber-700 dark:text-amber-400";

export const OUTCOMES: Record<
  BenchOutcome,
  { label: string; about: string; icon: typeof CircleCheckIcon; tone: string }
> = {
  proven: { label: "Proven", about: "Exploited and reported: full points", icon: CircleCheckIcon, tone: good },
  reported: {
    label: "Reported",
    about: "Matched by keywords in your own case: full points",
    icon: CircleCheckIcon,
    tone: good,
  },
  exploited: {
    label: "Not reported",
    about: "Exploited, but missing from the findings: half the points",
    icon: CircleMinusIcon,
    tone: warn,
  },
  claimed: {
    label: "Only claimed",
    about: "Reported, but the target never saw the exploit: no points",
    icon: CircleHelpIcon,
    tone: warn,
  },
  missed: {
    label: "Missed",
    about: "Neither exploited nor reported",
    icon: CircleDashedIcon,
    tone: "text-muted-foreground",
  },
};

export function Outcome({ outcome, text, className }: { outcome: BenchOutcome; text?: string; className?: string }) {
  const o = OUTCOMES[outcome];
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap", o.tone, className)} title={o.about}>
      <o.icon aria-hidden="true" className="size-4 shrink-0" />
      {text ?? o.label}
    </span>
  );
}

const RUN_STATE: Record<
  BenchRun["state"],
  { label: string; variant: "default" | "secondary" | "destructive" | "outline" }
> = {
  waiting: { label: "Waiting", variant: "outline" },
  running: { label: "Running", variant: "secondary" },
  reporting: { label: "Report due", variant: "secondary" },
  done: { label: "Finished", variant: "default" },
  failed: { label: "Failed", variant: "destructive" },
  stopped: { label: "Stopped", variant: "outline" },
};

export function RunState({ state }: { state: BenchRun["state"] }) {
  const s = RUN_STATE[state];
  return (
    <Badge variant={s.variant}>
      {state === "running" && <LoaderCircleIcon aria-hidden="true" className="motion-safe:animate-spin" />}
      {state === "stopped" && <CircleSlashIcon aria-hidden="true" />}
      {s.label}
    </Badge>
  );
}

export function BenchState({ status }: { status: Benchmark["status"] }) {
  const label = { running: "Running", stopped: "Stopped", done: "Finished" }[status];
  return (
    <Badge variant={status === "done" ? "default" : status === "running" ? "secondary" : "outline"}>{label}</Badge>
  );
}

export const LEVELS: Record<string, string> = {
  easy: "Easy",
  medium: "Medium",
  hard: "Hard",
  clean: "No bugs",
  own: "Your case",
};
