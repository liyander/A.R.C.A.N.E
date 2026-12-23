"use client";

import * as React from "react";

import { CircleSlashIcon, RotateCwIcon, SmartphoneIcon, TriangleAlertIcon } from "lucide-react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  appIconUrl,
  type MobileApp,
  type MobilePhase,
  type MobileSeverity,
  NotAvailableError,
  type SeverityTotals,
} from "@/lib/mobile-api";
import { type Tone, toneClasses, toneDot } from "@/lib/status";
import { cn } from "@/lib/utils";

import { type Resource, useReturnFocus } from "./hooks";

/** For text the server may leave out or send empty. */
export const orElse = (text: string | undefined, fallback: string) => (text ? text : fallback);

export const SEVERITIES: MobileSeverity[] = ["critical", "high", "medium", "low", "info"];

const SEVERITY_META: Record<MobileSeverity, { label: string; tone: Tone }> = {
  critical: { label: "Critical", tone: "rose" },
  high: { label: "High", tone: "red" },
  medium: { label: "Medium", tone: "amber" },
  low: { label: "Low", tone: "slate" },
  info: { label: "Info", tone: "neutral" },
};

export const severityLabel = (s: MobileSeverity) => SEVERITY_META[s].label;

const PHASE_META: Record<MobilePhase, { label: string; tone: Tone }> = {
  idle: { label: "Not tested yet", tone: "neutral" },
  static: { label: "Reading the code", tone: "blue" },
  install: { label: "Installing", tone: "blue" },
  explore: { label: "Exploring", tone: "blue" },
  login: { label: "Waiting for sign-in", tone: "amber" },
  dynamic: { label: "Testing", tone: "blue" },
  done: { label: "Done", tone: "green" },
  stopped: { label: "Stopped", tone: "slate" },
  error: { label: "Error", tone: "red" },
};

const WORKING = new Set<MobilePhase>(["static", "install", "explore", "login", "dynamic"]);
const TASK_OVER = new Set(["done", "failed", "timeout"]);

/** An assessment of this app is under way (the upload's own static analysis does not count). */
export const isAssessing = (a: MobileApp) =>
  a.task_id !== null && WORKING.has(a.phase) && !TASK_OVER.has(a.task_status);

export const isAnalyzing = (a: MobileApp) => a.static.state === "pending" || a.static.state === "running";

export function fmtBytes(n: number): string {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} GB`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(n >= 100 << 20 ? 0 : 1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

export function fmtAgo(iso: string): string {
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "";
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" });
}

export function fmtTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

export function Pill({
  tone,
  dot,
  className,
  children,
}: {
  tone: Tone;
  dot?: boolean;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 font-medium text-xs",
        toneClasses[tone],
        className,
      )}
    >
      {dot && <span aria-hidden="true" className={cn("size-1.5 rounded-full", toneDot[tone])} />}
      {children}
    </span>
  );
}

export function SeverityPill({ severity }: { severity: MobileSeverity }) {
  const meta = SEVERITY_META[severity];
  return (
    <Pill tone={meta.tone} dot className="w-20 justify-center">
      {meta.label}
    </Pill>
  );
}

export function PhasePill({ phase }: { phase: MobilePhase }) {
  const meta = PHASE_META[phase];
  return (
    <Pill tone={meta.tone} dot>
      {meta.label}
    </Pill>
  );
}

/** "2 critical, 5 high" as small coloured counts; empty severities are left out. */
export function SeverityCounts({ counts, empty = "None" }: { counts: SeverityTotals; empty?: string }) {
  const shown = SEVERITIES.filter((s) => counts[s] > 0);
  if (shown.length === 0) return <span className="text-muted-foreground text-xs">{empty}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {shown.map((s) => (
        <span
          key={s}
          title={`${counts[s]} ${SEVERITY_META[s].label.toLowerCase()}`}
          className={cn(
            "num inline-flex h-5 min-w-5 items-center justify-center rounded border px-1 font-semibold text-xs",
            toneClasses[SEVERITY_META[s].tone],
          )}
        >
          {counts[s]}
          <span className="sr-only"> {SEVERITY_META[s].label.toLowerCase()}</span>
        </span>
      ))}
    </span>
  );
}

export function scoreMeta(score: number): { label: string; className: string } {
  if (score >= 80) return { label: "Good", className: "text-emerald-600 dark:text-emerald-400" };
  if (score >= 50) return { label: "Needs work", className: "text-amber-600 dark:text-amber-400" };
  return { label: "Weak", className: "text-red-600 dark:text-red-400" };
}

export function AppIcon({ app, className }: { app: Pick<MobileApp, "id" | "name">; className?: string }) {
  const [failed, setFailed] = React.useState(false);
  const box = cn("size-10 shrink-0 rounded-lg border bg-muted", className);
  if (failed)
    return (
      <span className={cn(box, "grid place-items-center text-muted-foreground")}>
        <SmartphoneIcon aria-hidden="true" className="size-1/2" />
      </span>
    );
  return (
    // biome-ignore lint/performance/noImgElement: static export, the icon comes from the API
    <img
      src={appIconUrl(app.id)}
      alt=""
      className={cn(box, "object-cover")}
      onError={() => setFailed(true)}
      loading="lazy"
    />
  );
}

/** What went wrong and a way to try again. A route the server does not have gets a quiet note instead. */
export function LoadError({ error, onRetry, className }: { error: Error; onRetry?: () => void; className?: string }) {
  if (error instanceof NotAvailableError)
    return (
      <p className={cn("flex items-center gap-2 py-6 text-muted-foreground text-sm", className)}>
        <CircleSlashIcon aria-hidden="true" className="size-4 shrink-0" />
        Not available on this server version.
      </p>
    );
  return (
    <div
      role="alert"
      className={cn(
        "flex flex-wrap items-center gap-x-3 gap-y-2 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm",
        className,
      )}
    >
      <TriangleAlertIcon aria-hidden="true" className="size-4 shrink-0 text-destructive" />
      <span className="min-w-0 flex-1 break-words">{error.message}</span>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          <RotateCwIcon aria-hidden="true" /> Try again
        </Button>
      )}
    </div>
  );
}

export function EmptyNote({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="grid justify-items-center gap-1 rounded-lg border border-dashed px-6 py-10 text-center text-sm">
      <p className="font-medium">{title}</p>
      {children && <div className="max-w-prose text-muted-foreground">{children}</div>}
    </div>
  );
}

const ROWS = ["a", "b", "c", "d", "e", "f"];

export function RowsSkeleton({ rows = 5, className = "h-9" }: { rows?: number; className?: string }) {
  return (
    <div role="status" aria-label="Loading" className="grid gap-2">
      {ROWS.slice(0, rows).map((k) => (
        <Skeleton key={k} className={cn("w-full motion-reduce:animate-none", className)} />
      ))}
    </div>
  );
}

/** Shows a resource once it is there; until then a skeleton, or the error with a retry. */
export function Loaded<T>({
  from,
  rows,
  rowClass,
  pad = "",
  children,
}: {
  from: Resource<T>;
  rows?: number;
  rowClass?: string;
  /** Space around the skeleton or error, where the data itself goes edge to edge. */
  pad?: string;
  children: (data: T) => React.ReactNode;
}) {
  if (from.data !== null) return children(from.data);
  return (
    <div className={pad}>
      {from.error ? (
        <LoadError error={from.error} onRetry={from.reload} />
      ) : (
        <RowsSkeleton rows={rows} className={rowClass} />
      )}
    </div>
  );
}

export interface Confirmation {
  title: string;
  description: React.ReactNode;
  action: string;
  destructive?: boolean;
  run: () => void | Promise<void>;
}

/** One dialog per view: set the question to ask it, null to close. */
export function ConfirmDialog({ ask, onClose }: { ask: Confirmation | null; onClose: () => void }) {
  // The text stays in place while the dialog fades out.
  const [last, setLast] = React.useState(ask);
  if (ask && ask !== last) setLast(ask);
  const shown = ask ?? last;
  const returnFocus = useReturnFocus(ask !== null);
  return (
    <AlertDialog open={ask !== null} onOpenChange={(open) => !open && onClose()}>
      <AlertDialogContent className="data-[size=default]:sm:max-w-md" onCloseAutoFocus={returnFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle>{shown?.title}</AlertDialogTitle>
          <AlertDialogDescription>{shown?.description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant={shown?.destructive ? "destructive" : "default"}
            onClick={() => {
              void ask?.run();
              onClose();
            }}
          >
            {shown?.action}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
