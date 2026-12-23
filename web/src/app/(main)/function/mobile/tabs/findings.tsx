"use client";

import Link from "next/link";

import { StatusBadge } from "@/components/status-badge";
import { api } from "@/lib/api";
import type { MobileApp } from "@/lib/mobile-api";

import { useResource } from "../hooks";
import { EmptyNote, fmtAgo, isAssessing, LoadError, RowsSkeleton } from "../shared";

export function FindingsTab({ app, active }: { app: MobileApp; active: boolean }) {
  const task = app.task_id;
  const findings = useResource(
    task !== null && active ? `mobile-findings-${task}` : null,
    () => api.findingsPage({ page: 1, pageSize: 200, task: String(task), sort: "severity" }),
    isAssessing(app) ? 8000 : 0,
  );

  if (task === null)
    return (
      <EmptyNote title="No findings yet">
        Start a full assessment. What the AI proves on the running app is listed here.
      </EmptyNote>
    );
  if (!findings.data)
    return findings.error ? (
      <LoadError error={findings.error} onRetry={findings.reload} />
    ) : (
      <RowsSkeleton rows={4} className="h-14" />
    );
  if (findings.data.items.length === 0)
    return (
      <EmptyNote title={isAssessing(app) ? "Nothing proven so far" : "Nothing was proven"}>
        {isAssessing(app) ? "Findings appear here as soon as the AI proves one." : "The assessment found no weakness."}
      </EmptyNote>
    );
  return (
    <div className="space-y-3">
      <ul className="overflow-hidden rounded-md border">
        {findings.data.items.map((f) => (
          <li key={f.finding_id ?? f.id} className="border-b last:border-b-0">
            <Link
              href={`/function/findings/detail?id=${encodeURIComponent(f.finding_id ?? f.id)}`}
              className="flex items-start gap-3 px-3 py-2.5 hover:bg-accent/50 focus-visible:outline-2 focus-visible:-outline-offset-2"
            >
              <StatusBadge domain="severity" value={f.severity} dot className="w-20 justify-center" />
              <span className="min-w-0 flex-1">
                <span className="block font-medium">{f.name || f.vulnclass}</span>
                <span className="line-clamp-2 text-muted-foreground text-sm">{f.summary}</span>
              </span>
              <span className="flex shrink-0 flex-col items-end gap-1">
                <StatusBadge domain="finding" value={f.status} />
                <span className="text-muted-foreground text-xs">{fmtAgo(f.ts)}</span>
              </span>
            </Link>
          </li>
        ))}
      </ul>
      <p className="text-sm">
        <Link href={`/function/tasks/detail?id=${task}`} className="text-primary underline-offset-2 hover:underline">
          Open the assessment task
        </Link>
      </p>
    </div>
  );
}
