"use client";

import * as React from "react";

import Link from "next/link";

import { CircleCheckIcon, CircleDashedIcon, CircleMinusIcon, CircleXIcon } from "lucide-react";

import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type MobileApp, type MobileCheck, mobileApi } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { useResource } from "../hooks";
import { EmptyNote, isAssessing, LoadError, RowsSkeleton } from "../shared";

type CheckStatus = MobileCheck["status"];

const STATUS: Record<CheckStatus, { label: string; icon: typeof CircleCheckIcon; className: string }> = {
  fail: { label: "Failed", icon: CircleXIcon, className: "text-red-600 dark:text-red-400" },
  pass: { label: "Passed", icon: CircleCheckIcon, className: "text-emerald-600 dark:text-emerald-400" },
  untested: { label: "Not tested", icon: CircleDashedIcon, className: "text-muted-foreground" },
  na: { label: "Not applicable", icon: CircleMinusIcon, className: "text-muted-foreground" },
};
const ORDER: CheckStatus[] = ["fail", "pass", "untested", "na"];

function CheckRow({ check }: { check: MobileCheck }) {
  const s = STATUS[check.status];
  return (
    <li className="flex items-start gap-2.5 px-3 py-2.5">
      <s.icon aria-hidden="true" className={cn("mt-0.5 size-4 shrink-0", s.className)} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline justify-between gap-x-3">
          <span className="font-medium">{check.title}</span>
          <span className={cn("text-xs", s.className)}>{s.label}</span>
        </div>
        <p className="font-mono text-muted-foreground text-xs">{check.id}</p>
        {check.note && <p className="mt-1 max-w-prose text-sm">{check.note}</p>}
        {check.evidence && (
          <pre className="mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-muted px-2 py-1.5 text-xs">
            {check.evidence}
          </pre>
        )}
        {check.finding_ids.length > 0 && (
          <p className="mt-1 flex flex-wrap gap-x-3 text-sm">
            {check.finding_ids.map((f) => (
              <Link
                key={f}
                href={`/function/findings/detail?id=${f}`}
                className="text-primary underline-offset-2 hover:underline"
              >
                Finding #{f}
              </Link>
            ))}
          </p>
        )}
      </div>
    </li>
  );
}

export function ChecklistTab({ app, active }: { app: MobileApp; active: boolean }) {
  const [only, setOnly] = React.useState<CheckStatus[]>([]);
  const checks = useResource(
    active ? `mobile-checks-${app.id}` : null,
    () => mobileApi.checks(app.id),
    isAssessing(app) ? 8000 : 0,
  );
  if (!checks.data)
    return checks.error ? (
      <LoadError error={checks.error} onRetry={checks.reload} />
    ) : (
      <RowsSkeleton rows={6} className="h-12" />
    );
  const all = checks.data;
  if (all.length === 0)
    return (
      <EmptyNote title="No checklist yet">
        A full assessment works through the OWASP MASVS checks and records each result here.
      </EmptyNote>
    );
  const shown = all.filter((c) => only.length === 0 || only.includes(c.status));
  const groups = [...new Set(shown.map((c) => c.group))];
  const settled = all.filter((c) => c.status !== "untested").length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <ToggleGroup
          type="multiple"
          size="sm"
          variant="outline"
          spacing={1}
          className="flex-wrap"
          aria-label="Result"
          value={only}
          onValueChange={(v) => setOnly(v as CheckStatus[])}
        >
          {ORDER.map((s) => (
            <ToggleGroupItem key={s} value={s}>
              {STATUS[s].label}{" "}
              <span className="num text-muted-foreground">{all.filter((c) => c.status === s).length}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <span className="num text-muted-foreground text-sm">
          {settled} of {all.length} checked
        </span>
      </div>
      {shown.length === 0 && <EmptyNote title="No checks with this result" />}
      {groups.map((g) => (
        <section key={g}>
          <h3 className="mb-1.5 font-semibold text-sm">{g}</h3>
          <ul className="divide-y rounded-md border">
            {shown
              .filter((c) => c.group === g)
              .map((c) => (
                <CheckRow key={c.id} check={c} />
              ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
