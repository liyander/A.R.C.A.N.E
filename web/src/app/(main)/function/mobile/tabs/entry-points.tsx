"use client";

import * as React from "react";

import { LockIcon, LockOpenIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import type { StaticReport } from "@/lib/mobile-api";

import { EmptyNote } from "../shared";

const KINDS: Record<string, string> = {
  deeplink: "Deep links",
  activity: "Screens",
  service: "Services",
  receiver: "Broadcast receivers",
  provider: "Content providers",
};

export function EntryPointsTab({ report }: { report: StaticReport }) {
  const [kind, setKind] = React.useState("all");
  const all = report.entry_points;
  if (all.length === 0)
    return (
      <EmptyNote title="No entry points">Other apps cannot reach any part of this app from the outside.</EmptyNote>
    );
  const kinds = [...Object.keys(KINDS), ...new Set(all.map((e) => e.kind))].filter(
    (k, i, a) => a.indexOf(k) === i && all.some((e) => e.kind === k),
  );
  const shown = all.filter((e) => kind === "all" || e.kind === kind);
  return (
    <div className="space-y-3">
      <p className="text-muted-foreground text-sm">
        Parts of the app that other apps and links can open. Copy a command to reach one, or ask the copilot to run it.
      </p>
      <ToggleGroup
        type="single"
        size="sm"
        variant="outline"
        spacing={1}
        className="flex-wrap"
        aria-label="Kind of entry point"
        value={kind}
        onValueChange={(v) => setKind(v || "all")}
      >
        <ToggleGroupItem value="all">
          All <span className="num text-muted-foreground">{all.length}</span>
        </ToggleGroupItem>
        {kinds.map((k) => (
          <ToggleGroupItem key={k} value={k}>
            {KINDS[k] ?? k} <span className="num text-muted-foreground">{all.filter((e) => e.kind === k).length}</span>
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      <ul className="divide-y rounded-md border">
        {shown.map((e) => (
          <li key={`${e.kind}-${e.name}-${e.command}`} className="space-y-1.5 px-3 py-2.5">
            <p className="break-all font-medium font-mono text-xs">{e.name}</p>
            <p className="flex flex-wrap items-center gap-x-1.5 text-muted-foreground text-xs">
              {e.permission ? (
                <>
                  <LockIcon aria-hidden="true" className="size-3.5 shrink-0" />
                  <span className="break-all">Needs {e.permission}</span>
                </>
              ) : (
                <>
                  <LockOpenIcon aria-hidden="true" className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                  Open to any app
                </>
              )}
            </p>
            {e.detail.length > 0 && (
              <ul className="space-y-0.5 text-xs">
                {e.detail.map((d) => (
                  <li key={d} className="break-all">
                    {d}
                  </li>
                ))}
              </ul>
            )}
            {e.command && (
              <div className="flex items-start gap-1.5 rounded bg-muted py-1 pr-1 pl-2">
                <code className="min-w-0 flex-1 break-all py-0.5 text-xs leading-relaxed">{e.command}</code>
                <CopyButton text={e.command} size="xs" variant="ghost" successMessage="Command copied" />
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
