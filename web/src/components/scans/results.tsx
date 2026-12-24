"use client";

import * as React from "react";

import Link from "next/link";

import {
  ChevronRightIcon,
  CircleAlertIcon,
  CircleCheckIcon,
  CircleHelpIcon,
  CircleMinusIcon,
  type LucideIcon,
} from "lucide-react";
import { toast } from "sonner";

import { SeverityPill } from "@/app/(main)/function/mobile/shared";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api, type ScanResult } from "@/lib/api";

type Status = ScanResult["status"];

const STATUS: Record<Status, { label: string; plural: string; icon: LucideIcon; tone: string }> = {
  fail: { label: "Problem", plural: "Problems", icon: CircleAlertIcon, tone: "text-destructive" },
  lead: { label: "To check", plural: "To check", icon: CircleHelpIcon, tone: "text-amber-700 dark:text-amber-400" },
  skipped: { label: "Not tested", plural: "Not tested", icon: CircleMinusIcon, tone: "text-muted-foreground" },
  pass: { label: "Fine", plural: "Fine", icon: CircleCheckIcon, tone: "text-emerald-700 dark:text-emerald-400" },
};
const ORDER: Status[] = ["fail", "lead", "skipped", "pass"];

function Row({ r, scan, onChange }: { r: ScanResult; scan: number; onChange: () => void }) {
  const [busy, setBusy] = React.useState(false);
  const s = STATUS[r.status];
  const problem = r.status === "fail" || r.status === "lead";
  async function add() {
    setBusy(true);
    try {
      await api.scanAction(scan, "finding", { result: r.id });
      onChange();
    } catch (e) {
      toast.error((e as Error).message);
    }
    setBusy(false);
  }
  return (
    <Collapsible className="group/row border-b last:border-b-0">
      <CollapsibleTrigger className="flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-muted/40">
        <ChevronRightIcon
          aria-hidden="true"
          className="mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform group-data-[state=open]/row:rotate-90"
        />
        <s.icon aria-hidden="true" className={`mt-0.5 size-4 shrink-0 ${s.tone}`} />
        <span className="grid min-w-0 flex-1 gap-0.5">
          <span className="font-medium text-sm">
            <span className="sr-only">{s.label}: </span>
            {r.title}
          </span>
          <span className="break-all font-mono text-muted-foreground text-xs">{r.target}</span>
        </span>
        {problem && <SeverityPill severity={r.severity} />}
      </CollapsibleTrigger>
      <CollapsibleContent className="grid gap-3 pr-4 pb-4 pl-[4.5rem] text-sm">
        {r.summary && <p className="max-w-prose whitespace-pre-line">{r.summary}</p>}
        {problem && r.fix && (
          <p className="max-w-prose">
            <span className="font-medium">How to fix: </span>
            {r.fix}
          </p>
        )}
        {r.evidence.map((e, i) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: a stored list that never changes
          <figure key={i} className="grid min-w-0 gap-1">
            <figcaption className="text-muted-foreground text-xs">{e.label}</figcaption>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md border bg-muted/40 p-3 font-mono text-xs">
              {e.text}
            </pre>
          </figure>
        ))}
        {problem &&
          (r.finding_id ? (
            <Link
              href={`/function/findings/detail?id=${r.finding_id}`}
              className="w-fit text-primary underline underline-offset-2"
            >
              Open finding {r.finding_id}
            </Link>
          ) : (
            <Button variant="outline" size="sm" className="w-fit" disabled={busy} onClick={() => void add()}>
              Add to findings
            </Button>
          ))}
      </CollapsibleContent>
    </Collapsible>
  );
}

export function Results({ results, scan, onChange }: { results: ScanResult[]; scan: number; onChange: () => void }) {
  const [picked, setPicked] = React.useState<Status | "all">("all");
  const n = (s: Status) => results.filter((r) => r.status === s).length;
  const shown = picked === "all" ? results : results.filter((r) => r.status === picked);
  const groups = [...new Set(shown.map((r) => r.category))];
  if (results.length === 0) return null;
  return (
    <section className="grid gap-3" aria-label="Results">
      <ToggleGroup
        type="single"
        variant="outline"
        size="sm"
        value={picked}
        onValueChange={(v) => setPicked((v || "all") as Status | "all")}
        aria-label="Which results"
        className="flex-wrap"
      >
        <ToggleGroupItem value="all">All {results.length}</ToggleGroupItem>
        {ORDER.filter((s) => n(s) > 0).map((s) => (
          <ToggleGroupItem key={s} value={s}>
            {STATUS[s].plural} {n(s)}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      {groups.map((g) => (
        <div key={g} className="grid gap-1.5">
          <h3 className="font-medium text-sm">{g}</h3>
          <div className="overflow-hidden rounded-lg border bg-card">
            {shown
              .filter((r) => r.category === g)
              .map((r) => (
                <Row key={r.id} r={r} scan={scan} onChange={onChange} />
              ))}
          </div>
        </div>
      ))}
    </section>
  );
}
