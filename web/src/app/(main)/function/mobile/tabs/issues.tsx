"use client";

import * as React from "react";

import { ChevronRightIcon, CodeIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import type { MobileSeverity, StaticIssue, StaticReport } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { EmptyNote, SEVERITIES, SeverityPill, severityLabel } from "../shared";

/** "MASVS-STORAGE-1" → "STORAGE" */
const areaOf = (masvs: string) => /^MASVS-([A-Z]+)/.exec(masvs)?.[1] ?? "OTHER";

const AREAS: Record<string, string> = {
  STORAGE: "Storage",
  CRYPTO: "Cryptography",
  AUTH: "Authentication",
  NETWORK: "Network",
  PLATFORM: "Platform",
  CODE: "Code quality",
  RESILIENCE: "Resilience",
  PRIVACY: "Privacy",
  OTHER: "Other",
};

/** Evidence such as "com.app.Foo.bar(): …" names a class the Code tab can open. */
function classIn(evidence: string): string {
  return /^((?:[a-z_][\w]*\.)+[A-Z][\w$]*)\b/.exec(evidence)?.[1] ?? "";
}

function IssueRow({ issue, onOpenClass }: { issue: StaticIssue; onOpenClass: (name: string) => void }) {
  const [open, setOpen] = React.useState(false);
  const id = React.useId();
  return (
    <li className="border-b last:border-b-0">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        className="flex w-full items-start gap-2.5 px-3 py-2.5 text-left hover:bg-accent/50 focus-visible:outline-2 focus-visible:-outline-offset-2"
        onClick={() => setOpen((v) => !v)}
      >
        <ChevronRightIcon
          aria-hidden="true"
          className={cn(
            "mt-1 size-4 shrink-0 text-muted-foreground transition-transform motion-reduce:transition-none",
            open && "rotate-90",
          )}
        />
        <SeverityPill severity={issue.severity} />
        <span className="min-w-0 flex-1">
          <span className="block font-medium">{issue.title}</span>
          <span className="block text-muted-foreground text-xs">
            {[issue.masvs, issue.cwe, issue.confidence && `${issue.confidence} confidence`].filter(Boolean).join(" · ")}
          </span>
        </span>
      </button>
      {open && (
        <div id={id} className="space-y-3 pr-3 pb-4 pl-9.5 text-sm">
          <p className="max-w-prose">{issue.detail}</p>
          {issue.evidence.length > 0 && (
            <div>
              <h4 className="mb-1 font-medium text-muted-foreground text-xs">Evidence</h4>
              <ul className="space-y-1">
                {issue.evidence.map((e) => {
                  const cls = classIn(e);
                  return (
                    <li key={e} className="flex items-start gap-1 rounded bg-muted px-2 py-1">
                      <code className="min-w-0 flex-1 break-words text-xs leading-relaxed">{e}</code>
                      {cls && (
                        <Button
                          size="xs"
                          variant="ghost"
                          aria-label={`Open ${cls} in Code`}
                          onClick={() => onOpenClass(cls)}
                        >
                          <CodeIcon aria-hidden="true" /> Open
                        </Button>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
          {issue.verify && (
            <div>
              <h4 className="mb-1 font-medium text-muted-foreground text-xs">How to verify</h4>
              <p className="max-w-prose whitespace-pre-wrap">{issue.verify}</p>
            </div>
          )}
          {issue.fix && (
            <div>
              <h4 className="mb-1 font-medium text-muted-foreground text-xs">Fix</h4>
              <p className="max-w-prose whitespace-pre-wrap">{issue.fix}</p>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

export function IssuesTab({ report, onOpenClass }: { report: StaticReport; onOpenClass: (name: string) => void }) {
  const [severity, setSeverity] = React.useState<MobileSeverity[]>([]);
  const [area, setArea] = React.useState("all");
  const issues = report.issues;
  if (issues.length === 0)
    return <EmptyNote title="No leads in the code">Reading the code turned up nothing that looks weak.</EmptyNote>;

  const inArea = issues.filter((i) => area === "all" || areaOf(i.masvs) === area);
  const shown = inArea
    .filter((i) => severity.length === 0 || severity.includes(i.severity))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  const areas = [...new Set(issues.map((i) => areaOf(i.masvs)))].sort();

  return (
    <div className="space-y-3">
      <p className="text-muted-foreground text-sm">
        Leads from reading the code. Each becomes a finding only once it is proven on the running app.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <ToggleGroup
          type="multiple"
          size="sm"
          variant="outline"
          spacing={1}
          className="flex-wrap"
          aria-label="Severity"
          value={severity}
          onValueChange={(v) => setSeverity(v as MobileSeverity[])}
        >
          {SEVERITIES.map((s) => {
            const n = inArea.filter((i) => i.severity === s).length;
            return (
              <ToggleGroupItem key={s} value={s} disabled={n === 0 && !severity.includes(s)}>
                {severityLabel(s)} <span className="num text-muted-foreground">{n}</span>
              </ToggleGroupItem>
            );
          })}
        </ToggleGroup>
        <Select value={area} onValueChange={setArea}>
          <SelectTrigger size="sm" aria-label="MASVS area">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All MASVS areas</SelectItem>
            {areas.map((a) => (
              <SelectItem key={a} value={a}>
                {AREAS[a] ?? a}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {shown.length === 0 ? (
        <EmptyNote title="No leads match these filters">
          <Button
            size="sm"
            variant="outline"
            className="mt-2"
            onClick={() => {
              setSeverity([]);
              setArea("all");
            }}
          >
            Clear filters
          </Button>
        </EmptyNote>
      ) : (
        <ul className="overflow-hidden rounded-md border">
          {shown.map((i) => (
            <IssueRow key={`${i.id}-${i.title}`} issue={i} onOpenClass={onOpenClass} />
          ))}
        </ul>
      )}
    </div>
  );
}
