"use client";

import * as React from "react";

import Link from "next/link";

import { ExternalLinkIcon, ScaleIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type AgentJob, api, type FindingTicket, type TicketConfig } from "@/lib/api";

const VERDICT: Record<string, { label: string; variant: "default" | "secondary" | "destructive" | "outline" }> = {
  confirmed: { label: "Confirmed", variant: "default" },
  disputed: { label: "Disputed", variant: "destructive" },
  inconclusive: { label: "Inconclusive", variant: "secondary" },
};

// FindingAutomationPanel shows the Verifier's second opinion and the tracker
// tickets of a finding, with buttons to start either.
export function FindingAutomationPanel({ findingId, readOnly = false }: { findingId: string; readOnly?: boolean }) {
  const [jobs, setJobs] = React.useState<AgentJob[] | null>(null);
  const [tickets, setTickets] = React.useState<FindingTicket[]>([]);
  const [cfg, setCfg] = React.useState<TicketConfig | null>(null);
  const [showDetail, setShowDetail] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const idNum = Number(findingId);

  const load = React.useCallback(() => {
    if (!idNum) return;
    api
      .agentJobs("verify", idNum, 5)
      .then((r) => setJobs(r.jobs ?? []))
      .catch(() => setJobs([]));
    api
      .findingTickets(idNum)
      .then(setTickets)
      .catch(() => setTickets([]));
  }, [idNum]);
  React.useEffect(load, [load]);
  React.useEffect(() => {
    api
      .ticketConfig()
      .then(setCfg)
      .catch(() => setCfg(null));
  }, []);
  const latest = jobs?.[0];
  React.useEffect(() => {
    if (latest?.status !== "running") return;
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [latest?.status, load]);

  async function verify() {
    setBusy(true);
    try {
      await api.startAgentJob("verify", idNum);
      toast.success("The Verifier is checking this finding.");
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function ticket(system: "github" | "jira") {
    setBusy(true);
    try {
      const t = await api.createFindingTicket(idNum, system);
      toast.success(`Created ${t.key}.`);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!idNum) return null;
  const verdict = latest?.status === "done" ? VERDICT[latest.verdict] : undefined;
  const has = (s: string) => tickets.some((t) => t.system === s);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <ScaleIcon aria-hidden="true" className="size-4" />
          Second opinion
        </CardTitle>
        <CardDescription>An independent agent replays the evidence. The finding is not changed.</CardDescription>
        {!readOnly && (
          <CardAction>
            <Button
              size="sm"
              variant="outline"
              disabled={busy || latest?.status === "running"}
              onClick={() => void verify()}
            >
              {latest ? "Check again" : "Get a second opinion"}
            </Button>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        {jobs === null ? null : !latest ? (
          <p className="text-muted-foreground">Not checked yet.</p>
        ) : (
          <div className="grid gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              {latest.status === "running" && <Badge variant="outline">Checking…</Badge>}
              {latest.status === "failed" && <Badge variant="destructive">Failed</Badge>}
              {verdict && <Badge variant={verdict.variant}>{verdict.label}</Badge>}
              <span className="min-w-0 flex-1 text-muted-foreground">{latest.summary || latest.error}</span>
              {latest.conversation_id ? (
                <Link href={`/chat?c=${latest.conversation_id}`} className="text-xs underline">
                  Conversation
                </Link>
              ) : null}
            </div>
            {latest.detail ? (
              <div>
                <Button variant="ghost" size="sm" className="-ml-2" onClick={() => setShowDetail((v) => !v)}>
                  {showDetail ? "Hide what it checked" : "What it checked"}
                </Button>
                {showDetail && (
                  <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">
                    {latest.detail}
                  </pre>
                )}
              </div>
            ) : null}
          </div>
        )}
        <div className="grid gap-2 border-t pt-3">
          <div className="flex flex-wrap items-center gap-2">
            <TicketIcon aria-hidden="true" className="size-4 text-muted-foreground" />
            <span className="font-medium">Tickets</span>
            {tickets.map((t) => (
              <a
                key={t.system}
                href={t.url}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1 text-xs underline"
              >
                {t.system === "github" ? "GitHub" : "Jira"} {t.key}
                {t.status ? ` · ${t.status}` : ""}
                <ExternalLinkIcon aria-hidden="true" className="size-3" />
              </a>
            ))}
            {tickets.length === 0 && <span className="text-muted-foreground text-xs">None</span>}
          </div>
          {!readOnly && (
            <div className="flex flex-wrap gap-2">
              {cfg?.github.ready && !has("github") && (
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void ticket("github")}>
                  Open GitHub issue
                </Button>
              )}
              {cfg?.jira.ready && !has("jira") && (
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void ticket("jira")}>
                  Open Jira issue
                </Button>
              )}
              {cfg && !cfg.github.ready && !cfg.jira.ready && (
                <p className="text-muted-foreground text-xs">
                  Connect GitHub or Jira in{" "}
                  <Link href="/system/settings" className="underline">
                    System settings
                  </Link>{" "}
                  to open tickets from here.
                </p>
              )}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
