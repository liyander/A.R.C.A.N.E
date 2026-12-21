"use client";

import * as React from "react";

import Link from "next/link";

import { CheckCircle2Icon, DownloadIcon, PlayIcon, SparklesIcon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type AgentJob, api, type BrowserProof, type PoCRun, type PoCScript } from "@/lib/api";

const STATUS: Record<string, { label: string; variant: "default" | "destructive" | "outline" }> = {
  reproduced: { label: "reproduced", variant: "default" },
  failed: { label: "did not reproduce", variant: "destructive" },
  untested: { label: "not run", variant: "outline" },
};

const SOURCE: Record<string, string> = {
  agent: "written by the AI PoC writer",
  generated: "template draft from the proof traffic",
  operator: "written by an operator",
};

// The agent's script comes first, then reproduced ones, then the rest.
function rank(p: PoCScript) {
  return (p.status === "reproduced" ? 0 : 2) + (p.source === "agent" ? 0 : 1);
}

function LastRun({ pocId }: { pocId: string }) {
  const [run, setRun] = React.useState<PoCRun | null>(null);
  React.useEffect(() => {
    api
      .poc(pocId)
      .then((r) => setRun(r.runs[0] ?? null))
      .catch(() => setRun(null));
  }, [pocId]);
  if (!run) return null;
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2 text-muted-foreground text-xs">
        {run.reproduced ? (
          <CheckCircle2Icon className="size-3.5 text-emerald-500" />
        ) : (
          <XCircleIcon className="size-3.5 text-destructive" />
        )}
        Last run: exit {run.exit_code} · {(run.duration_ms / 1000).toFixed(1)} s · {run.run_by} ·{" "}
        {new Date(run.created_at).toLocaleString()}
      </div>
      {run.stdout && (
        <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-muted/70 p-2 font-mono text-xs">
          {run.stdout}
        </pre>
      )}
    </div>
  );
}

/** The PoC scripts and proof screenshots the agents produced for a finding. */
export function AgentPoC({ findingId, taskId, readOnly }: { findingId: string; taskId?: string; readOnly?: boolean }) {
  const [pocs, setPocs] = React.useState<PoCScript[] | null>(null);
  const [jobs, setJobs] = React.useState<AgentJob[]>([]);
  const [proofs, setProofs] = React.useState<BrowserProof[]>([]);
  const [running, setRunning] = React.useState("");
  const [nonce, setNonce] = React.useState(0);

  React.useEffect(() => {
    void nonce;
    api
      .pocs({ finding: findingId })
      .then((ps) => setPocs([...ps].sort((a, b) => rank(a) - rank(b))))
      .catch((e: Error) => {
        setPocs([]);
        toast.error(e.message);
      });
    api
      .agentJobs("poc", Number(findingId), 5)
      .then((r) => setJobs(r.jobs ?? []))
      .catch(() => setJobs([]));
    if (taskId) {
      api
        .browserProofs(taskId)
        .then(setProofs)
        .catch(() => setProofs([]));
    }
  }, [findingId, taskId, nonce]);

  const writing = jobs.some((j) => j.status === "running");
  React.useEffect(() => {
    if (!writing) return;
    const t = window.setInterval(() => setNonce((n) => n + 1), 10000);
    return () => window.clearInterval(t);
  }, [writing]);

  const run = async (p: PoCScript) => {
    setRunning(p.id);
    try {
      const r = await api.runPoc(p.id);
      toast[r.reproduced ? "success" : "error"](r.reproduced ? "Reproduced" : "Did not reproduce");
      setNonce((n) => n + 1);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setRunning("");
    }
  };

  const askWriter = async () => {
    try {
      await api.startAgentJob("poc", Number(findingId));
      toast.success("The PoC writer is working on it");
      setNonce((n) => n + 1);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const job = jobs[0];
  let jobLine = "";
  if (writing) jobLine = "The PoC writer is writing and testing a script for this finding…";
  else if (job?.status === "done")
    jobLine = `PoC writer: ${job.verdict.replace("_", " ")}${job.summary ? ` — ${job.summary}` : ""}`;
  else if (job?.status === "failed") jobLine = `PoC writer failed: ${job.error || job.summary || "no result"}`;

  const shown = pocs ?? [];
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>PoC script</CardTitle>
          <CardDescription>
            Written and run by the AI PoC writer a few minutes after the finding is recorded. Exit 0 means it
            reproduced.
          </CardDescription>
          {!readOnly && (
            <CardAction>
              <Button variant="outline" size="sm" onClick={() => void askWriter()} disabled={writing}>
                <SparklesIcon className="size-4" /> {shown.length ? "Ask the PoC writer to rework" : "Write it now"}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        <CardContent className="space-y-4">
          {jobLine && <p className="text-muted-foreground text-sm">{jobLine}</p>}
          {pocs === null && <p className="text-muted-foreground text-sm">Loading…</p>}
          {pocs !== null && shown.length === 0 && !writing && (
            <p className="text-muted-foreground text-sm">
              No script yet. The PoC writer picks this finding up automatically; use “Write it now” to start it at once.
            </p>
          )}
          {shown.map((p, i) => {
            const st = STATUS[p.status] ?? STATUS.untested;
            return (
              <details key={p.id} open={i === 0} className="rounded-md border p-3">
                <summary className="flex cursor-pointer flex-wrap items-center gap-2 text-sm">
                  <span className="font-medium">{p.title}</span>
                  <Badge variant={st.variant}>{st.label}</Badge>
                  <span className="text-muted-foreground text-xs">
                    #{p.id} · {p.language} · {SOURCE[p.source] ?? p.source}
                  </span>
                </summary>
                <div className="mt-3 space-y-3">
                  {p.indicator && (
                    <p className="text-sm">
                      <span className="text-muted-foreground">Checks for: </span>
                      <code className="break-all text-xs">{p.indicator}</code>
                    </p>
                  )}
                  <pre className="max-h-[50vh] overflow-auto rounded bg-muted/70 p-3 font-mono text-xs leading-relaxed">
                    {p.script}
                  </pre>
                  <div className="flex flex-wrap items-center gap-2">
                    {!readOnly && (
                      <Button size="sm" onClick={() => void run(p)} disabled={running !== ""}>
                        <PlayIcon className="size-4" /> {running === p.id ? "Running…" : "Run against the target"}
                      </Button>
                    )}
                    <CopyButton text={p.script} successMessage="Script copied" />
                    <Button variant="outline" size="sm" asChild>
                      <a href={`/api/pocs/${p.id}?download=1`}>
                        <DownloadIcon className="size-4" /> Download
                      </a>
                    </Button>
                    <Button variant="ghost" size="sm" asChild>
                      <Link href={`/function/poc?task=${p.task_id ?? ""}`}>Open in PoC scripts</Link>
                    </Button>
                  </div>
                  <LastRun pocId={p.id} />
                </div>
              </details>
            );
          })}
        </CardContent>
      </Card>

      {proofs.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Browser proof</CardTitle>
            <CardDescription>
              Taken automatically when an exploit made the agent’s browser open a dialog during this task. Where the
              page was changing, a short clip shows the moments before and after.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4 md:grid-cols-2">
            {proofs.slice(0, 6).map((p) => (
              <ProofFigure key={p.shot + p.at} proof={p} />
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

/** One proof: the screenshot, and the clip around it when there is one. */
function ProofFigure({ proof: p }: { proof: BrowserProof }) {
  const [clip, setClip] = React.useState(false);
  const src = clip && p.clip ? p.clip : p.shot;
  return (
    <figure className="space-y-1.5">
      <a href={src} target="_blank" rel="noreferrer">
        {/* biome-ignore lint/performance/noImgElement: evidence served by the backend */}
        <img src={src} alt={`${clip ? "Clip around" : "After"} ${p.dialog}`} className="w-full rounded-md border" />
      </a>
      <figcaption className="text-muted-foreground text-xs">
        <code>{p.dialog}</code> · {p.tab} · {new Date(p.at).toLocaleString()}
        {p.clip && (
          <button
            type="button"
            className="ml-2 text-primary underline-offset-2 hover:underline"
            onClick={() => setClip((v) => !v)}
          >
            {clip ? "Show screenshot" : "Play clip"}
          </button>
        )}
        <span className="block truncate" title={p.page}>
          {p.page}
        </span>
      </figcaption>
    </figure>
  );
}
