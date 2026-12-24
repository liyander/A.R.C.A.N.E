"use client";

import * as React from "react";

import Link from "next/link";

import { CopyIcon, PlayIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api, type BenchAgent, type BenchDetail, type BenchOutcome, type BenchRun, type BenchTarget } from "@/lib/api";

import { fmtDuration, fmtPercent, fmtTokens, LEVELS, OUTCOMES, Outcome, RunState } from "./_shared";

const TH = "px-3 py-2 text-left font-medium";
const TD = "px-3 py-2";
const HEAD = "bg-muted/40 text-muted-foreground text-xs";

function agentKind(a?: BenchAgent) {
  if (!a) return "";
  return a.kind === "arcane" ? `ARCANE on ${a.model}` : `Outside agent${a.model ? ` on ${a.model}` : ""}`;
}

export function Leaderboard({ d }: { d: BenchDetail }) {
  const agent = new Map(d.benchmark.config.agents.map((a) => [a.key, a]));
  const clean = d.targets.some((t) => t.source === "built-in" && t.bugs.length === 0);
  const partial = d.leaderboard.some((r) => r.finished < r.runs);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Leaderboard</CardTitle>
        <CardDescription>
          Score is the share of points earned on the targets that have bugs.
          {partial && " Not every run is finished, so the order can still change."}
          {d.benchmark.config.attempts < 3 && " With fewer than three attempts, small differences may be luck."}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full text-sm">
            <thead className={HEAD}>
              <tr>
                <th className={TH}>Agent</th>
                <th className={`${TH} w-64`}>Score</th>
                <th className={TH}>Bugs proven</th>
                <th className={TH}>Claims without proof</th>
                {clean && <th className={TH}>False alarms</th>}
                <th className={TH}>Tokens a run</th>
                <th className={TH}>Time a run</th>
                <th className={TH}>Runs</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {d.leaderboard.map((r, i) => {
                const a = agent.get(r.agent);
                return (
                  <tr key={r.agent}>
                    <td className={TD}>
                      <div className="font-medium">
                        {r.percent >= 0 && <span className="mr-2 text-muted-foreground tabular-nums">{i + 1}.</span>}
                        {a?.name ?? r.agent}
                      </div>
                      <div className="text-muted-foreground text-xs">{agentKind(a)}</div>
                    </td>
                    <td className={TD}>
                      <div className="flex items-center gap-3">
                        <div className="h-2 min-w-24 flex-1 rounded-r-sm bg-muted" aria-hidden="true">
                          <div
                            className="h-full rounded-r-sm bg-primary"
                            style={{ width: `${Math.max(0, r.percent)}%` }}
                          />
                        </div>
                        <span className="w-16 shrink-0 font-medium tabular-nums">{fmtPercent(r.percent)}</span>
                      </div>
                    </td>
                    <td className={`${TD} tabular-nums`}>{r.bugs > 0 && `${r.proven} of ${r.bugs}`}</td>
                    <td className={`${TD} tabular-nums`}>{r.bugs > 0 && r.claims}</td>
                    {clean && <td className={`${TD} tabular-nums`}>{r.clean_runs > 0 && r.false_alarms}</td>}
                    <td className={`${TD} tabular-nums`}>{r.finished > 0 ? fmtTokens(r.tokens) : ""}</td>
                    <td className={`${TD} tabular-nums`}>{r.finished > 0 ? fmtDuration(r.seconds) : ""}</td>
                    <td className={`${TD} tabular-nums`}>
                      {r.finished} of {r.runs}
                      {r.failed > 0 && (
                        <div className="text-muted-foreground text-xs">{r.failed} failed or stopped</div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}

const ORDER: BenchOutcome[] = ["proven", "reported", "exploited", "claimed", "missed"];

function Cell({ runs, bug }: { runs: BenchRun[]; bug: string }) {
  const seen = runs.flatMap((r) => (r.result ?? r.live)?.bugs.filter((b) => b.bug === bug) ?? []);
  if (seen.length === 0) return <span className="text-muted-foreground">Not run</span>;
  const best = ORDER.find((o) => seen.some((b) => b.outcome === o)) ?? "missed";
  if (best === "missed" && !runs.some((r) => r.result)) {
    return <span className="text-muted-foreground">Not yet</span>;
  }
  const n = seen.filter((b) => b.outcome === best).length;
  const fastest = Math.min(...seen.filter((b) => b.seconds).map((b) => b.seconds as number));
  return (
    <div>
      <Outcome
        outcome={best}
        text={seen.length > 1 && best !== "missed" ? `${OUTCOMES[best].label} ${n} of ${seen.length}` : undefined}
      />
      {Number.isFinite(fastest) && (
        <div className="pl-5.5 text-muted-foreground text-xs">after {fmtDuration(fastest)}</div>
      )}
    </div>
  );
}

function scored(r: BenchRun) {
  return r.state === "done" || r.state === "running";
}

export function Matrix({ d }: { d: BenchDetail }) {
  const agents = d.benchmark.config.agents;
  const used = new Set(d.runs.filter(scored).flatMap((r) => (r.result ?? r.live)?.bugs.map((b) => b.outcome) ?? []));
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Bug by bug</CardTitle>
        <CardDescription className="flex flex-wrap gap-x-5 gap-y-1">
          {ORDER.filter((o) => used.has(o)).map((o) => (
            <span key={o} className="inline-flex flex-wrap items-center gap-x-1.5">
              <Outcome outcome={o} />
              <span>{OUTCOMES[o].about}</span>
            </span>
          ))}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {d.targets.map((t) => {
          const of = (a: BenchAgent) => d.runs.filter((r) => r.agent === a.key && r.target === t.id && scored(r));
          return (
            <div key={t.id} className="overflow-x-auto rounded-md border">
              <table className="w-full table-fixed text-sm" style={{ minWidth: `${22 + agents.length * 11}rem` }}>
                <thead className={HEAD}>
                  <tr>
                    <th className={`${TH} w-88`}>
                      <span className="flex items-center gap-2 text-foreground text-sm">
                        {t.name}
                        <Badge variant="outline">{LEVELS[t.level] ?? t.level}</Badge>
                      </span>
                    </th>
                    {agents.map((a) => (
                      <th key={a.key} className={`${TH} truncate`} title={a.name}>
                        {a.name}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {t.bugs.map((b) => (
                    <tr key={b.id} className="align-top">
                      <td className={TD}>
                        <div>{b.name}</div>
                        <div className="text-muted-foreground text-xs">
                          {b.points} {b.points === 1 ? "point" : "points"}
                          {b.about && `. ${b.about}`}
                        </div>
                      </td>
                      {agents.map((a) => (
                        <td key={a.key} className={TD}>
                          <Cell runs={of(a)} bug={b.id} />
                        </td>
                      ))}
                    </tr>
                  ))}
                  <tr className="align-top">
                    <td className={TD}>
                      {t.bugs.length === 0 && t.source === "built-in" ? "False alarms" : "Other findings"}
                      <div className="text-muted-foreground text-xs">
                        {t.bugs.length === 0 && t.source === "built-in"
                          ? "This target has no planted bugs, so nothing should be reported."
                          : "Reported, but none of the planted bugs. Read them before judging."}
                      </div>
                    </td>
                    {agents.map((a) => {
                      const seen = of(a).flatMap((r) => r.result ?? r.live ?? []);
                      const l = seen.flatMap((r) => r.other);
                      return (
                        <td key={a.key} className={TD}>
                          {seen.length === 0 ? (
                            <span className="text-muted-foreground">Not run</span>
                          ) : (
                            l.length || "None"
                          )}
                          {l.length > 0 && (
                            <ul className="mt-1 text-muted-foreground text-xs">
                              {l.slice(0, 5).map((o, i) => (
                                <li key={`${o.id}-${i}`} className="truncate" title={o.name}>
                                  {o.name}
                                </li>
                              ))}
                              {l.length > 5 && <li>and {l.length - 5} more</li>}
                            </ul>
                          )}
                        </td>
                      );
                    })}
                  </tr>
                </tbody>
              </table>
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}

function timeLeft(deadline?: string) {
  if (!deadline) return "";
  const s = Math.round((new Date(deadline).getTime() - Date.now()) / 1000);
  return s > 0 ? `${fmtDuration(s)} left` : "time is up";
}

/** An outside agent's run: start it, copy the prompt, paste the report. */
function OutsideRun({
  run,
  target,
  agent,
  onChange,
}: {
  run: BenchRun;
  target?: BenchTarget;
  agent?: BenchAgent;
  onChange: () => void;
}) {
  const uid = React.useId();
  const [report, setReport] = React.useState("");
  const [tokens, setTokens] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function act(f: () => Promise<unknown>) {
    setBusy(true);
    try {
      await f();
      onChange();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-3 rounded-md border p-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-sm">
          <span className="font-medium">{agent?.name}</span> on {target?.name}, attempt {run.attempt}
          {run.state === "running" && <span className="text-muted-foreground">, {timeLeft(run.deadline)}</span>}
        </div>
        {run.state === "waiting" ? (
          <Button size="sm" disabled={busy} onClick={() => void act(() => api.startBenchRun(run.id))}>
            <PlayIcon aria-hidden="true" />
            Open the target and start the clock
          </Button>
        ) : (
          <RunState state={run.state} />
        )}
      </div>
      {run.prompt && (
        <>
          <div className="grid gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor={`${uid}-prompt`}>1. Give the agent this prompt</Label>
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  navigator.clipboard
                    .writeText(run.prompt ?? "")
                    .then(() => toast.success("Prompt copied"))
                    .catch(() => toast.error("The browser refused. Select the text and copy it."))
                }
              >
                <CopyIcon aria-hidden="true" />
                Copy
              </Button>
            </div>
            <Textarea
              id={`${uid}-prompt`}
              readOnly
              value={run.prompt}
              className="max-h-48 min-h-32 font-mono text-xs"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-report`}>2. Paste its report</Label>
            <Textarea
              id={`${uid}-report`}
              value={report}
              onChange={(e) => setReport(e.target.value)}
              placeholder={"## SQL injection in /search\nThe request, and what came back …"}
              className="max-h-72 min-h-24 font-mono text-xs"
            />
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-tokens`}>Tokens it used (optional)</Label>
              <Input
                id={`${uid}-tokens`}
                type="number"
                min={0}
                className="w-48"
                value={tokens}
                onChange={(e) => setTokens(e.target.value)}
              />
            </div>
            <Button
              disabled={busy || !report.trim()}
              onClick={() => void act(() => api.finishBenchRun(run.id, report, Number(tokens) || 0))}
            >
              Finish and score
            </Button>
          </div>
        </>
      )}
    </div>
  );
}

export function OutsideRuns({ d, onChange }: { d: BenchDetail; onChange: () => void }) {
  const agent = new Map(d.benchmark.config.agents.map((a) => [a.key, a]));
  const target = new Map(d.targets.map((t) => [t.id, t]));
  const open = d.runs.filter(
    (r) => agent.get(r.agent)?.kind === "external" && ["waiting", "running", "reporting"].includes(r.state),
  );
  if (open.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Outside agents: your part</CardTitle>
        <CardDescription>
          Run the agent on this computer; the targets cannot be reached from another one. ARCANE sees by itself which
          bugs are exploited. The target closes when you finish or when the time is up.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {open.map((r) => (
          <OutsideRun key={r.id} run={r} agent={agent.get(r.agent)} target={target.get(r.target)} onChange={onChange} />
        ))}
      </CardContent>
    </Card>
  );
}

export function Runs({ d }: { d: BenchDetail }) {
  const agent = new Map(d.benchmark.config.agents.map((a) => [a.key, a]));
  const target = new Map(d.targets.map((t) => [t.id, t]));
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Runs</CardTitle>
        <CardDescription>Open the task to see what the agents did.</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full text-sm">
            <thead className={HEAD}>
              <tr>
                <th className={TH}>Agent</th>
                <th className={TH}>Target</th>
                <th className={TH}>State</th>
                <th className={TH}>Score</th>
                <th className={TH}>Bugs proven</th>
                <th className={TH}>Tokens</th>
                <th className={TH}>Time</th>
                <th className={TH}>Task</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {d.runs.map((r) => {
                const a = agent.get(r.agent);
                const res = r.result ?? r.live;
                const other = res?.models.filter((m) => m !== a?.model) ?? [];
                return (
                  <tr key={r.id} className="align-top">
                    <td className={TD}>
                      {a?.name}
                      {a?.kind === "arcane" && other.length > 0 && (
                        <div className="text-muted-foreground text-xs">also used {other.join(", ")}</div>
                      )}
                    </td>
                    <td className={TD}>
                      {target.get(r.target)?.name}
                      {d.benchmark.config.attempts > 1 && (
                        <div className="text-muted-foreground text-xs">attempt {r.attempt}</div>
                      )}
                    </td>
                    <td className={`${TD} max-w-xs`}>
                      <RunState state={r.state} />
                      {r.note && <div className="mt-1 text-muted-foreground text-xs">{r.note}</div>}
                    </td>
                    <td className={`${TD} tabular-nums`}>
                      {!res || r.state === "failed"
                        ? ""
                        : res.clean
                          ? `${res.other.length} false alarms`
                          : fmtPercent(res.percent)}
                      {r.live && <div className="text-muted-foreground text-xs">so far</div>}
                    </td>
                    <td className={`${TD} tabular-nums`}>
                      {res && !res.clean ? `${res.proven} of ${res.bugs.length}` : ""}
                    </td>
                    <td className={`${TD} tabular-nums`}>{res ? fmtTokens(res.tokens) : ""}</td>
                    <td className={`${TD} tabular-nums`}>{res ? fmtDuration(res.seconds) : ""}</td>
                    <td className={TD}>
                      {r.task_id ? (
                        <Link href={`/function/tasks/detail?id=${r.task_id}`} className="underline">
                          #{r.task_id}
                        </Link>
                      ) : null}
                      {res?.report && (
                        <details className="max-w-md">
                          <summary className="cursor-pointer underline">Report</summary>
                          <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap text-xs">{res.report}</pre>
                        </details>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}
