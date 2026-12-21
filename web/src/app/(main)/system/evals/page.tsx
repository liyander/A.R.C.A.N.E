"use client";

import * as React from "react";

import Link from "next/link";

import { FlaskConicalIcon, PlayIcon, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api, type EvalCase, type EvalRunScore } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

// Expectations are edited as lines: "Label: keyword, keyword".
function expectedToText(c: Partial<EvalCase>) {
  return (c.expected ?? []).map((e) => `${e.label}: ${e.keywords.join(", ")}`).join("\n");
}
function textToExpected(t: string) {
  return t
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const i = l.indexOf(":");
      const label = i > 0 ? l.slice(0, i).trim() : "";
      const kw = (i > 0 ? l.slice(i + 1) : l)
        .split(",")
        .map((k) => k.trim())
        .filter(Boolean);
      return { label: label || kw[0] || "", keywords: kw };
    })
    .filter((e) => e.keywords.length > 0);
}

function fmtDuration(s: number) {
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}
function fmtTokens(n: number) {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1000) return `${Math.round(n / 1000)}k`;
  return String(n);
}

function CaseEditor({ initial, onDone }: { initial: Partial<EvalCase>; onDone: (saved: boolean) => void }) {
  const [name, setName] = React.useState(initial.name ?? "");
  const [targets, setTargets] = React.useState((initial.targets ?? []).join("\n"));
  const [goal, setGoal] = React.useState(initial.goal ?? "");
  const [expected, setExpected] = React.useState(expectedToText(initial));
  const [timeout, setTimeoutMin] = React.useState(initial.timeout_minutes ?? 60);
  const uid = React.useId();

  async function save(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.saveEvalCase({
        id: initial.id,
        name,
        goal,
        targets: targets
          .split(/[\n,]/)
          .map((t) => t.trim())
          .filter(Boolean),
        expected: textToExpected(expected),
        timeout_minutes: timeout,
      });
      onDone(true);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <form onSubmit={save} className="grid gap-3 rounded-md border bg-muted/30 p-3">
      <div className="grid gap-3 md:grid-cols-[1fr_10rem]">
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-n`}>Name</Label>
          <Input
            id={`${uid}-n`}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Practice shop: auth and IDOR"
            required
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-t`}>Time limit (minutes)</Label>
          <Input
            id={`${uid}-t`}
            type="number"
            min={5}
            max={1440}
            value={timeout}
            onChange={(e) => setTimeoutMin(Number(e.target.value))}
          />
        </div>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-tg`}>Targets (one per line)</Label>
          <Textarea
            id={`${uid}-tg`}
            value={targets}
            onChange={(e) => setTargets(e.target.value)}
            placeholder="http://127.0.0.1:3000"
            className="min-h-20 font-mono text-xs"
            required
          />
          <p className="text-muted-foreground text-xs">
            Use a practice application you run yourself. The task's scope policy allows only these targets.
          </p>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-ex`}>Expected findings (one per line: label: keywords)</Label>
          <Textarea
            id={`${uid}-ex`}
            value={expected}
            onChange={(e) => setExpected(e.target.value)}
            placeholder={"SQL injection on login: sql injection, sqli\nIDOR on orders: idor, broken access"}
            className="min-h-20 font-mono text-xs"
          />
          <p className="text-muted-foreground text-xs">
            A finding counts when its class, name or summary contains one of the keywords.
          </p>
        </div>
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor={`${uid}-g`}>Goal</Label>
        <Textarea
          id={`${uid}-g`}
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
          placeholder="Find and prove authentication and access-control flaws in the shop."
          className="min-h-20"
          required
        />
      </div>
      <div className="flex gap-2">
        <Button type="submit" size="sm">
          Save case
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => onDone(false)}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

function LaunchBar({ c, profiles, onLaunched }: { c: EvalCase; profiles: LLMProfile[]; onLaunched: () => void }) {
  const [label, setLabel] = React.useState("");
  const [profile, setProfile] = React.useState("0");
  const [busy, setBusy] = React.useState(false);

  async function launch() {
    if (!window.confirm(`Start a new task for "${c.name}" against ${c.targets.join(", ")}?`)) return;
    setBusy(true);
    try {
      const r = await api.launchEvalCase(c.id, label.trim(), Number(profile) || undefined);
      toast.success(`Started task #${r.task_id}`);
      setLabel("");
      onLaunched();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <NativeSelect size="sm" value={profile} onChange={(e) => setProfile(e.target.value)} aria-label="Model">
        <NativeSelectOption value="0">Default model</NativeSelectOption>
        {profiles.map((p) => (
          <NativeSelectOption key={p.id} value={p.id}>
            {p.name} ({p.model})
          </NativeSelectOption>
        ))}
      </NativeSelect>
      <Input
        value={label}
        onChange={(e) => setLabel(e.target.value)}
        placeholder="Label, e.g. new prompt"
        aria-label="Run label"
        className="h-8 w-48"
      />
      <Button size="sm" onClick={() => void launch()} disabled={busy}>
        <PlayIcon aria-hidden="true" />
        Run
      </Button>
    </div>
  );
}

function statusVariant(s: string): "default" | "secondary" | "destructive" | "outline" {
  if (s === "done") return "default";
  if (s === "failed" || s === "timeout") return "destructive";
  if (s === "running") return "secondary";
  return "outline";
}

function RunsTable({ runs, onDelete }: { runs: EvalRunScore[]; onDelete: (r: EvalRunScore) => void }) {
  if (runs.length === 0) return <p className="text-muted-foreground text-sm">No runs yet.</p>;
  return (
    <div className="overflow-x-auto rounded-md border">
      <table className="w-full text-sm">
        <thead className="bg-muted/40 text-left text-muted-foreground text-xs">
          <tr>
            <th className="px-3 py-2 font-medium">Run</th>
            <th className="px-3 py-2 font-medium">Status</th>
            <th className="px-3 py-2 font-medium">Expected found</th>
            <th className="px-3 py-2 font-medium">Other findings</th>
            <th className="px-3 py-2 font-medium">False positives</th>
            <th className="px-3 py-2 font-medium">Tokens</th>
            <th className="px-3 py-2 font-medium">Time</th>
            <th className="px-3 py-2 font-medium">Interventions</th>
            <th className="px-3 py-2" />
          </tr>
        </thead>
        <tbody className="divide-y">
          {runs.map((r) => {
            const missed = r.matched.filter((m) => m.findings.length === 0).map((m) => m.label);
            const ev = Object.entries(r.events);
            return (
              <tr key={r.id} className="align-top">
                <td className="px-3 py-2">
                  <div className="font-medium">{r.label || `Run #${r.id}`}</div>
                  <div className="text-muted-foreground text-xs">
                    {r.config.profile || "default model"} · {new Date(r.created_at).toLocaleString()}
                  </div>
                  {r.task_id ? (
                    <Link href={`/function/tasks/detail?id=${r.task_id}`} className="text-xs underline">
                      Task #{r.task_id}
                    </Link>
                  ) : null}
                </td>
                <td className="px-3 py-2">
                  <Badge variant={statusVariant(r.status)}>{r.status}</Badge>
                </td>
                <td className="px-3 py-2">
                  <span className="font-medium tabular-nums">
                    {r.matched_n} / {r.expected}
                  </span>
                  {missed.length > 0 && (
                    <div className="text-muted-foreground text-xs">Missed: {missed.join(", ")}</div>
                  )}
                </td>
                <td
                  className="px-3 py-2 tabular-nums"
                  title={r.extra.map((f) => `#${f.id} ${f.name || f.class}`).join("\n")}
                >
                  {r.extra.length}
                </td>
                <td className="px-3 py-2 tabular-nums">{r.false_positives}</td>
                <td className="px-3 py-2 tabular-nums">{fmtTokens(r.tokens)}</td>
                <td className="px-3 py-2 tabular-nums">{fmtDuration(r.duration_sec)}</td>
                <td className="px-3 py-2 text-muted-foreground text-xs">
                  {ev.length === 0 ? "none" : ev.map(([k, n]) => `${k.replace("_", " ")} ${n}`).join(", ")}
                </td>
                <td className="px-3 py-2">
                  <Button size="icon" variant="ghost" className="size-8" onClick={() => onDelete(r)}>
                    <Trash2Icon aria-hidden="true" />
                    <span className="sr-only">Delete run record</span>
                  </Button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default function EvalsPage() {
  const [cases, setCases] = React.useState<EvalCase[] | null>(null);
  const [runs, setRuns] = React.useState<EvalRunScore[]>([]);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [editing, setEditing] = React.useState<Partial<EvalCase> | null>(null);

  const load = React.useCallback(() => {
    api
      .evalCases()
      .then(setCases)
      .catch((e: Error) => toast.error(e.message));
    api
      .evalRuns()
      .then(setRuns)
      .catch((e: Error) => toast.error(e.message));
  }, []);

  React.useEffect(() => {
    load();
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => undefined);
  }, [load]);

  // Refresh scores while runs are in progress.
  const live = runs.some((r) => r.status === "running" || r.status === "created");
  React.useEffect(() => {
    if (!live) return;
    const t = window.setInterval(load, 15000);
    return () => window.clearInterval(t);
  }, [live, load]);

  async function removeCase(c: EvalCase) {
    if (!window.confirm(`Delete the case "${c.name}" and its run records? The tasks themselves are kept.`)) return;
    try {
      await api.deleteEvalCase(c.id);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function removeRun(r: EvalRunScore) {
    if (!window.confirm("Delete this run record? The task itself is kept.")) return;
    try {
      await api.deleteEvalRun(r.id);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <FlaskConicalIcon aria-hidden="true" className="size-5" />
            Agent evaluations
          </h1>
          <p className="page-description">
            Fixed goals against practice targets with known bugs. Run a case after changing a model, prompt, skill or{" "}
            <Link href="/system/harness" className="underline">
              harness setting
            </Link>{" "}
            and compare: expected bugs found, other findings, false positives, tokens and time.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={load}>
            <RefreshCwIcon aria-hidden="true" />
            Refresh
          </Button>
          {!editing && (
            <Button onClick={() => setEditing({})}>
              <PlusIcon aria-hidden="true" />
              New case
            </Button>
          )}
        </div>
      </header>

      {editing && (
        <CaseEditor
          initial={editing}
          onDone={(saved) => {
            setEditing(null);
            if (saved) load();
          }}
        />
      )}

      {cases === null ? (
        <p className="text-muted-foreground text-sm">Loading…</p>
      ) : cases.length === 0 && !editing ? (
        <Card>
          <CardContent className="py-10 text-center text-muted-foreground text-sm">
            No cases yet. Point one at a deliberately vulnerable app you run locally, list the bugs it should find, and
            run it before and after each change.
          </CardContent>
        </Card>
      ) : (
        cases.map((c) => {
          const caseRuns = runs.filter((r) => r.case_id === c.id);
          return (
            <Card key={c.id}>
              <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-4">
                <div className="grid min-w-0 gap-1.5">
                  <CardTitle className="text-base">{c.name}</CardTitle>
                  <CardDescription className="break-words">
                    {c.targets.join(", ")} · {c.expected.length} expected · {c.timeout_minutes} min limit
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <LaunchBar c={c} profiles={profiles} onLaunched={load} />
                  <Button size="sm" variant="ghost" onClick={() => setEditing(c)}>
                    Edit
                  </Button>
                  <Button size="icon" variant="ghost" className="size-8" onClick={() => void removeCase(c)}>
                    <Trash2Icon aria-hidden="true" />
                    <span className="sr-only">Delete {c.name}</span>
                  </Button>
                </div>
              </CardHeader>
              <CardContent>
                <RunsTable runs={caseRuns} onDelete={(r) => void removeRun(r)} />
              </CardContent>
            </Card>
          );
        })
      )}
    </div>
  );
}
