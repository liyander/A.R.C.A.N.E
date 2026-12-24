"use client";

import * as React from "react";

import Link from "next/link";

import {
  CheckCircle2Icon,
  CopyIcon,
  DownloadIcon,
  FileCode2Icon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
  SparklesIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { type AgentJob, api, type PoCRun, type PoCScript } from "@/lib/api";
import type { Task } from "@/lib/types";

const STATUS: Record<string, { label: string; variant: "secondary" | "destructive" | "outline" | "default" }> = {
  reproduced: { label: "reproduced", variant: "default" },
  failed: { label: "did not reproduce", variant: "destructive" },
  untested: { label: "not run", variant: "outline" },
};

const SOURCE: Record<string, string> = {
  generated: "template draft from proof traffic",
  agent: "written by AI",
  operator: "yours",
};

const JOB_VERDICT: Record<string, { label: string; variant: "secondary" | "destructive" | "outline" | "default" }> = {
  reproduced: { label: "reproduced", variant: "default" },
  not_reproduced: { label: "did not reproduce", variant: "destructive" },
  blocked: { label: "blocked", variant: "outline" },
};

const BLANK = `#!/usr/bin/env python3
"""What this reproduces.

Exit 0 when reproduced, 1 when not. Runs through the ARCANE proxy (HTTP(S)_PROXY is set).
"""
import sys
import urllib.request

r = urllib.request.urlopen("https://target.example/path?param=payload", timeout=30)
body = r.read().decode("utf-8", "replace")
if "indicator" in body:
    print("REPRODUCED")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
`;

function when(s?: string) {
  return s ? new Date(s).toLocaleString() : "";
}

function StatusBadge({ status }: { status: string }) {
  const s = STATUS[status] ?? STATUS.untested;
  return <Badge variant={s.variant}>{s.label}</Badge>;
}

function RunView({ run }: { run: PoCRun }) {
  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {run.reproduced ? (
          <CheckCircle2Icon className="size-4 text-emerald-500" />
        ) : (
          <XCircleIcon className="size-4 text-destructive" />
        )}
        <span className="font-medium">
          {run.reproduced ? "Reproduced" : run.timed_out ? "Timed out" : "Not reproduced"}
        </span>
        <span className="text-muted-foreground">
          exit {run.exit_code} · {(run.duration_ms / 1000).toFixed(1)} s · {run.run_by} · {when(run.created_at)}
        </span>
      </div>
      {run.stdout && (
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded bg-muted/70 p-2.5 font-mono text-xs">
          {run.stdout}
        </pre>
      )}
      {run.stderr && (
        <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded bg-destructive/10 p-2.5 font-mono text-xs">
          {run.stderr}
        </pre>
      )}
    </div>
  );
}

function Editor({
  poc,
  taskId,
  onSaved,
  onDeleted,
}: {
  poc: PoCScript | null;
  taskId: string;
  onSaved: (p: PoCScript) => void;
  onDeleted: () => void;
}) {
  const [title, setTitle] = React.useState("");
  const [language, setLanguage] = React.useState("python");
  const [script, setScript] = React.useState(BLANK);
  const [indicator, setIndicator] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [runs, setRuns] = React.useState<PoCRun[]>([]);
  const [busy, setBusy] = React.useState<"" | "save" | "run">("");
  const uid = React.useId();

  React.useEffect(() => {
    setTitle(poc?.title ?? "");
    setLanguage(poc?.language ?? "python");
    setScript(poc?.script ?? BLANK);
    setIndicator(poc?.indicator ?? "");
    setNotes(poc?.notes ?? "");
    setRuns([]);
    if (poc) {
      api
        .poc(poc.id)
        .then((r) => setRuns(r.runs))
        .catch((e: Error) => toast.error(e.message));
    }
  }, [poc]);

  const dirty =
    !poc ||
    title !== poc.title ||
    language !== poc.language ||
    script !== poc.script ||
    indicator !== poc.indicator ||
    notes !== poc.notes;

  const save = async () => {
    if (!title.trim() || !script.trim()) {
      toast.error("A title and a script are required");
      return null;
    }
    setBusy("save");
    try {
      const p = await api.savePoc({
        id: poc?.id,
        task_id: poc?.task_id ?? (taskId || undefined),
        finding_id: poc?.finding_id,
        title,
        language,
        script,
        indicator,
        notes,
      });
      toast.success("Saved");
      onSaved(p);
      return p;
    } catch (e) {
      toast.error((e as Error).message);
      return null;
    } finally {
      setBusy("");
    }
  };

  const run = async () => {
    let target = poc;
    if (dirty) target = await save();
    if (!target) return;
    setBusy("run");
    try {
      const r = await api.runPoc(target.id);
      setRuns((cur) => [r, ...cur]);
      toast[r.reproduced ? "success" : "error"](r.reproduced ? "Reproduced" : "Did not reproduce");
      const fresh = await api.poc(target.id);
      onSaved(fresh.poc);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const remove = async () => {
    if (!poc || !window.confirm(`Delete PoC #${poc.id} and its run history?`)) return;
    try {
      await api.deletePoc(poc.id);
      onDeleted();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle className="text-base">{poc ? `PoC #${poc.id}` : "New script"}</CardTitle>
        <CardDescription className="space-x-2">
          {poc ? (
            <>
              <StatusBadge status={poc.status} />
              <span>{SOURCE[poc.source] ?? poc.source}</span>
              {poc.finding_id && (
                <Link className="underline" href={`/function/findings/detail?id=${poc.finding_id}`}>
                  Finding #{poc.finding_id}
                </Link>
              )}
              {poc.task_id && (
                <Link className="underline" href={`/function/tasks/detail?id=${poc.task_id}`}>
                  Task #{poc.task_id}
                </Link>
              )}
            </>
          ) : (
            <span>Exit 0 when the result is reproduced, 1 when not. Runs through the ARCANE proxy.</span>
          )}
        </CardDescription>
        {poc && (
          <CardAction className="flex gap-1">
            {poc.finding_id && (
              <Button
                variant="ghost"
                size="icon"
                aria-label="Ask the PoC writer to rework this script"
                title="Ask the PoC writer to rework this script"
                onClick={() =>
                  api
                    .startAgentJob("poc", Number(poc.finding_id))
                    .then(() => toast.success("The PoC writer is working on it"))
                    .catch((e: Error) => toast.error(e.message))
                }
              >
                <SparklesIcon className="size-4" />
              </Button>
            )}
            <Button
              variant="ghost"
              size="icon"
              aria-label="Copy script"
              onClick={() => navigator.clipboard.writeText(script).then(() => toast.success("Copied"))}
            >
              <CopyIcon className="size-4" />
            </Button>
            <Button variant="ghost" size="icon" aria-label="Download script" asChild>
              <a href={`/api/pocs/${poc.id}?download=1`}>
                <DownloadIcon className="size-4" />
              </a>
            </Button>
            <Button variant="ghost" size="icon" aria-label="Delete" onClick={remove}>
              <Trash2Icon className="size-4" />
            </Button>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {poc?.intent_text && (
          <p className="text-muted-foreground text-sm">
            Sub-task #{poc.intent_id}: {poc.intent_text}
          </p>
        )}
        <div className="grid gap-3 md:grid-cols-[1fr_10rem]">
          <div className="space-y-1.5">
            <Label htmlFor={`${uid}-t`}>Title</Label>
            <Input id={`${uid}-t`} value={title} onChange={(e) => setTitle(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${uid}-l`}>Language</Label>
            <NativeSelect
              id={`${uid}-l`}
              className="w-full [&>select]:h-9"
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
            >
              <NativeSelectOption value="python">Python</NativeSelectOption>
              <NativeSelectOption value="bash">Bash</NativeSelectOption>
              <NativeSelectOption value="powershell">PowerShell</NativeSelectOption>
            </NativeSelect>
          </div>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor={`${uid}-s`}>Script</Label>
          <Textarea
            id={`${uid}-s`}
            spellCheck={false}
            className="min-h-[360px] font-mono text-xs leading-relaxed"
            value={script}
            onChange={(e) => setScript(e.target.value)}
          />
        </div>
        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor={`${uid}-i`}>Indicator</Label>
            <Input
              id={`${uid}-i`}
              placeholder="What a successful run sees"
              value={indicator}
              onChange={(e) => setIndicator(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${uid}-n`}>Notes</Label>
            <Input
              id={`${uid}-n`}
              placeholder="Setup, accounts, caveats"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={run} disabled={busy !== ""}>
            <PlayIcon className="size-4" /> {busy === "run" ? "Running…" : "Run against the target"}
          </Button>
          <Button variant="outline" onClick={save} disabled={busy !== "" || !dirty}>
            <SaveIcon className="size-4" /> Save
          </Button>
        </div>
        <p className="text-muted-foreground text-xs">
          Running sends the exploit to the live target through the ARCANE proxy (its traffic is recorded). Only run it
          against targets in scope.
        </p>
        {runs.length > 0 && (
          <div className="space-y-2">
            <div className="font-medium text-sm">Runs</div>
            {runs.map((r) => (
              <RunView key={r.id} run={r} />
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function PoCPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [pocs, setPocs] = React.useState<PoCScript[] | null>(null);
  const [selected, setSelected] = React.useState<PoCScript | null>(null);
  const [creating, setCreating] = React.useState(false);
  const [generating, setGenerating] = React.useState<"" | "ai" | "template">("");
  const [jobs, setJobs] = React.useState<AgentJob[]>([]);
  const uid = React.useId();

  const loadJobs = React.useCallback(() => {
    api
      .agentJobs("poc", undefined, 20)
      .then((r) => setJobs(r.jobs ?? []))
      .catch((e: Error) => toast.error(e.message));
  }, []);
  React.useEffect(() => loadJobs(), [loadJobs]);
  const anyRunning = jobs.some((j) => j.status === "running");

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => setTasks(r.tasks))
      .catch((e: Error) => toast.error(e.message));
    const q = new URLSearchParams(window.location.search);
    if (q.get("task")) setTaskId(q.get("task") ?? "");
  }, []);

  const load = React.useCallback(() => {
    api
      .pocs({ task: taskId || undefined })
      .then((ps) => {
        setPocs(ps);
        setSelected((cur) => (cur ? (ps.find((p) => p.id === cur.id) ?? null) : null));
      })
      .catch((e: Error) => toast.error(e.message));
  }, [taskId]);
  React.useEffect(() => load(), [load]);
  React.useEffect(() => {
    if (!anyRunning) return;
    const t = window.setInterval(() => {
      loadJobs();
      load();
    }, 10000);
    return () => window.clearInterval(t);
  }, [anyRunning, loadJobs, load]);

  const groups = React.useMemo(() => {
    const m = new Map<string, { label: string; items: PoCScript[] }>();
    for (const p of pocs ?? []) {
      const key = `${p.task_id ?? "-"}:${p.intent_id ?? "-"}`;
      const label = [
        p.task_id ? `Task #${p.task_id}` : "No task",
        p.intent_id ? `sub-task #${p.intent_id}${p.intent_text ? ` — ${p.intent_text}` : ""}` : "task level",
      ].join(" · ");
      if (!m.has(key)) m.set(key, { label, items: [] });
      m.get(key)?.items.push(p);
    }
    return [...m.values()];
  }, [pocs]);

  const generate = async (mode: "ai" | "template") => {
    if (!taskId) {
      toast.error("Pick a task first");
      return;
    }
    setGenerating(mode);
    try {
      const res = await api.generatePocs({ task_id: taskId, mode });
      const failed = res.filter((r) => r.error).length;
      if (mode === "ai") {
        const started = res.filter((r) => r.job).length;
        toast[started ? "success" : "error"](
          `PoC writer started on ${started} finding${started === 1 ? "" : "s"}${failed ? `, ${failed} skipped` : ""}`,
        );
        loadJobs();
      } else {
        const ok = res.filter((r) => r.poc).length;
        toast[ok ? "success" : "error"](
          `${ok} draft${ok === 1 ? "" : "s"} built${failed ? `, ${failed} finding${failed === 1 ? "" : "s"} without captured proof` : ""}`,
        );
      }
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setGenerating("");
    }
  };

  const counts = React.useMemo(() => {
    const c = { reproduced: 0, failed: 0, untested: 0 };
    for (const p of pocs ?? []) c[(p.status as keyof typeof c) in c ? (p.status as keyof typeof c) : "untested"]++;
    return c;
  }, [pocs]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title flex items-center gap-2">
          <FileCode2Icon className="size-6" /> PoC scripts
        </h1>
        <p className="page-description">
          A script that reproduces each result, per task and per sub-task. For each finding an AI PoC writer reads the
          proof traffic, writes the script, runs it against the target and fixes it until it reproduces. Hunting agents
          also save scripts for the sub-tasks they prove, and you can write your own here.
        </p>
      </div>

      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1.5">
          <Label htmlFor={`${uid}-task`}>Task</Label>
          <NativeSelect
            id={`${uid}-task`}
            className="w-80 [&>select]:h-9"
            value={taskId}
            onChange={(e) => setTaskId(e.target.value)}
          >
            <NativeSelectOption value="">All tasks</NativeSelectOption>
            {tasks.map((t) => (
              <NativeSelectOption key={t.id} value={t.id}>
                #{t.id} {t.name || t.description.slice(0, 60)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </div>
        <Button onClick={() => generate("ai")} disabled={generating !== "" || !taskId}>
          <SparklesIcon className="size-4" /> {generating === "ai" ? "Starting…" : "AI: write PoCs for this task"}
        </Button>
        <Button variant="outline" onClick={() => generate("template")} disabled={generating !== "" || !taskId}>
          <FileCode2Icon className="size-4" /> {generating === "template" ? "Building…" : "Template drafts"}
        </Button>
        <Button
          variant="outline"
          onClick={() => {
            setSelected(null);
            setCreating(true);
          }}
        >
          <PlusIcon className="size-4" /> New script
        </Button>
        <Button variant="ghost" size="icon" aria-label="Refresh" onClick={load}>
          <RefreshCwIcon className="size-4" />
        </Button>
        {pocs && pocs.length > 0 && (
          <span className="text-muted-foreground text-sm">
            {pocs.length} scripts · {counts.reproduced} reproduced · {counts.failed} failed · {counts.untested} not run
          </span>
        )}
      </div>

      {jobs.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">PoC writer</CardTitle>
            <CardDescription>
              Recent AI runs, one per finding. {anyRunning ? "Refreshing every 10 s while one is running." : ""}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {jobs.slice(0, 8).map((j) => {
              const v = JOB_VERDICT[j.verdict];
              return (
                <div key={j.id} className="flex flex-wrap items-center gap-2 text-sm">
                  {j.status === "running" ? (
                    <Badge variant="secondary">writing…</Badge>
                  ) : j.status === "failed" ? (
                    <Badge variant="destructive">failed</Badge>
                  ) : (
                    <Badge variant={v?.variant ?? "outline"}>{v?.label ?? (j.verdict || "done")}</Badge>
                  )}
                  <Link className="underline" href={`/function/findings/detail?id=${j.subject_id}`}>
                    Finding #{j.subject_id}
                  </Link>
                  <span className="min-w-0 flex-1 truncate text-muted-foreground" title={j.summary || j.error}>
                    {j.summary || j.error || ""}
                  </span>
                  <span className="text-muted-foreground text-xs">{when(j.finished_at || j.created_at)}</span>
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(18rem,26rem)_1fr]">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle className="text-base">Scripts</CardTitle>
            <CardDescription>Grouped by task and sub-task.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {pocs === null ? (
              <p className="text-muted-foreground text-sm">Loading…</p>
            ) : pocs.length === 0 ? (
              <p className="text-muted-foreground text-sm">
                No scripts yet. The AI PoC writer picks up each new finding a few minutes after it is recorded; use "AI:
                write PoCs for this task" to start it now.
              </p>
            ) : (
              groups.map((g) => (
                <div key={g.label} className="space-y-1.5">
                  <div className="truncate font-medium text-muted-foreground text-xs" title={g.label}>
                    {g.label}
                  </div>
                  {g.items.map((p) => (
                    <button
                      type="button"
                      key={p.id}
                      onClick={() => {
                        setCreating(false);
                        setSelected(p);
                      }}
                      className={`flex w-full items-start justify-between gap-2 rounded-md border px-3 py-2 text-left text-sm hover:bg-muted/60 ${
                        selected?.id === p.id ? "border-primary bg-muted/60" : ""
                      }`}
                    >
                      <span className="min-w-0">
                        <span className="block truncate font-medium">{p.title}</span>
                        <span className="block truncate text-muted-foreground text-xs">
                          #{p.id} · {p.language} · {SOURCE[p.source] ?? p.source}
                          {p.finding ? ` · ${p.finding}` : ""}
                        </span>
                      </span>
                      <StatusBadge status={p.status} />
                    </button>
                  ))}
                </div>
              ))
            )}
          </CardContent>
        </Card>

        {selected || creating ? (
          <Editor
            poc={selected}
            taskId={taskId}
            onSaved={(p) => {
              setCreating(false);
              setSelected(p);
              load();
            }}
            onDeleted={() => {
              setSelected(null);
              load();
            }}
          />
        ) : (
          <Card>
            <CardContent className="py-16 text-center text-muted-foreground text-sm">
              Pick a script to view, edit or run it.
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
