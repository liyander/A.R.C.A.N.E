"use client";

import * as React from "react";

import { usePathname, useRouter, useSearchParams } from "next/navigation";

import { ArrowLeftIcon, PlusIcon, RotateCcwIcon, SquareIcon, Trash2Icon, TrophyIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, type BenchDetail, type BenchSummary, type BenchTarget } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

import { NewBenchmark } from "./_new-benchmark";
import { Leaderboard, Matrix, OutsideRuns, Runs } from "./_results";
import { BenchState, fmtPercent } from "./_shared";

function Detail({ id, onBack }: { id: number; onBack: () => void }) {
  const [d, setD] = React.useState<BenchDetail | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(
    () =>
      api
        .benchmark(id)
        .then((x) => {
          setD(x);
          setError("");
        })
        .catch((e: Error) => setError(e.message)),
    [id],
  );
  React.useEffect(() => {
    void load();
  }, [load]);
  const live = d?.benchmark.status === "running";
  React.useEffect(() => {
    if (!live) return;
    const t = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(t);
  }, [live, load]);

  async function act(question: string, f: () => Promise<unknown>, then: () => unknown) {
    if (question && !window.confirm(question)) return;
    try {
      await f();
      then();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const back = (
    <Button variant="ghost" size="sm" className="-ml-2 w-fit" onClick={onBack}>
      <ArrowLeftIcon aria-hidden="true" />
      All benchmarks
    </Button>
  );
  if (!d) {
    return (
      <>
        {back}
        <p className="text-muted-foreground text-sm">{error || "Loading…"}</p>
      </>
    );
  }
  const b = d.benchmark;
  const redo = d.runs.filter((r) => r.state === "failed" || r.state === "stopped").length;
  const finished = d.runs.filter((r) => !["waiting", "running", "reporting"].includes(r.state)).length;
  return (
    <>
      {back}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid gap-1">
          <h2 className="flex flex-wrap items-center gap-2 font-semibold text-lg">
            {b.name}
            <BenchState status={b.status} />
          </h2>
          <p className="text-muted-foreground text-sm" aria-live="polite">
            {finished} of {d.runs.length} runs over. Up to {b.config.minutes} minutes a run, started{" "}
            {new Date(b.created_at).toLocaleString()}.
          </p>
          {error && <p className="text-destructive text-sm">Not up to date: {error}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          {live && (
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void act("Stop this benchmark? Running tasks end now.", () => api.benchmarkAction(id, "stop"), load)
              }
            >
              <SquareIcon aria-hidden="true" />
              Stop
            </Button>
          )}
          {redo > 0 && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => void act("", () => api.benchmarkAction(id, "retry"), load)}
            >
              <RotateCcwIcon aria-hidden="true" />
              Repeat {redo} failed or stopped {redo === 1 ? "run" : "runs"}
            </Button>
          )}
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              void act(
                `Delete "${b.name}" and its scores? The tasks and their findings are kept.`,
                () => api.deleteBenchmark(id),
                onBack,
              )
            }
          >
            <Trash2Icon aria-hidden="true" />
            Delete
          </Button>
        </div>
      </div>
      <OutsideRuns d={d} onChange={() => void load()} />
      <Leaderboard d={d} />
      <Matrix d={d} />
      <Runs d={d} />
    </>
  );
}

function BenchList({ list, onOpen }: { list: BenchSummary[]; onOpen: (id: number) => void }) {
  return (
    <ul className="grid gap-3">
      {list.map((b) => {
        const top = b.leaderboard[0];
        const name = (key: string) => b.config.agents.find((a) => a.key === key)?.name ?? key;
        return (
          <li key={b.id}>
            <button
              type="button"
              onClick={() => onOpen(b.id)}
              className="flex w-full flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-4 text-left hover:bg-muted/40"
            >
              <span className="grid min-w-0 gap-1">
                <span className="flex flex-wrap items-center gap-2 font-medium">
                  {b.name}
                  <BenchState status={b.status} />
                </span>
                <span className="text-muted-foreground text-sm">
                  {b.config.agents.map((a) => a.name).join(", ")} on {b.config.targets.length}{" "}
                  {b.config.targets.length === 1 ? "target" : "targets"}, {b.total - b.open} of {b.total} runs over
                </span>
              </span>
              {top && top.percent >= 0 && (
                <span className="text-sm">
                  <span className="text-muted-foreground">Best: </span>
                  {name(top.agent)} <span className="font-medium tabular-nums">{fmtPercent(top.percent)}</span>
                </span>
              )}
            </button>
          </li>
        );
      })}
    </ul>
  );
}

function BenchmarkPage() {
  const router = useRouter();
  const path = usePathname();
  const id = Number(useSearchParams().get("id")) || 0;
  const [list, setList] = React.useState<BenchSummary[] | null>(null);
  const [setup, setSetup] = React.useState<{ targets: BenchTarget[]; profiles: LLMProfile[] } | null>(null);
  const [creating, setCreating] = React.useState(false);

  React.useEffect(() => {
    if (id) return;
    const load = () =>
      api
        .benchmarks()
        .then(setList)
        .catch((e: Error) => {
          setList((l) => l ?? []);
          toast.error(e.message);
        });
    void load();
    const t = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(t);
  }, [id]);

  async function create() {
    try {
      const [targets, profiles] = await Promise.all([api.benchTargets(), api.llmProfiles()]);
      setSetup({ targets, profiles });
      setCreating(true);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }
  const open = (n: number) => router.push(n ? `${path}?id=${n}` : path);

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <TrophyIcon aria-hidden="true" className="size-5" />
            Benchmark
          </h1>
          <p className="page-description">
            Let several AI agents attack the same practice targets and see which one finds more. The targets notice when
            a bug is really exploited, so a claim alone earns nothing.
          </p>
        </div>
        {!id && !creating && (
          <Button onClick={() => void create()}>
            <PlusIcon aria-hidden="true" />
            New benchmark
          </Button>
        )}
      </header>
      {id ? (
        <Detail key={id} id={id} onBack={() => open(0)} />
      ) : creating && setup ? (
        <NewBenchmark
          targets={setup.targets}
          profiles={setup.profiles}
          onDone={(n) => {
            setCreating(false);
            if (n) open(n);
          }}
        />
      ) : list === null ? (
        <p className="text-muted-foreground text-sm">Loading…</p>
      ) : list.length === 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">No benchmark yet</CardTitle>
            <CardDescription>
              Compare your models with each other, one model with different instructions, or ARCANE with an outside
              agent such as Claude Code.
            </CardDescription>
          </CardHeader>
          <CardContent className="text-muted-foreground text-sm">
            ARCANE brings four practice applications: three with known bugs, from easy to hard, and one without any,
            which shows who raises false alarms. Nothing has to be installed, and each run gets a fresh copy.
          </CardContent>
        </Card>
      ) : (
        <BenchList list={list} onOpen={open} />
      )}
    </div>
  );
}

export default function Page() {
  return (
    <React.Suspense fallback={null}>
      <BenchmarkPage />
    </React.Suspense>
  );
}
