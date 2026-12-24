"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";

import {
  ArrowLeftIcon,
  BotIcon,
  ListPlusIcon,
  type LucideIcon,
  PlusIcon,
  RotateCcwIcon,
  SquareIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Progress } from "@/components/ui/progress";
import { api, type ModuleScan, type ScanDetail, type ScanKind } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

import { Results } from "./results";

const STATE = {
  running: { label: "Running", variant: "secondary" },
  done: { label: "Finished", variant: "default" },
  stopped: { label: "Stopped", variant: "outline" },
  failed: { label: "Failed", variant: "destructive" },
} as const;

function State({ status }: { status: ModuleScan["status"] }) {
  return <Badge variant={STATE[status].variant}>{STATE[status].label}</Badge>;
}

function outcome(s: ModuleScan) {
  const fail = s.counts.fail ?? 0;
  const lead = s.counts.lead ?? 0;
  const severe = (s.counts["fail:critical"] ?? 0) + (s.counts["fail:high"] ?? 0);
  const parts = [`${fail} ${fail === 1 ? "problem" : "problems"}${severe ? ` (${severe} severe)` : ""}`];
  if (lead) parts.push(`${lead} to check`);
  return parts.join(", ");
}

function Summary({ d, onChange }: { d: ScanDetail; onChange: () => void }) {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profile, setProfile] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    api
      .llmProfiles()
      .then((l) => {
        setProfiles(l);
        setProfile(String(l[0]?.id ?? ""));
      })
      .catch(() => setProfiles([]));
  }, []);
  if (!d.scan.review && profiles.length === 0) return null;
  async function write() {
    setBusy(true);
    try {
      await api.scanAction(d.scan.id, "summary", { profile: Number(profile) });
      onChange();
    } catch (e) {
      toast.error((e as Error).message);
    }
    setBusy(false);
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Summary</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-3 text-sm">
        {d.scan.review ? (
          <div className="max-w-prose">
            <Markdown text={d.scan.review} />
          </div>
        ) : (
          <p className="text-muted-foreground">
            A model can read the results and say what to fix first. It gets the titles, places and descriptions of the
            results, but no keys.
          </p>
        )}
        {profiles.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect value={profile} onChange={(e) => setProfile(e.target.value)} aria-label="Model">
              {profiles.map((p) => (
                <NativeSelectOption key={p.id} value={String(p.id)}>
                  {p.name} ({p.model})
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void write()}>
              {busy ? "Writing…" : d.scan.review ? "Write again" : "Write a summary"}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function Detail({
  id,
  onOpen,
  extra,
}: {
  id: number;
  onOpen: (id: number) => void;
  extra?: (d: ScanDetail) => React.ReactNode;
}) {
  const [d, setD] = React.useState<ScanDetail | null>(null);
  const [error, setError] = React.useState("");
  const [task, setTask] = React.useState("");
  const load = React.useCallback(
    () =>
      api
        .scan(id)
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
  const live = d?.scan.status === "running";
  React.useEffect(() => {
    if (!live) return;
    const t = window.setInterval(() => void load(), 2500);
    return () => window.clearInterval(t);
  }, [live, load]);

  async function act<T>(question: string, f: () => Promise<T>, then: (r: T) => unknown) {
    if (question && !window.confirm(question)) return;
    try {
      then(await f());
    } catch (e) {
      toast.error((e as Error).message);
    }
  }
  const back = (
    <Button variant="ghost" size="sm" className="-ml-2 w-fit" onClick={() => onOpen(0)}>
      <ArrowLeftIcon aria-hidden="true" />
      All scans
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
  const s = d.scan;
  const fresh = d.results.filter((r) => r.status === "fail" && !r.finding_id).length;
  const open = (s.counts.fail ?? 0) + (s.counts.lead ?? 0);
  return (
    <>
      {back}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="grid min-w-0 gap-1">
          <h2 className="flex flex-wrap items-center gap-2 font-semibold text-lg">
            <span className="break-all">{s.name}</span>
            <State status={s.status} />
          </h2>
          <p className="text-muted-foreground text-sm">
            {outcome(s)}. Started {new Date(s.created_at).toLocaleString()}
            {s.data?.requests ? `, ${s.data.requests} requests` : ""}.
          </p>
          {error && <p className="text-destructive text-sm">Not up to date: {error}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          {live && (
            <Button variant="outline" size="sm" onClick={() => void act("", () => api.scanAction(id, "stop"), load)}>
              <SquareIcon aria-hidden="true" />
              Stop
            </Button>
          )}
          {!live && fresh > 0 && (
            <Button variant="outline" size="sm" onClick={() => void act("", () => api.scanAction(id, "finding"), load)}>
              <ListPlusIcon aria-hidden="true" />
              Add {fresh === 1 ? "the problem" : `all ${fresh} problems`} to findings
            </Button>
          )}
          {!live && open > 0 && s.kind !== "cloud" && (
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void act(
                  "Start a task in which ARCANE's agents check these results and go deeper? It uses your model until it ends or you pause it.",
                  () => api.scanAction(id, "task"),
                  (r) => setTask(String(r.id)),
                )
              }
            >
              <BotIcon aria-hidden="true" />
              Let agents go deeper
            </Button>
          )}
          {!live && d.repeatable && (
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void act(
                  "",
                  () => api.scanAction(id, "repeat"),
                  (r) => onOpen(Number(r.id)),
                )
              }
            >
              <RotateCcwIcon aria-hidden="true" />
              Run again
            </Button>
          )}
          {!live && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() =>
                void act(
                  `Delete "${s.name}" and its results? Findings made from it are kept.`,
                  () => api.deleteScan(id),
                  () => onOpen(0),
                )
              }
            >
              <Trash2Icon aria-hidden="true" />
              Delete
            </Button>
          )}
        </div>
      </div>
      {task && (
        <p className="text-sm">
          The agents are at work:{" "}
          <Link href={`/function/tasks/detail?id=${task}`} className="text-primary underline underline-offset-2">
            open task {task}
          </Link>
        </p>
      )}
      {live && (
        <div className="grid max-w-xl gap-1.5">
          <Progress value={s.total ? (100 * s.done) / s.total : 0} aria-label="Progress" />
          <p className="text-muted-foreground text-sm" aria-live="polite">
            {s.note || "Starting"} ({s.done} of {s.total || "?"})
          </p>
        </div>
      )}
      {!live && s.note && (
        <p className={`text-sm ${s.status === "failed" ? "text-destructive" : "text-muted-foreground"}`}>{s.note}</p>
      )}
      {!live && d.results.length > 0 && <Summary d={d} onChange={() => void load()} />}
      {extra?.(d)}
      <Results results={d.results} scan={id} onChange={() => void load()} />
    </>
  );
}

function ScanPage({ kind, icon: Icon, title, about, empty, form: Form, extra }: ScanPageProps) {
  const router = useRouter();
  const path = usePathname();
  const id = Number(useSearchParams().get("id")) || 0;
  const [list, setList] = React.useState<ModuleScan[] | null>(null);
  const [creating, setCreating] = React.useState(false);
  React.useEffect(() => {
    if (id) return;
    const load = () =>
      api
        .scans(kind)
        .then(setList)
        .catch((e: Error) => {
          setList((l) => l ?? []);
          toast.error(e.message);
        });
    void load();
    const t = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(t);
  }, [id, kind]);
  const open = (n: number) => router.push(n ? `${path}?id=${n}` : path);
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Icon aria-hidden="true" className="size-5" />
            {title}
          </h1>
          <p className="page-description">{about}</p>
        </div>
        {!id && !creating && (
          <Button onClick={() => setCreating(true)}>
            <PlusIcon aria-hidden="true" />
            New scan
          </Button>
        )}
      </header>
      {id ? (
        <Detail key={id} id={id} onOpen={open} extra={extra} />
      ) : creating ? (
        <Form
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
            <CardTitle className="text-base">No scan yet</CardTitle>
          </CardHeader>
          <CardContent className="text-muted-foreground text-sm">{empty}</CardContent>
        </Card>
      ) : (
        <ul className="grid gap-3">
          {list.map((s) => (
            <li key={s.id}>
              <button
                type="button"
                onClick={() => open(s.id)}
                className="flex w-full flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-4 text-left hover:bg-muted/40"
              >
                <span className="grid min-w-0 gap-1">
                  <span className="flex flex-wrap items-center gap-2 font-medium">
                    <span className="break-all">{s.name}</span>
                    <State status={s.status} />
                  </span>
                  <span className="text-muted-foreground text-sm">{new Date(s.created_at).toLocaleString()}</span>
                </span>
                <span className="text-sm tabular-nums">
                  {s.status === "running" ? `${s.done} of ${s.total || "?"}` : outcome(s)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export interface ScanPageProps {
  kind: ScanKind;
  icon: LucideIcon;
  title: string;
  about: string;
  empty: string;
  form: React.ComponentType<{ onDone: (id?: number) => void }>;
  extra?: (d: ScanDetail) => React.ReactNode;
}

export function ScanModule(p: ScanPageProps) {
  return (
    <React.Suspense fallback={null}>
      <ScanPage {...p} />
    </React.Suspense>
  );
}
