"use client";

import * as React from "react";

import Link from "next/link";

import { DownloadIcon, FileCheck2Icon, PackageIcon, RefreshCwIcon, ScrollTextIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { type AuditEntry, api, type BundleVerification, type EvidenceBundle } from "@/lib/api";
import type { Task } from "@/lib/types";

const KIND_LABEL: Record<string, string> = { api: "Operator", agent: "Agent", ci: "CI", system: "System" };

function statusVariant(s: number): "secondary" | "destructive" | "outline" {
  if (s >= 400) return "destructive";
  if (s === 0) return "outline";
  return "secondary";
}

function LogCard() {
  const [entries, setEntries] = React.useState<AuditEntry[] | null>(null);
  const [kind, setKind] = React.useState("");
  const [q, setQ] = React.useState("");
  const [more, setMore] = React.useState(false);
  const uid = React.useId();

  const load = React.useCallback(
    (before?: number) => {
      api
        .auditLog({ kind, q, before, limit: 200 })
        .then((rows) => {
          setEntries((cur) => (before && cur ? [...cur, ...rows] : rows));
          setMore(rows.length === 200);
        })
        .catch((e: Error) => toast.error(e.message));
    },
    [kind, q],
  );
  React.useEffect(() => {
    const t = window.setTimeout(() => load(), 250);
    return () => window.clearTimeout(t);
  }, [load]);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Log</CardTitle>
        <CardDescription>
          Every change made through the API (method and path only, never the body), every platform change an agent
          makes, and CI calls.
        </CardDescription>
        <CardAction>
          <Button variant="ghost" size="icon" aria-label="Refresh" onClick={() => load()}>
            <RefreshCwIcon aria-hidden="true" />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex flex-wrap items-end gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-kind`}>Who</Label>
            <NativeSelect
              id={`${uid}-kind`}
              className="w-40 [&>select]:h-9"
              value={kind}
              onChange={(e) => setKind(e.target.value)}
            >
              <NativeSelectOption value="">Everyone</NativeSelectOption>
              <NativeSelectOption value="api">Operator</NativeSelectOption>
              <NativeSelectOption value="agent">Agents</NativeSelectOption>
              <NativeSelectOption value="ci">CI</NativeSelectOption>
              <NativeSelectOption value="system">System</NativeSelectOption>
            </NativeSelect>
          </div>
          <div className="grid flex-1 gap-1.5">
            <Label htmlFor={`${uid}-q`}>Search</Label>
            <Input
              id={`${uid}-q`}
              placeholder="tasks/12, set_harness_config, finding 7…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </div>
        </div>
        {entries === null ? (
          <p className="text-muted-foreground text-sm">Loading…</p>
        ) : entries.length === 0 ? (
          <p className="text-muted-foreground text-sm">Nothing recorded yet.</p>
        ) : (
          <div className="divide-y rounded-md border">
            {entries.map((e) => (
              <div key={e.id} className="flex flex-wrap items-center gap-2 px-3 py-1.5 text-sm">
                <time className="w-40 shrink-0 text-muted-foreground text-xs tabular-nums">
                  {new Date(e.created_at).toLocaleString()}
                </time>
                <Badge variant="outline">{KIND_LABEL[e.kind] ?? e.kind}</Badge>
                <span className="text-muted-foreground text-xs">{e.actor}</span>
                <code className="text-xs">{e.action}</code>
                {e.target && <span className="text-xs">{e.target}</span>}
                <Badge variant={statusVariant(e.status)} className="tabular-nums">
                  {e.status}
                </Badge>
                {e.detail && (
                  <span className="min-w-0 flex-1 truncate text-muted-foreground text-xs" title={e.detail}>
                    {e.detail}
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
        {more && entries && (
          <Button variant="outline" onClick={() => load(entries[entries.length - 1]?.id)}>
            Load older
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function BundlesCard() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [bundles, setBundles] = React.useState<EvidenceBundle[] | null>(null);
  const [building, setBuilding] = React.useState(false);
  const [check, setCheck] = React.useState<BundleVerification | null>(null);
  const uid = React.useId();

  const load = React.useCallback(() => {
    api
      .evidenceBundles()
      .then(setBundles)
      .catch((e: Error) => toast.error(e.message));
  }, []);
  React.useEffect(() => {
    load();
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        setTaskId((c) => c || r.tasks[0]?.id || "");
      })
      .catch(() => undefined);
  }, [load]);

  async function build() {
    setBuilding(true);
    try {
      const b = await api.buildEvidenceBundle(taskId);
      toast.success(`Built ${b.name}.`);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBuilding(false);
    }
  }

  async function verify(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    e.target.value = "";
    if (!f) return;
    try {
      setCheck(await api.verifyEvidenceBundle(f));
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function remove(b: EvidenceBundle) {
    if (!window.confirm(`Delete ${b.name}?`)) return;
    try {
      await api.deleteEvidenceBundle(b.name);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Evidence bundles</CardTitle>
        <CardDescription>
          A zip of a task's findings (with recorded traffic), second opinions, coverage, agent activity and audit
          entries. A manifest lists the SHA-256 of every file and is signed with a key unique to this install, so you
          can later prove the bundle was not changed.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-task`}>Task</Label>
            <NativeSelect
              id={`${uid}-task`}
              className="w-80 [&>select]:h-9"
              value={taskId}
              onChange={(e) => setTaskId(e.target.value)}
            >
              {tasks.length === 0 && <NativeSelectOption value="">No tasks</NativeSelectOption>}
              {tasks.map((t) => (
                <NativeSelectOption key={t.id} value={t.id}>
                  #{t.id} {t.name || t.description.slice(0, 60)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <Button onClick={() => void build()} disabled={!taskId || building}>
            <PackageIcon aria-hidden="true" />
            {building ? "Building…" : "Build bundle"}
          </Button>
          <Label
            htmlFor={`${uid}-verify`}
            className="ml-auto inline-flex h-9 cursor-pointer items-center gap-2 rounded-md border px-3 font-normal text-sm hover:bg-accent"
          >
            <FileCheck2Icon aria-hidden="true" className="size-4" />
            Verify a bundle
          </Label>
          <input id={`${uid}-verify`} type="file" accept=".zip" className="sr-only" onChange={verify} />
        </div>
        {check && (
          <div
            className={`grid gap-1 rounded-md border p-3 text-sm ${check.valid ? "border-emerald-500/40 bg-emerald-500/5" : "border-destructive/40 bg-destructive/5"}`}
          >
            <p className="font-medium">
              {check.valid ? "Intact: signature and every file hash match." : "Not intact."}
            </p>
            <p className="text-muted-foreground text-xs">
              Task {check.task_id} {check.task_name} · {check.files} files · built{" "}
              {new Date(check.generated_at).toLocaleString()} by {check.generated_by}
            </p>
            {check.problems.map((p) => (
              <p key={p} className="text-destructive text-xs">
                {p}
              </p>
            ))}
          </div>
        )}
        {bundles === null ? null : bundles.length === 0 ? (
          <p className="text-muted-foreground text-sm">No bundles yet.</p>
        ) : (
          <div className="divide-y rounded-md border">
            {bundles.map((b) => (
              <div key={b.name} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
                <code className="text-xs">{b.name}</code>
                <Link href={`/function/tasks/detail?id=${b.task_id}`} className="text-xs underline">
                  Task {b.task_id}
                </Link>
                <span className="text-muted-foreground text-xs tabular-nums">{(b.size / 1024).toFixed(0)} KB</span>
                <time className="text-muted-foreground text-xs">{new Date(b.created_at).toLocaleString()}</time>
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto"
                  onClick={() => void api.downloadEvidenceBundle(b.name).catch((e: Error) => toast.error(e.message))}
                >
                  <DownloadIcon aria-hidden="true" />
                  Download
                </Button>
                <Button size="icon" variant="ghost" aria-label="Delete" onClick={() => void remove(b)}>
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function AuditPage() {
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header>
        <h1 className="page-title flex items-center gap-2">
          <ScrollTextIcon aria-hidden="true" className="size-5" />
          Audit log
        </h1>
        <p className="page-description">Who changed what, and signed evidence bundles for handing a task over.</p>
      </header>
      <BundlesCard />
      <LogCard />
    </div>
  );
}
