"use client";

import * as React from "react";

import Link from "next/link";

import { FileUpIcon, GridIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api, type CoverageEntry, type EndpointCoverage, type SpecResult } from "@/lib/api";
import type { Task } from "@/lib/types";

const STATUS_STYLE: Record<CoverageEntry["status"], string> = {
  vulnerable: "bg-destructive/15 text-destructive border-destructive/30",
  not_vulnerable: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30",
  tried: "bg-muted text-foreground border-border",
  blocked: "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30",
};
const STATUS_LABEL: Record<CoverageEntry["status"], string> = {
  vulnerable: "vulnerable",
  not_vulnerable: "clean",
  tried: "tried",
  blocked: "blocked",
};

function safeDecode(u: string) {
  try {
    return decodeURI(u);
  } catch {
    return u;
  }
}

function ImportCard({ taskId, onImported }: { taskId: string; onImported: () => void }) {
  const [source, setSource] = React.useState("");
  const [content, setContent] = React.useState("");
  const [base, setBase] = React.useState("");
  const [preview, setPreview] = React.useState<SpecResult | null>(null);
  const [busy, setBusy] = React.useState(false);
  const uid = React.useId();

  async function run(dry: boolean) {
    setBusy(true);
    try {
      const r = await api.importApiSpec(taskId, {
        source: source.trim(),
        content,
        base_url: base.trim(),
        dry_run: dry,
      });
      if (dry) {
        setPreview(r.result);
      } else {
        toast.success(`Imported ${r.imported} endpoints.`);
        for (const w of (r.result.warnings ?? []).slice(0, 3)) toast.warning(w);
        setPreview(null);
        setContent("");
        onImported();
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function pickFile(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    if (f.size > 20 * 1024 * 1024) {
      toast.error("The file is larger than 20 MB.");
      return;
    }
    setContent(await f.text());
    setSource("");
    e.target.value = "";
  }

  const ready = !!taskId && (source.trim() !== "" || content.trim() !== "");
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Import an API description</CardTitle>
        <CardDescription>
          OpenAPI 3, Swagger 2 (JSON or YAML), a Postman v2 collection, or a GraphQL schema. Every operation becomes an
          endpoint asset of the task, so agents see the documented surface, not only what the crawler found.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="grid gap-3 md:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-src`}>Spec URL</Label>
            <Input
              id={`${uid}-src`}
              placeholder="https://api.example.com/openapi.json"
              value={source}
              onChange={(e) => setSource(e.target.value)}
              disabled={content !== ""}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-base`}>Base URL (optional; required for GraphQL)</Label>
            <Input
              id={`${uid}-base`}
              placeholder="https://staging.example.com/v1"
              value={base}
              onChange={(e) => setBase(e.target.value)}
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Label
            htmlFor={`${uid}-file`}
            className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-md border px-3 font-normal text-sm hover:bg-accent"
          >
            <FileUpIcon aria-hidden="true" className="size-4" />
            {content ? `File loaded (${Math.round(content.length / 1024)} KB)` : "Or choose a file"}
          </Label>
          <input
            id={`${uid}-file`}
            type="file"
            className="sr-only"
            accept=".json,.yaml,.yml,.graphql,.gql,.txt"
            onChange={pickFile}
          />
          {content && (
            <Button variant="ghost" size="sm" onClick={() => setContent("")}>
              Clear file
            </Button>
          )}
          <div className="ml-auto flex gap-2">
            <Button variant="outline" disabled={!ready || busy} onClick={() => void run(true)}>
              Preview
            </Button>
            <Button disabled={!ready || busy} onClick={() => void run(false)}>
              Import
            </Button>
          </div>
        </div>
        {preview && (
          <div className="grid gap-2 rounded-md border p-3 text-sm">
            <p>
              <Badge variant="outline">{preview.format}</Badge> {preview.title} · {preview.endpoints.length} endpoints
            </p>
            {(preview.warnings ?? []).map((w) => (
              <p key={w} className="text-amber-700 text-xs dark:text-amber-400">
                {w}
              </p>
            ))}
            <ul className="max-h-60 overflow-auto font-mono text-xs">
              {preview.endpoints.slice(0, 200).map((e) => (
                <li key={`${e.method} ${e.url}`} className="truncate">
                  {e.method} {e.url}
                  <span className="text-muted-foreground"> · {e.params.length} params</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function EndpointCoveragePage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [rows, setRows] = React.useState<EndpointCoverage[] | null>(null);
  const [other, setOther] = React.useState<CoverageEntry[]>([]);
  const [filter, setFilter] = React.useState<"all" | "untested" | "gaps" | "vulnerable">("all");
  const [q, setQ] = React.useState("");
  const uid = React.useId();

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        const first = r.active || r.tasks[0]?.id || "";
        setTaskId((cur) => cur || first);
      })
      .catch((e: Error) => toast.error(e.message));
  }, []);

  const load = React.useCallback(() => {
    if (!taskId) return;
    setRows(null);
    api
      .coverageMap(taskId)
      .then((r) => {
        setRows(r.endpoints);
        setOther(r.other);
      })
      .catch((e: Error) => toast.error(e.message));
  }, [taskId]);
  React.useEffect(load, [load]);

  const all = rows ?? [];
  const tested = all.filter((r) => Object.keys(r.tested).length > 0).length;
  const vulnerable = all.filter((r) => Object.values(r.tested).includes("vulnerable")).length;
  const visible = all.filter((r) => {
    if (q && !`${r.method} ${r.url}`.toLowerCase().includes(q.toLowerCase())) return false;
    const n = Object.keys(r.tested).length;
    switch (filter) {
      case "untested":
        return n === 0;
      case "gaps":
        return r.untested.length > 0;
      case "vulnerable":
        return Object.values(r.tested).includes("vulnerable");
    }
    return true;
  });

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header>
        <h1 className="page-title flex items-center gap-2">
          <GridIcon aria-hidden="true" className="size-5" />
          Endpoint coverage
        </h1>
        <p className="page-description">
          Which endpoint was tested for which bug class. Workers record each test with <code>record_coverage</code>; the
          planner reads the gaps with <code>coverage_gaps</code>. For OWASP ASVS requirements use the{" "}
          <Link href="/function/coverage-matrix" className="underline">
            Coverage matrix
          </Link>
          .
        </p>
      </header>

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
        <Button variant="ghost" size="icon" onClick={load} aria-label="Refresh" disabled={!taskId}>
          <RefreshCwIcon aria-hidden="true" />
        </Button>
      </div>

      {taskId && <ImportCard taskId={taskId} onImported={load} />}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Map</CardTitle>
          <CardDescription>
            {rows === null
              ? "Loading…"
              : `${all.length} endpoints · ${tested} tested · ${vulnerable} with a vulnerable result. Grey chips are classes the parameters suggest but nobody tried yet.`}
          </CardDescription>
          <CardAction className="flex gap-2">
            <Input
              aria-label="Filter endpoints"
              placeholder="Filter"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              className="w-48"
            />
            <NativeSelect
              aria-label="Show"
              className="w-44 [&>select]:h-9"
              value={filter}
              onChange={(e) => setFilter(e.target.value as typeof filter)}
            >
              <NativeSelectOption value="all">All endpoints</NativeSelectOption>
              <NativeSelectOption value="untested">Not tested at all</NativeSelectOption>
              <NativeSelectOption value="gaps">With untried classes</NativeSelectOption>
              <NativeSelectOption value="vulnerable">Vulnerable</NativeSelectOption>
            </NativeSelect>
          </CardAction>
        </CardHeader>
        <CardContent>
          {rows !== null && all.length === 0 ? (
            <p className="text-muted-foreground text-sm">
              This task has no endpoint assets yet. Import an API description above, or let the agents crawl.
            </p>
          ) : (
            <div className="divide-y rounded-md border">
              {visible.slice(0, 500).map((r) => (
                <div key={r.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
                  <code className="w-16 shrink-0 font-semibold text-xs">{r.method}</code>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={r.url}>
                    {safeDecode(r.url)}
                  </span>
                  <div className="flex flex-wrap gap-1">
                    {Object.entries(r.tested).map(([cls, st]) => (
                      <span
                        key={cls}
                        className={`rounded border px-1.5 py-0.5 text-[11px] ${STATUS_STYLE[st]}`}
                        title={STATUS_LABEL[st]}
                      >
                        {cls} · {STATUS_LABEL[st]}
                      </span>
                    ))}
                    {r.untested.map((cls) => (
                      <span
                        key={cls}
                        className="rounded border border-dashed px-1.5 py-0.5 text-[11px] text-muted-foreground"
                      >
                        {cls}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
              {visible.length > 500 && (
                <p className="px-3 py-2 text-muted-foreground text-xs">
                  Showing 500 of {visible.length}. Use the filter.
                </p>
              )}
            </div>
          )}
          {other.length > 0 && (
            <details className="mt-4 text-sm">
              <summary className="cursor-pointer text-muted-foreground">
                {other.length} tests on URLs that are not endpoint assets
              </summary>
              <ul className="mt-2 grid gap-1 font-mono text-xs">
                {other.slice(0, 200).map((c) => (
                  <li key={c.id}>
                    {c.method} {c.url} · {c.vuln_class} · {STATUS_LABEL[c.status]}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
