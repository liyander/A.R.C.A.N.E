"use client";

import * as React from "react";

import Link from "next/link";

import { BrainIcon, PlusIcon, RefreshCwIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api, type TargetMemory } from "@/lib/api";

const KINDS = [
  { v: "note", l: "Note" },
  { v: "waf", l: "WAF / filtering" },
  { v: "tech", l: "Tech stack" },
  { v: "auth", l: "Authentication" },
  { v: "dead_end", l: "Dead end" },
  { v: "finding", l: "Finding lead" },
];
const kindLabel = (k: string) => KINDS.find((x) => x.v === k)?.l ?? k;

export default function TargetMemoryPage() {
  const [rows, setRows] = React.useState<TargetMemory[] | null>(null);
  const [filter, setFilter] = React.useState("");
  const [scope, setScope] = React.useState("");
  const [kind, setKind] = React.useState("note");
  const [note, setNote] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const uid = React.useId();

  const load = React.useCallback(async () => {
    try {
      setRows(await api.targetMemory());
    } catch (e) {
      toast.error((e as Error).message);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      await api.addTargetMemory(scope.trim(), kind, note.trim());
      setNote("");
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(m: TargetMemory) {
    if (!window.confirm(`Forget this note about ${m.scope}?`)) return;
    try {
      await api.deleteTargetMemory(m.id);
      setRows((r) => r?.filter((x) => x.id !== m.id) ?? null);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  const f = filter.trim().toLowerCase();
  const shown = (rows ?? []).filter(
    (m) => !f || m.scope.includes(f) || m.note.toLowerCase().includes(f) || m.kind.includes(f),
  );
  const scopes = new Map<string, TargetMemory[]>();
  for (const m of shown) scopes.set(m.scope, [...(scopes.get(m.scope) ?? []), m]);

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="page-header">
        <div>
          <h1 className="page-title">Target memory</h1>
          <p className="page-description">
            Lessons about a host or domain that carry over between tasks: WAF behaviour, tech stack, dead ends,
            approaches that worked. Every new task on a matching asset gets these notes in its planner and worker
            instructions. Agents add notes with <code className="text-xs">remember_target</code>; a note on{" "}
            <code className="text-xs">example.com</code> also applies to its subdomains.
          </p>
        </div>
        <Button variant="outline" onClick={() => void load()}>
          <RefreshCwIcon aria-hidden="true" />
          Refresh
        </Button>
      </header>

      <form
        onSubmit={add}
        className="grid gap-3 rounded-lg border bg-card p-4 md:grid-cols-[14rem_11rem_1fr_auto] md:items-end"
      >
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-scope`}>Host or domain</Label>
          <Input
            id={`${uid}-scope`}
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            placeholder="api.example.com"
            required
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-kind`}>Kind</Label>
          <select
            id={`${uid}-kind`}
            value={kind}
            onChange={(e) => setKind(e.target.value)}
            className="h-9 rounded-md border bg-background px-2 text-sm"
          >
            {KINDS.map((k) => (
              <option key={k.v} value={k.v}>
                {k.l}
              </option>
            ))}
          </select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-note`}>Note</Label>
          <Textarea
            id={`${uid}-note`}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="Cloudflare blocks <script> payloads; event handlers in SVG get through."
            rows={1}
            className="min-h-9"
            maxLength={1000}
            required
          />
        </div>
        <Button type="submit" disabled={saving || !scope.trim() || !note.trim()}>
          <PlusIcon aria-hidden="true" />
          Remember
        </Button>
      </form>

      <div className="relative max-w-md">
        <SearchIcon
          aria-hidden="true"
          className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
        />
        <Input
          type="search"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter by host, kind or text"
          aria-label="Filter notes"
          className="pl-9"
        />
      </div>

      {rows === null ? (
        <p className="text-muted-foreground text-sm">Loading…</p>
      ) : scopes.size === 0 ? (
        <div className="rounded-lg border border-dashed px-4 py-12 text-center">
          <BrainIcon aria-hidden="true" className="mx-auto mb-2 size-6 text-muted-foreground" />
          <p className="text-muted-foreground text-sm">
            {rows.length === 0 ? "Nothing remembered yet." : "No notes match the filter."}
          </p>
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {[...scopes.entries()].map(([sc, list]) => (
            <section key={sc} className="min-w-0 rounded-lg border bg-card">
              <h2 className="flex items-center gap-2 border-b px-4 py-2.5 font-mono font-semibold text-sm">
                {sc}
                <Badge variant="secondary" className="font-sans">
                  {list.length}
                </Badge>
              </h2>
              <ul className="divide-y">
                {list.map((m) => (
                  <li key={m.id} className="flex items-start gap-3 px-4 py-2.5">
                    <div className="min-w-0 flex-1">
                      <p className="whitespace-pre-wrap break-words text-sm">{m.note}</p>
                      <p className="mt-1 flex flex-wrap items-center gap-x-2 text-muted-foreground text-xs">
                        <Badge variant="outline" className="px-1.5 py-0 text-[11px]">
                          {kindLabel(m.kind)}
                        </Badge>
                        <span>{m.created_by}</span>
                        <span>{new Date(m.created_at).toLocaleDateString()}</span>
                        {m.task_id ? (
                          <Link href={`/function/tasks/detail?id=${m.task_id}`} className="hover:underline">
                            task #{m.task_id}
                          </Link>
                        ) : null}
                      </p>
                    </div>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-8 shrink-0"
                      aria-label={`Delete note about ${m.scope}`}
                      onClick={() => void remove(m)}
                    >
                      <Trash2Icon aria-hidden="true" />
                    </Button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      )}
    </div>
  );
}
