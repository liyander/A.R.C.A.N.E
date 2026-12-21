"use client";

import * as React from "react";

import {
  ArrowRightLeftIcon,
  BookmarkIcon,
  BotIcon,
  ExternalLinkIcon,
  Loader2Icon,
  MessageSquareTextIcon,
  PencilIcon,
  SearchIcon,
  SendIcon,
  ShieldAlertIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import {
  api,
  type ReverseAnnotation,
  type ReverseDecompile,
  type ReverseDeps,
  type ReverseDiff,
  type ReverseFile,
  type ReverseSurface,
  type ReverseXrefs,
} from "@/lib/api";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

const hex = (n: number) => `0x${n.toString(16)}`;

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="rounded-md border border-dashed p-6 text-center text-muted-foreground text-sm">{children}</p>;
}

function Busy({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-center gap-2 text-muted-foreground text-sm">
      <Loader2Icon aria-hidden="true" className="size-4 animate-spin" />
      {children}
    </p>
  );
}

// ── cross-references ─────────────────────────────────────────────────────────

export function XrefsView({
  path,
  target,
  onTarget,
  onDisasm,
  onAsk,
}: {
  path: string;
  target: string;
  onTarget: (t: string) => void;
  onDisasm: (t: string) => void;
  onAsk?: (text: string) => void;
}) {
  const [input, setInput] = React.useState(target);
  const [data, setData] = React.useState<ReverseXrefs | null>(null);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    setInput(target);
    if (!target) return;
    let alive = true;
    setLoading(true);
    setError("");
    api
      .reverseXrefs(path, target)
      .then((d) => alive && setData(d))
      .catch((e: Error) => {
        if (alive) {
          setError(e.message);
          setData(null);
        }
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [path, target]);

  const label = target.startsWith("str:") ? "this string" : data?.target || target;

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3">
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (input.trim()) onTarget(input.trim());
        }}
      >
        <Input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Function name, 0x address, or str:0x<offset>:<length>"
          aria-label="Cross-reference target"
          className="h-8 font-mono text-sm"
        />
        <Button type="submit" size="sm">
          Find references
        </Button>
        {onAsk && data && data.total > 0 && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() =>
              onAsk(
                `Look at the code that references ${target} in ${path} (re_xrefs target "${target}"; callers: ${data.callers.slice(0, 10).join(", ")}). Explain how each caller uses it and whether any path is security-relevant.`,
              )
            }
          >
            <BotIcon aria-hidden="true" />
            Ask AI
          </Button>
        )}
      </form>
      <p className="text-muted-foreground text-xs">
        Who calls, jumps to or loads the address of a function, and which code uses a string. Open from the Functions,
        Disassembly or Strings tab, or type a target.
      </p>
      {!target ? (
        <Empty>Pick a function or string to see what references it.</Empty>
      ) : loading ? (
        <Busy>Indexing references (the first search on a file takes a moment)…</Busy>
      ) : error ? (
        <p className="text-destructive text-sm">{error}</p>
      ) : data ? (
        <>
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-mono">{label}</span>
            <span className="text-muted-foreground">@ {hex(data.address)}</span>
            <Badge variant="secondary">{data.total} references</Badge>
            <Badge variant="secondary">{data.callers.length} functions</Badge>
            {!!data.pointers?.length && (
              <span className="text-muted-foreground text-xs">
                reached through {data.pointers.length} pointer slot{data.pointers.length > 1 ? "s" : ""} in data
              </span>
            )}
          </div>
          {data.callers.length > 0 && (
            <div className="flex flex-wrap items-center gap-1 text-xs">
              <span className="text-muted-foreground">Used by:</span>
              {data.callers.map((c) => (
                <button
                  key={c}
                  type="button"
                  className="rounded bg-muted px-1.5 py-0.5 font-mono hover:bg-accent"
                  onClick={() => onDisasm(c.replace(/^~/, "").replace(/ \(.*\)$/, ""))}
                  title="Disassemble"
                >
                  {c}
                </button>
              ))}
            </div>
          )}
          {data.refs.length === 0 ? (
            <Empty>
              No references found. Indirect calls (through registers or vtables) and data built at run time are not
              visible to a static sweep.
            </Empty>
          ) : (
            <div className="max-h-[34rem] overflow-auto rounded-md border">
              <table className="w-full font-mono text-xs">
                <thead className="sticky top-0 bg-background text-left text-muted-foreground">
                  <tr className="border-b">
                    <th className="px-3 py-1.5 font-normal">From</th>
                    <th className="px-3 py-1.5 font-normal">Kind</th>
                    <th className="w-full px-3 py-1.5 font-normal">In function</th>
                  </tr>
                </thead>
                <tbody>
                  {data.refs.map((r) => (
                    <tr key={`${r.from}-${r.to}-${r.via ?? 0}`} className="border-b last:border-0 hover:bg-accent/60">
                      <td className="px-3 py-1">
                        <button
                          type="button"
                          className="hover:text-primary hover:underline"
                          onClick={() =>
                            onDisasm(r.function ? r.function.replace(/^~/, "").replace(/ \(.*\)$/, "") : hex(r.from))
                          }
                        >
                          {hex(r.from)}
                        </button>
                      </td>
                      <td className="px-3 py-1">
                        <span
                          className={cn(
                            r.kind === "call" && "text-sky-700 dark:text-sky-300",
                            r.kind === "jump" && "text-amber-700 dark:text-amber-300",
                          )}
                        >
                          {r.kind}
                        </span>
                        {r.via ? <span className="text-muted-foreground"> via {hex(r.via)}</span> : null}
                      </td>
                      <td className="break-all px-3 py-1">{r.function || "?"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}

// ── annotations ──────────────────────────────────────────────────────────────

const KIND_ICON = { rename: PencilIcon, comment: MessageSquareTextIcon, bookmark: BookmarkIcon } as const;

export function NotesView({
  path,
  version,
  onDisasm,
  onChanged,
}: {
  path: string;
  version: number;
  onDisasm: (t: string) => void;
  onChanged: () => void;
}) {
  const [rows, setRows] = React.useState<ReverseAnnotation[] | null>(null);
  const [kind, setKind] = React.useState<ReverseAnnotation["kind"]>("bookmark");
  const [address, setAddress] = React.useState("");
  const [text, setText] = React.useState("");

  // biome-ignore lint/correctness/useExhaustiveDependencies: version forces a reload after edits elsewhere
  React.useEffect(() => {
    api
      .reverseAnnotations(path)
      .then((r) => setRows(r.annotations))
      .catch((e: Error) => toast.error(e.message));
  }, [path, version]);

  async function save(addr: string, k: ReverseAnnotation["kind"], t: string) {
    try {
      await api.reverseAnnotate(path, addr, k, t);
      onChanged();
      return true;
    } catch (e) {
      toast.error((e as Error).message);
      return false;
    }
  }

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <p className="text-muted-foreground text-xs">
        Renames, comments and bookmarks on this file. They show in the disassembly, renamed functions can be used as
        targets everywhere, and the AI reads and adds to them (re_annotations, re_annotate).
      </p>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={async (e) => {
          e.preventDefault();
          if (!address.trim() || !text.trim()) return;
          if (await save(address.trim(), kind, text.trim())) {
            setText("");
            toast.success("Saved");
          }
        }}
      >
        <div className="grid gap-1">
          <Label htmlFor="note-kind" className="text-xs">
            Kind
          </Label>
          <NativeSelect
            id="note-kind"
            size="sm"
            value={kind}
            onChange={(e) => setKind(e.target.value as ReverseAnnotation["kind"])}
          >
            <NativeSelectOption value="bookmark">Bookmark</NativeSelectOption>
            <NativeSelectOption value="comment">Comment</NativeSelectOption>
            <NativeSelectOption value="rename">Rename function</NativeSelectOption>
          </NativeSelect>
        </div>
        <div className="grid gap-1">
          <Label htmlFor="note-addr" className="text-xs">
            Address or function
          </Label>
          <Input
            id="note-addr"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="0x401a20 or main.check"
            className="h-8 w-52 font-mono text-sm"
          />
        </div>
        <div className="grid min-w-52 flex-1 gap-1">
          <Label htmlFor="note-text" className="text-xs">
            {kind === "rename" ? "New name" : "Text"}
          </Label>
          <Input id="note-text" value={text} onChange={(e) => setText(e.target.value)} className="h-8 text-sm" />
        </div>
        <Button type="submit" size="sm">
          Add
        </Button>
      </form>
      {rows === null ? (
        <Busy>Loading…</Busy>
      ) : rows.length === 0 ? (
        <Empty>No notes yet. Add one here, or from the Disassembly tab.</Empty>
      ) : (
        <div className="overflow-auto rounded-md border">
          <table className="w-full text-xs">
            <tbody>
              {rows.map((r) => {
                const Icon = KIND_ICON[r.kind];
                return (
                  <tr key={r.id} className="border-b last:border-0 hover:bg-accent/50">
                    <td className="px-3 py-1.5 font-mono">
                      <button
                        type="button"
                        className="hover:text-primary hover:underline"
                        onClick={() => onDisasm(hex(r.addr))}
                      >
                        {hex(r.addr)}
                      </button>
                    </td>
                    <td className="px-2 py-1.5">
                      <span className="flex items-center gap-1.5 text-muted-foreground">
                        <Icon aria-hidden="true" className="size-3.5" />
                        {r.kind}
                      </span>
                    </td>
                    <td className="w-full px-3 py-1.5">
                      {r.text}
                      {r.kind === "rename" && r.function && (
                        <span className="ml-2 font-mono text-muted-foreground">was {r.function}</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-1.5 text-muted-foreground">{r.author}</td>
                    <td className="px-2 py-1">
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7"
                        aria-label={`Delete ${r.kind} at ${hex(r.addr)}`}
                        onClick={() => void save(hex(r.addr), r.kind, "")}
                      >
                        <Trash2Icon aria-hidden="true" />
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── dependencies and CVEs ────────────────────────────────────────────────────

export function DepsView({ path, onAsk }: { path: string; onAsk?: (text: string) => void }) {
  const [data, setData] = React.useState<ReverseDeps | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    setData(null);
    setError("");
    api
      .reverseDependencies(path, false)
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, [path]);

  async function setOSV(on: boolean) {
    try {
      await api.setReverseSettings({ osv_enabled: on });
      setData((d) => (d ? { ...d, osv_enabled: on } : d));
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function check() {
    setChecking(true);
    try {
      setData(await api.reverseDependencies(path, true));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setChecking(false);
    }
  }

  if (error) return <p className="text-destructive text-sm">{error}</p>;
  if (!data) return <Busy>Reading dependencies…</Busy>;
  const vulnByName = new Map((data.vulnerable ?? []).map((v) => [`${v.ecosystem}:${v.name}`, v.vulns]));

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <div className="flex flex-wrap items-center gap-3 rounded-md border bg-muted/30 p-3">
        <Switch id="osv" checked={data.osv_enabled} onCheckedChange={(v) => void setOSV(v)} />
        <Label htmlFor="osv" className="grid gap-0.5">
          <span>Look up known vulnerabilities on OSV.dev</span>
          <span className="font-normal text-muted-foreground text-xs">
            Sends package names and versions (never the file) to api.osv.dev. Off by default.
          </span>
        </Label>
        <Button
          size="sm"
          className="ml-auto"
          disabled={!data.osv_enabled || checking || data.dependencies.length === 0}
          onClick={() => void check()}
        >
          {checking ? (
            <Loader2Icon aria-hidden="true" className="animate-spin" />
          ) : (
            <ShieldAlertIcon aria-hidden="true" />
          )}
          Check for CVEs
        </Button>
      </div>
      {data.vuln_count !== undefined && (
        <div className="flex items-center gap-2 text-sm">
          <Badge variant={data.vuln_count > 0 ? "destructive" : "secondary"}>
            {data.vuln_count} known vulnerabilit{data.vuln_count === 1 ? "y" : "ies"}
          </Badge>
          {onAsk && data.vuln_count > 0 && (
            <Button
              size="sm"
              variant="outline"
              className="h-7"
              onClick={() =>
                onAsk(
                  `The dependencies of ${path} have ${data.vuln_count} known vulnerabilities (re_dependencies with check_vulns). Which ones are plausibly reachable in this app, given how it uses those libraries? Rank them and say how to confirm each.`,
                )
              }
            >
              <BotIcon aria-hidden="true" />
              Which ones matter?
            </Button>
          )}
        </div>
      )}
      {data.dependencies.length === 0 ? (
        <Empty>
          No dependency metadata found. Go binaries carry their module list; APKs and JARs carry Maven and AndroidX
          version files. Stripped C/C++ binaries have none.
        </Empty>
      ) : (
        <div className="overflow-auto rounded-md border">
          <table className="w-full text-xs">
            <thead className="bg-muted/40 text-left text-muted-foreground">
              <tr>
                <th className="px-3 py-1.5 font-normal">Ecosystem</th>
                <th className="px-3 py-1.5 font-normal">Package</th>
                <th className="px-3 py-1.5 font-normal">Version</th>
                <th className="w-full px-3 py-1.5 font-normal">Known vulnerabilities</th>
              </tr>
            </thead>
            <tbody>
              {data.dependencies.map((d) => {
                const vulns = vulnByName.get(`${d.ecosystem}:${d.name}`) ?? [];
                return (
                  <tr key={`${d.ecosystem}:${d.name}`} className="border-t align-top">
                    <td className="px-3 py-1.5 text-muted-foreground">{d.ecosystem}</td>
                    <td className="break-all px-3 py-1.5 font-mono">{d.name}</td>
                    <td className="px-3 py-1.5 font-mono">{d.version}</td>
                    <td className="px-3 py-1.5">
                      {vulns.length === 0 ? (
                        <span className="text-muted-foreground">
                          {data.vuln_count === undefined ? "" : "none known"}
                        </span>
                      ) : (
                        <ul className="grid gap-1">
                          {vulns.map((v) => (
                            <li key={v.id}>
                              <a
                                href={v.url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 font-mono text-destructive hover:underline"
                              >
                                {v.aliases?.find((a) => a.startsWith("CVE-")) ?? v.id}
                                <ExternalLinkIcon aria-hidden="true" className="size-3" />
                              </a>
                              {v.fixed && <span className="ml-2 text-muted-foreground">fixed in {v.fixed}</span>}
                              {v.summary && <span className="block text-muted-foreground">{v.summary}</span>}
                            </li>
                          ))}
                        </ul>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── attack surface ───────────────────────────────────────────────────────────

const SURFACE_PARTS: { key: keyof ReverseSurface; label: string }[] = [
  { key: "hosts", label: "Hosts" },
  { key: "urls", label: "URLs" },
  { key: "api_paths", label: "API paths" },
  { key: "deep_links", label: "Deep links" },
  { key: "exported_components", label: "Exported components" },
];

export function SurfaceView({ path }: { path: string }) {
  const [data, setData] = React.useState<ReverseSurface | null>(null);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [asHint, setAsHint] = React.useState(true);
  const [asAssets, setAsAssets] = React.useState(false);
  const [pushing, setPushing] = React.useState(false);

  React.useEffect(() => {
    setData(null);
    api
      .reverseSurface(path)
      .then(setData)
      .catch((e: Error) => toast.error(e.message));
  }, [path]);
  React.useEffect(() => {
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        setTaskId((cur) => cur || r.active || r.tasks[0]?.id || "");
      })
      .catch(() => undefined);
  }, []);

  async function push() {
    const modes = [asHint && "hint", asAssets && "assets"].filter(Boolean) as ("hint" | "assets")[];
    if (!taskId || modes.length === 0) return;
    setPushing(true);
    try {
      const r = await api.reverseSurfacePush(path, taskId, modes);
      const parts = [];
      if (r.hint_id) parts.push("hint added");
      if (r.assets_added !== undefined) parts.push(`${r.assets_added} endpoints added to assets`);
      toast.success(`Sent to task #${taskId}: ${parts.join(", ")}`);
      if (r.errors?.length) toast.warning(r.errors.join("\n"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setPushing(false);
    }
  }

  if (!data) return <Busy>Extracting the attack surface…</Busy>;
  const total = SURFACE_PARTS.reduce((n, p) => n + (data[p.key]?.length ?? 0), 0);

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <div className="flex flex-wrap items-center gap-3 rounded-md border bg-muted/30 p-3 text-sm">
        <span className="font-medium">Send to a task</span>
        <NativeSelect size="sm" value={taskId} onChange={(e) => setTaskId(e.target.value)} aria-label="Task">
          {tasks.length === 0 && <NativeSelectOption value="">No tasks</NativeSelectOption>}
          {tasks.map((t) => (
            <NativeSelectOption key={t.id} value={t.id}>
              #{t.id} {(t.name || t.description).slice(0, 50)}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <Label className="flex items-center gap-1.5 font-normal">
          <Checkbox checked={asHint} onCheckedChange={(v) => setAsHint(v === true)} />
          as an operator hint
        </Label>
        <Label className="flex items-center gap-1.5 font-normal">
          <Checkbox checked={asAssets} onCheckedChange={(v) => setAsAssets(v === true)} />
          URLs as endpoint assets
        </Label>
        <Button
          size="sm"
          className="ml-auto"
          disabled={!taskId || pushing || total === 0 || (!asHint && !asAssets)}
          onClick={() => void push()}
        >
          {pushing ? <Loader2Icon aria-hidden="true" className="animate-spin" /> : <SendIcon aria-hidden="true" />}
          Send
        </Button>
      </div>
      <p className="text-muted-foreground text-xs">
        Only add what is in the engagement's scope: an app also talks to analytics, ad and CDN hosts.
      </p>
      {total === 0 ? (
        <Empty>No endpoints, deep links or exported components found.</Empty>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {SURFACE_PARTS.map((p) => {
            const list = data[p.key] ?? [];
            if (list.length === 0) return null;
            return (
              <section key={p.key} className={cn("rounded-md border", p.key === "urls" && "md:col-span-2")}>
                <h3 className="flex items-center gap-2 border-b px-3 py-2 font-medium text-sm">
                  {p.label}
                  <Badge variant="secondary">{list.length}</Badge>
                </h3>
                <ul className="max-h-72 overflow-auto p-2 font-mono text-xs">
                  {list.map((v) => (
                    <li key={v} className="break-all rounded px-1.5 py-0.5 hover:bg-accent">
                      {v}
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}

// ── binary diff ──────────────────────────────────────────────────────────────

export function DiffView({
  path,
  files,
  onDisasm,
  onAsk,
}: {
  path: string;
  files: ReverseFile[];
  onDisasm: (t: string) => void;
  onAsk?: (text: string) => void;
}) {
  const others = files.filter((f) => f.path !== path && ["ELF", "PE", "Mach-O"].includes(f.format));
  const [other, setOther] = React.useState("");
  const [data, setData] = React.useState<ReverseDiff | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [filter, setFilter] = React.useState("");

  async function run() {
    if (!other) return;
    setLoading(true);
    setData(null);
    try {
      setData(await api.reverseDiff(other, path)); // the chosen build is the baseline; this file is the newer one
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  const changes = (data?.changes ?? []).filter((c) => !filter || c.name.toLowerCase().includes(filter.toLowerCase()));

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm">Compare with an older build</span>
        <NativeSelect size="sm" value={other} onChange={(e) => setOther(e.target.value)} aria-label="Other build">
          <NativeSelectOption value="">Choose the baseline…</NativeSelectOption>
          {others.map((f) => (
            <NativeSelectOption key={f.path} value={f.path}>
              {f.name}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        <Button size="sm" disabled={!other || loading} onClick={() => void run()}>
          {loading ? (
            <Loader2Icon aria-hidden="true" className="animate-spin" />
          ) : (
            <ArrowRightLeftIcon aria-hidden="true" />
          )}
          Compare
        </Button>
        {onAsk && data && data.changed + data.added > 0 && (
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              onAsk(
                `Compare the older build ${other} with ${path} (re_diff path="${other}" other="${path}"). Look at the changed and added functions and tell me what the update changed: fixed bugs, new checks, new features, and whether the old build is exploitable because of it.`,
              )
            }
          >
            <BotIcon aria-hidden="true" />
            What changed?
          </Button>
        )}
      </div>
      {others.length === 0 && (
        <p className="text-muted-foreground text-xs">
          Upload another build of the same program (ELF, PE or Mach-O) to compare.
        </p>
      )}
      {loading && <Busy>Fingerprinting every function in both builds…</Busy>}
      {data && (
        <>
          <div className="flex flex-wrap gap-2 text-sm">
            <Badge variant="secondary">{data.same.toLocaleString()} same</Badge>
            <Badge variant="outline" className="border-amber-500/50 text-amber-700 dark:text-amber-300">
              {data.changed} changed
            </Badge>
            <Badge variant="outline" className="border-emerald-500/50 text-emerald-700 dark:text-emerald-300">
              {data.added} added
            </Badge>
            <Badge variant="outline" className="border-destructive/50 text-destructive">
              {data.removed} removed
            </Badge>
          </div>
          {data.note && <p className="text-muted-foreground text-xs">{data.note}</p>}
          {data.changes.length > 0 && (
            <>
              <div className="relative">
                <SearchIcon
                  aria-hidden="true"
                  className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
                />
                <Input
                  type="search"
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                  placeholder="Filter functions"
                  aria-label="Filter changed functions"
                  className="h-8 pl-9"
                />
              </div>
              <div className="max-h-[32rem] overflow-auto rounded-md border">
                <table className="w-full font-mono text-xs">
                  <tbody>
                    {changes.map((c) => (
                      <tr key={`${c.status}-${c.name}`} className="border-b last:border-0 hover:bg-accent/60">
                        <td
                          className={cn(
                            "px-3 py-1",
                            c.status === "changed" && "text-amber-700 dark:text-amber-300",
                            c.status === "added" && "text-emerald-700 dark:text-emerald-300",
                            c.status === "removed" && "text-destructive",
                          )}
                        >
                          {c.status === "changed" ? "~" : c.status === "added" ? "+" : "−"}
                        </td>
                        <td className="w-full break-all px-2 py-1">
                          {c.status === "removed" ? (
                            c.name
                          ) : (
                            <button
                              type="button"
                              className="text-left hover:text-primary hover:underline"
                              onClick={() => onDisasm(c.name)}
                            >
                              {c.name}
                            </button>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-1 text-muted-foreground">
                          {c.status === "changed"
                            ? `${Math.round((c.similarity ?? 0) * 100)}% similar · ${c.size_a} → ${c.size_b} B`
                            : `${c.size_a ?? c.size_b ?? 0} B`}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}

// ── decompiler ───────────────────────────────────────────────────────────────

export function DecompileView({ path, onAsk }: { path: string; onAsk?: (text: string) => void }) {
  const [state, setState] = React.useState<ReverseDecompile | null>(null);
  const [q, setQ] = React.useState("");
  const [open, setOpen] = React.useState<{ name: string; source: string } | null>(null);
  const [starting, setStarting] = React.useState(false);
  const [toolPath, setToolPath] = React.useState("");

  const load = React.useCallback(
    (query: string) =>
      api
        .reverseDecompile(path, { q: query })
        .then(setState)
        .catch((e: Error) => toast.error(e.message)),
    [path],
  );

  React.useEffect(() => {
    setOpen(null);
    setState(null);
    void load("");
  }, [load]);

  const status = state?.job?.status;
  React.useEffect(() => {
    if (status !== "running") return;
    const t = window.setInterval(() => void load(q), 3000);
    return () => window.clearInterval(t);
  }, [status, load, q]);

  React.useEffect(() => {
    if (status !== "done") return;
    const t = window.setTimeout(() => void load(q), 250);
    return () => window.clearTimeout(t);
  }, [q, status, load]);

  async function start() {
    setStarting(true);
    try {
      setState(await api.reverseDecompileStart(path));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setStarting(false);
    }
  }

  async function show(name: string) {
    try {
      const r = await api.reverseDecompile(path, { name });
      if (r.source !== undefined) setOpen({ name: r.name ?? name, source: r.source });
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function saveToolPath(tool: string) {
    try {
      await api.setReverseSettings(tool === "jadx" ? { jadx_path: toolPath } : { ghidra_path: toolPath });
      setToolPath("");
      void load("");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  if (!state) return <Busy>Checking decompilers…</Busy>;
  if (!state.tool) return <Empty>{state.note ?? "No decompiler handles this file type."}</Empty>;
  const tool = state.tools[state.tool];
  const what = state.tool === "jadx" ? "classes" : "functions";

  if (!tool?.available) {
    return (
      <div className="grid max-w-2xl gap-3">
        <Empty>
          {state.tool === "jadx" ? "jadx" : "Ghidra"} was not found. {tool?.hint}
        </Empty>
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (toolPath.trim()) void saveToolPath(state.tool);
          }}
        >
          <Input
            value={toolPath}
            onChange={(e) => setToolPath(e.target.value)}
            placeholder={state.tool === "jadx" ? "Path to jadx or jadx-*-all.jar" : "Ghidra install folder"}
            aria-label={`${state.tool} path`}
            className="h-8 font-mono text-sm"
          />
          <Button type="submit" size="sm">
            Save path
          </Button>
        </form>
      </div>
    );
  }

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant="secondary">{state.tool === "jadx" ? "jadx → Java" : "Ghidra → C"}</Badge>
        <span className="w-0 min-w-0 grow truncate font-mono text-muted-foreground text-xs" title={tool.path}>
          {tool.path}
        </span>
        {(!state.job || status === "failed") && (
          <Button size="sm" className="ml-auto" disabled={starting} onClick={() => void start()}>
            {starting && <Loader2Icon aria-hidden="true" className="animate-spin" />}
            {status === "failed" ? "Retry" : "Decompile"}
          </Button>
        )}
      </div>
      {!state.job && (
        <Empty>
          Decompiles the whole file once in the background (
          {state.tool === "jadx" ? "about a minute for an average APK" : "several minutes for a large binary"}), then
          you can browse and search the {what}. The AI can read them too (re_decompile).
        </Empty>
      )}
      {status === "running" && (
        <div className="grid gap-2 rounded-md border p-3">
          <Busy>Decompiling… you can keep using the other tabs.</Busy>
          {!!state.job?.log?.length && (
            <pre className="max-h-40 overflow-auto whitespace-pre-wrap text-[11px] text-muted-foreground">
              {state.job.log.slice(-8).join("\n")}
            </pre>
          )}
        </div>
      )}
      {status === "failed" && <p className="text-destructive text-sm">Decompilation failed: {state.job?.error}</p>}
      {status === "done" && (
        <div className="grid min-w-0 grid-cols-1 gap-3 2xl:grid-cols-[minmax(0,20rem)_minmax(0,1fr)]">
          <div className="grid content-start gap-2">
            <div className="relative">
              <SearchIcon
                aria-hidden="true"
                className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground"
              />
              <Input
                type="search"
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={state.tool === "jadx" ? "Login · Crypto · Api" : "Function name or address"}
                aria-label={`Search ${what}`}
                className="h-8 pl-9"
              />
            </div>
            <span className="text-muted-foreground text-xs">
              {state.total?.toLocaleString()} {what}
            </span>
            <ul className="max-h-60 overflow-auto rounded-md border p-1 font-mono text-xs 2xl:max-h-[34rem]">
              {(state.entries ?? []).map((e) => (
                <li key={e.file}>
                  <button
                    type="button"
                    onClick={() => void show(e.name)}
                    className={cn(
                      "w-full break-all rounded px-2 py-1 text-left hover:bg-accent",
                      open?.name === e.name && "bg-accent",
                    )}
                  >
                    {e.addr && <span className="mr-2 text-muted-foreground">{e.addr}</span>}
                    {e.name}
                  </button>
                </li>
              ))}
            </ul>
          </div>
          <div className="grid min-w-0 content-start gap-2">
            {open ? (
              <>
                <div className="flex items-center gap-2">
                  <span className="truncate font-mono text-sm">{open.name}</span>
                  {onAsk && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="ml-auto h-7"
                      onClick={() =>
                        onAsk(
                          `Read the decompiled ${state.tool === "jadx" ? "class" : "function"} ${open.name} from ${path} (re_decompile name "${open.name}") and explain what it does, then point out anything security-relevant: secrets, weak crypto, auth or certificate checks, injection points.`,
                        )
                      }
                    >
                      <BotIcon aria-hidden="true" />
                      Explain
                    </Button>
                  )}
                </div>
                <pre className="max-h-[36rem] overflow-auto rounded-md border bg-muted/20 p-3 font-mono text-xs leading-relaxed">
                  {open.source}
                </pre>
              </>
            ) : (
              <Empty>Pick a {state.tool === "jadx" ? "class" : "function"} to read its source.</Empty>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
