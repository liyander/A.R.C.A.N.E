"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronUpIcon, SendIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api, type BrowserEvent, type BrowserReplayResult, type BrowserRequest } from "@/lib/api";
import { cn } from "@/lib/utils";

// Headers a page's fetch cannot set: the browser supplies its own.
const FORBIDDEN = new Set([
  "cookie",
  "host",
  "origin",
  "referer",
  "content-length",
  "connection",
  "accept-encoding",
  "user-agent",
]);

type Draft = { method: string; url: string; headers: string; body: string };

function shortUrl(u: string) {
  try {
    const x = new URL(u);
    return x.pathname + x.search;
  } catch {
    return u;
  }
}

function statusTone(r: BrowserRequest) {
  if (r.failed) return "text-destructive";
  if (r.status >= 500) return "text-destructive";
  if (r.status >= 400) return "text-amber-600 dark:text-amber-400";
  if (r.status >= 300) return "text-sky-600 dark:text-sky-400";
  return "text-muted-foreground";
}

function eventTone(kind: string) {
  if (kind === "error" || kind === "exception") return "text-destructive";
  if (kind === "dialog" || kind === "proof") return "text-amber-600 dark:text-amber-400";
  if (kind === "operator") return "text-sky-600 dark:text-sky-400";
  return "text-muted-foreground";
}

function headerLines(h: Record<string, string> | undefined) {
  return Object.entries(h ?? {})
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

/** Console, the tab's requests, and a repeater that resends from inside the page (with its cookies). */
export function Devtools({ tabId }: { tabId: string | undefined }) {
  const [open, setOpen] = React.useState(false);
  const [view, setView] = React.useState("network");
  const [events, setEvents] = React.useState<BrowserEvent[]>([]);
  const [reqs, setReqs] = React.useState<BrowserRequest[]>([]);
  const [filter, setFilter] = React.useState("");
  const [picked, setPicked] = React.useState<{ req: BrowserRequest; body: string } | null>(null);
  const [draft, setDraft] = React.useState<Draft>({ method: "GET", url: "", headers: "", body: "" });
  const [result, setResult] = React.useState<BrowserReplayResult | null>(null);
  const [sending, setSending] = React.useState(false);
  const since = React.useRef(0);
  const netSince = React.useRef(0);

  // A new tab starts a fresh log.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset on tab change only
  React.useEffect(() => {
    since.current = 0;
    netSince.current = 0;
    setEvents([]);
    setReqs([]);
    setPicked(null);
  }, [tabId]);

  React.useEffect(() => {
    if (!open || !tabId) return;
    let stop = false;
    const tick = async () => {
      try {
        const r = await api.browserDevtools(tabId, since.current, netSince.current);
        if (stop) return;
        if (r.events.length) {
          since.current = r.events[r.events.length - 1].seq;
          setEvents((cur) => [...cur, ...r.events].slice(-500));
        }
        if (r.requests.length) {
          const done = r.requests.filter((q) => q.duration_ms > 0 || q.failed);
          if (done.length) netSince.current = Math.max(netSince.current, ...done.map((q) => q.seq));
          setReqs((cur) => {
            const byId = new Map(cur.map((q) => [q.id, q]));
            for (const q of r.requests) byId.set(q.id, q);
            return [...byId.values()].sort((a, b) => a.seq - b.seq).slice(-300);
          });
        }
      } catch {
        // the tab closed; the page will switch tabs
      }
    };
    void tick();
    const t = window.setInterval(() => void tick(), 1500);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, [open, tabId]);

  const pick = async (r: BrowserRequest) => {
    if (!tabId) return;
    try {
      const d = await api.browserRequest(tabId, r.id);
      setPicked({ req: d.request, body: d.body });
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const toRepeater = (r: BrowserRequest) => {
    const headers = Object.entries(r.req_headers ?? {})
      .filter(([k]) => !FORBIDDEN.has(k.toLowerCase()) && !k.startsWith(":"))
      .map(([k, v]) => `${k}: ${v}`)
      .join("\n");
    setDraft({ method: r.method, url: r.url, headers, body: r.post_data ?? "" });
    setResult(null);
    setView("repeater");
  };

  const send = async () => {
    if (!tabId || !draft.url.trim()) return;
    const headers: Record<string, string> = {};
    for (const line of draft.headers.split("\n")) {
      const i = line.indexOf(":");
      if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    setSending(true);
    try {
      setResult(
        await api.browserReplay(tabId, { method: draft.method, url: draft.url.trim(), headers, body: draft.body }),
      );
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSending(false);
    }
  };

  const shown = filter ? reqs.filter((r) => r.url.toLowerCase().includes(filter.toLowerCase())) : reqs;
  const errors = events.filter((e) => e.kind === "error" || e.kind === "exception").length;

  return (
    <div className="mt-2 rounded-md border">
      <button
        type="button"
        className="flex w-full items-center justify-between px-3 py-1.5 text-xs hover:bg-muted/50"
        onClick={() => setOpen((v) => !v)}
      >
        <span className="font-medium">
          DevTools
          <span className="ml-2 text-muted-foreground">
            {reqs.length} requests{errors ? ` · ${errors} errors` : ""}
          </span>
        </span>
        {open ? <ChevronDownIcon className="size-4" /> : <ChevronUpIcon className="size-4" />}
      </button>
      {open && (
        <Tabs value={view} onValueChange={setView} className="border-t p-2">
          <TabsList className="h-8">
            <TabsTrigger value="network" className="text-xs">
              Network
            </TabsTrigger>
            <TabsTrigger value="console" className="text-xs">
              Console
            </TabsTrigger>
            <TabsTrigger value="repeater" className="text-xs">
              Repeater
            </TabsTrigger>
          </TabsList>

          <TabsContent value="network" className="mt-2">
            <div className="mb-2 flex items-center gap-2">
              <Input
                className="h-7 text-xs"
                placeholder="Filter by URL"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
              <Button variant="ghost" size="sm" className="h-7" onClick={() => setReqs([])} title="Clear">
                <Trash2Icon className="size-3.5" />
              </Button>
            </div>
            <div className="grid gap-2 lg:grid-cols-2">
              <div className="max-h-72 overflow-auto rounded border font-mono text-[11px]">
                {shown.length === 0 && <p className="p-2 text-muted-foreground">No requests yet.</p>}
                {shown.map((r) => (
                  <button
                    type="button"
                    key={r.id}
                    onClick={() => void pick(r)}
                    className={cn(
                      "flex w-full items-center gap-2 border-b px-2 py-0.5 text-left hover:bg-muted/60",
                      picked?.req.id === r.id && "bg-muted",
                    )}
                  >
                    <span className="w-10 shrink-0 font-semibold">{r.method}</span>
                    <span className={cn("w-9 shrink-0", statusTone(r))}>{r.failed ? "fail" : r.status || "…"}</span>
                    <span className="min-w-0 flex-1 truncate" title={r.url}>
                      {shortUrl(r.url)}
                    </span>
                    <span className="w-14 shrink-0 text-right text-muted-foreground">{r.type}</span>
                    <span className="w-12 shrink-0 text-right text-muted-foreground">
                      {r.duration_ms ? `${r.duration_ms}ms` : ""}
                    </span>
                  </button>
                ))}
              </div>
              <div className="max-h-72 overflow-auto rounded border p-2 text-[11px]">
                {!picked ? (
                  <p className="text-muted-foreground">Select a request to see its headers and response.</p>
                ) : (
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <p className="break-all font-mono">
                        {picked.req.method} {picked.req.url}
                      </p>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-6 shrink-0 text-[11px]"
                        onClick={() => toRepeater(picked.req)}
                      >
                        <SendIcon className="size-3" /> Repeater
                      </Button>
                    </div>
                    <Section title="Request headers" text={headerLines(picked.req.req_headers)} />
                    {picked.req.post_data && <Section title="Request body" text={picked.req.post_data} />}
                    <Section
                      title={`Response ${picked.req.status || ""} ${picked.req.mime ?? ""}`}
                      text={headerLines(picked.req.res_headers)}
                    />
                    <Section title="Response body" text={picked.body || "(empty, or no longer available)"} />
                  </div>
                )}
              </div>
            </div>
          </TabsContent>

          <TabsContent value="console" className="mt-2">
            <div className="max-h-72 overflow-auto rounded border p-2 font-mono text-[11px]">
              {events.length === 0 && <p className="text-muted-foreground">Nothing logged yet.</p>}
              {events.map((e) => (
                <div key={e.seq} className="flex gap-2 border-b py-0.5 last:border-0">
                  <span className="w-16 shrink-0 text-muted-foreground">{new Date(e.at).toLocaleTimeString()}</span>
                  <span className={cn("w-16 shrink-0", eventTone(e.kind))}>{e.kind}</span>
                  <span className="min-w-0 flex-1 whitespace-pre-wrap break-all">{e.text}</span>
                </div>
              ))}
            </div>
          </TabsContent>

          <TabsContent value="repeater" className="mt-2 space-y-2">
            <p className="text-muted-foreground text-xs">
              Sent from inside the page with fetch, so it carries the tab's cookies and session. The browser sets
              Cookie, Host, Origin and Referer itself; cross-site requests are subject to CORS.
            </p>
            <div className="flex gap-2">
              <Input
                className="h-8 w-24 font-mono text-xs"
                value={draft.method}
                onChange={(e) => setDraft({ ...draft, method: e.target.value.toUpperCase() })}
                aria-label="Method"
              />
              <Input
                className="h-8 font-mono text-xs"
                placeholder="https://app.example.com/api/…"
                value={draft.url}
                onChange={(e) => setDraft({ ...draft, url: e.target.value })}
                aria-label="URL"
              />
              <Button size="sm" className="h-8" disabled={sending || !draft.url.trim()} onClick={() => void send()}>
                <SendIcon className="size-3.5" /> {sending ? "Sending…" : "Send"}
              </Button>
            </div>
            <div className="grid gap-2 lg:grid-cols-2">
              <div className="space-y-2">
                <Textarea
                  className="min-h-24 font-mono text-[11px]"
                  placeholder="Header: value (one per line)"
                  value={draft.headers}
                  onChange={(e) => setDraft({ ...draft, headers: e.target.value })}
                  aria-label="Headers"
                />
                <Textarea
                  className="min-h-24 font-mono text-[11px]"
                  placeholder="Body"
                  value={draft.body}
                  onChange={(e) => setDraft({ ...draft, body: e.target.value })}
                  aria-label="Body"
                />
              </div>
              <div className="max-h-72 overflow-auto rounded border p-2 text-[11px]">
                {!result ? (
                  <p className="text-muted-foreground">The response appears here.</p>
                ) : result.error ? (
                  <p className="text-destructive">{result.error}</p>
                ) : (
                  <div className="space-y-2">
                    <div className="flex items-center gap-2">
                      <Badge variant="outline">{result.status === 0 ? "redirect (opaque)" : result.status}</Badge>
                      <span className="text-muted-foreground">{result.ms} ms</span>
                    </div>
                    <Section title="Headers" text={headerLines(result.headers)} />
                    <Section title="Body" text={result.body || "(empty)"} />
                  </div>
                )}
              </div>
            </div>
          </TabsContent>
        </Tabs>
      )}
    </div>
  );
}

function Section({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <p className="mb-0.5 font-medium text-muted-foreground">{title}</p>
      <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-1.5 font-mono">
        {text}
      </pre>
    </div>
  );
}
