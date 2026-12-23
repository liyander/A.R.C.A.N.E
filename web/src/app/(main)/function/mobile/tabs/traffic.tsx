"use client";

import * as React from "react";

import Link from "next/link";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { StaticReport } from "@/lib/mobile-api";
import type { TrafficExchange } from "@/lib/types";
import { cn } from "@/lib/utils";

import { useResource } from "../hooks";
import { EmptyNote, fmtBytes, fmtTime, LoadError, Loaded, RowsSkeleton } from "../shared";

const PAGE = 100;

function statusTone(status: number) {
  if (status >= 500) return "text-red-600 dark:text-red-400";
  if (status >= 400) return "text-amber-600 dark:text-amber-400";
  if (status >= 300) return "text-blue-600 dark:text-blue-400";
  if (status >= 200) return "text-emerald-600 dark:text-emerald-400";
  return "text-muted-foreground";
}

function pathOf(url: string) {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return url;
  }
}

/** Recorded hosts may carry a port; the app's code usually names them without. */
const bare = (host: string) => host.replace(/:\d+$/, "").toLowerCase();

function Exchange({ exchange, onClose }: { exchange: TrafficExchange | null; onClose: () => void }) {
  const detail = useResource(exchange ? `traffic-${exchange.id}` : null, () => api.trafficExchange(exchange?.id ?? ""));
  return (
    <Sheet open={exchange !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl">
        <SheetHeader className="border-b pr-12">
          <SheetTitle className="break-all font-mono text-sm">
            {exchange?.method} {exchange && pathOf(exchange.url)}
          </SheetTitle>
          <SheetDescription>
            {exchange?.host} · {exchange?.status || "no answer"}
          </SheetDescription>
        </SheetHeader>
        <div className="min-h-0 flex-1 overflow-y-auto">
          <Loaded from={detail} rowClass="h-6" pad="p-4">
            {(d) => (
              <Tabs defaultValue="request" className="pt-2">
                <TabsList className="mx-3 overflow-visible">
                  <TabsTrigger value="request">Request</TabsTrigger>
                  <TabsTrigger value="response">Response</TabsTrigger>
                </TabsList>
                <TabsContent value="request">
                  <HttpCodeBlock raw={d.req} />
                </TabsContent>
                <TabsContent value="response">
                  <HttpCodeBlock raw={d.resp} />
                </TabsContent>
              </Tabs>
            )}
          </Loaded>
        </div>
      </SheetContent>
    </Sheet>
  );
}

/** Recorded requests to the hosts this app talks to. The recorder does not keep which app sent a request. */
export function TrafficTab({
  report,
  active,
  recording,
  live,
}: {
  report: StaticReport;
  active: boolean;
  recording: boolean;
  live: boolean;
}) {
  const [picked, setPicked] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [open, setOpen] = React.useState<TrafficExchange | null>(null);
  const every = live ? 5000 : 0;
  const hosts = useResource(active ? "traffic-hosts" : null, api.trafficHosts, every);

  const known = new Set(report.hosts.map(bare));
  const mine = (hosts.data?.hosts ?? [])
    .filter((h) => known.has(bare(h.host)))
    .sort((a, b) => b.count - a.count || a.host.localeCompare(b.host));
  const host = mine.some((h) => h.host === picked) ? picked : (mine[0]?.host ?? "");
  const list = useResource(
    active && host ? `traffic-${host}-${page}` : null,
    () => api.traffic(page, PAGE, host),
    every,
  );

  if (!hosts.data)
    return hosts.error ? (
      <LoadError error={hosts.error} onRetry={hosts.reload} />
    ) : (
      <RowsSkeleton rows={6} className="h-8" />
    );

  const full = (
    <Button size="sm" variant="outline" asChild>
      <Link href="/function/traffic">All traffic</Link>
    </Button>
  );
  if (mine.length === 0)
    return (
      <div className="space-y-3">
        <EmptyNote title="No recorded requests to this app's hosts">
          <p>
            {recording
              ? "Recording is on. Use the app on the phone and its requests appear here."
              : "Turn on Record traffic above, then use the app on the phone."}{" "}
            If nothing arrives, the app may pin its certificates: disable pinning and try again.
          </p>
        </EmptyNote>
        {full}
      </div>
    );

  const total = list.data?.total ?? 0;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={host}
          onValueChange={(v) => {
            setPicked(v);
            setPage(0);
          }}
        >
          <SelectTrigger size="sm" aria-label="Host" className="max-w-full font-mono text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {mine.map((h) => (
              <SelectItem key={h.host} value={h.host} className="font-mono text-xs">
                {h.host} ({h.count})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <span className="ml-auto">{full}</span>
      </div>
      <p className="text-muted-foreground text-xs">
        Requests to hosts named in this app, whoever sent them. Other hosts it reached are under All traffic.
      </p>
      <Loaded from={list} rows={6} rowClass="h-8">
        {(found) => (
          <ul className="divide-y rounded-md border">
            {(found.exchanges ?? []).map((x) => (
              <li key={x.id}>
                <button
                  type="button"
                  className="flex w-full items-center gap-2.5 px-3 py-1.5 text-left hover:bg-accent/50 focus-visible:outline-2 focus-visible:-outline-offset-2"
                  onClick={() => setOpen(x)}
                >
                  <Badge variant="secondary" className="w-16 font-mono">
                    {x.method}
                  </Badge>
                  <span className={cn("num w-8 shrink-0 text-xs", statusTone(x.status))}>{x.status || "—"}</span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs" title={x.url}>
                    {pathOf(x.url)}
                  </span>
                  <span className="num hidden shrink-0 text-muted-foreground text-xs sm:inline">
                    {fmtBytes(Math.max(0, x.resp_len))}
                  </span>
                  <time dateTime={x.ts} className="num shrink-0 text-muted-foreground text-xs">
                    {fmtTime(x.ts)}
                  </time>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Loaded>
      {total > PAGE && (
        <div className="flex items-center justify-end gap-2 text-sm">
          <span className="num text-muted-foreground">
            {page * PAGE + 1} to {Math.min(total, (page + 1) * PAGE)} of {total}
          </span>
          <Button size="sm" variant="outline" disabled={page === 0} onClick={() => setPage(page - 1)}>
            Newer
          </Button>
          <Button size="sm" variant="outline" disabled={(page + 1) * PAGE >= total} onClick={() => setPage(page + 1)}>
            Older
          </Button>
        </div>
      )}
      <Exchange exchange={open} onClose={() => setOpen(null)} />
    </div>
  );
}
