"use client";

import * as React from "react";

import { EraserIcon, PauseIcon, PlayIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { type DeviceLogLine, type MobileApp, mobileApi } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";
import { startVisiblePolling } from "@/lib/visible-polling";

import { useDebounced } from "../hooks";
import { EmptyNote, fmtTime, LoadError, RowsSkeleton } from "../shared";

const KEEP = 1500;
const LEVELS = [
  { value: "V", label: "Everything" },
  { value: "D", label: "Debug and up" },
  { value: "I", label: "Info and up" },
  { value: "W", label: "Warnings and up" },
  { value: "E", label: "Errors only" },
];
const TONE: Record<string, string> = {
  W: "text-amber-700 dark:text-amber-400",
  E: "text-red-600 dark:text-red-400",
  F: "text-red-600 dark:text-red-400",
};

type Row = DeviceLogLine & { n: number };
const signature = (l: DeviceLogLine) => `${l.time}|${l.pid}|${l.tag}|${l.message}`;

/** Follows the phone's log. Each request asks for lines since the last one shown; the overlap is dropped. */
function useLogcat(key: string, load: (since?: string) => Promise<DeviceLogLine[]>, on: boolean) {
  const [state, setState] = React.useState<{ key: string; rows: Row[]; error: Error | null }>({
    key: "",
    rows: [],
    error: null,
  });
  const [round, setRound] = React.useState(0);
  const latest = React.useRef(load);
  const position = React.useRef({ key: "", since: "", seen: new Set<string>(), n: 0 });
  React.useEffect(() => {
    latest.current = load;
  });

  // biome-ignore lint/correctness/useExhaustiveDependencies: `round` is the retry trigger.
  React.useEffect(() => {
    if (!on) return;
    let live = true;
    if (position.current.key !== key) position.current = { key, since: "", seen: new Set(), n: 0 };
    const at = position.current;
    const stop = startVisiblePolling(async () => {
      try {
        const lines = await latest.current(at.since || undefined);
        if (!live) return;
        const fresh = lines.filter((l) => !at.seen.has(signature(l)));
        const last = lines.at(-1);
        if (last) {
          at.since = last.time;
          at.seen = new Set(lines.filter((l) => l.time === last.time).map(signature));
        }
        const rows = fresh.map((l) => ({ ...l, n: at.n++ }));
        setState((s) => {
          if (s.key === key && rows.length === 0 && !s.error) return s;
          return { key, rows: [...(s.key === key ? s.rows : []), ...rows].slice(-KEEP), error: null };
        });
      } catch (e) {
        if (live) setState((s) => ({ key, rows: s.key === key ? s.rows : [], error: e as Error }));
      }
    }, 2000);
    return () => {
      live = false;
      stop();
    };
  }, [key, on, round]);

  return {
    rows: state.key === key ? state.rows : null,
    error: state.key === key ? state.error : null,
    clear: () => setState((s) => ({ ...s, rows: [] })),
    retry: () => setRound((n) => n + 1),
  };
}

export function LogsTab({ app, on, active }: { app: MobileApp; on: boolean; active: boolean }) {
  const id = React.useId();
  const [level, setLevel] = React.useState("I");
  const [text, setText] = React.useState("");
  const [onlyApp, setOnlyApp] = React.useState(true);
  const [paused, setPaused] = React.useState(false);
  const grep = useDebounced(text.trim(), 400);
  const box = React.useRef<HTMLDivElement>(null);
  const follow = React.useRef(true);

  const log = useLogcat(
    `${level}|${onlyApp}|${grep}`,
    (since) =>
      mobileApi.logcat({ package: onlyApp ? app.package : undefined, level, grep: grep || undefined, max: 500, since }),
    on && active && !paused,
  );

  const last = log.rows?.at(-1)?.n;
  React.useLayoutEffect(() => {
    const el = box.current;
    if (el && last !== undefined && follow.current) el.scrollTop = el.scrollHeight;
  }, [last]);

  if (!on) return <EmptyNote title="The phone is off">Turn it on to follow its log.</EmptyNote>;

  return (
    <div className="flex h-full min-h-96 flex-col gap-2 lg:min-h-64">
      <div className="flex flex-wrap items-center gap-2">
        <Select value={level} onValueChange={setLevel}>
          <SelectTrigger size="sm" aria-label="Level">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {LEVELS.map((l) => (
              <SelectItem key={l.value} value={l.value}>
                {l.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          type="search"
          className="h-7 min-w-32 flex-1 text-xs"
          aria-label="Filter by text"
          placeholder="Filter by text"
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <span className="flex items-center gap-2">
          <Switch id={`${id}-app`} size="sm" checked={onlyApp} onCheckedChange={setOnlyApp} />
          <Label htmlFor={`${id}-app`} className="whitespace-nowrap font-normal text-sm">
            This app only
          </Label>
        </span>
        <Button size="sm" variant={paused ? "default" : "outline"} onClick={() => setPaused((v) => !v)}>
          {paused ? <PlayIcon aria-hidden="true" /> : <PauseIcon aria-hidden="true" />}
          {paused ? "Resume" : "Pause"}
        </Button>
        <Button size="icon-sm" variant="ghost" aria-label="Clear the view" onClick={log.clear}>
          <EraserIcon aria-hidden="true" />
        </Button>
      </div>
      {log.error && <LoadError error={log.error} onRetry={log.retry} />}
      <section
        ref={box}
        aria-label="Phone log"
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scroll area must be reachable by keyboard
        tabIndex={0}
        className="min-h-0 flex-1 overflow-auto rounded-md border bg-background py-1 font-mono text-xs leading-relaxed outline-none focus-visible:ring-2 focus-visible:ring-ring"
        onScroll={(e) => {
          const el = e.currentTarget;
          follow.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 40;
        }}
      >
        {log.rows === null && !log.error && (
          <div className="p-2">
            <RowsSkeleton className="h-4" />
          </div>
        )}
        {log.rows?.length === 0 && (
          <p className="p-3 font-sans text-muted-foreground text-sm">
            {grep ? `No lines contain “${grep}”.` : "No log lines yet. Use the app and they appear here."}
          </p>
        )}
        {log.rows?.map((l) => (
          <div key={l.n} className={cn("flex gap-2 px-2 hover:bg-accent/50", TONE[l.level])}>
            <span className="shrink-0 text-muted-foreground">{fmtTime(l.time)}</span>
            <span className="w-3 shrink-0 font-semibold">{l.level}</span>
            <span className="w-32 shrink-0 truncate text-muted-foreground" title={`${l.tag} (${l.pid})`}>
              {l.tag}
            </span>
            <span className="min-w-0 flex-1 whitespace-pre-wrap break-words">{l.message}</span>
          </div>
        ))}
      </section>
    </div>
  );
}
