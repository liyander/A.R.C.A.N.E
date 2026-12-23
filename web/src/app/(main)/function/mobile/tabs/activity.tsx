"use client";

import * as React from "react";

import {
  BugIcon,
  FlagIcon,
  LogInIcon,
  type LucideIcon,
  PlayIcon,
  SquareIcon,
  StickyNoteIcon,
  TriangleAlertIcon,
  WrenchIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { evidenceUrl, type MobileApp, type MobileEvent, mobileApi } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";
import { startVisiblePolling } from "@/lib/visible-polling";

import { EmptyNote, fmtTime, isAssessing, LoadError, RowsSkeleton } from "../shared";

type Kind = MobileEvent["kind"];

const KINDS: Record<Kind, { label: string; icon: LucideIcon; className: string }> = {
  phase: { label: "Steps", icon: FlagIcon, className: "text-primary" },
  tool: { label: "Actions", icon: WrenchIcon, className: "text-muted-foreground" },
  login: { label: "Sign-in", icon: LogInIcon, className: "text-amber-600 dark:text-amber-400" },
  finding: { label: "Findings", icon: BugIcon, className: "text-red-600 dark:text-red-400" },
  error: { label: "Errors", icon: TriangleAlertIcon, className: "text-red-600 dark:text-red-400" },
  note: { label: "Notes", icon: StickyNoteIcon, className: "text-muted-foreground" },
};
const KIND_ORDER = Object.keys(KINDS) as Kind[];

/** Loads everything once, then only what is newer than the last event. */
function useEvents(app: MobileApp, active: boolean) {
  const [events, setEvents] = React.useState<MobileEvent[] | null>(null);
  const [error, setError] = React.useState<Error | null>(null);
  const [round, setRound] = React.useState(0);
  const after = React.useRef(0);
  const appId = app.id;
  const every = isAssessing(app) ? 3000 : 20000;

  // biome-ignore lint/correctness/useExhaustiveDependencies: `round` is the retry trigger.
  React.useEffect(() => {
    if (!active) return;
    let live = true;
    const stop = startVisiblePolling(async () => {
      try {
        const add = await mobileApi.events(appId, after.current);
        if (!live) return;
        setError(null);
        const fresh = add.filter((e) => e.id > after.current);
        if (fresh.length > 0) after.current = Math.max(...fresh.map((e) => e.id));
        setEvents((cur) => (cur && fresh.length === 0 ? cur : [...(cur ?? []), ...fresh]));
      } catch (e) {
        if (live) setError(e as Error);
      }
    }, every);
    return () => {
      live = false;
      stop();
    };
  }, [appId, active, every, round]);
  return { events, error, retry: () => setRound((n) => n + 1) };
}

/** A short recording. It never plays by itself: a GIF is not even loaded until it is asked for. */
function Clip({ src, poster, label }: { src: string; poster: string; label: string }) {
  const [playing, setPlaying] = React.useState(false);
  if (/\.(mp4|webm)$/i.test(src))
    return (
      <video
        src={src}
        poster={poster || undefined}
        controls
        muted
        playsInline
        preload="metadata"
        aria-label={label}
        className="h-64 max-w-full rounded-md border bg-black"
      />
    );
  return (
    <div className="flex w-fit max-w-full items-end gap-2">
      {playing ? (
        // biome-ignore lint/performance/noImgElement: static export, the clip comes from the API
        <img src={src} alt={label} className="h-64 max-w-full rounded-md border bg-black object-contain" />
      ) : (
        <button
          type="button"
          aria-label={`Play the recording: ${label}`}
          className="group relative grid h-64 min-w-32 max-w-full place-items-center overflow-hidden rounded-md border bg-muted focus-visible:outline-2"
          onClick={() => setPlaying(true)}
        >
          {poster && (
            // biome-ignore lint/performance/noImgElement: static export, the still comes from the API
            <img src={poster} alt="" loading="lazy" className="h-64 w-auto max-w-full object-contain opacity-70" />
          )}
          <span className="absolute inset-0 grid place-items-center">
            <span className="grid size-11 place-items-center rounded-full bg-black/75 text-white group-hover:bg-primary">
              <PlayIcon aria-hidden="true" className="size-5 fill-current" />
            </span>
          </span>
        </button>
      )}
      {playing && (
        <Button size="sm" variant="outline" onClick={() => setPlaying(false)}>
          <SquareIcon aria-hidden="true" /> Stop
        </Button>
      )}
    </div>
  );
}

function EventRow({ event, onZoom }: { event: MobileEvent; onZoom: () => void }) {
  const kind = KINDS[event.kind] ?? KINDS.note;
  const shot = evidenceUrl(event.screenshot);
  const clip = evidenceUrl(event.clip);
  return (
    <li className="flex items-start gap-2.5 px-3 py-2">
      <kind.icon aria-label={kind.label} className={cn("mt-0.5 size-4 shrink-0", kind.className)} />
      <div className="min-w-0 flex-1 space-y-2">
        <p
          className={cn(
            "whitespace-pre-wrap break-words text-sm",
            event.kind === "tool" && "font-mono text-xs leading-relaxed",
            event.kind === "phase" && "font-semibold",
          )}
        >
          {event.text}
        </p>
        {clip ? (
          <Clip src={clip} poster={shot} label={event.text} />
        ) : (
          shot && (
            <button
              type="button"
              aria-label={`Enlarge the screenshot: ${event.text}`}
              className="block rounded-md border focus-visible:outline-2"
              onClick={onZoom}
            >
              {/* biome-ignore lint/performance/noImgElement: static export, screenshots come from the API */}
              <img src={shot} alt="" loading="lazy" className="h-40 min-w-16 rounded-md bg-muted object-contain" />
            </button>
          )
        )}
      </div>
      <time dateTime={event.at} className="num shrink-0 text-muted-foreground text-xs">
        {fmtTime(event.at)}
      </time>
    </li>
  );
}

export function ActivityTab({ app, active }: { app: MobileApp; active: boolean }) {
  const { events, error, retry } = useEvents(app, active);
  const [only, setOnly] = React.useState<Kind[]>([]);
  const [zoom, setZoom] = React.useState<MobileEvent | null>(null);

  if (!events) return error ? <LoadError error={error} onRetry={retry} /> : <RowsSkeleton rows={6} className="h-10" />;
  if (events.length === 0)
    return (
      <EmptyNote title="Nothing has happened yet">
        Start an assessment and every step the AI takes appears here, with screenshots.
      </EmptyNote>
    );
  const shown = events.filter((e) => only.length === 0 || only.includes(e.kind)).reverse();
  return (
    <div className="space-y-3">
      <ToggleGroup
        type="multiple"
        size="sm"
        variant="outline"
        spacing={1}
        className="flex-wrap"
        aria-label="Show only"
        value={only}
        onValueChange={(v) => setOnly(v as Kind[])}
      >
        {KIND_ORDER.filter((k) => events.some((e) => e.kind === k)).map((k) => (
          <ToggleGroupItem key={k} value={k}>
            {KINDS[k].label}{" "}
            <span className="num text-muted-foreground">{events.filter((e) => e.kind === k).length}</span>
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      {error && <LoadError error={error} onRetry={retry} />}
      <ol className="divide-y rounded-md border" aria-label="Activity, newest first">
        {shown.map((e) => (
          <EventRow key={e.id} event={e} onZoom={() => setZoom(e)} />
        ))}
      </ol>
      <Dialog open={zoom !== null} onOpenChange={(open) => !open && setZoom(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Screenshot</DialogTitle>
            <DialogDescription className="break-words">{zoom?.text}</DialogDescription>
          </DialogHeader>
          {zoom && (
            // biome-ignore lint/performance/noImgElement: static export, screenshots come from the API
            <img
              src={evidenceUrl(zoom.screenshot)}
              alt={zoom.text}
              className="mx-auto max-h-[70dvh] max-w-full rounded-md border object-contain"
            />
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
