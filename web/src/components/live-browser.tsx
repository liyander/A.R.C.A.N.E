"use client";

import * as React from "react";

import { ArrowLeftIcon, EyeIcon, HandIcon, MonitorPlayIcon, RotateCwIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, type BrowserInput, type BrowserTab, sseUrl } from "@/lib/api";
import { cn } from "@/lib/utils";

const SPECIAL_KEYS = new Set([
  "Enter",
  "Tab",
  "Escape",
  "Backspace",
  "Delete",
  "ArrowUp",
  "ArrowDown",
  "ArrowLeft",
  "ArrowRight",
  "Home",
  "End",
  "PageUp",
  "PageDown",
]);

function ago(s: string) {
  const sec = Math.max(0, Math.round((Date.now() - new Date(s).getTime()) / 1000));
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`;
  return `${Math.round(sec / 3600)}h ago`;
}

// usePageVisible stops the stream while the browser tab is in the background.
function usePageVisible() {
  const [visible, setVisible] = React.useState(true);
  React.useEffect(() => {
    const on = () => setVisible(document.visibilityState === "visible");
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return visible;
}

function Viewer({ tab, onClosed }: { tab: BrowserTab; onClosed: () => void }) {
  const visible = usePageVisible();
  const [control, setControl] = React.useState(false);
  const [address, setAddress] = React.useState(tab.url);
  const [editing, setEditing] = React.useState(false);
  const typed = React.useRef("");
  const flushTimer = React.useRef<number | undefined>(undefined);
  const surface = React.useRef<HTMLButtonElement>(null);

  React.useEffect(() => {
    if (!editing) setAddress(tab.url);
  }, [tab.url, editing]);

  const send = React.useCallback(
    (body: BrowserInput) => api.browserInput(tab.id, body).catch((e: Error) => toast.error(e.message)),
    [tab.id],
  );

  const flushTyped = React.useCallback(() => {
    window.clearTimeout(flushTimer.current);
    if (typed.current) {
      const text = typed.current;
      typed.current = "";
      void send({ type: "type", text });
    }
  }, [send]);

  const fraction = (e: React.MouseEvent | React.WheelEvent) => {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    return { x: (e.clientX - r.left) / r.width, y: (e.clientY - r.top) / r.height };
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (!control || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key.length === 1) {
      e.preventDefault();
      typed.current += e.key;
      window.clearTimeout(flushTimer.current);
      flushTimer.current = window.setTimeout(flushTyped, 150);
    } else if (SPECIAL_KEYS.has(e.key)) {
      e.preventDefault();
      flushTyped();
      void send({ type: "key", key: e.key });
    }
  };

  const close = async () => {
    try {
      await api.closeBrowserTab(tab.id);
      onClosed();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="ghost"
          size="icon"
          aria-label="Back"
          disabled={!control}
          onClick={() => send({ type: "back" })}
        >
          <ArrowLeftIcon className="size-4" />
        </Button>
        <Button
          variant="ghost"
          size="icon"
          aria-label="Reload"
          disabled={!control}
          onClick={() => send({ type: "reload" })}
        >
          <RotateCwIcon className="size-4" />
        </Button>
        <form
          className="min-w-0 flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            setEditing(false);
            void send({ type: "navigate", url: address });
          }}
        >
          <Input
            aria-label="Address"
            className="h-8 font-mono text-xs"
            value={address}
            readOnly={!control}
            onFocus={() => setEditing(true)}
            onBlur={() => setEditing(false)}
            onChange={(e) => setAddress(e.target.value)}
          />
        </form>
        <Button
          variant={control ? "default" : "outline"}
          size="sm"
          onClick={() => {
            setControl((c) => !c);
            surface.current?.focus();
          }}
        >
          {control ? <HandIcon className="size-4" /> : <EyeIcon className="size-4" />}
          {control ? "You have control" : "Take control"}
        </Button>
        <Button variant="ghost" size="icon" aria-label="Close tab" onClick={close}>
          <XIcon className="size-4" />
        </Button>
      </div>
      <button
        ref={surface}
        type="button"
        aria-label={control ? "Live browser: click and type to control it" : "Live browser view"}
        className={cn(
          "relative block w-full overflow-hidden rounded-md border bg-muted/40 outline-none",
          control ? "cursor-crosshair ring-2 ring-primary" : "cursor-default",
        )}
        onClick={(e) => {
          if (!control) return;
          flushTyped();
          void send({ type: "click", ...fraction(e) });
        }}
        onWheel={(e) => {
          if (control) void send({ type: "scroll", ...fraction(e), dy: e.deltaY });
        }}
        onKeyDown={onKey}
      >
        {visible ? (
          // biome-ignore lint/performance/noImgElement: an MJPEG stream needs a plain <img>
          <img
            key={tab.id}
            src={sseUrl(`/api/browser/tabs/${tab.id}/stream`)}
            alt={tab.title || "Live browser"}
            className="block aspect-[16/10] w-full object-contain"
            draggable={false}
          />
        ) : (
          <div className="flex aspect-[16/10] items-center justify-center text-muted-foreground text-sm">
            Paused while this page is in the background
          </div>
        )}
      </button>
      <p className="text-muted-foreground text-xs">
        {control
          ? "Clicks, typing, Enter and scrolling go to the page. The agent sees what you did in its next step."
          : "Watching only. Frames arrive when the page changes."}
      </p>
    </div>
  );
}

/** Live view of the headless browsers the agents drive. Pass taskId to show one task's tabs. */
export function LiveBrowser({ taskId }: { taskId?: string }) {
  const [tabs, setTabs] = React.useState<BrowserTab[] | null>(null);
  const [available, setAvailable] = React.useState(true);
  const [selected, setSelected] = React.useState<string>("");
  // Follow the tab an agent used last, until the operator picks one.
  const pinned = React.useRef(false);

  const load = React.useCallback(() => {
    api
      .browserTabs(taskId)
      .then((r) => {
        setTabs(r.tabs);
        setAvailable(r.available);
        setSelected((cur) => {
          if (pinned.current && r.tabs.some((t) => t.id === cur)) return cur;
          pinned.current = false;
          return r.tabs[0]?.id ?? "";
        });
      })
      .catch(() => setTabs((cur) => cur ?? []));
  }, [taskId]);

  React.useEffect(() => {
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [load]);

  const tab = tabs?.find((t) => t.id === selected);

  let body: React.ReactNode;
  if (tabs === null) {
    body = <p className="text-muted-foreground text-sm">Loading…</p>;
  } else if (!available) {
    body = (
      <p className="text-muted-foreground text-sm">
        No Chrome or Edge was found on the server. Install one, or set ARCANE_CHROME to its path.
      </p>
    );
  } else if (tabs.length === 0) {
    body = (
      <p className="text-muted-foreground text-sm">
        No browser is open. An agent opens one when it calls the browser tool (DOM XSS, clickjacking, JavaScript-heavy
        pages); it appears here live.
      </p>
    );
  } else {
    body = (
      <div className="space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {tabs.map((t) => (
            <button
              type="button"
              key={t.id}
              onClick={() => {
                pinned.current = t.id !== tabs[0]?.id;
                setSelected(t.id);
              }}
              className={cn(
                "max-w-72 truncate rounded-md border px-2.5 py-1 text-left text-xs hover:bg-muted/60",
                t.id === selected && "border-primary bg-muted/60",
              )}
              title={t.url}
            >
              <span className="font-medium">{taskId ? t.name : `Task #${t.task_id || "–"} · ${t.name}`}</span>
              <span className="text-muted-foreground">
                {" "}
                · {t.title || t.url || "blank"} · {ago(t.last_used)}
              </span>
            </button>
          ))}
        </div>
        {tab && <Viewer key={tab.id} tab={tab} onClosed={load} />}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <MonitorPlayIcon className="size-4" /> Live browser
        </CardTitle>
        <CardDescription>
          The headless Chrome the agents drive, one tab per worker. Its traffic goes through the recording proxy.
        </CardDescription>
        {tabs && tabs.length > 0 && (
          <CardAction>
            <Badge variant="secondary">
              {tabs.length} tab{tabs.length === 1 ? "" : "s"}
            </Badge>
          </CardAction>
        )}
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}
