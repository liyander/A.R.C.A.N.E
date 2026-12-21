"use client";

import * as React from "react";

import { ArrowLeftIcon, CircleIcon, CrosshairIcon, PlusIcon, RotateCwIcon, SquareIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, type BrowserAccount, type BrowserElement, type BrowserInput, type BrowserTab, sseUrl } from "@/lib/api";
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

function usePageVisible() {
  const [visible, setVisible] = React.useState(true);
  React.useEffect(() => {
    const on = () => setVisible(document.visibilityState === "visible");
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return visible;
}

/** Where a pointer is on the page surface, as fractions of its size. */
function fraction(el: HTMLElement | null, clientX: number, clientY: number) {
  const r = el?.getBoundingClientRect();
  if (!r || !r.width || !r.height) return { x: 0.5, y: 0.5 };
  return { x: (clientX - r.left) / r.width, y: (clientY - r.top) / r.height };
}

type LiveState = "connecting" | "open" | "failed";

/**
 * One WebSocket per tab: JPEG frames come down and are painted on the canvas
 * as they arrive (a frame that lands while one is decoding replaces it), input
 * goes up the same socket. If the socket cannot open, the pane falls back to
 * the MJPEG stream and one POST per input.
 */
function useLiveSocket(tabId: string | undefined, enabled: boolean, canvas: React.RefObject<HTMLCanvasElement | null>) {
  const ws = React.useRef<WebSocket | null>(null);
  const [state, setState] = React.useState<LiveState>("connecting");
  React.useEffect(() => {
    if (!tabId || !enabled) return;
    let closed = false;
    let pending: Blob | null = null;
    let decoding = false;
    let failures = 0;
    let retry = 0;
    const paint = async () => {
      if (decoding || !pending) return;
      decoding = true;
      while (pending) {
        const blob = pending;
        pending = null;
        try {
          const bmp = await createImageBitmap(blob);
          const c = canvas.current;
          if (c) {
            if (c.width !== bmp.width || c.height !== bmp.height) {
              c.width = bmp.width;
              c.height = bmp.height;
            }
            c.getContext("2d")?.drawImage(bmp, 0, 0);
          }
          bmp.close();
        } catch {
          // a damaged frame: the next one replaces it
        }
      }
      decoding = false;
    };
    const connect = () => {
      const u = new URL(sseUrl(`/api/browser/tabs/${tabId}/ws`), window.location.href);
      u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
      const sock = new WebSocket(u);
      sock.binaryType = "blob";
      ws.current = sock;
      setState((s) => (s === "failed" ? s : "connecting"));
      sock.onopen = () => {
        failures = 0;
        setState("open");
      };
      sock.onmessage = (e) => {
        if (typeof e.data === "string") {
          try {
            const m = JSON.parse(e.data) as { error?: string };
            if (m.error) toast.error(m.error, { id: "browser-input" });
          } catch {
            // not ours
          }
          return;
        }
        pending = e.data as Blob;
        void paint();
      };
      sock.onclose = () => {
        if (ws.current === sock) ws.current = null;
        if (closed) return;
        failures++;
        if (failures >= 3) setState("failed");
        retry = window.setTimeout(connect, Math.min(4000, 300 * failures));
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(retry);
      ws.current?.close();
      ws.current = null;
    };
  }, [tabId, enabled, canvas]);

  const sendWS = React.useCallback((body: BrowserInput) => {
    const sock = ws.current;
    if (!sock || sock.readyState !== WebSocket.OPEN) return false;
    sock.send(JSON.stringify(body));
    return true;
  }, []);
  return { state, sendWS };
}

/** What fills the page surface: the socket's canvas, the MJPEG fallback, or a note. */
function LiveSurface({
  tab,
  visible,
  state,
  canvas,
}: {
  tab: BrowserTab | undefined;
  visible: boolean;
  state: LiveState;
  canvas: React.RefObject<HTMLCanvasElement | null>;
}) {
  if (!tab || !visible) {
    return (
      <span className="absolute inset-0 flex items-center justify-center text-muted-foreground text-sm">
        {tab ? "Paused while this page is in the background" : "No tab open"}
      </span>
    );
  }
  if (state === "failed") {
    return (
      // biome-ignore lint/performance/noImgElement: an MJPEG stream needs a plain <img>
      <img
        key={tab.id}
        src={sseUrl(`/api/browser/tabs/${tab.id}/stream`)}
        alt={tab.title || "Browser page"}
        className="absolute inset-0 h-full w-full object-fill"
        draggable={false}
      />
    );
  }
  return <canvas ref={canvas} aria-label={tab.title || "Browser page"} className="absolute inset-0 h-full w-full" />;
}

function host(url: string) {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

/** The operator's browser: tabs, an address bar, and a live page that takes clicks, typing, paste and scrolling. */
export function BrowserPane({
  tabs,
  active,
  onSelect,
  onChanged,
  account = "a",
  onPick,
}: {
  tabs: BrowserTab[];
  active: string;
  onSelect: (id: string) => void;
  onChanged: () => void;
  account?: BrowserAccount;
  /** The element the operator picked with the picker. */
  onPick?: (el: BrowserElement) => void;
}) {
  const [picking, setPicking] = React.useState(false);
  const [recording, setRecording] = React.useState(false);
  const visible = usePageVisible();
  const tab = tabs.find((t) => t.id === active) ?? tabs[0];
  const [address, setAddress] = React.useState("");
  const [editing, setEditing] = React.useState(false);
  const typed = React.useRef("");
  const flushTimer = React.useRef<number | undefined>(undefined);
  const surface = React.useRef<HTMLDivElement>(null);
  const canvas = React.useRef<HTMLCanvasElement>(null);
  const lastMove = React.useRef(0);
  // Inputs go out one at a time, in order: typing then Enter must not race.
  const queue = React.useRef<Promise<void>>(Promise.resolve());

  React.useEffect(() => {
    if (!editing) setAddress(tab?.url ?? "");
  }, [tab?.url, editing]);

  const tabId = tab?.id;
  const live = useLiveSocket(tabId, visible, canvas);
  const { sendWS } = live;
  const send = React.useCallback(
    (body: BrowserInput) => {
      if (!tabId) return Promise.resolve();
      if (sendWS(body)) return Promise.resolve();
      if (body.type === "move") return Promise.resolve(); // hover only over the socket
      const id = tabId;
      queue.current = queue.current.then(() =>
        api
          .browserInput(id, body)
          .then(() => undefined)
          .catch((e: Error) => {
            toast.error(e.message, { id: "browser-input" });
          }),
      );
      return queue.current;
    },
    [tabId, sendWS],
  );

  const flushTyped = React.useCallback(() => {
    window.clearTimeout(flushTimer.current);
    if (typed.current) {
      const text = typed.current;
      typed.current = "";
      void send({ type: "type", text });
    }
  }, [send]);

  // Wheel: a native, non-passive listener so the console page itself does not
  // scroll, with deltas summed and sent at most every 60 ms.
  const wheel = React.useRef({ dx: 0, dy: 0, x: 0.5, y: 0.5, timer: 0 });
  React.useEffect(() => {
    const el = surface.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const scale = [1, 40, 800][e.deltaMode] ?? 1;
      const w = wheel.current;
      w.dx += e.deltaX * scale;
      w.dy += e.deltaY * scale;
      Object.assign(w, fraction(el, e.clientX, e.clientY));
      if (w.timer) return;
      w.timer = window.setTimeout(() => {
        const { dx, dy, x, y } = w;
        w.dx = 0;
        w.dy = 0;
        w.timer = 0;
        if (dx || dy) void send({ type: "scroll", x, y, dx, dy });
      }, 60);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [send]);

  const onKey = (e: React.KeyboardEvent) => {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === " " || e.key.length === 1) {
      e.preventDefault();
      typed.current += e.key;
      window.clearTimeout(flushTimer.current);
      flushTimer.current = window.setTimeout(flushTyped, live.state === "open" ? 40 : 120);
    } else if (SPECIAL_KEYS.has(e.key)) {
      e.preventDefault();
      flushTyped();
      void send({ type: "key", key: e.key });
    }
  };

  const go = (raw: string) => {
    let url = raw.trim();
    if (!url) return;
    if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) {
      url =
        url.includes(".") && !url.includes(" ")
          ? `https://${url}`
          : `https://duckduckgo.com/?q=${encodeURIComponent(url)}`;
    }
    setEditing(false);
    void send({ type: "navigate", url });
  };

  const closeTab = async (id: string) => {
    try {
      await api.closeBrowserTab(id);
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const newTab = async () => {
    try {
      await api.newOperatorTab(undefined, account);
      onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const toggleRecording = async () => {
    if (!tab) return;
    try {
      if (!recording) {
        await api.browserFlow(tab.id, "start");
        setRecording(true);
        toast.info("Recording: sign in or click through the flow, then press stop.");
        return;
      }
      const name = window.prompt(
        "Save the recorded flow as a login macro named (leave empty to discard). Passwords are saved as {{password}}, never their value.",
      );
      const r = await api.browserFlow(tab.id, "stop", name?.trim() || undefined);
      setRecording(false);
      if (r.macro) toast.success(`Saved login macro "${r.macro.name}" with ${r.macro_steps?.length ?? 0} requests.`);
      else toast.info(`Recorded ${r.browser_steps?.length ?? 0} steps; nothing saved.`);
    } catch (e) {
      setRecording(false);
      toast.error((e as Error).message);
    }
  };

  const pickAt = async (x: number, y: number) => {
    if (!tab) return;
    setPicking(false);
    try {
      onPick?.(await api.browserInspect(tab.id, x, y));
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="flex min-h-0 flex-col gap-2">
      <div className="flex items-center gap-1 overflow-x-auto">
        {tabs.map((t) => (
          <div
            key={t.id}
            className={cn(
              "flex max-w-56 shrink-0 items-center gap-1 rounded-t-md border border-b-0 px-2 py-1 text-xs",
              t.id === tab?.id ? "bg-muted" : "opacity-70 hover:opacity-100",
            )}
          >
            <button type="button" className="truncate text-left" title={t.url} onClick={() => onSelect(t.id)}>
              {t.title || host(t.url) || "New tab"}
            </button>
            <button
              type="button"
              aria-label="Close tab"
              className="rounded p-0.5 hover:bg-background"
              onClick={() => void closeTab(t.id)}
            >
              <XIcon className="size-3" />
            </button>
          </div>
        ))}
        <Button variant="ghost" size="icon" className="size-7" aria-label="New tab" onClick={() => void newTab()}>
          <PlusIcon className="size-4" />
        </Button>
      </div>
      <div className="flex items-center gap-1.5">
        <Button variant="ghost" size="icon" aria-label="Back" onClick={() => void send({ type: "back" })}>
          <ArrowLeftIcon className="size-4" />
        </Button>
        <Button variant="ghost" size="icon" aria-label="Reload" onClick={() => void send({ type: "reload" })}>
          <RotateCwIcon className="size-4" />
        </Button>
        {onPick && (
          <Button
            variant={picking ? "secondary" : "ghost"}
            size="icon"
            aria-label="Pick an element"
            title="Pick an element on the page to ask the copilot about it"
            onClick={() => setPicking((v) => !v)}
          >
            <CrosshairIcon className="size-4" />
          </Button>
        )}
        <Button
          variant={recording ? "destructive" : "ghost"}
          size="icon"
          aria-label={recording ? "Stop recording the flow" : "Record a flow"}
          title={
            recording ? "Stop recording and save the flow" : "Record a flow (such as a login) to save as a login macro"
          }
          onClick={() => void toggleRecording()}
        >
          {recording ? <SquareIcon className="size-3.5" /> : <CircleIcon className="size-4" />}
        </Button>
        <form
          className="min-w-0 flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            go(address);
          }}
        >
          <Input
            aria-label="Address"
            className="h-8 font-mono text-xs"
            placeholder="Type a URL or search"
            value={address}
            onFocus={(e) => {
              setEditing(true);
              e.currentTarget.select();
            }}
            onBlur={() => setEditing(false)}
            onChange={(e) => setAddress(e.target.value)}
          />
        </form>
      </div>
      <div
        ref={surface}
        role="application"
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a remote page surface that takes the keyboard
        tabIndex={0}
        aria-label="Browser page: click, type, paste and scroll to use it"
        className={cn(
          "relative block aspect-[16/10] w-full shrink-0 select-none overflow-hidden rounded-md border bg-white outline-none focus-visible:ring-2 focus-visible:ring-primary",
          picking ? "cursor-crosshair ring-2 ring-sky-500" : "cursor-default",
        )}
        onMouseDown={(e) => {
          if (e.button !== 0) return;
          e.preventDefault(); // keep focus here, no text selection
          surface.current?.focus();
          if (picking) {
            const f = fraction(surface.current, e.clientX, e.clientY);
            void pickAt(f.x, f.y);
            return;
          }
          flushTyped();
          void send({ type: "click", ...fraction(surface.current, e.clientX, e.clientY), count: e.detail });
        }}
        onMouseMove={(e) => {
          if (picking) return;
          const now = performance.now();
          if (now - lastMove.current < 80) return;
          lastMove.current = now;
          void send({ type: "move", ...fraction(surface.current, e.clientX, e.clientY) });
        }}
        onKeyDown={onKey}
        onPaste={(e) => {
          const text = e.clipboardData.getData("text");
          if (text) {
            e.preventDefault();
            flushTyped();
            void send({ type: "type", text });
          }
        }}
      >
        <LiveSurface tab={tab} visible={visible} state={live.state} canvas={canvas} />
      </div>
    </div>
  );
}
