"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  BotIcon,
  CameraIcon,
  CircleIcon,
  HandIcon,
  Loader2Icon,
  MonitorOffIcon,
  PowerIcon,
  RotateCwSquareIcon,
  SquareIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Kbd } from "@/components/ui/kbd";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import {
  type DeviceInput,
  type DeviceKey,
  type DeviceStatus,
  deviceSocketUrl,
  mobileApi,
  saveBlob,
} from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { usePageVisible } from "./hooks";
import { type Confirmation, ConfirmDialog } from "./shared";

type SocketState = "off" | "connecting" | "live" | "reconnecting";
type Size = { width: number; height: number };

const KEYS: Record<string, DeviceKey> = {
  Enter: "enter",
  Backspace: "backspace",
  Delete: "del",
  Tab: "tab",
};
// Keys that move through the page scroll the phone instead; each value is a share of the screen height.
const SCROLL_KEYS: Record<string, number> = { ArrowUp: -0.2, ArrowDown: 0.2, PageUp: -0.6, PageDown: 0.6 };

const clamp = (n: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, n));

/**
 * A finger swipe that scrolls by (dx, dy), given as shares of the screen, from
 * near (x, y). Both ends stay off the edges, where Android reads a swipe as
 * "open the notifications" or "go home".
 */
function scrollSwipe(x: number, y: number, dx: number, dy: number): DeviceInput {
  const along = (at: number, by: number) => {
    const d = clamp(by, -0.6, 0.6);
    const from = clamp(at, Math.max(0.12, 0.12 + d), Math.min(0.88, 0.88 + d));
    return [from, from - d];
  };
  const [x1, x2] = Math.abs(dx) > Math.abs(dy) ? along(x, dx) : [clamp(x, 0.05, 0.95), clamp(x, 0.05, 0.95)];
  const [y1, y2] = Math.abs(dx) > Math.abs(dy) ? [clamp(y, 0.05, 0.95), clamp(y, 0.05, 0.95)] : along(y, dy);
  return { type: "swipe", x: x1, y: y1, x2, y2, ms: 180 };
}

/**
 * The live screen's socket: JPEG frames come down and are painted as they
 * arrive (a frame that lands while one is decoding replaces it), status changes
 * come as JSON, and input goes up. It reconnects by itself, waiting a little
 * longer after each failure.
 */
function useDeviceSocket(
  enabled: boolean,
  canvas: React.RefObject<HTMLCanvasElement | null>,
  onStatus: (s: DeviceStatus) => void,
) {
  const ws = React.useRef<WebSocket | null>(null);
  const frame = React.useRef<ImageBitmap | null>(null);
  const report = React.useRef(onStatus);
  const [state, setState] = React.useState<SocketState>("off");
  const [failures, setFailures] = React.useState(0);
  const [fps, setFps] = React.useState(0);
  const [size, setSize] = React.useState<Size | null>(null);
  React.useEffect(() => {
    report.current = onStatus;
  });

  // The canvas holds exactly as many pixels as it covers on this display, so
  // the phone's small text is scaled once, in good quality, and not again.
  const draw = React.useCallback(() => {
    const c = canvas.current;
    const bmp = frame.current;
    if (!c || !bmp || !c.clientWidth) return;
    const w = Math.round(c.clientWidth * window.devicePixelRatio);
    const h = Math.round(c.clientHeight * window.devicePixelRatio);
    if (c.width !== w || c.height !== h) {
      c.width = w;
      c.height = h;
    }
    const ctx = c.getContext("2d", { alpha: false });
    if (!ctx) return;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bmp, 0, 0, w, h);
  }, [canvas]);

  React.useEffect(() => {
    const c = canvas.current;
    if (!c) return;
    const ro = new ResizeObserver(draw);
    ro.observe(c);
    return () => ro.disconnect();
  }, [canvas, draw]);

  React.useEffect(() => {
    if (!enabled) {
      setState("off");
      return;
    }
    let closed = false;
    let pending: Blob | null = null;
    let decoding = false;
    let failed = 0;
    let retry = 0;
    let frames = 0;

    const paint = async () => {
      if (decoding) return;
      decoding = true;
      while (pending && !closed) {
        const blob = pending;
        pending = null;
        try {
          const bmp = await createImageBitmap(blob);
          frame.current?.close();
          frame.current = bmp;
          setSize((s) =>
            s?.width === bmp.width && s.height === bmp.height ? s : { width: bmp.width, height: bmp.height },
          );
          draw();
          frames++;
        } catch {
          // a damaged frame: the next one replaces it
        }
      }
      decoding = false;
    };

    const onText = (text: string) => {
      try {
        const m = JSON.parse(text) as { error?: string; status?: DeviceStatus };
        if (m.status) report.current(m.status);
        if (m.error) toast.error(m.error, { id: "mobile-device" });
      } catch {
        // not ours
      }
    };

    const connect = () => {
      setState(failed ? "reconnecting" : "connecting");
      const sock = new WebSocket(deviceSocketUrl());
      sock.binaryType = "blob";
      ws.current = sock;
      sock.onopen = () => {
        failed = 0;
        setFailures(0);
        setState("live");
      };
      sock.onmessage = (e) => {
        if (typeof e.data === "string") {
          onText(e.data);
          return;
        }
        pending = e.data as Blob;
        void paint();
      };
      sock.onclose = () => {
        if (ws.current === sock) ws.current = null;
        if (closed) return;
        failed++;
        setFailures(failed);
        setState("reconnecting");
        retry = window.setTimeout(connect, Math.min(8000, 400 * 2 ** (failed - 1)));
      };
    };
    connect();
    const meter = window.setInterval(() => {
      setFps(frames);
      frames = 0;
    }, 1000);
    return () => {
      closed = true;
      window.clearTimeout(retry);
      window.clearInterval(meter);
      setFps(0);
      ws.current?.close();
      ws.current = null;
    };
  }, [enabled, draw]);

  const send = React.useCallback((input: DeviceInput) => {
    const sock = ws.current;
    if (sock?.readyState !== WebSocket.OPEN) return false;
    sock.send(JSON.stringify(input));
    return true;
  }, []);

  return { state, failures, fps, size, send };
}

/** Mouse, wheel and keyboard on the phone's screen, turned into device input. */
function usePhoneInput(
  surface: React.RefObject<HTMLDivElement | null>,
  send: (i: DeviceInput) => boolean,
  on: boolean,
) {
  const drag = React.useRef<{ x: number; y: number; sent: boolean; raf: number } | null>(null);
  const typed = React.useRef({ text: "", timer: 0 });
  const wheel = React.useRef({ dx: 0, dy: 0, x: 0.5, y: 0.5, timer: 0 });

  const at = React.useCallback(
    (e: { clientX: number; clientY: number }) => {
      const r = surface.current?.getBoundingClientRect();
      if (!r?.width || !r.height) return { x: 0.5, y: 0.5 };
      return { x: clamp((e.clientX - r.left) / r.width, 0, 1), y: clamp((e.clientY - r.top) / r.height, 0, 1) };
    },
    [surface],
  );

  const flushText = React.useCallback(() => {
    const t = typed.current;
    window.clearTimeout(t.timer);
    if (t.text) send({ type: "text", text: t.text });
    t.text = "";
  }, [send]);

  // A native, non-passive listener, so the console page itself does not scroll.
  React.useEffect(() => {
    const el = surface.current;
    if (!el || !on) return;
    const w = wheel.current;
    const flush = () => {
      w.timer = 0;
      const { dx, dy, x, y } = w;
      if (Math.max(Math.abs(dx), Math.abs(dy)) < 0.02) return; // less than Android counts as a drag
      w.dx = 0;
      w.dy = 0;
      send(scrollSwipe(x, y, dx, dy));
    };
    const onWheel = (e: WheelEvent) => {
      if (e.ctrlKey) return; // page zoom
      e.preventDefault();
      if (drag.current) return;
      const r = el.getBoundingClientRect();
      const unit = [1, 40, 800][e.deltaMode] ?? 1;
      w.dx += (e.deltaX * unit) / r.width;
      w.dy += (e.deltaY * unit) / r.height;
      Object.assign(w, at(e));
      if (!w.timer) w.timer = window.setTimeout(flush, 120);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      el.removeEventListener("wheel", onWheel);
      window.clearTimeout(w.timer);
      w.timer = 0;
    };
  }, [surface, send, on, at]);

  const end = (e: React.PointerEvent) => {
    const d = drag.current;
    if (!d) return;
    drag.current = null;
    cancelAnimationFrame(d.raf);
    const p = e.type === "pointerup" ? at(e) : d;
    if (!d.sent) send({ type: "move", x: d.x, y: d.y });
    send({ type: "up", x: p.x, y: p.y });
  };

  return {
    onPointerDown: (e: React.PointerEvent) => {
      if (!on || e.button !== 0 || drag.current) return;
      e.preventDefault();
      surface.current?.focus({ preventScroll: true });
      flushText();
      const p = at(e);
      if (!send({ type: "down", ...p })) return;
      e.currentTarget.setPointerCapture(e.pointerId);
      drag.current = { ...p, sent: true, raf: 0 };
    },
    // At most one move per painted frame, always with the newest position.
    onPointerMove: (e: React.PointerEvent) => {
      const d = drag.current;
      if (!d) return;
      Object.assign(d, at(e));
      if (!d.sent) return;
      d.sent = false;
      d.raf = requestAnimationFrame(() => {
        d.sent = true;
        send({ type: "move", x: d.x, y: d.y });
      });
    },
    onPointerUp: end,
    onPointerCancel: end,
    onKeyDown: (e: React.KeyboardEvent) => {
      if (!on || e.nativeEvent.isComposing) return;
      // AltGr (and Option on a Mac) types characters such as @ on many keyboards.
      const composes =
        e.getModifierState("AltGraph") || (e.altKey && !e.ctrlKey && navigator.platform.startsWith("Mac"));
      if ((e.ctrlKey || e.metaKey || e.altKey) && !composes) return;
      const by = SCROLL_KEYS[e.key];
      if (e.key.length === 1) {
        e.preventDefault();
        const t = typed.current;
        t.text += e.key;
        window.clearTimeout(t.timer);
        t.timer = window.setTimeout(flushText, 40);
      } else if (KEYS[e.key] && !(e.key === "Tab" && e.shiftKey)) {
        e.preventDefault();
        flushText();
        send({ type: "key", key: KEYS[e.key] });
      } else if (by) {
        e.preventDefault();
        flushText();
        send(scrollSwipe(0.5, 0.5, 0, by));
      }
    },
    onPaste: (e: React.ClipboardEvent) => {
      // A copied password often ends with a line break, which would submit the form.
      const text = e.clipboardData.getData("text").replace(/[\r\n]+$/, "");
      if (!on || !text) return;
      e.preventDefault();
      flushText();
      send({ type: "text", text });
    },
    onBlur: flushText,
  };
}

function ToolButton({
  label,
  icon: Icon,
  busy,
  ...props
}: { label: string; icon: React.ComponentType<{ className?: string }>; busy?: boolean } & Omit<
  React.ComponentProps<typeof Button>,
  "children"
>) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={label} {...props}>
          {busy ? <Loader2Icon className="animate-spin" /> : <Icon />}
        </Button>
      </TooltipTrigger>
      <TooltipContent side="right">{label}</TooltipContent>
    </Tooltip>
  );
}

function ControlBar({
  device,
  agentActive,
  onControl,
}: {
  device: DeviceStatus;
  agentActive: boolean;
  onControl: (holder: "agent" | "operator") => void;
}) {
  const yours = device.control.holder === "operator";
  const on = device.state === "ready";
  const waiting = on && device.control.requested;
  let label = "No test running";
  if (device.state === "booting") label = device.restoring ? "Going back to a saved state" : "Phone is starting";
  else if (!on) label = "Phone is off";
  else if (waiting) label = "The AI is waiting for you";
  else if (yours) label = "You're in control";
  else if (agentActive) label = "AI is testing";
  return (
    <div className="flex h-9 shrink-0 items-center justify-between gap-2">
      <span
        role="status"
        className={cn(
          "inline-flex min-w-0 items-center gap-1.5 font-medium text-sm",
          on && (yours || waiting) && "text-amber-700 dark:text-amber-400",
          on && !yours && !waiting && agentActive && "text-primary",
          (!on || (!yours && !waiting && !agentActive)) && "text-muted-foreground",
        )}
      >
        {yours || waiting ? (
          <HandIcon aria-hidden="true" className="size-4 shrink-0" />
        ) : (
          <BotIcon aria-hidden="true" className="size-4 shrink-0" />
        )}
        <span className="truncate">{label}</span>
      </span>
      {on &&
        !waiting &&
        (yours ? (
          <Button size="sm" variant="outline" onClick={() => onControl("agent")}>
            <BotIcon aria-hidden="true" /> Hand back to AI
          </Button>
        ) : (
          <Button size="sm" variant="outline" onClick={() => onControl("operator")}>
            <HandIcon aria-hidden="true" /> Take over
          </Button>
        ))}
    </div>
  );
}

function OffScreen({ device, onBoot, booting }: { device: DeviceStatus; onBoot: () => void; booting: boolean }) {
  if (device.state === "booting" || booting)
    return (
      <>
        <Loader2Icon aria-hidden="true" className="size-6 animate-spin motion-reduce:animate-none" />
        <p className="font-medium">{device.restoring ? "Going back to a saved state…" : "Starting Android…"}</p>
        <p className="text-white/70 text-xs">
          {device.restoring
            ? `The phone restarts as it was in "${device.restoring}". This takes about 15 seconds.`
            : "The first start can take a few minutes. Later ones are quicker."}
        </p>
      </>
    );
  if (device.state === "stopping")
    return (
      <>
        <Loader2Icon aria-hidden="true" className="size-6 animate-spin motion-reduce:animate-none" />
        <p className="font-medium">Shutting down…</p>
      </>
    );
  const failed = device.state === "error";
  return (
    <>
      {failed ? (
        <TriangleAlertIcon aria-hidden="true" className="size-6 text-amber-400" />
      ) : (
        <PowerIcon aria-hidden="true" className="size-6 text-white/70" />
      )}
      <p className="font-medium">{failed ? "The phone could not start" : "The phone is off"}</p>
      {failed && device.error && <p className="max-h-40 overflow-y-auto break-words text-xs">{device.error}</p>}
      {failed && /memory|\bram\b/i.test(device.error ?? "") && (
        <p className="text-white/70 text-xs">Close other programs to free memory, then try again.</p>
      )}
      <Button size="sm" onClick={onBoot}>
        <PowerIcon aria-hidden="true" /> {failed ? "Try again" : "Turn on"}
      </Button>
    </>
  );
}

export interface PhoneProps {
  device: DeviceStatus;
  onDevice: (s: DeviceStatus) => void;
  /** An assessment or the copilot is working on the phone right now. */
  agentActive: boolean;
  /** Tells the workspace that status arrives over the socket, so it can stop polling. */
  onLive: (live: boolean) => void;
  /** The phone was turned on its side, or back. */
  onLandscape: (landscape: boolean) => void;
  fileStem: string;
}

/** The live phone: a canvas in a slim frame that takes the mouse, wheel and keyboard. */
export function Phone({ device, onDevice, agentActive, onLive, onLandscape, fileStem }: PhoneProps) {
  const id = React.useId();
  const visible = usePageVisible();
  const surface = React.useRef<HTMLDivElement>(null);
  const canvas = React.useRef<HTMLCanvasElement>(null);
  const leaveTo = React.useRef<HTMLButtonElement>(null);
  const [typing, setTyping] = React.useState(false);
  const [busy, setBusy] = React.useState<"" | "boot" | "shot">("");
  const [ask, setAsk] = React.useState<Confirmation | null>(null);

  const ready = device.state === "ready";
  const socket = useDeviceSocket(visible && ready, canvas, onDevice);
  const live = socket.state === "live";
  const usable = ready && live;
  const input = usePhoneInput(surface, socket.send, usable);

  React.useEffect(() => {
    onLive(live);
    return () => onLive(false);
  }, [live, onLive]);

  const act = async (kind: "boot" | "shot", run: () => Promise<void>) => {
    setBusy(kind);
    try {
      await run();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy("");
    }
  };
  const boot = () => act("boot", async () => onDevice(await mobileApi.boot()));
  const shoot = () =>
    act("shot", async () => {
      const stamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
      saveBlob(await mobileApi.screenshot(), `${fileStem}-${stamp}.png`);
    });
  const control = async (holder: "agent" | "operator") => {
    try {
      onDevice(await mobileApi.setControl(holder));
    } catch (e) {
      toast.error((e as Error).message);
    }
  };
  const press = (key: DeviceKey) => socket.send({ type: "key", key });

  const w = socket.size?.width || device.width || 1080;
  const h = socket.size?.height || device.height || 2280;
  const ratio = w / h;
  React.useEffect(() => onLandscape(ratio > 1), [ratio, onLandscape]);

  let link = "";
  if (ready) {
    if (!visible) link = "Paused while this page is in the background";
    else if (live) link = socket.fps > 0 ? `Live · ${socket.fps} fps` : "Live · nothing moving";
    else link = socket.state === "reconnecting" ? "Reconnecting…" : "Connecting…";
  }

  return (
    <section aria-label="Phone" className="flex min-h-0 min-w-0 flex-1 flex-col gap-1.5">
      <ControlBar device={device} agentActive={agentActive} onControl={(h2) => void control(h2)} />
      <div className="flex min-h-0 flex-1 gap-1.5">
        {/* The frame is as large as fits this box in both directions, whatever the phone's shape. */}
        <div className="@container-size grid h-[min(80dvh,42rem)] min-w-0 flex-1 place-items-center lg:h-auto">
          <div
            className={cn(
              "relative rounded-[1.6rem] border border-foreground/25 bg-neutral-900 p-[7px] shadow-md transition-shadow motion-reduce:transition-none",
              typing && usable && "ring-3 ring-primary",
              device.control.requested && !typing && "ring-3 ring-amber-500",
            )}
          >
            <div
              ref={surface}
              role="application"
              tabIndex={usable ? 0 : -1}
              aria-label="Phone screen"
              aria-describedby={`${id}-hint`}
              style={{
                width: `min(100cqw - 16px, (100cqh - 16px) * ${ratio})`,
                aspectRatio: `${w} / ${h}`,
              }}
              className={cn(
                "relative touch-none select-none overflow-hidden rounded-[1.2rem] bg-black text-white outline-none",
                usable && "cursor-pointer",
              )}
              {...input}
              onFocus={() => setTyping(true)}
              onBlur={() => {
                input.onBlur();
                setTyping(false);
              }}
              onKeyDown={(e) => {
                if (usable && e.key === "Escape") {
                  e.preventDefault();
                  leaveTo.current?.focus();
                  return;
                }
                input.onKeyDown(e);
              }}
            >
              <canvas
                ref={canvas}
                className={cn(
                  "absolute inset-0 h-full w-full transition-opacity motion-reduce:transition-none",
                  !ready && "invisible",
                  ready && !live && "opacity-40",
                )}
              />
              {!ready && (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-2.5 p-5 text-center text-sm">
                  <OffScreen device={device} booting={busy === "boot"} onBoot={() => void boot()} />
                </div>
              )}
              {ready && !live && visible && (
                <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 p-5 text-center text-sm">
                  <Loader2Icon aria-hidden="true" className="size-6 animate-spin motion-reduce:animate-none" />
                  <p>{socket.state === "reconnecting" ? "Reconnecting to the phone…" : "Connecting to the phone…"}</p>
                  {socket.failures >= 4 && (
                    <p className="text-white/80 text-xs">
                      Still trying. If ARCANE is behind a proxy, check that it lets WebSockets through.
                    </p>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
        <div role="toolbar" aria-label="Phone buttons" className="flex shrink-0 flex-col items-center gap-0.5 py-1">
          <ToolButton
            ref={leaveTo}
            label="Back"
            icon={ArrowLeftIcon}
            disabled={!usable}
            onClick={() => press("back")}
          />
          <ToolButton label="Home" icon={CircleIcon} disabled={!usable} onClick={() => press("home")} />
          <ToolButton label="Recent apps" icon={SquareIcon} disabled={!usable} onClick={() => press("recents")} />
          <span aria-hidden="true" className="my-1 h-px w-5 bg-border" />
          <ToolButton
            label="Rotate"
            icon={RotateCwSquareIcon}
            disabled={!usable}
            onClick={() => socket.send({ type: "rotate" })}
          />
          <ToolButton
            label="Save a screenshot"
            icon={CameraIcon}
            busy={busy === "shot"}
            disabled={!ready || busy !== ""}
            onClick={() => void shoot()}
          />
          <ToolButton
            label="Power button (lock or wake)"
            icon={PowerIcon}
            disabled={!usable}
            onClick={() => press("power")}
          />
          <span aria-hidden="true" className="my-1 h-px w-5 bg-border" />
          <ToolButton
            label="Turn the phone off"
            icon={MonitorOffIcon}
            disabled={!ready}
            onClick={() =>
              setAsk({
                title: "Turn the phone off?",
                description: agentActive
                  ? "The AI is using the phone. Testing stops until it is on again."
                  : "Apps and files on the phone are kept. Starting it again takes a little while.",
                action: "Turn off",
                run: async () => {
                  try {
                    onDevice(await mobileApi.shutdown());
                  } catch (e) {
                    toast.error((e as Error).message);
                  }
                },
              })
            }
          />
        </div>
      </div>
      <div className="flex h-6 shrink-0 items-center justify-between gap-2 text-muted-foreground text-xs">
        <span className="inline-flex min-w-0 items-center gap-1.5" title={device.foreground}>
          {link && (
            <span
              aria-hidden="true"
              className={cn("size-2 shrink-0 rounded-full", live && visible ? "bg-emerald-500" : "bg-amber-500")}
            />
          )}
          <span className="num truncate">{link}</span>
        </span>
        <span id={`${id}-hint`} className={cn("shrink-0", !usable && "invisible")}>
          {typing ? (
            <span className="font-medium text-foreground">
              Typing on the phone. <Kbd>Esc</Kbd> to leave
            </span>
          ) : (
            "Click the screen to type"
          )}
        </span>
      </div>
      <ConfirmDialog ask={ask} onClose={() => setAsk(null)} />
    </section>
  );
}
