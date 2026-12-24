"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  BotIcon,
  HistoryIcon,
  PlusIcon,
  SendIcon,
  SquareIcon,
  Trash2Icon,
  WrenchIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Activity, Conversation } from "@/lib/types";
import { cn } from "@/lib/utils";
import { startVisiblePolling } from "@/lib/visible-polling";

/** What makes a copilot another page's copilot. Without one it is the AI browser's. */
export interface CopilotProfile {
  /** Built-in agent the conversation belongs to. */
  agent: string;
  /** Where this browser remembers the open conversation. */
  store: string;
  /** Title of a new conversation, until the first message names it. */
  title: string;
  intro: string;
  starters: string[];
  placeholder: string;
  /** Agent-only text sent with each message: what the operator is looking at. */
  context: () => string;
}

const BROWSER: Omit<CopilotProfile, "context"> = {
  agent: "browserpilot",
  store: "arcane.aiBrowser.conversation",
  title: "AI browser",
  intro:
    "Ask the copilot to explore or test the page you have open. It drives this browser; you see every step and can take over at any time.",
  starters: [
    "Map this application: pages, forms, inputs and what each one does.",
    "Test the inputs on this page for XSS and injection.",
    "Check this page for clickjacking, CSRF and missing security headers.",
    "Look for access-control problems in what this account can reach.",
  ],
  placeholder: "Ask the copilot to test this page…",
};

type Row = { seq: number; kind: string; text: string; tool?: string; error?: boolean };

// toolLine turns a tool call into one readable line: "browser click 3".
function toolLine(a: Activity) {
  const m = /^(\S+)\s+(\{[\s\S]*)$/.exec(a.summary);
  if (!m) return a.summary;
  try {
    const args = JSON.parse(m[2]) as Record<string, unknown>;
    const parts = Object.entries(args)
      .filter(([, v]) => v !== "" && v !== null && v !== undefined && v !== false)
      .map(([k, v]) => (k === "action" ? String(v) : `${k}=${String(v).slice(0, 80)}`));
    return `${m[1]} ${parts.join(" ")}`;
  } catch {
    return a.summary;
  }
}

function when(iso: string) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const today = new Date().toDateString() === d.toDateString();
  return today
    ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString([], { month: "short", day: "numeric" });
}

/** Previous copilot runs, newest first: open one to read or continue it. */
function History({
  agent,
  current,
  onOpen,
  onBack,
}: {
  agent: string;
  current: number | null;
  onOpen: (id: number) => void;
  onBack: () => void;
}) {
  const [items, setItems] = React.useState<Conversation[] | null>(null);
  const load = React.useCallback(() => {
    api
      .conversations()
      .then((cs) =>
        setItems(
          cs
            .filter((c) => c.agent_key === agent)
            .sort((a, b) => (b.updated_at || b.created_at).localeCompare(a.updated_at || a.created_at)),
        ),
      )
      .catch((e: Error) => toast.error(e.message));
  }, [agent]);
  React.useEffect(load, [load]);

  const remove = async (c: Conversation) => {
    if (!window.confirm(`Delete "${c.title || `run #${c.id}`}" and its steps?`)) return;
    try {
      await api.deleteConversation(c.id);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="min-h-0 flex-1 overflow-y-auto p-2 text-sm">
      <Button variant="ghost" size="sm" className="mb-1" onClick={onBack}>
        <ArrowLeftIcon className="size-4" /> Back to chat
      </Button>
      {items === null && <p className="p-2 text-muted-foreground text-xs">Loading…</p>}
      {items?.length === 0 && <p className="p-2 text-muted-foreground text-xs">No previous runs yet.</p>}
      {items?.map((c) => (
        <div
          key={c.id}
          className={cn(
            "group flex items-center gap-2 rounded-md px-2 py-1.5 hover:bg-muted/60",
            c.id === current && "bg-muted",
          )}
        >
          <button type="button" className="min-w-0 flex-1 text-left" onClick={() => onOpen(c.id)}>
            <span className="block truncate">{c.title || `Run #${c.id}`}</span>
            <span className="text-muted-foreground text-xs">
              {when(c.updated_at || c.created_at)}
              {c.running ? " · running" : ""}
            </span>
          </button>
          <button
            type="button"
            aria-label="Delete run"
            className="rounded p-1 text-muted-foreground opacity-0 hover:text-destructive group-hover:opacity-100"
            onClick={() => void remove(c)}
            disabled={c.running}
          >
            <Trash2Icon className="size-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}

/**
 * The copilot: a chat with the browser agent, which drives the tab the operator is looking at.
 * With a `profile` it is the same chat for another page and agent, and checks for new
 * steps only while the page is visible, less often when the agent is idle.
 */
export function Copilot({
  pageUrl = "",
  tabName = "",
  prefill,
  profile,
  actions,
  onRunning,
}: {
  pageUrl?: string;
  tabName?: string;
  /** Text to put in the message box (for example a picked element); n changes on each new one. */
  prefill?: { text: string; n: number };
  profile?: CopilotProfile;
  /** Extra buttons at the end of the header. */
  actions?: React.ReactNode;
  onRunning?: (running: boolean) => void;
}) {
  const custom = profile !== undefined;
  const use: CopilotProfile = profile ?? {
    ...BROWSER,
    context: () => (pageUrl ? `The operator is looking at ${tabName}: ${pageUrl}` : "No page is open yet."),
  };
  const { agent, store } = use;
  const [convId, setConvId] = React.useState<number | null>(null);
  const [rows, setRows] = React.useState<Row[]>([]);
  const [running, setRunning] = React.useState(false);
  const [draft, setDraft] = React.useState("");
  const [showHistory, setShowHistory] = React.useState(false);

  React.useEffect(() => {
    if (prefill?.text) {
      setDraft(prefill.text);
      setShowHistory(false);
    }
  }, [prefill]);
  const cursor = React.useRef(0);
  const details = React.useRef(new Map<number, string>());
  const bottom = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    const saved = Number(window.localStorage.getItem(store) || 0);
    if (saved) setConvId(saved);
  }, [store]);

  const runningRef = React.useRef(false);
  React.useEffect(() => {
    runningRef.current = running;
    onRunning?.(running);
  }, [running, onRunning]);

  const ingest = React.useCallback(async (id: number, items: Activity[]) => {
    const out: Row[] = [];
    for (const a of items) {
      if (a.kind === "user") out.push({ seq: a.seq, kind: "user", text: a.summary });
      else if (a.kind === "tool_use") out.push({ seq: a.seq, kind: "tool", text: toolLine(a), tool: a.tool });
      else if (a.kind === "tool_result" && a.is_error)
        out.push({ seq: a.seq, kind: "error", text: a.summary, error: true });
      else if (a.kind === "text" || a.kind === "result") {
        let text = details.current.get(a.seq);
        if (text === undefined) {
          text = await api.conversationMsgDetail(id, a.seq).catch(() => a.summary);
          details.current.set(a.seq, text);
        }
        if (text.trim()) out.push({ seq: a.seq, kind: "agent", text });
      }
    }
    return out;
  }, []);

  // Load the conversation, then poll while the agent works.
  React.useEffect(() => {
    if (!convId) return;
    let stop = false;
    cursor.current = 0;
    setRows([]);
    const tick = async () => {
      try {
        const r = await api.conversationMessages(convId, cursor.current);
        if (stop) return;
        cursor.current = r.cursor;
        const add = await ingest(convId, r.items);
        if (stop) return;
        if (add.length) setRows((cur) => [...cur, ...add]);
        setRunning(r.running);
      } catch (e) {
        if (!stop && String((e as Error).message).includes("404")) {
          window.localStorage.removeItem(store);
          setConvId(null);
        }
      }
    };
    if (custom) {
      let idle = 0;
      const stopPolling = startVisiblePolling(async () => {
        if (runningRef.current || idle++ % 4 === 0) await tick();
      }, 1500);
      return () => {
        stop = true;
        stopPolling();
      };
    }
    void tick();
    const t = window.setInterval(() => void tick(), 1500);
    return () => {
      stop = true;
      window.clearInterval(t);
    };
  }, [convId, ingest, custom, store]);

  const shown = rows.length + (running ? 1 : 0);
  React.useEffect(() => {
    const end = bottom.current;
    if (shown === 0 || !end) return;
    if (custom && end.parentElement) {
      // Only the chat scrolls: the page around it may be showing something else.
      end.parentElement.scrollTop = end.parentElement.scrollHeight;
    } else {
      end.scrollIntoView({ block: "end" });
    }
  }, [shown, custom]);

  const open = (id: number) => {
    window.localStorage.setItem(store, String(id));
    details.current.clear();
    setRunning(false);
    setConvId(id);
    setShowHistory(false);
  };

  const newChat = async () => {
    try {
      const c = await api.createConversation(agent, use.title);
      window.localStorage.setItem(store, String(c.id));
      details.current.clear();
      setConvId(c.id);
      setShowHistory(false);
      return c.id;
    } catch (e) {
      toast.error((e as Error).message);
      return null;
    }
  };

  const send = async (text: string) => {
    const msg = text.trim();
    if (!msg) return;
    const first = !convId || rows.length === 0;
    const id = convId ?? (await newChat());
    if (!id) return;
    setDraft("");
    if (first) {
      // Name the run after what was asked, so History reads well.
      const title = msg.replace(/\s+/g, " ").slice(0, 70);
      void api.renameConversation(id, title).catch(() => undefined);
    }
    try {
      await api.sendConversationMessage(id, msg, undefined, {
        queue: true,
        context: use.context(),
      });
      setRunning(true);
    } catch (e) {
      toast.error((e as Error).message);
      setDraft(msg);
    }
  };

  const stopRun = async () => {
    if (!convId) return;
    try {
      await api.stopConversation(convId, true);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex items-center justify-between gap-2 border-b px-3 py-2">
        <div className="flex items-center gap-2 font-medium text-sm">
          <BotIcon className="size-4" /> Copilot
        </div>
        <div className="flex items-center gap-1">
          <Button
            variant={showHistory ? "secondary" : "ghost"}
            size="sm"
            onClick={() => setShowHistory((v) => !v)}
            title="Previous runs"
          >
            <HistoryIcon className="size-4" /> History
          </Button>
          <Button variant="ghost" size="sm" onClick={() => void newChat()} disabled={running}>
            <PlusIcon className="size-4" /> New chat
          </Button>
          {actions}
        </div>
      </div>
      {showHistory ? (
        <History agent={agent} current={convId} onOpen={open} onBack={() => setShowHistory(false)} />
      ) : (
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3 text-sm">
          {rows.length === 0 && (
            <div className="space-y-3">
              <p className="text-muted-foreground">{use.intro}</p>
              <div className="space-y-1.5">
                {use.starters.map((s) => (
                  <button
                    type="button"
                    key={s}
                    className="block w-full rounded-md border px-2.5 py-1.5 text-left text-xs hover:bg-muted/60"
                    onClick={() => void send(s)}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          )}
          {rows.map((r) => {
            if (r.kind === "tool")
              return (
                <div key={r.seq} className="flex items-start gap-1.5 font-mono text-muted-foreground text-xs">
                  <WrenchIcon className="mt-0.5 size-3 shrink-0" />
                  <span className="break-all">{r.text}</span>
                </div>
              );
            if (r.kind === "error")
              return (
                <div key={r.seq} className="break-words rounded bg-destructive/10 px-2 py-1 text-destructive text-xs">
                  {r.text}
                </div>
              );
            return (
              <div
                key={r.seq}
                className={cn(
                  "rounded-lg px-3 py-2",
                  r.kind === "user" ? "ml-6 bg-primary text-primary-foreground" : "mr-2 bg-muted/60",
                )}
              >
                {r.kind === "user" ? <p className="whitespace-pre-wrap">{r.text}</p> : <Markdown text={r.text} />}
              </div>
            );
          })}
          {running && <p className="animate-pulse text-muted-foreground text-xs">Working…</p>}
          <div ref={bottom} />
        </div>
      )}
      <form
        className="space-y-2 border-t p-3"
        onSubmit={(e) => {
          e.preventDefault();
          void send(draft);
        }}
      >
        <Textarea
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void send(draft);
            }
          }}
          placeholder={use.placeholder}
          className="min-h-20 resize-none text-sm"
        />
        <div className="flex justify-end gap-2">
          {running && (
            <Button type="button" variant="outline" size="sm" onClick={() => void stopRun()}>
              <SquareIcon className="size-3.5" /> Stop
            </Button>
          )}
          <Button type="submit" size="sm" disabled={!draft.trim()}>
            <SendIcon className="size-3.5" /> Send
          </Button>
        </div>
      </form>
    </div>
  );
}
