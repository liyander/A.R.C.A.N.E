"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { KeyRoundIcon, PlayIcon, PlusIcon, RefreshCwIcon, SaveIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api, type LoginMacro, type LoginMacroRun } from "@/lib/api";
import { cn } from "@/lib/utils";

const EXAMPLE = `[
  { "method": "GET", "url": "https://app.example.com/login",
    "extract": [{ "name": "csrf", "from": "regex", "key": "name=\\"csrf\\" value=\\"([^\\"]+)\\"" }] },
  { "method": "POST", "url": "https://app.example.com/login",
    "headers": { "Content-Type": "application/x-www-form-urlencoded" },
    "body": "user={{username}}&pass={{password}}&csrf={{csrf}}" }
]`;

function Editor({ macro, onSaved }: { macro: LoginMacro; onSaved: () => void }) {
  const [name, setName] = React.useState(macro.name);
  const [scope, setScope] = React.useState(macro.scope);
  const [notes, setNotes] = React.useState(macro.notes);
  const [steps, setSteps] = React.useState(JSON.stringify(macro.steps, null, 2));
  const [user, setUser] = React.useState("");
  const [pass, setPass] = React.useState("");
  const [run, setRun] = React.useState<LoginMacroRun | null>(null);
  const [busy, setBusy] = React.useState<"save" | "run" | null>(null);
  const uid = React.useId();

  async function save() {
    let parsed: LoginMacro["steps"];
    try {
      parsed = JSON.parse(steps);
    } catch {
      toast.error("Steps are not valid JSON");
      return;
    }
    setBusy("save");
    try {
      await api.saveLoginMacro({ id: macro.id, name, scope, notes, steps: parsed });
      toast.success("Saved");
      onSaved();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function test() {
    setBusy("run");
    setRun(null);
    try {
      setRun(await api.runLoginMacro(macro.id, user, pass));
      onSaved();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="grid gap-4">
      <div className="grid gap-3 md:grid-cols-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-name`}>Name</Label>
          <Input id={`${uid}-name`} value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-scope`}>Host</Label>
          <Input
            id={`${uid}-scope`}
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            placeholder="app.example.com"
          />
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-notes`}>Notes for the agents</Label>
          <Input id={`${uid}-notes`} value={notes} onChange={(e) => setNotes(e.target.value)} />
        </div>
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor={`${uid}-steps`}>Steps</Label>
        <Textarea
          id={`${uid}-steps`}
          value={steps}
          onChange={(e) => setSteps(e.target.value)}
          className="min-h-64 font-mono text-xs"
          spellCheck={false}
        />
        <p className="text-muted-foreground text-xs">
          Requests run in order with one cookie jar, through the recording proxy. Use <code>{"{{username}}"}</code>,{" "}
          <code>{"{{password}}"}</code> and <code>{"{{name}}"}</code> for values an <code>extract</code> rule saved
          earlier (from: <code>header</code>, <code>json</code> path, or <code>regex</code> with one group). An
          extracted value named <code>token</code> becomes a bearer header.
        </p>
      </div>
      <div className="flex flex-wrap items-end gap-2">
        <Button onClick={() => void save()} disabled={busy !== null}>
          <SaveIcon aria-hidden="true" />
          Save
        </Button>
        <span className="mx-2 h-8 border-l" />
        <div className="grid gap-1">
          <Label htmlFor={`${uid}-u`} className="text-xs">
            Test username
          </Label>
          <Input
            id={`${uid}-u`}
            value={user}
            onChange={(e) => setUser(e.target.value)}
            className="h-8 w-44"
            autoComplete="off"
          />
        </div>
        <div className="grid gap-1">
          <Label htmlFor={`${uid}-p`} className="text-xs">
            Password
          </Label>
          <Input
            id={`${uid}-p`}
            type="password"
            value={pass}
            onChange={(e) => setPass(e.target.value)}
            className="h-8 w-44"
            autoComplete="new-password"
          />
        </div>
        <Button variant="outline" onClick={() => void test()} disabled={busy !== null}>
          <PlayIcon aria-hidden="true" />
          {busy === "run" ? "Running…" : "Test login"}
        </Button>
      </div>
      <p className="-mt-2 text-muted-foreground text-xs">
        Test credentials are used once and not stored. Agents fill them from a task's test accounts (run_login_macro
        with account=…).
      </p>
      {run && (
        <div
          className={cn(
            "grid gap-2 rounded-md border p-3 text-sm",
            run.ok ? "border-emerald-500/40" : "border-destructive/40",
          )}
        >
          <p className={run.ok ? "text-emerald-700 dark:text-emerald-400" : "text-destructive"}>
            {run.ok ? "Logged in: a session was captured." : `Failed: ${run.error}`}
          </p>
          <ol className="grid gap-0.5 font-mono text-xs">
            {run.steps.map((s, i) => (
              <li key={`${i}-${s.url}`}>
                {i + 1}. {s.method} {s.url} →{" "}
                <span className={s.status >= 400 ? "text-destructive" : ""}>{s.status}</span>
              </li>
            ))}
          </ol>
          {run.cookies.length > 0 && <p className="text-xs">Cookies: {run.cookies.join(", ")}</p>}
          {run.captured.length > 0 && <p className="text-xs">Captured: {run.captured.join(", ")}</p>}
        </div>
      )}
    </div>
  );
}

function LoginMacros() {
  const params = useSearchParams();
  const [macros, setMacros] = React.useState<LoginMacro[] | null>(null);
  const [selected, setSelected] = React.useState<number | null>(null);
  const [creating, setCreating] = React.useState(false);
  const [name, setName] = React.useState("");
  const [ids, setIds] = React.useState("");
  const [user, setUser] = React.useState("");
  const [pass, setPass] = React.useState("");
  const uid = React.useId();

  const load = React.useCallback(async () => {
    try {
      setMacros(await api.loginMacros());
    } catch (e) {
      toast.error((e as Error).message);
    }
  }, []);

  React.useEffect(() => {
    void load();
    const fromTraffic = params.get("ids");
    if (fromTraffic) {
      setIds(fromTraffic.split(",").join("\n"));
      setCreating(true);
    }
  }, [load, params]);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    const list = ids
      .split(/[\s,]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    try {
      const m = await api.saveLoginMacro(
        list.length
          ? { name, traffic_ids: list, username: user, password: pass }
          : { name, steps: JSON.parse(EXAMPLE) },
      );
      setCreating(false);
      setName("");
      setIds("");
      setUser("");
      setPass("");
      await load();
      setSelected(m.id);
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function remove(m: LoginMacro) {
    if (!window.confirm(`Delete the login macro "${m.name}"?`)) return;
    try {
      await api.deleteLoginMacro(m.id);
      if (selected === m.id) setSelected(null);
      await load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  const current = macros?.find((m) => m.id === selected) ?? null;

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="page-header">
        <div>
          <h1 className="page-title">Login macros</h1>
          <p className="page-description">
            Recorded login flows that agents replay to get a fresh session when one expires, instead of logging in by
            hand. Record one from the Traffic page (select the login requests, then “Save as login macro”), or write the
            steps yourself.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => void load()}>
            <RefreshCwIcon aria-hidden="true" />
            Refresh
          </Button>
          <Button onClick={() => setCreating((v) => !v)}>
            <PlusIcon aria-hidden="true" />
            New macro
          </Button>
        </div>
      </header>

      {creating && (
        <form onSubmit={create} className="grid gap-3 rounded-lg border bg-card p-4">
          <div className="grid gap-3 md:grid-cols-[16rem_1fr]">
            <div className="grid content-start gap-1.5">
              <Label htmlFor={`${uid}-n`}>Name</Label>
              <Input
                id={`${uid}-n`}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="shop login"
                required
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-ids`}>Traffic exchange ids, in order (empty = start from an example)</Label>
              <Textarea
                id={`${uid}-ids`}
                value={ids}
                onChange={(e) => setIds(e.target.value)}
                className="min-h-20 font-mono text-xs"
                placeholder="One id per line"
              />
            </div>
          </div>
          {ids.trim() && (
            <div className="grid gap-3 md:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-u`}>Username used in the recording</Label>
                <Input id={`${uid}-u`} value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off" />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-p`}>Password used in the recording</Label>
                <Input
                  id={`${uid}-p`}
                  type="password"
                  value={pass}
                  onChange={(e) => setPass(e.target.value)}
                  autoComplete="new-password"
                />
              </div>
              <p className="text-muted-foreground text-xs md:col-span-2">
                These are replaced with {"{{username}}"} and {"{{password}}"} in the saved steps and are not stored.
                Cookies are dropped: the replay gets its own.
              </p>
            </div>
          )}
          <div>
            <Button type="submit" disabled={!name.trim()}>
              Create
            </Button>
          </div>
        </form>
      )}

      <div className="grid min-w-0 gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <section aria-label="Macros" className="min-w-0 self-start rounded-lg border bg-card">
          {macros === null ? (
            <p className="px-4 py-6 text-muted-foreground text-sm">Loading…</p>
          ) : macros.length === 0 ? (
            <p className="px-4 py-10 text-center text-muted-foreground text-sm">No login macros yet.</p>
          ) : (
            <ul className="divide-y">
              {macros.map((m) => (
                <li key={m.id} className={cn("flex items-center gap-2 px-3 py-2", selected === m.id && "bg-accent")}>
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => setSelected(m.id)}>
                    <span className="flex items-center gap-2 font-medium text-sm">
                      <KeyRoundIcon aria-hidden="true" className="size-3.5 text-muted-foreground" />
                      <span className="truncate">{m.name}</span>
                    </span>
                    <span className="mt-0.5 flex items-center gap-2 text-muted-foreground text-xs">
                      {m.steps.length} steps{m.scope ? ` · ${m.scope}` : ""}
                      {m.last_status && (
                        <Badge
                          variant={m.last_status === "ok" ? "secondary" : "destructive"}
                          className="px-1.5 py-0 text-[10px]"
                        >
                          {m.last_status === "ok" ? "worked" : "failed"}
                        </Badge>
                      )}
                    </span>
                  </button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-8"
                    aria-label={`Delete ${m.name}`}
                    onClick={() => void remove(m)}
                  >
                    <Trash2Icon aria-hidden="true" />
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="min-w-0 rounded-lg border bg-card p-4">
          {current ? (
            <Editor key={`${current.id}-${current.updated_at}`} macro={current} onSaved={() => void load()} />
          ) : (
            <p className="py-10 text-center text-muted-foreground text-sm">Select a macro to edit or test it.</p>
          )}
        </section>
      </div>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function LoginMacrosPage() {
  return (
    <React.Suspense fallback={null}>
      <LoginMacros />
    </React.Suspense>
  );
}
