"use client";

import * as React from "react";

import Link from "next/link";

import { PlusIcon, RefreshCwIcon, SaveIcon, ShieldCheckIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { api, type HarnessConfig, type HarnessEvent, type HookRule, type RecallItem } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

const EVENT_LABELS: Record<string, string> = {
  loop_blocked: "Loop blocked",
  loop_halted: "Loop: tools stopped",
  stuck_nudge: "Stuck nudge",
  stop_gate: "Stop gate",
  rule_blocked: "Rule blocked",
  rule_warned: "Rule matched",
  escalated: "Escalated",
  helper_started: "Helper started",
};

function Toggle({
  id,
  checked,
  onChange,
  title,
  children,
}: {
  id: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-start gap-3">
      <Switch id={id} checked={checked} onCheckedChange={onChange} className="mt-0.5" />
      <Label htmlFor={id} className="grid gap-0.5 font-normal">
        <span className="font-medium">{title}</span>
        <span className="text-muted-foreground text-xs leading-relaxed">{children}</span>
      </Label>
    </div>
  );
}

function NumberField({
  id,
  label,
  value,
  onChange,
  min,
  max,
}: {
  id: string;
  label: string;
  value: number;
  onChange: (v: number) => void;
  min: number;
  max: number;
}) {
  return (
    <div className="ml-12 flex items-center gap-2 text-sm">
      <Label htmlFor={id} className="font-normal text-muted-foreground">
        {label}
      </Label>
      <Input
        id={id}
        type="number"
        min={min}
        max={max}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        className="h-8 w-20"
      />
    </div>
  );
}

function SettingsCards() {
  const [cfg, setCfg] = React.useState<HarnessConfig | null>(null);
  const [saved, setSaved] = React.useState<string>("");
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [saving, setSaving] = React.useState(false);
  const uid = React.useId();

  React.useEffect(() => {
    api
      .harnessConfig()
      .then((r) => {
        setCfg(r.config);
        setSaved(JSON.stringify(r.config));
      })
      .catch((e: Error) => toast.error(e.message));
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => undefined);
  }, []);

  if (!cfg) return <p className="text-muted-foreground text-sm">Loading…</p>;
  const set = (p: Partial<HarnessConfig>) => setCfg((c) => (c ? { ...c, ...p } : c));
  const dirty = JSON.stringify(cfg) !== saved;

  async function save() {
    if (!cfg) return;
    setSaving(true);
    try {
      const r = await api.setHarnessConfig(cfg);
      setCfg(r.config);
      setSaved(JSON.stringify(r.config));
      toast.success("Harness settings saved. Runs starting from now use them.");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="grid gap-4">
      <div className="grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Guards</CardTitle>
            <CardDescription>Stop wasted turns and unproven claims.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <Toggle
              id={`${uid}-loop`}
              checked={cfg.loop_guard}
              onChange={(v) => set({ loop_guard: v })}
              title="Loop and stuck guard"
            >
              Blocks a tool call that already ran with the same input, and nudges the agent after a run of failed calls.
              After repeated loops, tool use stops for the intent and the agent must conclude.
            </Toggle>
            {cfg.loop_guard && (
              <>
                <NumberField
                  id={`${uid}-rep`}
                  label="Identical calls allowed"
                  value={cfg.loop_repeat}
                  onChange={(v) => set({ loop_repeat: v })}
                  min={2}
                  max={20}
                />
                <NumberField
                  id={`${uid}-err`}
                  label="Failed calls before a nudge"
                  value={cfg.stuck_errors}
                  onChange={(v) => set({ stuck_errors: v })}
                  min={3}
                  max={50}
                />
              </>
            )}
            <Toggle
              id={`${uid}-gate`}
              checked={cfg.stop_gate}
              onChange={(v) => set({ stop_gate: v })}
              title="Stop gate"
            >
              A worker that ends by saying a vulnerability is confirmed, without having recorded a finding, is sent back
              to record it with evidence or say it is unconfirmed (at most twice per intent).
            </Toggle>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Context</CardTitle>
            <CardDescription>Keep workers focused and informed.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <Toggle
              id={`${uid}-sub`}
              checked={cfg.subagents}
              onChange={(v) => set({ subagents: v })}
              title="Helper agents"
            >
              Workers get a delegate tool that hands noisy sub-jobs (fuzzing a parameter, reading a big file) to a
              helper with a fresh context. Only the helper's report comes back. Helpers use the shell, files and
              read-only tools, go through the recording proxy, and cannot record findings.
            </Toggle>
            {cfg.subagents && (
              <NumberField
                id={`${uid}-turns`}
                label="Helper turn limit"
                value={cfg.subagent_max_turns}
                onChange={(v) => set({ subagent_max_turns: v })}
                min={5}
                max={200}
              />
            )}
            <Toggle
              id={`${uid}-recall`}
              checked={cfg.recall}
              onChange={(v) => set({ recall: v })}
              title="Automatic recall"
            >
              Each worker run starts with the playbooks and earlier findings (from other tasks) that best match its
              intent.
            </Toggle>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Model escalation</CardTitle>
            <CardDescription>Switch a struggling run to a stronger model mid-run.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4">
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-prof`}>Escalation model</Label>
              <NativeSelect
                id={`${uid}-prof`}
                value={String(cfg.escalate_profile)}
                onChange={(e) => set({ escalate_profile: Number(e.target.value) })}
              >
                <NativeSelectOption value="0">Off</NativeSelectOption>
                {profiles.map((p) => (
                  <NativeSelectOption key={p.id} value={p.id}>
                    {p.name} ({p.model})
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              <p className="text-muted-foreground text-xs">
                Only the run that triggers it switches; tokens count toward the task's budget.
              </p>
            </div>
            <Toggle
              id={`${uid}-esc-stuck`}
              checked={cfg.escalate_on_stuck}
              onChange={(v) => set({ escalate_on_stuck: v })}
              title="When the loop or stuck guard fires"
            >
              From the second loop block, or at a stuck nudge.
            </Toggle>
            <Toggle
              id={`${uid}-esc-rerun`}
              checked={cfg.escalate_on_rerun}
              onChange={(v) => set({ escalate_on_rerun: v })}
              title="When an intent is resumed"
            >
              An intent that already ran once without finishing continues on the stronger model.
            </Toggle>
            <div className="grid gap-1.5 border-t pt-4">
              <Label htmlFor={`${uid}-budget`}>Token budget for new tasks</Label>
              <Input
                id={`${uid}-budget`}
                type="number"
                min={0}
                step={100000}
                value={cfg.default_token_budget}
                onChange={(e) => set({ default_token_budget: Math.max(0, Math.floor(Number(e.target.value) || 0)) })}
              />
              <p className="text-muted-foreground text-xs">
                Input plus output tokens. A task that reaches it pauses itself; change it per task on its Steer & budget
                tab. 0 = no budget.
              </p>
            </div>
          </CardContent>
        </Card>
      </div>
      <div className="flex justify-end">
        <Button onClick={() => void save()} disabled={!dirty || saving}>
          <SaveIcon aria-hidden="true" />
          Save settings
        </Button>
      </div>
    </div>
  );
}

const EMPTY_RULE: Partial<HookRule> = {
  name: "",
  enabled: true,
  tool_pattern: "Bash",
  input_pattern: "",
  action: "block",
  message: "",
};

function RulesCard() {
  const [rules, setRules] = React.useState<HookRule[] | null>(null);
  const [draft, setDraft] = React.useState<Partial<HookRule> | null>(null);
  const uid = React.useId();

  const load = React.useCallback(() => {
    api
      .hookRules()
      .then(setRules)
      .catch((e: Error) => toast.error(e.message));
  }, []);
  React.useEffect(load, [load]);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!draft) return;
    try {
      await api.saveHookRule(draft);
      setDraft(null);
      load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function toggle(r: HookRule, enabled: boolean) {
    try {
      await api.saveHookRule({ ...r, enabled });
      load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function remove(r: HookRule) {
    if (!window.confirm(`Delete the rule "${r.name}"?`)) return;
    try {
      await api.deleteHookRule(r.id);
      load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div className="grid gap-1.5">
          <CardTitle className="text-base">Operator rules</CardTitle>
          <CardDescription>
            Checked before every tool call of every worker and helper, ahead of command intercept. A blocked call is not
            run, and the agent is told why.
          </CardDescription>
        </div>
        {!draft && (
          <Button size="sm" onClick={() => setDraft({ ...EMPTY_RULE })}>
            <PlusIcon aria-hidden="true" />
            New rule
          </Button>
        )}
      </CardHeader>
      <CardContent className="grid gap-4">
        {draft && (
          <form onSubmit={save} className="grid gap-3 rounded-md border bg-muted/30 p-3">
            <div className="grid gap-3 md:grid-cols-3">
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-name`}>Name</Label>
                <Input
                  id={`${uid}-name`}
                  value={draft.name ?? ""}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  placeholder="No DELETE on admin API"
                  required
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-tool`}>Tools</Label>
                <Input
                  id={`${uid}-tool`}
                  value={draft.tool_pattern ?? ""}
                  onChange={(e) => setDraft({ ...draft, tool_pattern: e.target.value })}
                  placeholder="Bash, traffic_*, *"
                  className="font-mono"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-act`}>Action</Label>
                <NativeSelect
                  id={`${uid}-act`}
                  value={draft.action}
                  onChange={(e) => setDraft({ ...draft, action: e.target.value as HookRule["action"] })}
                >
                  <NativeSelectOption value="block">Block the call</NativeSelectOption>
                  <NativeSelectOption value="warn">Allow and record</NativeSelectOption>
                </NativeSelect>
              </div>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-re`}>Input matches (regular expression, optional)</Label>
              <Input
                id={`${uid}-re`}
                value={draft.input_pattern ?? ""}
                onChange={(e) => setDraft({ ...draft, input_pattern: e.target.value })}
                placeholder="(?i)-X\s*DELETE.*\/api\/admin"
                className="font-mono"
              />
              <p className="text-muted-foreground text-xs">
                Tested against the call's JSON input, for example <code>{'{"command":"curl …"}'}</code>. Empty matches
                every call of the chosen tools.
              </p>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-msg`}>Message to the agent</Label>
              <Input
                id={`${uid}-msg`}
                value={draft.message ?? ""}
                onChange={(e) => setDraft({ ...draft, message: e.target.value })}
                placeholder="Deleting data on the admin API is out of scope."
              />
            </div>
            <div className="flex gap-2">
              <Button type="submit" size="sm">
                Save rule
              </Button>
              <Button type="button" size="sm" variant="ghost" onClick={() => setDraft(null)}>
                Cancel
              </Button>
            </div>
          </form>
        )}
        {rules === null ? (
          <p className="text-muted-foreground text-sm">Loading…</p>
        ) : rules.length === 0 ? (
          <p className="text-muted-foreground text-sm">No rules yet.</p>
        ) : (
          <div className="divide-y rounded-md border">
            {rules.map((r) => (
              <div key={r.id} className="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
                <Switch
                  checked={r.enabled}
                  onCheckedChange={(v) => void toggle(r, v)}
                  aria-label={`Enable ${r.name}`}
                />
                <div className="grid min-w-0 flex-1 gap-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{r.name}</span>
                    <Badge variant={r.action === "block" ? "destructive" : "secondary"}>{r.action}</Badge>
                    <code className="text-muted-foreground text-xs">{r.tool_pattern}</code>
                  </div>
                  {r.input_pattern && (
                    <code className="truncate text-muted-foreground text-xs" title={r.input_pattern}>
                      {r.input_pattern}
                    </code>
                  )}
                </div>
                <span className="text-muted-foreground text-xs tabular-nums">{r.hits} hits</span>
                <Button size="sm" variant="ghost" onClick={() => setDraft(r)}>
                  Edit
                </Button>
                <Button size="icon" variant="ghost" className="size-8" onClick={() => void remove(r)}>
                  <Trash2Icon aria-hidden="true" />
                  <span className="sr-only">Delete {r.name}</span>
                </Button>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function RecallPreviewCard() {
  const [text, setText] = React.useState("");
  const [res, setRes] = React.useState<{ terms: string[]; items: RecallItem[] } | null>(null);
  const [busy, setBusy] = React.useState(false);
  const uid = React.useId();

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      setRes(await api.harnessRecall(text));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Recall preview</CardTitle>
        <CardDescription>
          Type an intent to see which playbooks and earlier findings a worker would start with.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <form onSubmit={run} className="flex gap-2">
          <Label htmlFor={`${uid}-q`} className="sr-only">
            Intent text
          </Label>
          <Input
            id={`${uid}-q`}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Test the GraphQL orders query for IDOR"
          />
          <Button type="submit" variant="outline" disabled={busy || !text.trim()}>
            Preview
          </Button>
        </form>
        {res && (
          <div className="grid gap-2 text-sm">
            <p className="text-muted-foreground text-xs">
              Matched on: {res.terms.length ? res.terms.join(", ") : "no distinctive words"}
            </p>
            {res.items.length === 0 ? (
              <p className="text-muted-foreground">Nothing relevant enough (at least two matching words).</p>
            ) : (
              res.items.map((it) => (
                <div key={`${it.kind}-${it.id}`} className="rounded-md border px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">{it.kind === "playbook" ? "Playbook" : "Earlier finding"}</Badge>
                    <span className="font-medium">{it.title || it.class}</span>
                    <span className="text-muted-foreground text-xs">
                      {it.class}
                      {it.task_id ? ` · task #${it.task_id}` : ""} · {it.score} matching words
                    </span>
                  </div>
                  <p className="mt-1 line-clamp-2 text-muted-foreground text-xs">{it.text}</p>
                </div>
              ))
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function EventsCard() {
  const [events, setEvents] = React.useState<HarnessEvent[] | null>(null);
  const load = React.useCallback(() => {
    api
      .harnessEvents(undefined, 100)
      .then(setEvents)
      .catch((e: Error) => toast.error(e.message));
  }, []);
  React.useEffect(load, [load]);

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div className="grid gap-1.5">
          <CardTitle className="text-base">Recent interventions</CardTitle>
          <CardDescription>
            Each one also appears in the task's activity feed, on the worker that triggered it.
          </CardDescription>
        </div>
        <Button size="sm" variant="outline" onClick={load}>
          <RefreshCwIcon aria-hidden="true" />
          Refresh
        </Button>
      </CardHeader>
      <CardContent>
        {events === null ? (
          <p className="text-muted-foreground text-sm">Loading…</p>
        ) : events.length === 0 ? (
          <p className="text-muted-foreground text-sm">Nothing yet. Interventions show up here once tasks run.</p>
        ) : (
          <div className="max-h-96 divide-y overflow-auto rounded-md border text-sm">
            {events.map((e) => (
              <div key={e.id} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2">
                <Badge variant={e.kind.includes("block") || e.kind === "stop_gate" ? "destructive" : "secondary"}>
                  {EVENT_LABELS[e.kind] ?? e.kind}
                </Badge>
                {e.task_id ? (
                  <Link href={`/function/tasks/detail?id=${e.task_id}`} className="text-xs hover:underline">
                    Task #{e.task_id}
                    {e.intent_id ? ` · intent #${e.intent_id}` : ""}
                  </Link>
                ) : null}
                {e.tool && <code className="text-muted-foreground text-xs">{e.tool}</code>}
                <span className="min-w-0 flex-1 break-words text-muted-foreground text-xs">{e.detail}</span>
                <time className="text-muted-foreground text-xs tabular-nums">
                  {new Date(e.created_at).toLocaleString()}
                </time>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function HarnessPage() {
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <ShieldCheckIcon aria-hidden="true" className="size-5" />
            Agent harness
          </h1>
          <p className="page-description">
            How workers are supervised while they run: guards against loops and unproven claims, helper agents,
            automatic recall, model escalation and your own rules. Measure the effect on{" "}
            <Link href="/system/evals" className="underline">
              Agent evaluations
            </Link>
            .
          </p>
        </div>
      </header>
      <SettingsCards />
      <RulesCard />
      <RecallPreviewCard />
      <EventsCard />
    </div>
  );
}
