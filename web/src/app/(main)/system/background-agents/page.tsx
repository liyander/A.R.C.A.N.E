"use client";

import * as React from "react";

import Link from "next/link";

import { BotIcon, CheckIcon, PlayIcon, RefreshCwIcon, SaveIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { type AgentJob, type AgentJobKind, api, type HarnessConfig, type PlaybookDraft } from "@/lib/api";

const KIND_LABEL: Record<AgentJobKind, string> = {
  verify: "Second opinion",
  lessons: "Lessons",
  playbook: "Playbook draft",
  poc: "PoC script",
};

function verdictVariant(j: AgentJob): "default" | "secondary" | "destructive" | "outline" {
  if (j.status === "failed") return "destructive";
  if (j.status === "running") return "outline";
  if (j.verdict === "disputed") return "destructive";
  if (j.verdict === "confirmed" || j.verdict === "reproduced") return "default";
  if (j.verdict === "not_reproduced") return "destructive";
  return "secondary";
}

function subjectLink(j: AgentJob) {
  if (j.kind === "lessons") {
    return (
      <Link href={`/function/tasks/detail?id=${j.subject_id}`} className="underline">
        Task {j.subject_id}
      </Link>
    );
  }
  return (
    <Link href={`/function/findings/detail?id=${j.subject_id}`} className="underline">
      Finding #{j.subject_id}
    </Link>
  );
}

function Toggle(props: {
  id: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-start gap-3">
      <Switch id={props.id} checked={props.checked} onCheckedChange={props.onChange} className="mt-0.5" />
      <Label htmlFor={props.id} className="grid gap-0.5 font-normal">
        <span className="font-medium">{props.title}</span>
        <span className="text-muted-foreground text-xs leading-relaxed">{props.children}</span>
      </Label>
    </div>
  );
}

function SwitchesCard() {
  const [cfg, setCfg] = React.useState<HarnessConfig | null>(null);
  const [saved, setSaved] = React.useState("");
  const uid = React.useId();

  React.useEffect(() => {
    api
      .harnessConfig()
      .then((r) => {
        setCfg(r.config);
        setSaved(JSON.stringify(r.config));
      })
      .catch((e: Error) => toast.error(e.message));
  }, []);

  if (!cfg) return null;
  const set = (p: Partial<HarnessConfig>) => setCfg((c) => (c ? { ...c, ...p } : c));
  const dirty = JSON.stringify(cfg) !== saved;

  async function save() {
    if (!cfg) return;
    try {
      const r = await api.setHarnessConfig({
        auto_verify: cfg.auto_verify,
        verify_severity: cfg.verify_severity,
        auto_lessons: cfg.auto_lessons,
        auto_playbooks: cfg.auto_playbooks,
        max_background_jobs: cfg.max_background_jobs,
      });
      setCfg(r.config);
      setSaved(JSON.stringify(r.config));
      toast.success("Saved. Only findings and tasks from now on are picked up.");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Run automatically</CardTitle>
        <CardDescription>
          Each switch starts LLM runs on its own, checked every 30 seconds. Turning one on does not go back over
          existing findings or tasks; start those by hand below.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4 lg:grid-cols-2">
        <div className="grid gap-4">
          <Toggle
            id={`${uid}-v`}
            checked={cfg.auto_verify}
            onChange={(v) => set({ auto_verify: v })}
            title="Second opinion on new findings"
          >
            The Verifier replays each new finding independently and records confirmed, disputed or inconclusive next to
            it. The finding itself is not changed.
          </Toggle>
          {cfg.auto_verify && (
            <div className="ml-12 grid max-w-xs gap-1.5">
              <Label htmlFor={`${uid}-sev`} className="font-normal text-muted-foreground text-sm">
                Check findings of at least
              </Label>
              <NativeSelect
                id={`${uid}-sev`}
                className="w-full [&>select]:h-9"
                value={cfg.verify_severity}
                onChange={(e) => set({ verify_severity: e.target.value as HarnessConfig["verify_severity"] })}
              >
                <NativeSelectOption value="critical">Critical</NativeSelectOption>
                <NativeSelectOption value="high">High</NativeSelectOption>
                <NativeSelectOption value="medium">Medium</NativeSelectOption>
                <NativeSelectOption value="low">Low</NativeSelectOption>
              </NativeSelect>
            </div>
          )}
          <Toggle
            id={`${uid}-l`}
            checked={cfg.auto_lessons}
            onChange={(v) => set({ auto_lessons: v })}
            title="Lessons from finished tasks"
          >
            The Curator reads how each finished task went (dead ends, WAF behaviour, what worked) and saves durable
            notes to{" "}
            <Link href="/function/memory" className="underline">
              target memory
            </Link>
            , so the next task on the same host starts with them.
          </Toggle>
        </div>
        <div className="grid content-start gap-4">
          <Toggle
            id={`${uid}-p`}
            checked={cfg.auto_playbooks}
            onChange={(v) => set({ auto_playbooks: v })}
            title="Playbook drafts from confirmed findings"
          >
            The Curator writes a reusable method from each confirmed finding (confirmed by you or by the Verifier).
            Drafts wait below for approval before agents can use them.
          </Toggle>
          <div className="grid max-w-xs gap-1.5">
            <Label htmlFor={`${uid}-max`}>Background runs at once</Label>
            <Input
              id={`${uid}-max`}
              type="number"
              min={1}
              max={10}
              value={cfg.max_background_jobs}
              onChange={(e) => set({ max_background_jobs: Number(e.target.value) })}
            />
          </div>
          <div>
            <Button onClick={() => void save()} disabled={!dirty}>
              <SaveIcon aria-hidden="true" />
              Save
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function JobsCard({ refreshKey, onChange }: { refreshKey: number; onChange: () => void }) {
  const [jobs, setJobs] = React.useState<AgentJob[] | null>(null);
  const [kind, setKind] = React.useState<AgentJobKind>("verify");
  const [subject, setSubject] = React.useState("");
  const [open, setOpen] = React.useState<number | null>(null);
  const uid = React.useId();

  const load = React.useCallback(() => {
    api
      .agentJobs(undefined, undefined, 100)
      .then((r) => setJobs(r.jobs ?? []))
      .catch((e: Error) => toast.error(e.message));
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey triggers a reload
  React.useEffect(load, [load, refreshKey]);
  React.useEffect(() => {
    if (!jobs?.some((j) => j.status === "running")) return;
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [jobs, load]);

  async function start(e: React.FormEvent) {
    e.preventDefault();
    const id = Number(subject);
    if (!id) return;
    try {
      await api.startAgentJob(kind, id);
      toast.success("Started.");
      setSubject("");
      load();
      onChange();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Runs</CardTitle>
        <CardDescription>Every background run has its own conversation, so you can read what it did.</CardDescription>
        <CardAction>
          <Button variant="ghost" size="icon" onClick={load} aria-label="Refresh">
            <RefreshCwIcon aria-hidden="true" />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="grid gap-4">
        <form onSubmit={start} className="flex flex-wrap items-end gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-kind`}>Run</Label>
            <NativeSelect
              id={`${uid}-kind`}
              className="w-56 [&>select]:h-9"
              value={kind}
              onChange={(e) => setKind(e.target.value as AgentJobKind)}
            >
              <NativeSelectOption value="verify">Second opinion on a finding</NativeSelectOption>
              <NativeSelectOption value="playbook">Playbook from a finding</NativeSelectOption>
              <NativeSelectOption value="lessons">Lessons from a task</NativeSelectOption>
              <NativeSelectOption value="poc">PoC script for a finding</NativeSelectOption>
            </NativeSelect>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-sub`}>{kind === "lessons" ? "Task id" : "Finding id"}</Label>
            <Input
              id={`${uid}-sub`}
              inputMode="numeric"
              className="w-32"
              value={subject}
              onChange={(e) => setSubject(e.target.value.replace(/\D/g, ""))}
            />
          </div>
          <Button type="submit" disabled={!subject}>
            <PlayIcon aria-hidden="true" />
            Start
          </Button>
        </form>
        {jobs === null ? (
          <p className="text-muted-foreground text-sm">Loading…</p>
        ) : jobs.length === 0 ? (
          <p className="text-muted-foreground text-sm">No runs yet.</p>
        ) : (
          <div className="divide-y rounded-md border">
            {jobs.map((j) => (
              <div key={j.id} className="grid gap-1 px-3 py-2 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">{KIND_LABEL[j.kind] ?? j.kind}</Badge>
                  {subjectLink(j)}
                  <Badge variant={verdictVariant(j)}>{j.status === "done" ? j.verdict || "done" : j.status}</Badge>
                  <span className="min-w-0 flex-1 truncate text-muted-foreground">{j.summary || j.error}</span>
                  {j.conversation_id ? (
                    <Link href={`/chat?c=${j.conversation_id}`} className="text-xs underline">
                      Conversation
                    </Link>
                  ) : null}
                  {j.detail ? (
                    <Button variant="ghost" size="sm" onClick={() => setOpen(open === j.id ? null : j.id)}>
                      {open === j.id ? "Hide evidence" : "Evidence"}
                    </Button>
                  ) : null}
                  <time className="text-muted-foreground text-xs tabular-nums">
                    {new Date(j.created_at).toLocaleString()}
                  </time>
                </div>
                <p className="text-muted-foreground text-xs">Started by {j.created_by}</p>
                {open === j.id && j.detail ? (
                  <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 text-xs">
                    {j.detail}
                  </pre>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function DraftsCard({ refreshKey }: { refreshKey: number }) {
  const [drafts, setDrafts] = React.useState<PlaybookDraft[] | null>(null);
  const [open, setOpen] = React.useState<number | null>(null);
  const [edit, setEdit] = React.useState<{ title: string; steps: string }>({ title: "", steps: "" });

  const load = React.useCallback(() => {
    api
      .playbookDrafts()
      .then(setDrafts)
      .catch((e: Error) => toast.error(e.message));
  }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey triggers a reload
  React.useEffect(load, [load, refreshKey]);

  function toggle(d: PlaybookDraft) {
    if (open === d.id) {
      setOpen(null);
      return;
    }
    setOpen(d.id);
    setEdit({ title: d.title, steps: d.steps });
  }

  async function approve(d: PlaybookDraft) {
    try {
      const changed = open === d.id ? edit : undefined;
      await api.approvePlaybookDraft(d.id, changed);
      toast.success("Published to Playbooks.");
      setOpen(null);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function discard(d: PlaybookDraft) {
    if (!window.confirm(`Discard the draft "${d.title}"?`)) return;
    try {
      await api.deletePlaybookDraft(d.id);
      load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Playbook drafts</CardTitle>
        <CardDescription>
          Agents do not see a draft until you approve it. Approved drafts move to{" "}
          <Link href="/function/playbooks" className="underline">
            Playbooks
          </Link>
          .
        </CardDescription>
      </CardHeader>
      <CardContent>
        {drafts === null ? (
          <p className="text-muted-foreground text-sm">Loading…</p>
        ) : drafts.length === 0 ? (
          <p className="text-muted-foreground text-sm">No drafts waiting.</p>
        ) : (
          <div className="divide-y rounded-md border">
            {drafts.map((d) => (
              <div key={d.id} className="grid gap-2 px-3 py-2 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    className="min-w-0 flex-1 truncate text-left font-medium"
                    onClick={() => toggle(d)}
                  >
                    {d.title}
                  </button>
                  {d.vulnclass && <Badge variant="outline">{d.vulnclass}</Badge>}
                  {d.finding_id ? (
                    <Link href={`/function/findings/detail?id=${d.finding_id}`} className="text-xs underline">
                      Finding #{d.finding_id}
                    </Link>
                  ) : null}
                  <Button size="sm" onClick={() => void approve(d)}>
                    <CheckIcon aria-hidden="true" />
                    Approve
                  </Button>
                  <Button size="icon" variant="ghost" aria-label="Discard" onClick={() => void discard(d)}>
                    <Trash2Icon aria-hidden="true" />
                  </Button>
                </div>
                {open === d.id && (
                  <div className="grid gap-2">
                    {d.when_to_use && <p className="text-muted-foreground text-xs">When to use: {d.when_to_use}</p>}
                    <Input
                      aria-label="Title"
                      value={edit.title}
                      onChange={(e) => setEdit((x) => ({ ...x, title: e.target.value }))}
                    />
                    <textarea
                      aria-label="Steps"
                      className="min-h-60 rounded-md border bg-transparent p-2 font-mono text-xs"
                      value={edit.steps}
                      onChange={(e) => setEdit((x) => ({ ...x, steps: e.target.value }))}
                    />
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function BackgroundAgentsPage() {
  const [key, setKey] = React.useState(0);
  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header>
        <h1 className="page-title flex items-center gap-2">
          <BotIcon aria-hidden="true" className="size-5" />
          Background agents
        </h1>
        <p className="page-description">
          Agents that work after the fact: a Verifier that gives findings a second opinion, and a Curator that turns
          finished tasks into target memory and confirmed findings into playbooks. The chat agent can start and manage
          all of this too.
        </p>
      </header>
      <SwitchesCard />
      <JobsCard refreshKey={key} onChange={() => setKey((k) => k + 1)} />
      <DraftsCard refreshKey={key} />
    </div>
  );
}
