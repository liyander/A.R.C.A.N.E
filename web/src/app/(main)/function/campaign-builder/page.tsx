"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDown, ArrowUp, Milestone, Play, Plus, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import { type Campaign, type CampaignRun, type RedteamTest, redteam } from "../_redteam";

const blank = (): Campaign => ({ id: 0, name: "", objective: "", targets: [], test_ids: [] });
const lines = (value: string) =>
  value
    .split("\n")
    .map((x) => x.trim())
    .filter(Boolean);

const RISK_VARIANT: Record<string, "secondary" | "outline" | "destructive"> = {
  low: "outline",
  medium: "secondary",
  high: "destructive",
};

export default function CampaignBuilderPage() {
  const [campaigns, setCampaigns] = React.useState<Campaign[]>([]);
  const [tests, setTests] = React.useState<RedteamTest[]>([]);
  const [runs, setRuns] = React.useState<CampaignRun[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [draft, setDraft] = React.useState<Campaign>(blank);
  const [targets, setTargets] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const refresh = React.useCallback(async () => {
    try {
      const [c, t, r] = await Promise.all([redteam.campaigns(), redteam.tests(), redteam.runs()]);
      setCampaigns(c);
      setTests(t);
      setRuns(r);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoaded(true);
    }
  }, []);
  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const select = (campaign: Campaign) => {
    setDraft({ ...campaign, test_ids: [...campaign.test_ids] });
    setTargets(campaign.targets.join("\n"));
  };
  const reset = () => {
    setDraft(blank());
    setTargets("");
  };

  const save = async () => {
    setBusy(true);
    try {
      const saved = await redteam.saveCampaign({ ...draft, targets: lines(targets) });
      select(saved);
      await refresh();
      toast.success("Campaign saved");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: number) => {
    if (!window.confirm("Delete this campaign and its run records? Linked tasks remain in the task list.")) return;
    try {
      await redteam.deleteCampaign(id);
      if (draft.id === id) reset();
      await refresh();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const launch = async () => {
    setBusy(true);
    try {
      const run = await redteam.launch(draft.id);
      await refresh();
      toast.success(`Campaign launched as task #${run.task_id}`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const move = (index: number, direction: number) =>
    setDraft((c) => {
      const ids = [...c.test_ids];
      const other = index + direction;
      if (other < 0 || other >= ids.length) return c;
      [ids[index], ids[other]] = [ids[other], ids[index]];
      return { ...c, test_ids: ids };
    });

  const currentRuns = runs.filter((run) => run.campaign_id === draft.id);
  const available = tests.filter((t) => !draft.test_ids.includes(t.id));
  const saved = campaigns.find((c) => c.id === draft.id);
  const unsaved = !saved || JSON.stringify(saved) !== JSON.stringify({ ...draft, targets: lines(targets) });

  // What still blocks saving, in the order the form asks for it.
  const missing = [
    !draft.name.trim() && "a name",
    !draft.objective.trim() && "an objective",
    lines(targets).length === 0 && "at least one target",
    draft.test_ids.length === 0 && "at least one stage",
  ].filter(Boolean) as string[];

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Milestone aria-hidden="true" className="size-5 text-primary" />
            Campaign builder
          </h1>
          <p className="page-description">
            Arrange reusable tests into stages and launch an agent task with the approved targets enforced by engagement
            rules.
          </p>
        </div>
        <div className="flex gap-2">
          <Button asChild variant="outline">
            <Link href="/function/test-library">Test library</Link>
          </Button>
          <Button asChild variant="outline">
            <Link href="/function/regression-campaigns">Regression runs</Link>
          </Button>
        </div>
      </header>

      <div className="grid items-start gap-4 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Campaigns</CardTitle>
            <CardDescription>{campaigns.length} saved</CardDescription>
            <CardAction>
              <Button size="sm" variant="outline" onClick={reset}>
                <Plus aria-hidden="true" />
                New
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="grid gap-2">
            {campaigns.map((c) => (
              <button
                type="button"
                key={c.id}
                onClick={() => select(c)}
                className={cn(
                  "w-full rounded-md border px-3 py-2.5 text-left text-sm transition-colors hover:bg-muted",
                  draft.id === c.id && "border-primary bg-primary/5",
                )}
              >
                <span className="block truncate font-medium">{c.name}</span>
                <span className="text-muted-foreground text-xs">
                  {c.test_ids.length} {c.test_ids.length === 1 ? "stage" : "stages"} · {c.targets.length}{" "}
                  {c.targets.length === 1 ? "target" : "targets"}
                </span>
              </button>
            ))}
            {loaded && campaigns.length === 0 && (
              <p className="rounded-md border border-dashed px-3 py-6 text-center text-muted-foreground text-sm">
                {tests.length === 0 ? (
                  <>
                    Campaigns are built from reusable tests.{" "}
                    <Link href="/function/test-library" className="text-foreground underline underline-offset-4">
                      Add a test
                    </Link>{" "}
                    first.
                  </>
                ) : (
                  "No campaigns yet. Fill in the form to create one."
                )}
              </p>
            )}
          </CardContent>
        </Card>

        <div className="grid min-w-0 gap-4">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{draft.id ? `Campaign #${draft.id}` : "New campaign"}</CardTitle>
              <CardDescription>{draft.id ? (unsaved ? "Unsaved changes" : "Saved") : "Not saved yet"}</CardDescription>
              {draft.id > 0 && (
                <CardAction>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label="Delete campaign"
                    onClick={() => void remove(draft.id)}
                  >
                    <Trash2 aria-hidden="true" />
                  </Button>
                </CardAction>
              )}
            </CardHeader>
            <CardContent className="grid gap-5">
              <div className="grid gap-1.5">
                <Label htmlFor="campaign-name">Name</Label>
                <Input
                  id="campaign-name"
                  value={draft.name}
                  onChange={(e) => setDraft((c) => ({ ...c, name: e.target.value }))}
                  placeholder="Quarterly external perimeter"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="campaign-objective">Objective</Label>
                <Textarea
                  id="campaign-objective"
                  value={draft.objective}
                  onChange={(e) => setDraft((c) => ({ ...c, objective: e.target.value }))}
                  placeholder="What this campaign should show, for example that the login hardening from Q3 still holds."
                  className="min-h-20"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="campaign-targets">Approved targets, one per line</Label>
                <Textarea
                  id="campaign-targets"
                  className="min-h-24 font-mono text-sm"
                  value={targets}
                  onChange={(e) => setTargets(e.target.value)}
                  placeholder="example.com"
                />
                <p className="text-muted-foreground text-xs">
                  Task tools are restricted to these targets when the campaign runs.
                </p>
              </div>

              <div className="grid gap-2">
                <div className="flex flex-wrap items-end justify-between gap-2">
                  <Label htmlFor="add-test">Stages</Label>
                  <span className="text-muted-foreground text-xs">Run in this order</span>
                </div>
                {draft.test_ids.length === 0 ? (
                  <p className="rounded-md border border-dashed px-3 py-4 text-center text-muted-foreground text-sm">
                    No stages yet.
                  </p>
                ) : (
                  <ol className="grid gap-2">
                    {draft.test_ids.map((id, index) => {
                      const test = tests.find((t) => t.id === id);
                      return (
                        <li
                          key={`${id}-${index}`}
                          className="flex items-center gap-3 rounded-md border px-2 py-2 text-sm"
                        >
                          <span className="grid size-7 shrink-0 place-items-center rounded bg-muted font-mono text-xs">
                            {index + 1}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="truncate font-medium">{test?.name || `Test #${id}`}</div>
                            <div className="flex items-center gap-2 text-muted-foreground text-xs">
                              <span className="font-mono">{test?.technique_id || "Unmapped"}</span>
                              {test?.risk && (
                                <Badge variant={RISK_VARIANT[test.risk] ?? "outline"} className="text-[10px]">
                                  {test.risk} risk
                                </Badge>
                              )}
                            </div>
                          </div>
                          <div className="flex shrink-0">
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-8"
                              aria-label={`Move stage ${index + 1} up`}
                              disabled={index === 0}
                              onClick={() => move(index, -1)}
                            >
                              <ArrowUp aria-hidden="true" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-8"
                              aria-label={`Move stage ${index + 1} down`}
                              disabled={index === draft.test_ids.length - 1}
                              onClick={() => move(index, 1)}
                            >
                              <ArrowDown aria-hidden="true" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon"
                              className="size-8"
                              aria-label={`Remove stage ${index + 1}`}
                              onClick={() =>
                                setDraft((c) => ({ ...c, test_ids: c.test_ids.filter((_, i) => i !== index) }))
                              }
                            >
                              <Trash2 aria-hidden="true" />
                            </Button>
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                )}
                {tests.length === 0 ? (
                  <p className="text-muted-foreground text-xs">
                    The{" "}
                    <Link href="/function/test-library" className="text-foreground underline underline-offset-4">
                      test library
                    </Link>{" "}
                    is empty. Add a test there to use it as a stage.
                  </p>
                ) : (
                  <NativeSelect
                    id="add-test"
                    className="w-full [&>select]:h-9"
                    value=""
                    disabled={available.length === 0}
                    onChange={(e) => {
                      const id = Number(e.target.value);
                      if (id) setDraft((c) => ({ ...c, test_ids: [...c.test_ids, id] }));
                    }}
                  >
                    <NativeSelectOption value="">
                      {available.length === 0 ? "Every test is already a stage" : "Add a stage from the test library…"}
                    </NativeSelectOption>
                    {available.map((t) => (
                      <NativeSelectOption key={t.id} value={t.id}>
                        {t.name}
                        {t.technique_id ? ` (${t.technique_id})` : ""}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                )}
              </div>

              <div className="grid gap-2 border-t pt-4">
                <div className="flex flex-wrap gap-2">
                  <Button disabled={busy || missing.length > 0 || !unsaved} onClick={() => void save()}>
                    {busy ? "Working…" : "Save campaign"}
                  </Button>
                  <Button variant="secondary" disabled={busy || !draft.id || unsaved} onClick={() => void launch()}>
                    <Play aria-hidden="true" />
                    Launch
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  {missing.length > 0
                    ? `To save, add ${missing.join(", ")}.`
                    : draft.id && unsaved
                      ? "Save your changes before launching."
                      : "Launching starts an agent task. Assess each stage's outcome on Regression runs."}
                </p>
              </div>
            </CardContent>
          </Card>

          {draft.id > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Runs</CardTitle>
                <CardDescription>Each launch is a task.</CardDescription>
              </CardHeader>
              <CardContent className="grid gap-2">
                {currentRuns.map((run) => (
                  <div
                    key={run.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
                  >
                    <div>
                      <span className="font-medium">Run #{run.id}</span>
                      <span className="ml-2 text-muted-foreground">
                        {run.task_status} · {new Date(run.created_at).toLocaleString()}
                      </span>
                    </div>
                    <Button asChild size="sm" variant="outline">
                      <Link href={`/function/tasks/detail?id=${run.task_id}`}>Open task</Link>
                    </Button>
                  </div>
                ))}
                {currentRuns.length === 0 && <p className="text-muted-foreground text-sm">No runs yet.</p>}
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
