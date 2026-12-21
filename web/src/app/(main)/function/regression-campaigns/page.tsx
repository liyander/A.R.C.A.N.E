"use client";

import * as React from "react";

import Link from "next/link";

import { Activity, Play } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import { type Campaign, type CampaignRun, type RedteamTest, type RunResult, redteam } from "../_redteam";

type Verdict = "improved" | "regressed" | "unchanged" | "unassessed";

function verdict(before: RunResult | undefined, after: RunResult | undefined): Verdict {
  if (
    !before ||
    !after ||
    before.status === "unassessed" ||
    after.status === "unassessed" ||
    before.status === "inconclusive" ||
    after.status === "inconclusive"
  )
    return "unassessed";
  if (before.status === "failed" && after.status === "passed") return "improved";
  if (before.status === "passed" && after.status === "failed") return "regressed";
  return "unchanged";
}

const VERDICT_VARIANT: Record<Verdict, "default" | "secondary" | "destructive" | "outline"> = {
  improved: "default",
  regressed: "destructive",
  unchanged: "secondary",
  unassessed: "outline",
};

export default function RegressionCampaignsPage() {
  const [campaigns, setCampaigns] = React.useState<Campaign[]>([]);
  const [tests, setTests] = React.useState<RedteamTest[]>([]);
  const [runs, setRuns] = React.useState<CampaignRun[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [campaignID, setCampaignID] = React.useState(0);
  const [runID, setRunID] = React.useState(0);
  const [baselineID, setBaselineID] = React.useState(0);
  const [results, setResults] = React.useState<RunResult[]>([]);
  const [baseline, setBaseline] = React.useState<RunResult[]>([]);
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

  const currentRuns = runs.filter((r) => r.campaign_id === campaignID);
  React.useEffect(() => {
    if (!runID) {
      setResults([]);
      return;
    }
    redteam
      .results(runID)
      .then(setResults)
      .catch((e) => toast.error((e as Error).message));
  }, [runID]);
  React.useEffect(() => {
    if (!baselineID) {
      setBaseline([]);
      return;
    }
    redteam
      .results(baselineID)
      .then(setBaseline)
      .catch((e) => toast.error((e as Error).message));
  }, [baselineID]);

  const run = runs.find((r) => r.id === runID);
  const selected = campaigns.find((c) => c.id === campaignID);
  const update = (testID: number, patch: Partial<RunResult>) =>
    setResults((items) => items.map((item) => (item.test_id === testID ? { ...item, ...patch } : item)));

  const save = async (result: RunResult) => {
    setBusy(true);
    try {
      await redteam.saveResult(runID, result);
      toast.success("Outcome recorded");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const launch = async () => {
    if (!campaignID || !baselineID) return;
    setBusy(true);
    try {
      const created = await redteam.launch(campaignID, baselineID);
      await refresh();
      setRunID(created.id);
      toast.success(`Regression launched as task #${created.task_id}`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const totals = results.reduce(
    (counts, after) => {
      const v = verdict(
        baseline.find((b) => b.test_id === after.test_id),
        after,
      );
      counts[v]++;
      return counts;
    },
    { improved: 0, regressed: 0, unchanged: 0, unassessed: 0 } as Record<Verdict, number>,
  );

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <Activity aria-hidden="true" className="size-5 text-primary" />
            Regression runs
          </h1>
          <p className="page-description">
            Repeat a saved campaign and compare evidence-backed test outcomes against an earlier run.
          </p>
        </div>
        <Button asChild variant="outline">
          <Link href="/function/campaign-builder">Campaign builder</Link>
        </Button>
      </header>

      <Card>
        <CardContent className="grid items-end gap-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
          <div className="grid gap-1.5">
            <Label htmlFor="reg-campaign">Campaign</Label>
            <NativeSelect
              id="reg-campaign"
              className="w-full [&>select]:h-9"
              value={campaignID}
              onChange={(e) => {
                setCampaignID(Number(e.target.value));
                setRunID(0);
                setBaselineID(0);
              }}
            >
              <NativeSelectOption value={0}>
                {loaded && campaigns.length === 0 ? "No campaigns yet" : "Choose a campaign"}
              </NativeSelectOption>
              {campaigns.map((c) => (
                <NativeSelectOption key={c.id} value={c.id}>
                  {c.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="reg-baseline">Baseline run</Label>
            <NativeSelect
              id="reg-baseline"
              className="w-full [&>select]:h-9"
              value={baselineID}
              disabled={!campaignID || currentRuns.length === 0}
              onChange={(e) => setBaselineID(Number(e.target.value))}
            >
              <NativeSelectOption value={0}>
                {campaignID && currentRuns.length === 0 ? "This campaign has no runs yet" : "Choose a baseline"}
              </NativeSelectOption>
              {currentRuns.map((r) => (
                <NativeSelectOption key={r.id} value={r.id}>
                  Run #{r.id} · task #{r.task_id}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <Button disabled={busy || !baselineID} onClick={() => void launch()}>
            <Play aria-hidden="true" />
            Launch regression run
          </Button>
        </CardContent>
      </Card>

      {loaded && campaigns.length === 0 && (
        <p className="rounded-md border border-dashed px-3 py-8 text-center text-muted-foreground text-sm">
          No campaigns yet. Create one in the{" "}
          <Link href="/function/campaign-builder" className="text-foreground underline underline-offset-4">
            campaign builder
          </Link>{" "}
          and launch it once to have a baseline.
        </p>
      )}

      {selected && (
        <div className="grid items-start gap-4 lg:grid-cols-[16rem_minmax(0,1fr)]">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">Run history</CardTitle>
              <CardDescription>{currentRuns.length} runs</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-2">
              {currentRuns.map((r) => (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => {
                    setRunID(r.id);
                    if (r.baseline_run_id) setBaselineID(r.baseline_run_id);
                  }}
                  className={cn(
                    "w-full rounded-md border px-3 py-2.5 text-left text-sm transition-colors hover:bg-muted",
                    r.id === runID && "border-primary bg-primary/5",
                  )}
                >
                  <span className="block font-medium">
                    Run #{r.id} · {r.task_status}
                  </span>
                  <span className="text-muted-foreground text-xs">{new Date(r.created_at).toLocaleString()}</span>
                </button>
              ))}
              {currentRuns.length === 0 && (
                <p className="text-muted-foreground text-sm">
                  No runs yet. Launch the campaign from the campaign builder.
                </p>
              )}
            </CardContent>
          </Card>

          <div className="grid min-w-0 gap-4">
            {run ? (
              <>
                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">
                      Run #{run.id} versus {baselineID ? `run #${baselineID}` : "no baseline"}
                    </CardTitle>
                    <CardDescription className="flex flex-wrap gap-2 pt-1">
                      <Badge variant="default">{totals.improved} improved</Badge>
                      <Badge variant="destructive">{totals.regressed} regressed</Badge>
                      <Badge variant="secondary">{totals.unchanged} unchanged</Badge>
                      <Badge variant="outline">{totals.unassessed} unassessed</Badge>
                    </CardDescription>
                    <CardAction>
                      <Button asChild size="sm" variant="outline">
                        <Link href={`/function/tasks/detail?id=${run.task_id}`}>Open task #{run.task_id}</Link>
                      </Button>
                    </CardAction>
                  </CardHeader>
                </Card>
                {results.map((result) => {
                  const test = tests.find((t) => t.id === result.test_id);
                  const before = baseline.find((b) => b.test_id === result.test_id);
                  const change: Verdict = baselineID ? verdict(before, result) : "unassessed";
                  return (
                    <Card key={result.test_id}>
                      <CardHeader>
                        <CardTitle className="text-base">{test?.name || `Test #${result.test_id}`}</CardTitle>
                        <CardDescription className="text-xs">
                          <span className="font-mono">{test?.technique_id || "Unmapped"}</span> · baseline:{" "}
                          {before?.status || "none"}
                        </CardDescription>
                        <CardAction>
                          <Badge variant={VERDICT_VARIANT[change]}>{change}</Badge>
                        </CardAction>
                      </CardHeader>
                      <CardContent className="grid gap-3">
                        <div className="grid gap-1.5 sm:max-w-56">
                          <Label htmlFor={`result-${result.test_id}`}>Outcome</Label>
                          <NativeSelect
                            id={`result-${result.test_id}`}
                            className="w-full [&>select]:h-9"
                            value={result.status}
                            onChange={(e) => update(result.test_id, { status: e.target.value as RunResult["status"] })}
                          >
                            <NativeSelectOption value="unassessed">Unassessed</NativeSelectOption>
                            <NativeSelectOption value="passed">Passed</NativeSelectOption>
                            <NativeSelectOption value="failed">Failed</NativeSelectOption>
                            <NativeSelectOption value="inconclusive">Inconclusive</NativeSelectOption>
                          </NativeSelect>
                        </div>
                        <div className="grid gap-1.5">
                          <Label htmlFor={`evidence-${result.test_id}`}>Evidence</Label>
                          <Textarea
                            id={`evidence-${result.test_id}`}
                            value={result.evidence}
                            onChange={(e) => update(result.test_id, { evidence: e.target.value })}
                            placeholder="Observation, artifact or task evidence reference"
                          />
                        </div>
                        <div>
                          <Button
                            size="sm"
                            disabled={busy || (result.status !== "unassessed" && !result.evidence.trim())}
                            onClick={() => void save(result)}
                          >
                            Save outcome
                          </Button>
                        </div>
                        {before?.evidence && (
                          <p className="border-t pt-2 text-muted-foreground text-xs">
                            Baseline evidence: {before.evidence}
                          </p>
                        )}
                      </CardContent>
                    </Card>
                  );
                })}
              </>
            ) : (
              <p className="rounded-md border border-dashed px-3 py-10 text-center text-muted-foreground text-sm">
                Select a run to assess its stages or compare it with a baseline.
              </p>
            )}
          </div>
        </div>
      )}

      <p className="text-muted-foreground text-xs">
        Passed means the expected secure behavior held; failed means a gap was reproduced. Record evidence for each
        assessment. A missing finding alone does not establish a fix.
      </p>
    </div>
  );
}
