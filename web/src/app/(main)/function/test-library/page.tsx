"use client";

import * as React from "react";

import Link from "next/link";

import { BookOpenCheck, Plus, Search, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import { type RedteamTest, redteam } from "../_redteam";

const empty = (): RedteamTest => ({
  id: 0,
  name: "",
  technique_id: "",
  objective: "",
  procedure: "",
  expected_result: "",
  cleanup: "",
  risk: "low",
});

const RISK_VARIANT: Record<string, "secondary" | "outline" | "destructive"> = {
  low: "outline",
  medium: "secondary",
  high: "destructive",
};

export default function TestLibraryPage() {
  const [tests, setTests] = React.useState<RedteamTest[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [draft, setDraft] = React.useState<RedteamTest>(empty);
  const [busy, setBusy] = React.useState(false);
  const [filter, setFilter] = React.useState("");

  const refresh = React.useCallback(
    () =>
      redteam
        .tests()
        .then(setTests)
        .catch((e) => toast.error((e as Error).message))
        .finally(() => setLoaded(true)),
    [],
  );
  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const save = async () => {
    setBusy(true);
    try {
      await redteam.saveTest(draft);
      setDraft(empty());
      await refresh();
      toast.success("Test saved");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (id: number) => {
    if (!window.confirm("Delete this test? Tests used by campaigns or runs cannot be deleted.")) return;
    try {
      await redteam.deleteTest(id);
      if (draft.id === id) setDraft(empty());
      await refresh();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const visible = tests.filter((t) =>
    `${t.name} ${t.technique_id} ${t.objective}`.toLowerCase().includes(filter.toLowerCase()),
  );
  const field = (key: keyof RedteamTest, value: string) => setDraft((d) => ({ ...d, [key]: value }));
  const missing = [!draft.name.trim() && "a name", !draft.procedure.trim() && "a procedure"].filter(
    Boolean,
  ) as string[];

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <BookOpenCheck aria-hidden="true" className="size-5 text-primary" />
            Reusable test library
          </h1>
          <p className="page-description">
            Write repeatable procedures with expected results and cleanup, then add them to staged campaigns.
          </p>
        </div>
        <Button asChild variant="outline">
          <Link href="/function/campaign-builder">Campaign builder</Link>
        </Button>
      </header>

      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(22rem,0.9fr)]">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Tests</CardTitle>
            <CardDescription>{tests.length} in the library</CardDescription>
            <CardAction>
              <Button size="sm" variant="outline" onClick={() => setDraft(empty())}>
                <Plus aria-hidden="true" />
                New
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="grid gap-3">
            <div className="relative">
              <Search
                aria-hidden="true"
                className="-translate-y-1/2 pointer-events-none absolute top-1/2 left-2.5 size-4 text-muted-foreground"
              />
              <Input
                aria-label="Search tests"
                placeholder="Search tests or ATT&CK IDs"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                className="pl-8"
              />
            </div>
            <div className="grid max-h-[64vh] gap-2 overflow-auto">
              {visible.map((test) => (
                <div
                  key={test.id}
                  className={cn(
                    "flex items-start gap-2 rounded-md border px-3 py-2.5 transition-colors hover:bg-muted",
                    draft.id === test.id && "border-primary bg-primary/5",
                  )}
                >
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => setDraft({ ...test })}>
                    <span className="block truncate font-medium text-sm">{test.name}</span>
                    <span className="mt-1 flex items-center gap-2 text-muted-foreground text-xs">
                      <span className="font-mono">{test.technique_id || "Unmapped"}</span>
                      <Badge variant={RISK_VARIANT[test.risk] ?? "outline"} className="text-[10px]">
                        {test.risk} risk
                      </Badge>
                    </span>
                  </button>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-8"
                    aria-label={`Delete ${test.name}`}
                    onClick={() => void remove(test.id)}
                  >
                    <Trash2 aria-hidden="true" />
                  </Button>
                </div>
              ))}
              {loaded && visible.length === 0 && (
                <p className="rounded-md border border-dashed px-3 py-6 text-center text-muted-foreground text-sm">
                  {tests.length === 0 ? "No tests yet. Write the first one in the form." : "No tests match the search."}
                </p>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{draft.id ? `Edit test #${draft.id}` : "New test"}</CardTitle>
            <CardDescription>Only test systems you are authorized to test.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-5">
            <div className="grid gap-1.5">
              <Label htmlFor="test-name">Name</Label>
              <Input
                id="test-name"
                value={draft.name}
                onChange={(e) => field("name", e.target.value)}
                placeholder="Password spraying is rate-limited"
              />
            </div>
            <div className="grid gap-5 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor="technique">ATT&CK technique ID</Label>
                <Input
                  id="technique"
                  placeholder="T1110.003"
                  className="font-mono"
                  value={draft.technique_id}
                  onChange={(e) => field("technique_id", e.target.value)}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="risk">Risk</Label>
                <NativeSelect
                  id="risk"
                  className="w-full [&>select]:h-9"
                  value={draft.risk}
                  onChange={(e) => field("risk", e.target.value)}
                >
                  <NativeSelectOption value="low">Low</NativeSelectOption>
                  <NativeSelectOption value="medium">Medium</NativeSelectOption>
                  <NativeSelectOption value="high">High</NativeSelectOption>
                </NativeSelect>
              </div>
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="objective">Objective</Label>
              <Textarea
                id="objective"
                value={draft.objective}
                onChange={(e) => field("objective", e.target.value)}
                placeholder="What this test checks"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="procedure">Procedure</Label>
              <Textarea
                id="procedure"
                className="min-h-28"
                value={draft.procedure}
                onChange={(e) => field("procedure", e.target.value)}
                placeholder="The authorized test steps, in order"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="expected">Expected secure result and evidence</Label>
              <Textarea
                id="expected"
                value={draft.expected_result}
                onChange={(e) => field("expected_result", e.target.value)}
                placeholder="What a passing system does, and what to record as proof"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="cleanup">Cleanup</Label>
              <Textarea
                id="cleanup"
                value={draft.cleanup}
                onChange={(e) => field("cleanup", e.target.value)}
                placeholder="How to undo any change the test makes"
              />
            </div>
            <div className="grid gap-2 border-t pt-4">
              <div className="flex gap-2">
                <Button disabled={busy || missing.length > 0} onClick={() => void save()}>
                  {busy ? "Saving…" : "Save test"}
                </Button>
                {draft.id > 0 && (
                  <Button variant="ghost" onClick={() => setDraft(empty())}>
                    Cancel
                  </Button>
                )}
              </div>
              {missing.length > 0 && (
                <p className="text-muted-foreground text-xs">To save, add {missing.join(" and ")}.</p>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
