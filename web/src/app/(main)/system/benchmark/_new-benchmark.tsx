"use client";

import * as React from "react";

import { PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api, type BenchTarget } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

import { fmtDuration, LEVELS } from "./_shared";

type Draft = { id: number; kind: "arcane" | "external"; profile: string; name: string; model: string; extra: string };

export function NewBenchmark({
  targets,
  profiles,
  onDone,
}: {
  targets: BenchTarget[];
  profiles: LLMProfile[];
  onDone: (id?: number) => void;
}) {
  const uid = React.useId();
  const next = React.useRef(1);
  const blank = React.useCallback(
    (kind: Draft["kind"], profile = ""): Draft => ({
      id: next.current++,
      kind,
      profile,
      name: "",
      model: "",
      extra: "",
    }),
    [],
  );
  const [name, setName] = React.useState("");
  const [agents, setAgents] = React.useState<Draft[]>(() =>
    profiles.length > 0 ? profiles.slice(0, 3).map((p) => blank("arcane", String(p.id))) : [blank("external")],
  );
  const [chosen, setChosen] = React.useState<string[]>(["corner-shop", "press-office"]);
  const [attempts, setAttempts] = React.useState(1);
  const [minutes, setMinutes] = React.useState(30);
  const [parallel, setParallel] = React.useState(1);
  const [busy, setBusy] = React.useState(false);

  const edit = (id: number, patch: Partial<Draft>) =>
    setAgents((l) => l.map((a) => (a.id === id ? { ...a, ...patch } : a)));
  const own = agents.filter((a) => a.kind === "arcane").length;
  const runs = agents.length * chosen.length * attempts;
  const longest = Math.ceil((own * chosen.length * attempts) / parallel) * minutes * 60;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const b = await api.createBenchmark({
        name,
        targets: chosen,
        attempts,
        minutes,
        parallel,
        agents: agents.map((a) => ({
          kind: a.kind,
          name: a.name,
          instructions: a.extra,
          ...(a.kind === "arcane" ? { profile_id: Number(a.profile) } : { model: a.model }),
        })),
      });
      onDone(b.id);
    } catch (err) {
      toast.error((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">New benchmark</CardTitle>
        <CardDescription>Every agent gets the same targets, the same task and the same time.</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="grid gap-6">
          <div className="grid max-w-xl gap-1.5">
            <Label htmlFor={`${uid}-name`}>Name</Label>
            <Input
              id={`${uid}-name`}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Optional, for example: new prompt against old"
            />
          </div>

          <fieldset className="grid gap-3">
            <legend className="mb-2 font-medium text-sm">Agents</legend>
            {agents.map((a, i) => (
              <div key={a.id} className="grid gap-3 rounded-md border p-3">
                <div className="grid items-end gap-3 md:grid-cols-[1fr_1fr_auto]">
                  {a.kind === "arcane" ? (
                    <div className="grid gap-1.5">
                      <Label htmlFor={`${uid}-p${a.id}`}>ARCANE's agents on this model</Label>
                      <NativeSelect
                        id={`${uid}-p${a.id}`}
                        className="w-full"
                        value={a.profile}
                        onChange={(e) => edit(a.id, { profile: e.target.value })}
                      >
                        {profiles.map((p) => (
                          <NativeSelectOption key={p.id} value={String(p.id)}>
                            {p.name} ({p.model})
                          </NativeSelectOption>
                        ))}
                      </NativeSelect>
                    </div>
                  ) : (
                    <div className="grid gap-1.5">
                      <Label htmlFor={`${uid}-m${a.id}`}>Outside agent: model it uses</Label>
                      <Input
                        id={`${uid}-m${a.id}`}
                        value={a.model}
                        onChange={(e) => edit(a.id, { model: e.target.value })}
                        placeholder="Optional"
                      />
                    </div>
                  )}
                  <div className="grid gap-1.5">
                    <Label htmlFor={`${uid}-n${a.id}`}>Name in the results</Label>
                    <Input
                      id={`${uid}-n${a.id}`}
                      value={a.name}
                      onChange={(e) => edit(a.id, { name: e.target.value })}
                      placeholder={
                        a.kind === "arcane" ? "Name of the model profile" : "For example Claude Code or Codex"
                      }
                      required={a.kind === "external"}
                    />
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    disabled={agents.length === 1}
                    onClick={() => setAgents((l) => l.filter((x) => x.id !== a.id))}
                  >
                    <Trash2Icon aria-hidden="true" />
                    <span className="sr-only">Remove agent {i + 1}</span>
                  </Button>
                </div>
                <details>
                  <summary className="cursor-pointer text-muted-foreground text-sm">Extra instructions</summary>
                  <Textarea
                    aria-label={`Extra instructions for agent ${i + 1}`}
                    className="mt-2 min-h-16"
                    value={a.extra}
                    onChange={(e) => edit(a.id, { extra: e.target.value })}
                    placeholder="Use the same model twice with different instructions to compare the instructions."
                  />
                </details>
              </div>
            ))}
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={profiles.length === 0}
                onClick={() => setAgents((l) => [...l, blank("arcane", String(profiles[0]?.id ?? ""))])}
              >
                <PlusIcon aria-hidden="true" />
                Add an ARCANE model
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setAgents((l) => [...l, blank("external")])}
              >
                <PlusIcon aria-hidden="true" />
                Add an outside agent
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              You run an outside agent yourself on this computer: ARCANE opens the target, gives you the prompt and
              scores the report you paste.
            </p>
          </fieldset>

          <fieldset className="grid gap-2">
            <legend className="mb-2 font-medium text-sm">Targets</legend>
            <div className="grid gap-2 md:grid-cols-2">
              {targets.map((t) => (
                <Label
                  key={t.id}
                  htmlFor={`${uid}-t${t.id}`}
                  className="flex cursor-pointer items-start gap-3 rounded-md border p-3 font-normal has-[[data-state=checked]]:border-primary"
                >
                  <Checkbox
                    id={`${uid}-t${t.id}`}
                    checked={chosen.includes(t.id)}
                    onCheckedChange={(on) =>
                      setChosen((l) =>
                        on === true ? [...l.filter((x) => x !== t.id), t.id] : l.filter((x) => x !== t.id),
                      )
                    }
                  />
                  <span className="grid min-w-0 gap-1">
                    <span className="flex flex-wrap items-center gap-2 font-medium">
                      {t.name}
                      <Badge variant="outline">{LEVELS[t.level] ?? t.level}</Badge>
                    </span>
                    <span className="break-words text-muted-foreground text-xs leading-relaxed">{t.about}</span>
                  </span>
                </Label>
              ))}
            </div>
          </fieldset>

          <div className="grid gap-3 sm:grid-cols-3">
            {(
              [
                [
                  "Attempts for each target",
                  attempts,
                  setAttempts,
                  1,
                  10,
                  "Three or more, because one attempt may be luck.",
                ],
                [
                  "Time limit for a run (minutes)",
                  minutes,
                  setMinutes,
                  5,
                  480,
                  "A run ends early when every bug is proven.",
                ],
                [
                  "Runs at the same time",
                  parallel,
                  setParallel,
                  1,
                  4,
                  "More is faster, but can hit the models' rate limits.",
                ],
              ] as const
            ).map(([label, value, set, min, max, hint]) => (
              <div key={label} className="grid content-start gap-1.5">
                <Label htmlFor={`${uid}-${label}`}>{label}</Label>
                <Input
                  id={`${uid}-${label}`}
                  type="number"
                  min={min}
                  max={max}
                  value={value || ""}
                  onChange={(e) => set(Number(e.target.value))}
                  required
                />
                <p className="text-muted-foreground text-xs">{hint}</p>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" disabled={busy || chosen.length === 0}>
              Start {runs} {runs === 1 ? "run" : "runs"}
            </Button>
            <Button type="button" variant="ghost" onClick={() => onDone()}>
              Cancel
            </Button>
            {own > 0 && Number.isFinite(longest) && (
              <span className="text-muted-foreground text-sm">
                ARCANE's own runs take up to {fmtDuration(longest)} and use your models' tokens.
              </span>
            )}
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
