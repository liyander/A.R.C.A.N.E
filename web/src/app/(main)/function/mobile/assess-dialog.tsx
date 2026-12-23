"use client";

import * as React from "react";

import { Loader2Icon, PlayIcon, SmartphoneIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { type AssessRequest, type MobileApp, mobileApi } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { useResource, useReturnFocus } from "./hooks";
import { LoadError, Loaded } from "./shared";

type Mode = AssessRequest["mode"];
type Login = AssessRequest["login"];

const MODES: { value: Mode; title: string; text: string }[] = [
  {
    value: "full",
    title: "Full assessment",
    text: "Reads the code, then runs the app on the phone and tests it.",
  },
  {
    value: "static",
    title: "Quick static review",
    text: "Reads the code only. Nothing runs, and no phone is needed.",
  },
];

const LOGINS: { value: Login; title: string; text: string }[] = [
  {
    value: "operator",
    title: "I'll sign in on the phone screen",
    text: "The AI stops at the login and asks you, so you type the password yourself.",
  },
  {
    value: "account",
    title: "Use a test account",
    text: "The AI signs in by itself. Use an account made for testing, not a personal one.",
  },
  { value: "none", title: "Don't sign in", text: "Tests only what the app shows to anyone." },
];

function Choice<T extends string>({
  name,
  value,
  options,
  onChange,
  columns,
}: {
  name: string;
  value: T;
  options: { value: T; title: string; text: string }[];
  onChange: (v: T) => void;
  columns?: boolean;
}) {
  const id = React.useId();
  return (
    <RadioGroup
      value={value}
      onValueChange={(v) => onChange(v as T)}
      aria-label={name}
      className={cn(columns && "sm:grid-cols-2")}
    >
      {options.map((o) => (
        <Label
          key={o.value}
          htmlFor={`${id}-${o.value}`}
          className={cn(
            "flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2.5 font-normal hover:bg-accent/50",
            value === o.value && "border-primary bg-accent/60",
          )}
        >
          <RadioGroupItem id={`${id}-${o.value}`} value={o.value} className="mt-0.5" />
          <span className="min-w-0">
            <span className="block font-medium">{o.title}</span>
            <span className="mt-0.5 block text-muted-foreground text-xs leading-snug">{o.text}</span>
          </span>
        </Label>
      ))}
    </RadioGroup>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="grid gap-2">
      <h3 className="font-semibold text-sm">{title}</h3>
      {children}
    </section>
  );
}

function HostPicker({
  hosts,
  picked,
  onChange,
}: {
  hosts: string[];
  picked: string[];
  onChange: (h: string[]) => void;
}) {
  const id = React.useId();
  if (hosts.length === 0)
    return (
      <p className="text-muted-foreground text-sm">
        No backend hosts were found in the app's code, so only the app itself is tested.
      </p>
    );
  return (
    <>
      <p className="text-muted-foreground text-sm">
        Ticked hosts will be actively tested. Tick only hosts you are allowed to test. With none ticked, only the app
        itself is tested.
      </p>
      <ul className="max-h-44 overflow-y-auto rounded-md border">
        {hosts.map((h, i) => (
          <li key={h} className="border-b last:border-b-0">
            <Label
              htmlFor={`${id}-${i}`}
              className="flex cursor-pointer items-center gap-2.5 px-3 py-1.5 font-normal hover:bg-accent/50"
            >
              <Checkbox
                id={`${id}-${i}`}
                checked={picked.includes(h)}
                onCheckedChange={(v) => onChange(v === true ? [...picked, h] : picked.filter((x) => x !== h))}
              />
              <span className="min-w-0 break-all font-mono text-xs">{h}</span>
            </Label>
          </li>
        ))}
      </ul>
    </>
  );
}

function AssessForm({
  app,
  phoneReady,
  phonePossible,
  onSetup,
  onStarted,
  onCancel,
}: {
  app: MobileApp;
  phoneReady: boolean;
  phonePossible: boolean;
  onSetup: () => void;
  onStarted: (a: MobileApp) => void;
  onCancel: () => void;
}) {
  const id = React.useId();
  const analyzed = app.static.state === "done";
  const report = useResource(analyzed ? `report-${app.id}` : null, () => mobileApi.report(app.id));
  const profiles = useResource("llm-profiles", api.llmProfiles);

  const [mode, setMode] = React.useState<Mode>(phonePossible ? "full" : "static");
  const [login, setLogin] = React.useState<Login>("operator");
  const [twoAccounts, setTwoAccounts] = React.useState(false);
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [hosts, setHosts] = React.useState<string[]>([]);
  const [recordLogin, setRecordLogin] = React.useState(false);
  const [minutes, setMinutes] = React.useState("60");
  const [profile, setProfile] = React.useState("default");
  const [instructions, setInstructions] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<Error | null>(null);

  const full = mode === "full";
  const needsPhone = full && !phoneReady;
  const limit = Number(minutes);
  const limitOk = Number.isInteger(limit) && limit >= 5 && limit <= 1440;
  const missingAccount = full && login === "account" && (!username.trim() || !password);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const started = await mobileApi.assess(app.id, {
        mode,
        login: full ? login : "none",
        accounts: full && login === "operator" && twoAccounts ? 2 : 1,
        username: full && login === "account" ? username.trim() : "",
        password: full && login === "account" ? password : "",
        hosts: full ? hosts : [],
        record_login: full && login !== "none" && recordLogin,
        timeout_minutes: limit,
        llm_profile_id: profile === "default" ? null : Number(profile),
        instructions: instructions.trim(),
      });
      onStarted(started);
    } catch (e) {
      setError(e as Error);
      setBusy(false);
    }
  };

  return (
    <form
      className="grid gap-5"
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault();
        void start();
      }}
    >
      <Section title="What to run">
        <Choice name="What to run" value={mode} options={MODES} onChange={setMode} columns />
        {needsPhone && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-md border border-amber-500/50 bg-amber-500/10 px-3 py-2 text-sm">
            <SmartphoneIcon aria-hidden="true" className="size-4 shrink-0" />
            <span className="min-w-0 flex-1 basis-60">
              {phonePossible
                ? "A full assessment needs the phone, which is not set up yet."
                : "A full assessment needs the phone, which can't run on this computer."}
            </span>
            {phonePossible && (
              <Button type="button" size="sm" variant="outline" onClick={onSetup}>
                Set up the phone
              </Button>
            )}
          </div>
        )}
      </Section>

      {full && (
        <>
          <Section title="Signing in">
            <Choice name="Signing in" value={login} options={LOGINS} onChange={setLogin} />
            {login === "operator" && (
              <Label
                htmlFor={`${id}-two`}
                className="flex cursor-pointer items-start gap-2.5 rounded-md px-3 py-1 font-normal"
              >
                <Checkbox
                  id={`${id}-two`}
                  className="mt-0.5"
                  checked={twoAccounts}
                  onCheckedChange={(v) => setTwoAccounts(v === true)}
                />
                <span>
                  <span className="block font-medium">
                    Use two accounts (tests whether one user can reach another's data)
                  </span>
                  <span className="mt-0.5 block text-muted-foreground text-xs leading-snug">
                    You are asked to sign in twice: first as account A, then as account B.
                  </span>
                </span>
              </Label>
            )}
            {login === "account" && (
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="grid gap-1.5">
                  <Label htmlFor={`${id}-user`}>User name or email</Label>
                  <Input
                    id={`${id}-user`}
                    autoComplete="off"
                    spellCheck={false}
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </div>
                <div className="grid gap-1.5">
                  <Label htmlFor={`${id}-pass`}>Password</Label>
                  <Input
                    id={`${id}-pass`}
                    type="password"
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
              </div>
            )}
            {login !== "none" && (
              <div className="flex items-start gap-2.5 px-3 py-1">
                <Switch id={`${id}-record`} className="mt-0.5" checked={recordLogin} onCheckedChange={setRecordLogin} />
                <div>
                  <Label htmlFor={`${id}-record`}>Record {login === "operator" ? "my" : "the"} login</Label>
                  <p className="mt-0.5 text-muted-foreground text-xs leading-snug">
                    {recordLogin
                      ? "The login requests, with the password in them, are saved in Traffic. The AI can then test the login itself."
                      : "Recording pauses during the login, so the password is not saved in Traffic. The login requests themselves are not tested."}
                  </p>
                </div>
              </div>
            )}
          </Section>

          <Section title="Backend hosts found in the app">
            {analyzed ? (
              <Loaded from={report} rows={3} rowClass="h-7">
                {(r) => <HostPicker hosts={r.hosts} picked={hosts} onChange={setHosts} />}
              </Loaded>
            ) : (
              <p className="text-muted-foreground text-sm">
                The app is still being analyzed. Hosts appear here when that is done.
              </p>
            )}
          </Section>
        </>
      )}

      <Section title="Options">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="grid content-start gap-1.5">
            <Label htmlFor={`${id}-time`}>Time limit (minutes)</Label>
            <Input
              id={`${id}-time`}
              type="number"
              min={5}
              max={1440}
              value={minutes}
              aria-invalid={!limitOk}
              aria-describedby={`${id}-time-note`}
              onChange={(e) => setMinutes(e.target.value)}
            />
            <p id={`${id}-time-note`} className={cn("text-xs", limitOk ? "text-muted-foreground" : "text-destructive")}>
              {limitOk ? "Testing wraps up when this is reached." : "Enter 5 to 1440 minutes."}
            </p>
          </div>
          <div className="grid content-start gap-1.5">
            <Label htmlFor={`${id}-model`}>Model</Label>
            <Select value={profile} onValueChange={setProfile}>
              <SelectTrigger id={`${id}-model`} className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="default">Default model</SelectItem>
                {(profiles.data ?? []).map((p) => (
                  <SelectItem key={p.id} value={String(p.id)}>
                    {p.name} ({p.model})
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${id}-extra`}>Extra instructions (optional)</Label>
          <Textarea
            id={`${id}-extra`}
            className="min-h-16"
            placeholder="For example: focus on the payment screens, don't place real orders."
            value={instructions}
            onChange={(e) => setInstructions(e.target.value)}
          />
        </div>
      </Section>

      <DialogFooter className="sticky -bottom-5 z-10 -mx-5 -mb-5 flex-wrap rounded-b-2xl bg-popover">
        {/* Beside the button, so it is seen wherever the form is scrolled. */}
        {error && <LoadError error={error} className="basis-full py-2 text-foreground" />}
        <Button type="button" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={busy || needsPhone || !limitOk || missingAccount}>
          {busy ? <Loader2Icon aria-hidden="true" className="animate-spin" /> : <PlayIcon aria-hidden="true" />}
          {full ? "Start assessment" : "Start static review"}
        </Button>
      </DialogFooter>
    </form>
  );
}

/** The form lives only while the dialog is open, so a typed password is gone once it closes. */
export function AssessDialog({
  open,
  onOpenChange,
  ...form
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
} & Omit<React.ComponentProps<typeof AssessForm>, "onCancel">) {
  const returnFocus = useReturnFocus(open);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl" onCloseAutoFocus={returnFocus}>
        <DialogHeader>
          <DialogTitle>Start an assessment of {form.app.name || form.app.file_name}</DialogTitle>
          <DialogDescription>You can watch every step, take over the phone or stop at any time.</DialogDescription>
        </DialogHeader>
        <AssessForm {...form} onCancel={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  );
}
