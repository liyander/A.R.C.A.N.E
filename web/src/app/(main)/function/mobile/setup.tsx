"use client";

import * as React from "react";

import {
  CheckIcon,
  CircleDashedIcon,
  CircleSlashIcon,
  DownloadIcon,
  HardDriveIcon,
  Loader2Icon,
  RotateCwIcon,
  TriangleAlertIcon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { type AccelStatus, mobileApi, type SetupComponent, type SetupStatus } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import type { Resource } from "./hooks";
import { fmtBytes, LoadError, orElse, RowsSkeleton } from "./shared";

const PURPOSE: Record<string, string> = {
  emulator: "Runs the phone",
  platform_tools: "Connects ARCANE to the phone",
  system_image: "Android itself",
  frida: "Looks inside running apps",
  jre: "Needed by the Java decompiler",
  jadx: "Turns app code into readable Java",
};

function fraction(c: SetupComponent): number {
  if (c.state === "ready") return 1;
  if (c.size_bytes <= 0) return 0;
  return Math.min(1, c.done_bytes / c.size_bytes);
}

function ComponentRow({ c, installing }: { c: SetupComponent; installing: boolean }) {
  const active = c.state === "downloading" || c.state === "extracting";
  const percent = Math.round(fraction(c) * 100);
  let icon = <CircleDashedIcon aria-hidden="true" className="size-4 text-muted-foreground" />;
  if (c.state === "ready") icon = <CheckIcon aria-hidden="true" className="size-4 text-emerald-600" />;
  else if (c.state === "error") icon = <TriangleAlertIcon aria-hidden="true" className="size-4 text-destructive" />;
  else if (active)
    icon = <Loader2Icon aria-hidden="true" className="size-4 animate-spin text-primary motion-reduce:animate-none" />;

  let status = c.size_bytes > 0 ? fmtBytes(c.size_bytes) : "";
  if (c.state === "ready") status = "Ready";
  else if (c.state === "error") status = "Failed";
  else if (c.state === "extracting") status = "Unpacking…";
  else if (c.state === "downloading") status = `${percent}% of ${fmtBytes(c.size_bytes)}`;
  else if (installing) status = `Waiting · ${fmtBytes(c.size_bytes)}`;

  return (
    <li className="py-2">
      <div className="flex items-start gap-2">
        <span className="mt-0.5 shrink-0">{icon}</span>
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline justify-between gap-2">
            <span className="truncate font-medium text-sm" title={`${c.name} ${c.version}`}>
              {c.name}
            </span>
            <span className="num shrink-0 text-muted-foreground text-xs">{status}</span>
          </div>
          <p className="truncate text-muted-foreground text-xs">
            {[PURPOSE[c.id], c.required ? "" : "optional"].filter(Boolean).join(" · ")}
          </p>
        </div>
      </div>
      {/* The bar keeps its place while waiting, so rows do not jump as downloads start. */}
      {installing && (
        <Progress
          value={percent}
          aria-label={`${c.name} download`}
          className={cn("mt-1.5", c.state === "extracting" && "motion-safe:animate-pulse", !active && "opacity-50")}
        />
      )}
      {c.error && <p className="mt-1 break-words text-destructive text-xs">{c.error}</p>}
    </li>
  );
}

/** "Hardware acceleration is off", with the fix ARCANE can apply and the restart it may need. */
export function AccelNote({ accel, onChanged }: { accel: AccelStatus; onChanged: () => void }) {
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<{ reboot: boolean; detail: string } | null>(null);
  if (accel.ok) return null;

  const fix = async () => {
    setBusy(true);
    try {
      const r = await mobileApi.fixAccel();
      setResult({ reboot: r.reboot, detail: r.detail });
      if (!r.reboot) onChanged();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (result?.reboot)
    return (
      <div role="status" className="rounded-md border border-amber-500/50 bg-amber-500/10 px-3 py-2.5 text-sm">
        <p className="flex items-center gap-2 font-medium">
          <RotateCwIcon aria-hidden="true" className="size-4 shrink-0" /> Restart this computer to finish
        </p>
        <p className="mt-1 text-xs">
          {result.detail || "Hardware acceleration is turned on and takes effect after a restart."} ARCANE picks up
          where you left off.
        </p>
      </div>
    );

  return (
    <div className="rounded-md border border-amber-500/50 bg-amber-500/10 px-3 py-2.5 text-sm">
      <p className="flex items-center gap-2 font-medium">
        <ZapIcon aria-hidden="true" className="size-4 shrink-0" /> Hardware acceleration is off
      </p>
      <p className="mt-1 break-words text-xs">{accel.detail || "Without it, Android is too slow to test with."}</p>
      {accel.can_fix && (
        <>
          <Button size="sm" className="mt-2" disabled={busy} onClick={() => void fix()}>
            {busy ? <Loader2Icon aria-hidden="true" className="animate-spin" /> : <ZapIcon aria-hidden="true" />}
            {busy ? "Waiting for your approval…" : "Turn it on"}
          </Button>
          <p className="mt-1.5 text-muted-foreground text-xs">
            The computer running ARCANE asks for administrator approval. It may need a restart afterwards.
          </p>
        </>
      )}
    </div>
  );
}

function Unsupported({ setup }: { setup: SetupStatus }) {
  return (
    <div className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center">
      <CircleSlashIcon aria-hidden="true" className="size-7 text-muted-foreground" />
      <h2 className="font-semibold">The phone can't run on this computer</h2>
      <p className="max-w-prose break-words text-muted-foreground text-sm">
        {orElse(setup.error, "Its processor or operating system is not supported by the Android emulator.")}
      </p>
      <p className="max-w-prose text-sm">
        Everything that reads the app's code still works: issues, entry points, code search and the static assessment.
      </p>
    </div>
  );
}

/** The one-time emulator download, in the phone's place until there is a phone to show. */
export function SetupPanel({ setup }: { setup: Resource<SetupStatus> }) {
  const id = React.useId();
  const [accepted, setAccepted] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const s = setup.data;

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (!s)
    return (
      <div className="flex-1 p-4">
        {setup.error ? (
          <LoadError error={setup.error} onRetry={setup.reload} />
        ) : (
          <RowsSkeleton rows={6} className="h-12" />
        )}
      </div>
    );
  if (s.state === "unsupported") return <Unsupported setup={s} />;

  const installing = s.state === "installing";
  const missing = s.components.filter((c) => c.state !== "ready");
  const total = missing.reduce((n, c) => n + c.size_bytes, 0);
  const all = s.components.reduce((n, c) => n + c.size_bytes, 0);
  const got = s.components.reduce((n, c) => n + c.size_bytes * fraction(c), 0);
  const percent = all > 0 ? Math.round((got / all) * 100) : 0;
  const needsLicense = missing.some((c) => c.license !== "");
  const shortBy = Math.max(0, s.need_bytes - s.free_bytes);
  const retry = s.state === "error" || missing.some((c) => c.state === "error");
  const working = missing.find((c) => c.state === "downloading" || c.state === "extracting");

  let mainButton = (
    <Button
      className="w-full"
      disabled={busy || (needsLicense && !accepted)}
      onClick={() => void run(async () => setup.set(await mobileApi.startSetup()))}
    >
      {busy ? <Loader2Icon aria-hidden="true" className="animate-spin" /> : <DownloadIcon aria-hidden="true" />}
      {retry ? "Try again" : "Set up the phone"}
    </Button>
  );
  if (installing) {
    mainButton = (
      <Button
        variant="outline"
        className="w-full"
        disabled={busy}
        onClick={() =>
          void run(async () => {
            await mobileApi.cancelSetup();
            setup.reload();
          })
        }
      >
        <XIcon aria-hidden="true" /> Cancel
      </Button>
    );
  } else if (shortBy > 0) {
    mainButton = (
      <Button variant="outline" className="w-full" onClick={setup.reload}>
        <RotateCwIcon aria-hidden="true" /> Check again
      </Button>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-4">
        <div>
          <h2 className="font-semibold text-base">{installing ? "Setting up the phone" : "Set up the phone, once"}</h2>
          <p className="mt-1 text-muted-foreground text-sm">
            {installing
              ? "This runs in the background. You can leave this page and come back."
              : "ARCANE runs apps on its own Android phone. It downloads and manages every part itself, so there is nothing for you to install."}
          </p>
        </div>

        {s.state === "error" && s.error && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm"
          >
            <TriangleAlertIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-destructive" />
            <span className="min-w-0 break-words">{s.error}</span>
          </div>
        )}
        <AccelNote accel={s.accel} onChanged={setup.reload} />

        {installing && (
          <div role="status">
            <div className="mb-1.5 flex justify-between gap-2 text-sm">
              <span className="truncate font-medium">{working ? working.name : "Preparing…"}</span>
              <span className="num shrink-0 text-muted-foreground">{percent}%</span>
            </div>
            <Progress value={percent} aria-label="Phone setup" className="h-2" />
          </div>
        )}

        <div>
          <h3 className="font-medium text-sm">
            {installing || total === 0 ? "Parts" : `Downloads, ${fmtBytes(total)}`}
          </h3>
          <ul className="divide-y">
            {s.components.map((c) => (
              <ComponentRow key={c.id} c={c} installing={installing} />
            ))}
          </ul>
        </div>
      </div>

      <div className="shrink-0 space-y-3 border-t p-4">
        {!installing && (
          <p className={cn("flex items-start gap-2 text-sm", shortBy > 0 && "text-destructive")}>
            <HardDriveIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
            <span>
              {shortBy > 0
                ? `Not enough disk space: free up ${fmtBytes(shortBy)} more, then check again.`
                : `Needs ${fmtBytes(s.need_bytes)} of disk space. ${fmtBytes(s.free_bytes)} is free.`}
            </span>
          </p>
        )}
        {!installing && needsLicense && (
          <div className="flex items-start gap-2">
            <Checkbox
              id={`${id}-license`}
              className="mt-0.5"
              checked={accepted}
              onCheckedChange={(v) => setAccepted(v === true)}
            />
            <Label htmlFor={`${id}-license`} className="block font-normal text-sm leading-snug">
              I accept the{" "}
              <a
                href={s.license_url}
                target="_blank"
                rel="noreferrer"
                className="font-medium text-primary underline underline-offset-2"
              >
                Android SDK license
              </a>
            </Label>
          </div>
        )}
        {mainButton}
      </div>
    </div>
  );
}
