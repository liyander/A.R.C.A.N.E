"use client";

import * as React from "react";

import { CircleDotIcon, Loader2Icon, LogInIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import type { DeviceStatus } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { orElse } from "./shared";

const TOAST_ID = "mobile-handoff";
const DEFAULT_REASON = "Sign in on the phone screen so testing can continue as a signed-in user.";

/** Names the browser tab while a view is open, and puts the old title back afterwards. */
export function usePageTitle(title: string) {
  const original = React.useRef<string | null>(null);
  React.useEffect(() => {
    original.current ??= document.title;
    document.title = title;
  }, [title]);
  React.useEffect(
    () => () => {
      if (original.current !== null) document.title = original.current;
    },
    [],
  );
}

/** With two accounts the agent asks twice, and its reason names the account. */
export function accountStep(reason: string | undefined): { account: "A" | "B"; step: 1 | 2 } | null {
  const m = /\baccount[\s-]+(a|b)\b/i.exec(reason ?? "");
  if (!m) return null;
  return m[1].toLowerCase() === "a" ? { account: "A", step: 1 } : { account: "B", step: 2 };
}

export function handoffTitle(reason: string | undefined): string {
  const step = accountStep(reason);
  return step ? `Sign in as account ${step.account}` : "Your turn: sign in on the phone";
}

/** What the agent wrote, unless that only repeats the title. */
function handoffText(reason: string | undefined): string {
  const step = accountStep(reason);
  const repeats = reason?.trim().replace(/\.$/, "").toLowerCase() === handoffTitle(reason).toLowerCase();
  if (step && repeats)
    return `Use the ${step.step === 1 ? "first" : "second"} of your two test accounts, on the phone screen.`;
  return orElse(reason, DEFAULT_REASON);
}

/**
 * Brings the operator back when the prompt is not in front of them: a toast
 * that stays until the sign-in is dealt with, shown when another tab of the
 * workspace is open or the prompt is scrolled out of view.
 */
export function useHandoffToast(opts: {
  requested: boolean;
  reason: string | undefined;
  otherTab: boolean;
  prompt: React.RefObject<HTMLElement | null>;
}) {
  const { requested, reason, otherTab, prompt } = opts;
  const [outOfView, setOutOfView] = React.useState(false);

  React.useEffect(() => {
    const el = prompt.current;
    if (!requested || !el) {
      setOutOfView(false);
      return;
    }
    const io = new IntersectionObserver(([e]) => setOutOfView(!e.isIntersecting), { threshold: 0.4 });
    io.observe(el);
    return () => io.disconnect();
  }, [requested, prompt]);

  const show = requested && (otherTab || outOfView);
  React.useEffect(() => {
    if (!show) {
      toast.dismiss(TOAST_ID);
      return;
    }
    toast.warning(handoffTitle(reason), {
      id: TOAST_ID,
      description: "The AI is waiting for you.",
      duration: Number.POSITIVE_INFINITY,
      action: {
        label: "Show me",
        onClick: (e) => {
          e.preventDefault();
          prompt.current?.scrollIntoView({ block: "start" });
          // Leaving a toast puts the focus back where it was, so leave it first.
          (document.activeElement as HTMLElement | null)?.blur();
          prompt.current?.focus({ preventScroll: true });
        },
      },
    });
  }, [show, reason, prompt]);
  React.useEffect(
    () => () => {
      toast.dismiss(TOAST_ID);
    },
    [],
  );
}

/** The login handoff: what the agent needs, what is recorded meanwhile, and how to give the phone back. */
export function HandoffPrompt({
  ref,
  device,
  busy,
  onContinue,
  onSkip,
  onRecording,
  className,
}: {
  ref: React.RefObject<HTMLElement | null>;
  device: DeviceStatus;
  busy: "" | "continue" | "skip" | "recording";
  onContinue: () => void;
  onSkip: () => void;
  onRecording: (on: boolean) => void;
  className?: string;
}) {
  const id = React.useId();
  const step = accountStep(device.control.reason);
  return (
    <section
      ref={ref}
      tabIndex={-1}
      aria-labelledby={`${id}-title`}
      className={cn(
        "shrink-0 scroll-mt-4 rounded-lg border-2 border-amber-500 bg-amber-500/10 p-4 outline-none focus-visible:ring-3 focus-visible:ring-amber-500/50",
        className,
      )}
    >
      <p role="alert" className="sr-only">
        {handoffTitle(device.control.reason)}. The AI is waiting for you.
      </p>
      <div className="flex items-start gap-3">
        <span className="grid size-9 shrink-0 place-items-center rounded-full bg-amber-500 text-black">
          <LogInIcon aria-hidden="true" className="size-5" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-baseline justify-between gap-x-3">
            <h2 id={`${id}-title`} className="font-semibold text-lg leading-snug">
              {handoffTitle(device.control.reason)}
            </h2>
            {step && <span className="num font-medium text-sm">Step {step.step} of 2</span>}
          </div>
          <p className="mt-0.5 break-words">{handoffText(device.control.reason)}</p>
          <p className="mt-2 flex items-start gap-1.5 text-sm">
            {device.recording ? (
              <>
                <CircleDotIcon
                  aria-hidden="true"
                  className="mt-0.5 size-4 shrink-0 text-red-600 motion-safe:animate-pulse dark:text-red-400"
                />
                <span>
                  <strong className="font-semibold">Traffic is being recorded.</strong> The password you type will be in
                  the recorded requests.{" "}
                  <button
                    type="button"
                    className="font-medium text-primary underline underline-offset-2 disabled:opacity-50"
                    disabled={busy !== ""}
                    onClick={() => onRecording(false)}
                  >
                    Stop recording
                  </button>
                </span>
              </>
            ) : (
              <>
                <ShieldCheckIcon
                  aria-hidden="true"
                  className="mt-0.5 size-4 shrink-0 text-emerald-600 dark:text-emerald-400"
                />
                <span>Traffic is not being recorded, so the password you type is not saved in Traffic.</span>
              </>
            )}
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button size="default" disabled={busy !== ""} onClick={onContinue}>
              {busy === "continue" && <Loader2Icon aria-hidden="true" className="animate-spin" />}
              I'm signed in, continue testing
            </Button>
            <Button variant="outline" disabled={busy !== ""} onClick={onSkip}>
              {busy === "skip" && <Loader2Icon aria-hidden="true" className="animate-spin" />}
              Continue without signing in
            </Button>
          </div>
          {step?.step === 1 && (
            <p className="mt-2 text-muted-foreground text-xs">Next, you'll be asked to sign in as account B.</p>
          )}
        </div>
      </div>
    </section>
  );
}
