"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  ArrowLeftIcon,
  BotIcon,
  EllipsisIcon,
  FileTextIcon,
  ListTodoIcon,
  Loader2Icon,
  PlayIcon,
  RefreshCwIcon,
  SquareIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import {
  type DeviceStatus,
  type MobileApp,
  mobileApi,
  printableReportUrl,
  type SetupStatus,
  type StaticReport,
} from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { Copilot, type CopilotProfile } from "../ai-browser/copilot";
import { AppControls } from "./app-controls";
import { AssessDialog } from "./assess-dialog";
import { HandoffPrompt, useHandoffToast, usePageTitle } from "./handoff";
import { type Resource, usePageVisible, useResource } from "./hooks";
import { Phone } from "./phone";
import { AccelNote, SetupPanel } from "./setup";
import {
  AppIcon,
  type Confirmation,
  ConfirmDialog,
  isAnalyzing,
  isAssessing,
  LoadError,
  orElse,
  PhasePill,
  RowsSkeleton,
  SEVERITIES,
} from "./shared";
import { ActivityTab } from "./tabs/activity";
import { ChecklistTab } from "./tabs/checklist";
import { CodeTab, type CodeTarget } from "./tabs/code";
import { EntryPointsTab } from "./tabs/entry-points";
import { FilesTab } from "./tabs/files";
import { FindingsTab } from "./tabs/findings";
import { IssuesTab } from "./tabs/issues";
import { LogsTab } from "./tabs/logs";
import { OverviewTab } from "./tabs/overview";
import { TrafficTab } from "./tabs/traffic";

const TABS = [
  { value: "overview", label: "Overview" },
  { value: "issues", label: "Issues" },
  { value: "findings", label: "Findings" },
  { value: "checklist", label: "Checklist" },
  { value: "entry-points", label: "Entry points" },
  { value: "code", label: "Code" },
  { value: "traffic", label: "Traffic" },
  { value: "files", label: "Files" },
  { value: "logs", label: "Logs" },
  { value: "activity", label: "Activity" },
] as const;
type TabName = (typeof TABS)[number]["value"];

const COPILOT_KEY = "arcane.mobile.copilot";
const HEIGHT = "lg:h-[calc(100dvh-14.75rem)] lg:min-h-[34rem]";
// How often to look for a sign-in request while the page is in the background. Nothing else loads then.
const BACKGROUND_CHECK_MS = 15_000;

function initialTab(): TabName {
  const wanted = new URLSearchParams(window.location.search).get("tab");
  return TABS.find((t) => t.value === wanted)?.value ?? "overview";
}

function Header({
  app,
  copilotOpen,
  onCopilot,
  onStart,
  onStop,
  onReanalyze,
  onDelete,
}: {
  app: MobileApp;
  copilotOpen: boolean;
  onCopilot: () => void;
  onStart: () => void;
  onStop: () => void;
  onReanalyze: () => void;
  onDelete: () => void;
}) {
  const assessing = isAssessing(app);
  return (
    <header className="flex min-h-11 flex-wrap items-center gap-x-4 gap-y-2">
      <div className="flex min-w-0 items-center gap-2.5">
        <Button variant="ghost" size="icon" asChild>
          <Link href="/function/mobile" aria-label="All apps">
            <ArrowLeftIcon aria-hidden="true" />
          </Link>
        </Button>
        <AppIcon app={app} />
        <div className="min-w-0">
          <h1 className="truncate font-semibold text-lg leading-tight">{app.name || app.file_name}</h1>
          <p className="truncate font-mono text-muted-foreground text-xs">
            {[app.package, app.version_name].filter(Boolean).join(" · ") || app.file_name}
          </p>
        </div>
      </div>
      <div role="status" className="flex min-w-0 flex-1 basis-60 items-center gap-2">
        <PhasePill phase={app.phase} />
        <span className="min-w-0 truncate text-muted-foreground text-sm" title={app.phase_detail}>
          {app.phase_detail}
        </span>
      </div>
      <div className="flex items-center gap-2">
        <Button variant="outline" aria-expanded={copilotOpen} aria-controls="mobile-copilot" onClick={onCopilot}>
          <BotIcon aria-hidden="true" /> Copilot
        </Button>
        {assessing ? (
          <Button variant="destructive" onClick={onStop}>
            <SquareIcon aria-hidden="true" /> Stop assessment
          </Button>
        ) : (
          <Button onClick={onStart}>
            <PlayIcon aria-hidden="true" /> Start assessment
          </Button>
        )}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="outline" size="icon-lg" aria-label="More">
              <EllipsisIcon aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-56">
            {app.task_id !== null && (
              <DropdownMenuItem asChild>
                <Link href={`/function/tasks/detail?id=${app.task_id}`}>
                  <ListTodoIcon aria-hidden="true" /> Open the assessment task
                </Link>
              </DropdownMenuItem>
            )}
            <DropdownMenuItem asChild>
              <a href={printableReportUrl(app.id)} target="_blank" rel="noreferrer">
                <FileTextIcon aria-hidden="true" /> Printable report
              </a>
            </DropdownMenuItem>
            <DropdownMenuItem disabled={isAnalyzing(app)} onSelect={onReanalyze}>
              <RefreshCwIcon aria-hidden="true" /> Analyze the code again
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem variant="destructive" onSelect={onDelete}>
              <Trash2Icon aria-hidden="true" /> Delete app
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>
  );
}

/** Tabs built from the static report share its loading, "still analyzing" and error states. */
function ReportGate({
  app,
  report,
  onReanalyze,
  children,
}: {
  app: MobileApp;
  report: Resource<StaticReport>;
  onReanalyze: () => void;
  children: (r: StaticReport) => React.ReactNode;
}) {
  if (report.data) return children(report.data);
  if (app.static.state === "error")
    return (
      <LoadError
        error={new Error(orElse(app.static.error, "The app's code could not be analyzed."))}
        onRetry={onReanalyze}
      />
    );
  if (report.error) return <LoadError error={report.error} onRetry={report.reload} />;
  return (
    <div className="space-y-4">
      {isAnalyzing(app) && (
        <p role="status" className="flex items-center gap-2 text-sm">
          <Loader2Icon aria-hidden="true" className="size-4 animate-spin motion-reduce:animate-none" />
          Reading the app's code. Large apps can take a few minutes.
        </p>
      )}
      <RowsSkeleton rows={6} className="h-10" />
    </div>
  );
}

function PhoneCell({
  setup,
  device,
  agentActive,
  onLive,
  onLandscape,
  fileStem,
}: {
  setup: Resource<SetupStatus>;
  device: Resource<DeviceStatus>;
  agentActive: boolean;
  onLive: (live: boolean) => void;
  onLandscape: (landscape: boolean) => void;
  fileStem: string;
}) {
  const d = device.data;
  if (d && d.state !== "not_installed")
    return (
      <div className="flex min-h-0 flex-1 flex-col gap-2 p-2.5">
        {setup.data && !setup.data.accel.ok && d.state !== "ready" && (
          <AccelNote accel={setup.data.accel} onChanged={setup.reload} />
        )}
        <Phone
          device={d}
          onDevice={device.set}
          agentActive={agentActive}
          onLive={onLive}
          onLandscape={onLandscape}
          fileStem={fileStem}
        />
      </div>
    );
  if (setup.data?.state === "ready")
    return (
      <div className="flex flex-1 flex-col p-4">
        {device.error ? (
          <LoadError error={device.error} onRetry={device.reload} />
        ) : (
          <Skeleton className="h-96 w-full rounded-3xl motion-reduce:animate-none lg:h-auto lg:flex-1" />
        )}
      </div>
    );
  return <SetupPanel setup={setup} />;
}

function OpenWorkspace({ app: resource, initial }: { app: Resource<MobileApp>; initial: TabName }) {
  const app = resource.data as MobileApp;
  const id = app.id;
  const router = useRouter();
  const visible = usePageVisible();
  const [tab, setTab] = React.useState<TabName>(initial);
  // Tabs that were opened stay mounted, so filters and an open class survive a look elsewhere.
  const [opened, setOpened] = React.useState<TabName[]>([initial]);
  const [code, setCode] = React.useState<CodeTarget | null>(null);
  const [assess, setAssess] = React.useState(false);
  const [ask, setAsk] = React.useState<Confirmation | null>(null);
  const [live, setLive] = React.useState(false);
  const [landscape, setLandscape] = React.useState(false);
  const [copilot, setCopilot] = React.useState({ open: false, used: false });
  const [copilotRunning, setCopilotRunning] = React.useState(false);
  const [handoffBusy, setHandoffBusy] = React.useState<"" | "continue" | "skip" | "recording">("");
  const prompt = React.useRef<HTMLElement>(null);
  const phoneCell = React.useRef<HTMLElement>(null);

  const [setupState, setSetupState] = React.useState<SetupStatus["state"] | "">("");
  const setup = useResource("mobile-setup", mobileApi.setup, setupState === "installing" ? 1500 : 0);
  if (setup.data && setup.data.state !== setupState) setSetupState(setup.data.state);

  const [deviceEvery, setDeviceEvery] = React.useState(3000);
  const device = useResource("mobile-device", mobileApi.device, deviceEvery);
  const d = device.data;
  let every = 6000;
  if (live)
    every = 30_000; // the socket reports changes as they happen
  else if (d?.state === "booting" || d?.state === "stopping") every = 2000;
  else if (d?.state === "not_installed") every = setupState === "ready" ? 2000 : 15_000;
  if (every !== deviceEvery) setDeviceEvery(every);

  const analyzed = app.static.state === "done";
  const report = useResource(analyzed ? `report-${id}-${app.static.decompiled}` : null, () => mobileApi.report(id));

  const assessing = isAssessing(app);
  const requested = d?.state === "ready" && d.control.requested;
  // The phone is shared: the request may belong to another app's assessment.
  const others = useResource(requested && !assessing ? "mobile-apps" : null, mobileApi.apps);
  const waitingApp = others.data?.find((a) => a.id !== id && a.phase === "login" && isAssessing(a));
  const mine = !!requested && (assessing || (!others.loading && !waitingApp));

  const name = app.name || app.file_name;
  usePageTitle(mine ? `Sign-in needed: ${name}` : `${name} · Mobile app testing`);
  useHandoffToast({ requested: mine, reason: d?.control.reason, otherTab: tab !== "overview", prompt });

  // The tab title only helps someone who is elsewhere, so this one check goes on in the background.
  const setDevice = device.set;
  React.useEffect(() => {
    if (visible || !assessing) return;
    const t = window.setInterval(() => {
      mobileApi
        .device()
        .then(setDevice)
        .catch(() => {
          // the next check, or coming back to the page, tries again
        });
    }, BACKGROUND_CHECK_MS);
    return () => window.clearInterval(t);
  }, [visible, assessing, setDevice]);

  // Open the copilot where it fits beside the rest, unless it was closed there before.
  React.useEffect(() => {
    const saved = getLocalStorageValue(COPILOT_KEY);
    const open = saved ? saved === "open" : window.innerWidth >= 1536;
    setCopilot({ open, used: open });
  }, []);
  const toggleCopilot = () => {
    setLocalStorageValue(COPILOT_KEY, copilot.open ? "closed" : "open");
    setCopilot({ open: !copilot.open, used: true });
  };

  const show = (next: TabName) => {
    setTab(next);
    setOpened((o) => (o.includes(next) ? o : [...o, next]));
    window.history.replaceState(null, "", `?app=${id}&tab=${next}`);
  };
  const openClass = (cls: string) => {
    setCode((c) => ({ name: cls, n: (c?.n ?? 0) + 1 }));
    show("code");
  };

  const attempt = async (run: () => Promise<void>) => {
    try {
      await run();
    } catch (e) {
      toast.error((e as Error).message);
    }
  };
  const handOff = async (kind: "continue" | "skip" | "recording", run: () => Promise<void>) => {
    setHandoffBusy(kind);
    await attempt(run);
    setHandoffBusy("");
  };
  const signedIn = () =>
    handOff("continue", async () => {
      if (assessing) resource.set(await mobileApi.continueAssessment(id));
      else device.set(await mobileApi.setControl("agent", "The operator has signed in"));
      device.reload();
    });
  const skipSignIn = () =>
    handOff("skip", async () => {
      device.set(await mobileApi.setControl("agent", "The operator chose to continue without signing in"));
      resource.reload();
    });
  const reanalyze = () => void attempt(async () => resource.set(await mobileApi.reanalyze(id)));

  const profile: CopilotProfile = {
    agent: "mobilepilot",
    store: `arcane.mobile.conversation.${id}`,
    title: `Mobile · ${name}`,
    intro:
      "Ask about this app, or let the copilot test something on the phone. You see every step and can take over at any time.",
    starters: [
      "Explain what this app does and where its riskiest code is.",
      "Check what the app stores on the phone and whether any of it is sensitive.",
      "Open every exported screen and deep link, and tell me which ones skip the login.",
      "List the backend requests this app makes and which ones look weak.",
    ],
    placeholder: "Ask the copilot about this app…",
    context: () =>
      [
        `Mobile app testing page. App: ${name} (id ${id}, package ${app.package}, version ${app.version_name}).`,
        app.task_id === null ? "No assessment yet." : `Assessment task #${app.task_id}, phase ${app.phase}.`,
        d
          ? `Phone: ${d.state}, in front: ${d.foreground || "unknown"}, control: ${d.control.holder}, recording traffic: ${d.recording ? "yes" : "no"}.`
          : "Phone: status unknown.",
        `Open tab: ${tab}${tab === "code" && code ? ` (class ${code.name}${code.line ? `, line ${code.line}` : ""})` : ""}.`,
      ].join("\n"),
  };

  const counts: Partial<Record<TabName, number>> = {
    issues: SEVERITIES.reduce((n, s) => n + app.static.counts[s], 0),
    findings: SEVERITIES.reduce((n, s) => n + app.findings[s], 0),
  };
  const phoneOn = d?.state === "ready";
  const gate = (children: (r: StaticReport) => React.ReactNode) => (
    <ReportGate app={app} report={report} onReanalyze={reanalyze}>
      {children}
    </ReportGate>
  );
  const views: Record<TabName, () => React.ReactNode> = {
    overview: () => gate((r) => <OverviewTab app={app} report={r} />),
    issues: () => gate((r) => <IssuesTab report={r} onOpenClass={openClass} />),
    findings: () => <FindingsTab app={app} active={tab === "findings"} />,
    checklist: () => <ChecklistTab app={app} active={tab === "checklist"} />,
    "entry-points": () => gate((r) => <EntryPointsTab report={r} />),
    code: () => gate(() => <CodeTab app={app} target={code} onTarget={setCode} />),
    traffic: () =>
      gate((r) => (
        <TrafficTab
          report={r}
          active={tab === "traffic"}
          recording={!!d?.recording}
          live={!!phoneOn && !!d.recording}
        />
      )),
    files: () => <FilesTab app={app} on={!!phoneOn} active={tab === "files"} />,
    logs: () => <LogsTab app={app} on={!!phoneOn} active={tab === "logs"} />,
    activity: () => <ActivityTab app={app} active={tab === "activity"} />,
  };

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <Header
        app={app}
        copilotOpen={copilot.open}
        onCopilot={toggleCopilot}
        onStart={() => setAssess(true)}
        onStop={() =>
          setAsk({
            title: "Stop the assessment?",
            description: "The AI stops testing. Everything found so far is kept.",
            action: "Stop assessment",
            destructive: true,
            run: () => attempt(async () => resource.set(await mobileApi.stopAssessment(id))),
          })
        }
        onReanalyze={reanalyze}
        onDelete={() =>
          setAsk({
            title: `Delete ${name}?`,
            description:
              "This removes the uploaded file and its analysis. Assessment tasks and their findings stay in Tasks and Findings.",
            action: "Delete app",
            destructive: true,
            run: () =>
              attempt(async () => {
                await mobileApi.deleteApp(id);
                toast.success(`Deleted ${name}`);
                router.push("/function/mobile");
              }),
          })
        }
      />

      {resource.error && <LoadError error={resource.error} onRetry={resource.reload} />}
      {requested && waitingApp && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-500 bg-amber-500/10 px-4 py-2.5 text-sm">
          <span role="status" className="min-w-0 flex-1">
            The phone is in use: {waitingApp.name} is waiting for you to sign in.
          </span>
          <Button size="sm" asChild>
            <Link href={`/function/mobile?app=${waitingApp.id}`}>Open {waitingApp.name}</Link>
          </Button>
        </div>
      )}

      <div
        className={cn(
          "grid min-w-0 gap-3",
          copilot.open && "xl:grid-cols-[minmax(0,1fr)_19rem] 2xl:grid-cols-[minmax(0,1fr)_23rem]",
        )}
      >
        <div
          className={cn(
            "grid min-w-0 gap-3 lg:grid-rows-[auto_minmax(0,1fr)]",
            HEIGHT,
            landscape ? "lg:grid-cols-2" : "lg:grid-cols-[21rem_minmax(0,1fr)] 2xl:grid-cols-[24rem_minmax(0,1fr)]",
          )}
        >
          {mine && d && (
            <HandoffPrompt
              ref={prompt}
              device={d}
              busy={handoffBusy}
              className="lg:col-start-2 lg:row-start-1"
              onContinue={() => void signedIn()}
              onSkip={() => void skipSignIn()}
              onRecording={(on) => void handOff("recording", async () => device.set(await mobileApi.setRecording(on)))}
            />
          )}
          <section
            ref={phoneCell}
            tabIndex={-1}
            aria-label="Phone area"
            className="flex min-h-0 min-w-0 scroll-mt-4 flex-col overflow-hidden rounded-lg border bg-card outline-none lg:col-start-1 lg:row-span-2 lg:row-start-1"
          >
            <PhoneCell
              setup={setup}
              device={device}
              agentActive={assessing || copilotRunning}
              onLive={setLive}
              onLandscape={setLandscape}
              fileStem={app.package || `app-${id}`}
            />
          </section>
          <section
            aria-label="App results"
            className={cn(
              "flex min-h-0 min-w-0 flex-col overflow-hidden rounded-lg border bg-card lg:col-start-2",
              mine ? "lg:row-start-2" : "lg:row-span-2 lg:row-start-1",
            )}
          >
            <div className="border-b px-3 py-2">
              <AppControls app={app} device={d} onDevice={device.set} />
            </div>
            <Tabs value={tab} onValueChange={(v) => show(v as TabName)} className="min-h-0 flex-1 gap-0">
              <div className="border-b px-3 pt-1">
                <TabsList
                  variant="line"
                  className="-mb-px flex-wrap justify-start gap-y-1 overflow-visible group-data-horizontal/tabs:h-auto [&>button]:h-8 [&>button]:flex-none"
                >
                  {TABS.map((t) => (
                    <TabsTrigger key={t.value} value={t.value}>
                      {t.label}
                      {!!counts[t.value] && (
                        <span className="num text-muted-foreground text-xs">{counts[t.value]}</span>
                      )}
                    </TabsTrigger>
                  ))}
                </TabsList>
              </div>
              {TABS.map((t) => (
                <TabsContent
                  key={t.value}
                  value={t.value}
                  forceMount
                  className="min-h-0 overflow-y-auto p-4 data-[state=inactive]:hidden"
                >
                  {opened.includes(t.value) && views[t.value]()}
                </TabsContent>
              ))}
            </Tabs>
          </section>
        </div>

        <aside
          id="mobile-copilot"
          aria-label="Copilot"
          className={cn(
            "h-128 min-w-0 overflow-hidden rounded-lg border bg-card xl:h-[calc(100dvh-14.75rem)] xl:min-h-[34rem]",
            !copilot.open && "hidden",
          )}
        >
          {copilot.used && (
            <Copilot
              profile={profile}
              onRunning={setCopilotRunning}
              actions={
                <Button variant="ghost" size="icon-sm" aria-label="Close the copilot" onClick={toggleCopilot}>
                  <XIcon aria-hidden="true" />
                </Button>
              }
            />
          )}
        </aside>
      </div>

      <AssessDialog
        open={assess}
        onOpenChange={setAssess}
        app={app}
        phoneReady={d !== null && d.state !== "not_installed"}
        phonePossible={setupState !== "unsupported"}
        onSetup={() => {
          setAssess(false);
          phoneCell.current?.scrollIntoView({ block: "start" });
          phoneCell.current?.focus({ preventScroll: true });
        }}
        onStarted={(a) => {
          setAssess(false);
          resource.set(a);
          show("activity");
          toast.success(`Assessment of ${name} started`);
        }}
      />
      <ConfirmDialog ask={ask} onClose={() => setAsk(null)} />
    </div>
  );
}

export function Workspace({ id }: { id: number }) {
  const [initial] = React.useState(initialTab);
  const [every, setEvery] = React.useState(4000);
  const app = useResource(`mobile-app-${id}`, () => mobileApi.app(id), every);
  const a = app.data;
  const next = !a || isAssessing(a) || isAnalyzing(a) ? 4000 : 20_000;
  if (next !== every) setEvery(next);

  if (a) return <OpenWorkspace app={app} initial={initial} />;
  if (app.error)
    return (
      <div className="space-y-3">
        <LoadError error={app.error} onRetry={app.reload} />
        <Button variant="outline" asChild>
          <Link href="/function/mobile">
            <ArrowLeftIcon aria-hidden="true" /> All apps
          </Link>
        </Button>
      </div>
    );
  return (
    <div role="status" aria-label="Loading the app" className="flex flex-col gap-3">
      <Skeleton className="h-11 w-full max-w-xl motion-reduce:animate-none" />
      <div className={cn("grid gap-3 lg:grid-cols-[21rem_minmax(0,1fr)] 2xl:grid-cols-[24rem_minmax(0,1fr)]", HEIGHT)}>
        <Skeleton className="h-96 motion-reduce:animate-none lg:h-auto" />
        <Skeleton className="h-96 motion-reduce:animate-none lg:h-auto" />
      </div>
    </div>
  );
}
