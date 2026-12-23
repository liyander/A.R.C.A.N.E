"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { LogInIcon, ScanSearchIcon, SmartphoneIcon, Trash2Icon, UploadIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { APK_MAX_BYTES, type MobileApp, mobileApi, uploadMobileApp } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { usePageTitle } from "./handoff";
import { useResource } from "./hooks";
import {
  AppIcon,
  type Confirmation,
  ConfirmDialog,
  fmtAgo,
  fmtBytes,
  isAnalyzing,
  isAssessing,
  LoadError,
  Loaded,
  PhasePill,
  SeverityCounts,
  scoreMeta,
} from "./shared";

const ACCEPT = ".apk,.apks,.xapk";
const workspaceUrl = (id: number) => `/function/mobile?app=${id}`;

function checkFile(f: File): string {
  if (!/\.(apk|apks|xapk)$/i.test(f.name)) return `${f.name} is not an .apk, .apks or .xapk file.`;
  if (f.size > APK_MAX_BYTES)
    return `${f.name} is ${fmtBytes(f.size)}. The largest app that can be uploaded is ${fmtBytes(APK_MAX_BYTES)}.`;
  return "";
}

const STEPS = [
  { icon: UploadIcon, title: "Upload the app", text: "ARCANE reads its code at once and lists what looks weak." },
  {
    icon: SmartphoneIcon,
    title: "Start an assessment",
    text: "The app runs on a phone built into ARCANE. You watch the AI use it, live.",
  },
  {
    icon: LogInIcon,
    title: "Sign in when asked",
    text: "You log in on the phone screen yourself, and the AI carries on from there.",
  },
];

function DropZone({ large, onUploaded }: { large: boolean; onUploaded: (apps: MobileApp[], total: number) => void }) {
  const input = React.useRef<HTMLInputElement>(null);
  const abort = React.useRef<AbortController | null>(null);
  const [over, setOver] = React.useState(false);
  const [job, setJob] = React.useState<{ name: string; size: number; fraction: number } | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => () => abort.current?.abort(), []);

  const upload = async (files: File[]) => {
    if (files.length === 0 || job) return;
    const problem = files.map(checkFile).find(Boolean);
    if (problem) {
      setError(problem);
      return;
    }
    setError("");
    const ctl = new AbortController();
    abort.current = ctl;
    const done: MobileApp[] = [];
    try {
      for (const f of files) {
        setJob({ name: f.name, size: f.size, fraction: 0 });
        done.push(await uploadMobileApp(f, (fraction) => setJob({ name: f.name, size: f.size, fraction }), ctl.signal));
      }
    } catch (e) {
      if ((e as Error).name !== "AbortError") setError((e as Error).message);
    } finally {
      abort.current = null;
      setJob(null);
      if (input.current) input.current.value = "";
    }
    if (done.length > 0) onUploaded(done, files.length);
  };

  const percent = job ? Math.round(job.fraction * 100) : 0;

  return (
    <section
      aria-label="Upload an app"
      className={cn(
        "rounded-lg border border-dashed bg-card transition-colors motion-reduce:transition-none",
        over && "border-primary bg-accent",
      )}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        void upload(Array.from(e.dataTransfer.files));
      }}
    >
      <input
        ref={input}
        type="file"
        multiple
        accept={ACCEPT}
        className="hidden"
        aria-label="App file to upload"
        onChange={(e) => void upload(Array.from(e.target.files ?? []))}
      />
      <div
        className={cn("flex flex-wrap items-center gap-x-4 gap-y-3 px-5", large ? "min-h-32 py-6" : "min-h-20 py-4")}
      >
        {job ? (
          <div className="min-w-0 flex-1 basis-80">
            <div className="mb-2 flex items-baseline justify-between gap-3 text-sm">
              <span className="truncate font-medium">{job.name}</span>
              <span className="num shrink-0 text-muted-foreground text-xs">
                {percent < 100
                  ? `${fmtBytes(job.size * job.fraction)} of ${fmtBytes(job.size)} · ${percent}%`
                  : "Reading the package…"}
              </span>
            </div>
            <Progress value={percent} aria-label={`Uploading ${job.name}`} className="h-1.5" />
          </div>
        ) : (
          <>
            <UploadIcon aria-hidden="true" className="size-6 shrink-0 text-primary" />
            <div className="min-w-0 flex-1 basis-64">
              <p className="font-medium">Drop an Android app here</p>
              <p className="text-muted-foreground text-sm">
                .apk, .apks or .xapk, up to {fmtBytes(APK_MAX_BYTES)}. Only test apps you are allowed to test.
              </p>
            </div>
          </>
        )}
        {job ? (
          <Button variant="outline" onClick={() => abort.current?.abort()}>
            <XIcon aria-hidden="true" /> Cancel
          </Button>
        ) : (
          <Button onClick={() => input.current?.click()}>
            <UploadIcon aria-hidden="true" /> Choose file
          </Button>
        )}
      </div>
      {error && (
        <p role="alert" className="border-t px-5 py-2 text-destructive text-sm">
          {error}
        </p>
      )}
    </section>
  );
}

function ScoreCell({ app }: { app: MobileApp }) {
  if (isAnalyzing(app)) return <span className="text-muted-foreground text-xs">Analyzing…</span>;
  if (app.static.state === "error")
    return (
      <span className="text-destructive text-xs" title={app.static.error}>
        Analysis failed
      </span>
    );
  const meta = scoreMeta(app.static.score);
  return (
    <span className="whitespace-nowrap" title="Static score, 0 to 100. Higher is safer.">
      <span className={cn("num font-semibold", meta.className)}>{app.static.score}</span>
      <span className="text-muted-foreground text-xs"> {meta.label}</span>
    </span>
  );
}

function AppRow({ app, onDelete }: { app: MobileApp; onDelete: () => void }) {
  return (
    <TableRow className="group">
      <TableCell className="max-w-0 md:w-[34%]">
        <Link
          href={workspaceUrl(app.id)}
          className="flex min-w-0 items-center gap-3 rounded-md focus-visible:outline-2"
        >
          <AppIcon app={app} />
          <span className="min-w-0">
            <span className="block truncate font-medium group-hover:text-primary">{app.name || app.file_name}</span>
            <span className="block truncate font-mono text-muted-foreground text-xs">
              {[app.package, app.version_name].filter(Boolean).join(" · ") || app.file_name}
            </span>
          </span>
        </Link>
      </TableCell>
      <TableCell className="hidden sm:table-cell">
        <ScoreCell app={app} />
      </TableCell>
      <TableCell className="hidden lg:table-cell">
        <SeverityCounts counts={app.findings} empty="None proven" />
      </TableCell>
      <TableCell className="md:w-[30%] md:max-w-0">
        <PhasePill phase={app.phase} />
        {app.phase_detail && (
          <span className="mt-1 hidden truncate text-muted-foreground text-xs md:block" title={app.phase_detail}>
            {app.phase_detail}
          </span>
        )}
      </TableCell>
      <TableCell className="hidden whitespace-nowrap text-muted-foreground text-xs xl:table-cell">
        <time dateTime={app.created_at} title={new Date(app.created_at).toLocaleString()}>
          {fmtAgo(app.created_at)}
        </time>
      </TableCell>
      <TableCell className="w-10 text-right">
        <Button variant="ghost" size="icon-sm" aria-label={`Delete ${app.name || app.file_name}`} onClick={onDelete}>
          <Trash2Icon aria-hidden="true" />
        </Button>
      </TableCell>
    </TableRow>
  );
}

export function AppsView() {
  const router = useRouter();
  const [busy, setBusy] = React.useState(true);
  const apps = useResource("mobile-apps", mobileApi.apps, busy ? 5000 : 20000);
  const [ask, setAsk] = React.useState<Confirmation | null>(null);

  const working = apps.data?.some((a) => isAnalyzing(a) || isAssessing(a)) !== false;
  if (working !== busy) setBusy(working);
  const waiting = apps.data?.find((a) => a.phase === "login" && isAssessing(a));
  usePageTitle(waiting ? `Sign-in needed: ${waiting.name}` : "Mobile app testing");

  const uploaded = (added: MobileApp[], total: number) => {
    if (added.length === 1 && total === 1) {
      router.push(workspaceUrl(added[0].id));
      return;
    }
    toast.success(`Uploaded ${added.length} of ${total} apps. Their code is being analyzed.`);
    apps.reload();
  };

  const confirmDelete = (app: MobileApp) =>
    setAsk({
      title: `Delete ${app.name || app.file_name}?`,
      description:
        "This removes the uploaded file and its analysis. Assessment tasks and their findings stay in Tasks and Findings.",
      action: "Delete app",
      destructive: true,
      run: async () => {
        try {
          await mobileApi.deleteApp(app.id);
          toast.success(`Deleted ${app.name || app.file_name}`);
        } catch (e) {
          toast.error((e as Error).message);
        }
        apps.reload();
      },
    });

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4">
      <header className="page-header">
        <div>
          <h1 className="page-title">Mobile app testing</h1>
          <p className="page-description">
            Upload an Android app. The AI reads its code, runs it on a phone inside ARCANE and tests it while you watch.
          </p>
        </div>
      </header>

      {waiting && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border-2 border-amber-500 bg-amber-500/10 px-4 py-3">
          <LogInIcon aria-hidden="true" className="size-5 shrink-0 text-amber-600 dark:text-amber-400" />
          <p role="status" className="min-w-0 flex-1 font-medium">
            {waiting.name} is waiting for you to sign in.
          </p>
          <Button asChild>
            <Link href={workspaceUrl(waiting.id)}>Open the phone</Link>
          </Button>
        </div>
      )}

      <Loaded from={apps} rows={4} rowClass="h-16">
        {(list) => (
          <>
            <DropZone large={list.length === 0} onUploaded={uploaded} />
            {list.length === 0 ? (
              <ol className="grid gap-4 md:grid-cols-3">
                {STEPS.map((s, i) => (
                  <li key={s.title} className="rounded-lg border bg-card p-5">
                    <p className="mb-1.5 flex items-center gap-2 font-medium">
                      <s.icon aria-hidden="true" className="size-4 text-primary" />
                      {i + 1}. {s.title}
                    </p>
                    <p className="text-muted-foreground text-sm">{s.text}</p>
                  </li>
                ))}
              </ol>
            ) : (
              <div className="overflow-hidden rounded-lg border bg-card">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>App</TableHead>
                      <TableHead className="hidden sm:table-cell">Static score</TableHead>
                      <TableHead className="hidden lg:table-cell">Findings</TableHead>
                      <TableHead>Latest activity</TableHead>
                      <TableHead className="hidden xl:table-cell">Added</TableHead>
                      <TableHead>
                        <span className="sr-only">Actions</span>
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {list.map((a) => (
                      <AppRow key={a.id} app={a} onDelete={() => confirmDelete(a)} />
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
            {apps.error && <LoadError error={apps.error} onRetry={apps.reload} />}
            <p className="flex items-center gap-2 text-muted-foreground text-xs">
              <ScanSearchIcon aria-hidden="true" className="size-3.5 shrink-0" />
              Static results are leads from reading the code. Findings are proven on the running app.
            </p>
          </>
        )}
      </Loaded>
      <ConfirmDialog ask={ask} onClose={() => setAsk(null)} />
    </div>
  );
}
