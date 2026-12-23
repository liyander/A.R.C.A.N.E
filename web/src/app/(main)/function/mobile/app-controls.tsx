"use client";

import * as React from "react";

import {
  BookmarkIcon,
  DownloadIcon,
  EllipsisIcon,
  EraserIcon,
  Loader2Icon,
  PlayIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
  SquareIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";
import { type AppAction, type DeviceStatus, type MobileApp, mobileApi } from "@/lib/mobile-api";

import { useResource } from "./hooks";
import { type Confirmation, ConfirmDialog, fmtAgo, fmtBytes, Loaded } from "./shared";

const SNAPSHOT_NAMES: Record<string, string> = {
  clean: "Clean phone",
  "logged-in": "Signed in",
  "account-a": "Signed in as account A",
  "account-b": "Signed in as account B",
};

const DONE: Record<AppAction, string> = {
  launch: "Opened",
  stop: "Stopped",
  clear: "Cleared the data of",
  uninstall: "Uninstalled",
  unpin: "Certificate pinning disabled in",
};

/** Saved phone states: go back to one, or keep the current one under a name. */
function Snapshots({
  disabled,
  onDevice,
  ask,
}: {
  disabled: boolean;
  onDevice: (s: DeviceStatus) => void;
  ask: (c: Confirmation) => void;
}) {
  const id = React.useId();
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [busy, setBusy] = React.useState("");
  const snaps = useResource(open ? "mobile-snapshots" : null, mobileApi.snapshots);
  const valid = /^[A-Za-z0-9][\w-]{0,39}$/.test(name);

  const save = async () => {
    setBusy("save");
    try {
      await mobileApi.saveSnapshot(name);
      toast.success(`Saved the phone as "${name}"`);
      setName("");
      snaps.reload();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const load = async (snapshot: string) => {
    setBusy(snapshot);
    const label = SNAPSHOT_NAMES[snapshot] ?? snapshot;
    try {
      onDevice(await mobileApi.loadSnapshot(snapshot));
      toast.success(`The phone is back at "${label}"`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy("");
    }
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button size="sm" variant="outline" disabled={disabled}>
          {busy ? <Loader2Icon aria-hidden="true" className="animate-spin" /> : <BookmarkIcon aria-hidden="true" />}
          Snapshots
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 gap-3">
        <div>
          <p className="font-medium">Snapshots</p>
          <p className="text-muted-foreground text-xs">
            Saved states of the phone, with its apps, files and sign-ins. Go back to one at any time.
          </p>
        </div>
        <Loaded from={snaps} rows={2}>
          {(list) =>
            list.length === 0 ? (
              <p className="text-muted-foreground text-sm">None saved yet.</p>
            ) : (
              <ul className="max-h-60 divide-y overflow-y-auto rounded-md border">
                {list.map((s) => (
                  <li key={s.name} className="flex items-center gap-2 px-2.5 py-1.5">
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium text-sm" title={s.name}>
                        {SNAPSHOT_NAMES[s.name] ?? s.name}
                      </span>
                      <span className="block text-muted-foreground text-xs">
                        {[fmtAgo(s.created_at), s.size_bytes > 0 && fmtBytes(s.size_bytes)].filter(Boolean).join(" · ")}
                      </span>
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy !== ""}
                      onClick={() => {
                        setOpen(false);
                        ask({
                          title: `Go back to "${SNAPSHOT_NAMES[s.name] ?? s.name}"?`,
                          description:
                            "The phone returns to that saved state. Anything done on it since then is lost unless you save a snapshot first.",
                          action: "Load snapshot",
                          run: () => load(s.name),
                        });
                      }}
                    >
                      Load
                    </Button>
                  </li>
                ))}
              </ul>
            )
          }
        </Loaded>
        <form
          className="grid gap-1.5"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) void save();
          }}
        >
          <Label htmlFor={`${id}-name`}>Save the phone as it is now</Label>
          <div className="flex gap-2">
            <Input
              id={`${id}-name`}
              className="h-8"
              placeholder="before-checkout"
              value={name}
              maxLength={40}
              aria-describedby={`${id}-note`}
              onChange={(e) => setName(e.target.value.trimStart().replace(/\s+/g, "-"))}
            />
            <Button type="submit" size="sm" className="h-8" disabled={!valid || busy !== ""}>
              Save
            </Button>
          </div>
          <p id={`${id}-note`} className="text-muted-foreground text-xs">
            Letters, numbers, - and _.
          </p>
        </form>
      </PopoverContent>
    </Popover>
  );
}

export function AppControls({
  app,
  device,
  onDevice,
}: {
  app: MobileApp;
  device: DeviceStatus | null;
  onDevice: (s: DeviceStatus) => void;
}) {
  const id = React.useId();
  const [busy, setBusy] = React.useState<"" | "install" | "record" | AppAction>("");
  const [ask, setAsk] = React.useState<Confirmation | null>(null);
  const name = app.name || app.package;
  const on = device?.state === "ready";
  const possible = device !== null && device.state !== "not_installed";
  const unpinned = !!app.package && device?.unpinned === app.package;

  const run = async (kind: typeof busy, action: () => Promise<string>) => {
    setBusy(kind);
    try {
      toast.success(await action());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy("");
    }
  };
  const act = (action: AppAction) =>
    run(action, async () => (await mobileApi.action(app.id, action)).detail || `${DONE[action]} ${name}`);
  const icon = (kind: typeof busy, Icon: typeof PlayIcon) =>
    busy === kind ? <Loader2Icon aria-hidden="true" className="animate-spin" /> : <Icon aria-hidden="true" />;

  return (
    <div role="toolbar" aria-label="App controls" className="flex flex-wrap items-center gap-1.5">
      <Button
        size="sm"
        variant="outline"
        disabled={!possible || busy !== ""}
        title={on ? undefined : "Turns the phone on first"}
        onClick={() =>
          void run("install", async () => {
            await mobileApi.install(app.id);
            return `Installed ${name}`;
          })
        }
      >
        {icon("install", DownloadIcon)} {busy === "install" ? "Installing…" : "Install"}
      </Button>
      <Button size="sm" variant="outline" disabled={!on || busy !== ""} onClick={() => void act("launch")}>
        {icon("launch", PlayIcon)} Launch
      </Button>
      <Button size="sm" variant="outline" disabled={!on || busy !== ""} onClick={() => void act("stop")}>
        {icon("stop", SquareIcon)} Stop
      </Button>
      <Button
        size="sm"
        variant="outline"
        disabled={!on || busy !== ""}
        title="Restarts the app with its certificate checks switched off, so its encrypted traffic can be recorded"
        onClick={() => void act("unpin")}
      >
        {unpinned ? icon("unpin", ShieldCheckIcon) : icon("unpin", ShieldOffIcon)}
        {unpinned ? "Pinning disabled" : "Disable pinning"}
      </Button>
      <Snapshots disabled={!on} onDevice={onDevice} ask={setAsk} />
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="icon-sm" variant="outline" aria-label="More app controls" disabled={!on || busy !== ""}>
            {busy === "clear" || busy === "uninstall" ? (
              <Loader2Icon aria-hidden="true" className="animate-spin" />
            ) : (
              <EllipsisIcon aria-hidden="true" />
            )}
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-52">
          <DropdownMenuItem
            onSelect={() =>
              setAsk({
                title: `Clear the data of ${name}?`,
                description:
                  "Its files, settings and sign-in on the phone are erased, as if it had just been installed.",
                action: "Clear data",
                destructive: true,
                run: () => act("clear"),
              })
            }
          >
            <EraserIcon aria-hidden="true" /> Clear app data
          </DropdownMenuItem>
          <DropdownMenuItem
            variant="destructive"
            onSelect={() =>
              setAsk({
                title: `Uninstall ${name}?`,
                description:
                  "The app and its data are removed from the phone. The uploaded file and all results stay in ARCANE.",
                action: "Uninstall",
                destructive: true,
                run: () => act("uninstall"),
              })
            }
          >
            <Trash2Icon aria-hidden="true" /> Uninstall
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <span className="ml-auto flex items-center gap-2">
        <Label htmlFor={`${id}-rec`} className="whitespace-nowrap font-normal text-sm">
          Record traffic
        </Label>
        <Switch
          id={`${id}-rec`}
          checked={device?.recording ?? false}
          disabled={!on || busy !== ""}
          onCheckedChange={(v) =>
            void run("record", async () => {
              onDevice(await mobileApi.setRecording(v));
              return v ? "Recording the app's traffic" : "Traffic recording is off";
            })
          }
        />
      </span>
      <ConfirmDialog ask={ask} onClose={() => setAsk(null)} />
    </div>
  );
}
