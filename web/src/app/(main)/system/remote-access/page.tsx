"use client";

import * as React from "react";

import { CloudIcon, CopyIcon, PowerIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api, type RemoteAccess, type TunnelState } from "@/lib/api";

function copy(text: string) {
  void navigator.clipboard.writeText(text).then(() => toast.success("Copied"));
}

function TunnelRow({ title, t, note }: { title: string; t: TunnelState; note: string }) {
  return (
    <div className="space-y-1 rounded-md border p-3">
      <div className="flex items-center gap-2">
        <span className="font-medium text-sm">{title}</span>
        {t.running ? <Badge variant="secondary">on</Badge> : <Badge variant="outline">off</Badge>}
      </div>
      {t.running && t.url ? (
        <div className="flex items-center gap-2">
          <a
            href={t.url}
            target="_blank"
            rel="noreferrer"
            className="break-all font-mono text-primary text-sm hover:underline"
          >
            {t.url}
          </a>
          <button type="button" aria-label="Copy address" onClick={() => copy(t.url ?? "")}>
            <CopyIcon className="size-3.5" />
          </button>
        </div>
      ) : null}
      <p className="text-muted-foreground text-xs">{note}</p>
    </div>
  );
}

/** A Cloudflare quick tunnel to reach the console (and optionally the callback server) from anywhere. */
export default function RemoteAccessPage() {
  const [state, setState] = React.useState<RemoteAccess | null>(null);
  const [callbacks, setCallbacks] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .remoteAccess()
      .then(setState)
      .catch((e: Error) => toast.error(e.message));
  }, []);

  React.useEffect(() => {
    load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, [load]);

  const start = async () => {
    if (
      !window.confirm(
        "This puts the ARCANE console on a public https address. Anyone with the address reaches its login page. Continue?",
      )
    )
      return;
    setBusy(true);
    try {
      setState(await api.startRemoteAccess(callbacks));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      setState(await api.stopRemoteAccess());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const on = state?.console.running;

  return (
    <div className="max-w-3xl space-y-4">
      <div>
        <h1 className="page-title flex items-center gap-2">
          <CloudIcon className="size-6" /> Remote access
        </h1>
        <p className="page-description">
          Reach this console from your phone or another machine through a Cloudflare quick tunnel: a temporary public
          https address that forwards to ARCANE on this machine. Your ARCANE login still protects it. The address changes
          each time you turn it on.
        </p>
      </div>

      {state && !state.installed && (
        <Alert>
          <AlertTitle>cloudflared is not installed</AlertTitle>
          <AlertDescription>
            Install it, then come back: <code className="rounded bg-muted px-1">{state.install_hint}</code>
          </AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Tunnel</CardTitle>
          <CardDescription>
            Use a strong operator password before turning this on. Turn it off when you are done; it also stops when
            ARCANE stops.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {state && (
            <>
              <TunnelRow title="Console" t={state.console} note="The ARCANE web console and API." />
              <TunnelRow
                title="Callbacks and exploit server"
                t={state.callbacks}
                note="Makes callback URLs and hosted exploit pages reachable for remote targets and victims while it runs, without changing your Callbacks settings."
              />
            </>
          )}
          {!on && (
            <div className="flex items-start gap-3">
              <Switch id="ra-cb" checked={callbacks} onCheckedChange={setCallbacks} />
              <div>
                <Label htmlFor="ra-cb">Also expose callbacks and the exploit server</Label>
                <p className="text-muted-foreground text-xs">
                  Needed for blind vulnerabilities and exploits against remote targets.
                </p>
              </div>
            </div>
          )}
          <div className="flex gap-2">
            {on ? (
              <Button variant="outline" disabled={busy} onClick={() => void stop()}>
                <PowerIcon className="size-4" /> Turn off
              </Button>
            ) : (
              <Button disabled={busy || !state?.installed} onClick={() => void start()}>
                <CloudIcon className="size-4" /> {busy ? "Starting tunnel…" : "Turn on remote access"}
              </Button>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
