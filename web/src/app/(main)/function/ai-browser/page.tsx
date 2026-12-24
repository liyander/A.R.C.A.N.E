"use client";

import * as React from "react";

import { GlobeIcon, PowerIcon, RadioIcon, ShieldOffIcon, UsersIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api, type BrowserAccount, type BrowserElement, type OperatorBrowser } from "@/lib/api";

import { BrowserPane } from "./browser-pane";
import { Copilot } from "./copilot";
import { Devtools } from "./devtools";

function elementPrompt(el: BrowserElement) {
  const what = [el.tag, el.type && `type=${el.type}`, el.name && `name=${el.name}`].filter(Boolean).join(" ");
  const text = el.text ? ` with text "${el.text.slice(0, 80)}"` : "";
  return `About this element (${what}${text}), selector \`${el.selector}\`${el.form ? `, in the form posting to ${el.form}` : ""}:\n\n`;
}

export default function AIBrowserPage() {
  const [state, setState] = React.useState<OperatorBrowser | null>(null);
  const [record, setRecord] = React.useState(true);
  const [startUrl, setStartUrl] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const uid = React.useId();
  const [account, setAccount] = React.useState<BrowserAccount>("a");
  const [prefill, setPrefill] = React.useState<{ text: string; n: number } | undefined>();

  const load = React.useCallback(() => {
    api
      .operatorBrowser()
      .then((s) => {
        setState(s);
        if (s.running) setRecord(s.record);
      })
      .catch((e: Error) => toast.error(e.message));
  }, []);

  React.useEffect(() => {
    load();
    const t = window.setInterval(load, 3000);
    return () => window.clearInterval(t);
  }, [load]);

  const start = async (rec: boolean) => {
    setBusy(true);
    try {
      let url = startUrl.trim();
      if (url && !/^[a-z][a-z0-9+.-]*:/i.test(url)) url = `https://${url}`;
      setState(await api.startOperatorBrowser(rec, url || undefined));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    try {
      setState(await api.stopOperatorBrowser());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const select = async (id: string) => {
    try {
      setState(await api.setOperatorTab(id));
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const startSecond = async () => {
    setBusy(true);
    try {
      setState(await api.startOperatorBrowser(state?.record ?? true, undefined, "b"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const stopSecond = async () => {
    setBusy(true);
    try {
      setState(await api.stopOperatorBrowser("b"));
      setAccount("a");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const view = account === "b" ? state?.second : state;
  const active = view?.tabs.find((t) => t.id === view.active) ?? view?.tabs[0];
  const tabLabel = active ? `${account === "b" ? "account B (second user), " : ""}${active.name}` : "";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="page-title flex items-center gap-2">
            <GlobeIcon className="size-6" /> AI browser
          </h1>
          <p className="page-description">
            Your own browser inside ARCANE, with an AI copilot beside it. Sign in to the application you are testing
            (sessions are kept between restarts), browse it yourself, and ask the copilot to explore and pentest it in
            the same tab.
          </p>
        </div>
        {state?.running && (
          <div className="flex flex-wrap items-center gap-2">
            {state.record ? (
              <Badge variant="secondary" title="Requests go through the recording proxy">
                <RadioIcon className="size-3" /> Recording traffic
              </Badge>
            ) : (
              <Badge variant="outline" title="Requests go straight out; nothing is recorded">
                <ShieldOffIcon className="size-3" /> Not recording
              </Badge>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => void start(!state.record)}
              title="Restarts the browser; your sign-ins are kept"
            >
              {state.record ? "Stop recording" : "Record traffic"}
            </Button>
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void stop()}>
              <PowerIcon className="size-4" /> Close browser
            </Button>
          </div>
        )}
      </div>

      {state && !state.running && (
        <Card className="max-w-2xl">
          <CardHeader>
            <CardTitle className="text-base">Open the AI browser</CardTitle>
            <CardDescription>
              A Chrome profile that belongs to ARCANE and stays signed in between sessions. Sign in to Google or the
              application under test once; the copilot works with that session.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {!state.available && (
              <p className="text-destructive text-sm">
                No Chrome or Edge was found on the server. Install one, or set ARCANE_CHROME to its path.
              </p>
            )}
            <div className="space-y-1.5">
              <Label htmlFor={`${uid}-url`}>Start at (optional)</Label>
              <Input
                id={`${uid}-url`}
                placeholder="https://app.example.com"
                value={startUrl}
                onChange={(e) => setStartUrl(e.target.value)}
              />
            </div>
            <div className="flex items-start gap-3">
              <Switch id={`${uid}-rec`} checked={record} onCheckedChange={setRecord} disabled={!state.proxy} />
              <div className="space-y-0.5">
                <Label htmlFor={`${uid}-rec`}>Record traffic</Label>
                <p className="text-muted-foreground text-xs">
                  {state.proxy
                    ? "Requests go through the recording proxy, so they appear in Traffic and count as evidence. Turn it off while you sign in to personal accounts: recorded traffic includes what you type."
                    : "Traffic capture is off in Settings, so nothing is recorded."}
                </p>
              </div>
            </div>
            <Button disabled={busy || !state.available} onClick={() => void start(record && state.proxy)}>
              <GlobeIcon className="size-4" /> {busy ? "Opening…" : "Open browser"}
            </Button>
          </CardContent>
        </Card>
      )}

      {state?.running && (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_24rem]">
          <Card className="min-w-0">
            <CardContent className="pt-4">
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <ToggleGroup
                  type="single"
                  size="sm"
                  variant="outline"
                  value={account}
                  onValueChange={(v) => v && setAccount(v as BrowserAccount)}
                >
                  <ToggleGroupItem value="a" className="text-xs">
                    Account A
                  </ToggleGroupItem>
                  <ToggleGroupItem value="b" className="text-xs">
                    <UsersIcon className="size-3.5" /> Account B
                  </ToggleGroupItem>
                </ToggleGroup>
                <span className="text-muted-foreground text-xs">
                  {account === "a"
                    ? "Your main browser."
                    : "A second browser with its own sign-ins: log in as another user to test access control."}
                </span>
                {account === "b" && state.second.running && (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="ml-auto h-7"
                    disabled={busy}
                    onClick={() => void stopSecond()}
                  >
                    <PowerIcon className="size-3.5" /> Close account B
                  </Button>
                )}
              </div>
              {account === "b" && !state.second.running ? (
                <div className="flex aspect-[16/10] flex-col items-center justify-center gap-3 rounded-md border border-dashed p-6 text-center">
                  <UsersIcon className="size-8 text-muted-foreground" />
                  <p className="max-w-md text-muted-foreground text-sm">
                    Open a second browser, separate from your main one, and sign in there as a different user. The
                    copilot can then repeat what one user does as the other and compare the results.
                  </p>
                  <Button disabled={busy} onClick={() => void startSecond()}>
                    {busy ? "Opening…" : "Open account B"}
                  </Button>
                </div>
              ) : (
                <BrowserPane
                  key={account}
                  account={account}
                  tabs={view?.tabs ?? []}
                  active={view?.active ?? ""}
                  onSelect={(id) => void select(id)}
                  onChanged={load}
                  onPick={(el) => setPrefill({ text: elementPrompt(el), n: Date.now() })}
                />
              )}
              <Devtools tabId={active?.id} />
              <p className="mt-2 text-muted-foreground text-xs">
                Click the page, then type; paste works too. Some sign-in pages (Google among them) may refuse an
                automated browser; if one does, sign in with a test account or a login macro instead.
              </p>
            </CardContent>
          </Card>
          <Card className="h-[calc(100vh-14rem)] min-h-[32rem] overflow-hidden p-0">
            <Copilot pageUrl={active?.url ?? ""} tabName={tabLabel} prefill={prefill} />
          </Card>
        </div>
      )}
    </div>
  );
}
