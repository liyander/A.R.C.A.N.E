"use client";

import * as React from "react";

import { RefreshCwIcon, SaveIcon, TicketIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api, type TicketConfig, type TicketConfigInput } from "@/lib/api";

function toInput(c: TicketConfig): TicketConfigInput {
  return {
    github: { repo: c.github.repo, labels: c.github.labels, api: c.github.api, token: "" },
    jira: {
      base_url: c.jira.base_url,
      email: c.jira.email,
      project: c.jira.project,
      issue_type: c.jira.issue_type,
      token: "",
    },
    auto_sync: c.auto_sync,
    retest_on_close: c.retest_on_close,
  };
}

// TicketsCard connects GitHub Issues and Jira. Tokens are write-only: the
// server never sends them back, and agents cannot read them.
export function TicketsCard({ className }: { className?: string }) {
  const [cfg, setCfg] = React.useState<TicketConfig | null>(null);
  const [form, setForm] = React.useState<TicketConfigInput | null>(null);
  const [syncing, setSyncing] = React.useState(false);
  const uid = React.useId();

  React.useEffect(() => {
    api
      .ticketConfig()
      .then((c) => {
        setCfg(c);
        setForm(toInput(c));
      })
      .catch((e: Error) => toast.error(e.message));
  }, []);

  if (!cfg || !form) return null;
  const gh = (p: Partial<TicketConfigInput["github"]>) =>
    setForm((f) => (f ? { ...f, github: { ...f.github, ...p } } : f));
  const jr = (p: Partial<TicketConfigInput["jira"]>) => setForm((f) => (f ? { ...f, jira: { ...f.jira, ...p } } : f));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!form) return;
    try {
      const c = await api.saveTicketConfig(form);
      setCfg(c);
      setForm(toInput(c));
      toast.success("Issue tracker settings saved.");
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function sync() {
    setSyncing(true);
    try {
      const r = await api.syncTickets();
      toast.success(`Checked ${r.checked} tickets, ${r.newly_closed} newly closed.`);
      for (const p of r.problems.slice(0, 3)) toast.error(p);
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setSyncing(false);
    }
  }

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <TicketIcon aria-hidden="true" className="size-4" />
          Issue trackers
        </CardTitle>
        <CardDescription>
          Open a GitHub issue or Jira ticket from a finding, and follow its status. Tokens are stored write-only; agents
          can open and sync tickets but never see the tokens.
        </CardDescription>
        <CardAction>
          <Button variant="ghost" size="sm" onClick={() => void sync()} disabled={syncing}>
            <RefreshCwIcon aria-hidden="true" />
            Sync now
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        <form onSubmit={save} className="grid gap-5">
          <fieldset className="grid gap-3">
            <legend className="mb-1 flex items-center gap-2 font-medium text-sm">
              GitHub Issues {cfg.github.ready && <Badge variant="secondary">Connected</Badge>}
            </legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-repo`}>Repository</Label>
                <Input
                  id={`${uid}-repo`}
                  placeholder="owner/name"
                  value={form.github.repo}
                  onChange={(e) => gh({ repo: e.target.value })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-ghtok`}>Token</Label>
                <Input
                  id={`${uid}-ghtok`}
                  type="password"
                  autoComplete="off"
                  placeholder={
                    cfg.github.token_set
                      ? "Saved (leave empty to keep, - to remove)"
                      : "Fine-grained token with Issues: write"
                  }
                  value={form.github.token ?? ""}
                  onChange={(e) => gh({ token: e.target.value })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-labels`}>Labels</Label>
                <Input
                  id={`${uid}-labels`}
                  placeholder="security, pentest"
                  value={form.github.labels.join(", ")}
                  onChange={(e) =>
                    gh({
                      labels: e.target.value
                        .split(",")
                        .map((x) => x.trim())
                        .filter(Boolean),
                    })
                  }
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-api`}>API URL</Label>
                <Input id={`${uid}-api`} value={form.github.api} onChange={(e) => gh({ api: e.target.value })} />
              </div>
            </div>
          </fieldset>
          <fieldset className="grid gap-3">
            <legend className="mb-1 flex items-center gap-2 font-medium text-sm">
              Jira {cfg.jira.ready && <Badge variant="secondary">Connected</Badge>}
            </legend>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-jurl`}>Site URL</Label>
                <Input
                  id={`${uid}-jurl`}
                  placeholder="https://yourteam.atlassian.net"
                  value={form.jira.base_url}
                  onChange={(e) => jr({ base_url: e.target.value })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-jproj`}>Project key</Label>
                <Input
                  id={`${uid}-jproj`}
                  placeholder="SEC"
                  value={form.jira.project}
                  onChange={(e) => jr({ project: e.target.value })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-jmail`}>Account email</Label>
                <Input id={`${uid}-jmail`} value={form.jira.email} onChange={(e) => jr({ email: e.target.value })} />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-jtok`}>API token</Label>
                <Input
                  id={`${uid}-jtok`}
                  type="password"
                  autoComplete="off"
                  placeholder={cfg.jira.token_set ? "Saved (leave empty to keep, - to remove)" : ""}
                  value={form.jira.token ?? ""}
                  onChange={(e) => jr({ token: e.target.value })}
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-jtype`}>Issue type</Label>
                <Input
                  id={`${uid}-jtype`}
                  value={form.jira.issue_type}
                  onChange={(e) => jr({ issue_type: e.target.value })}
                />
              </div>
            </div>
          </fieldset>
          <div className="grid gap-3">
            <div className="flex items-start gap-3">
              <Switch
                id={`${uid}-auto`}
                checked={form.auto_sync}
                onCheckedChange={(v) => setForm((f) => (f ? { ...f, auto_sync: v } : f))}
                className="mt-0.5"
              />
              <Label htmlFor={`${uid}-auto`} className="grid gap-0.5 font-normal">
                <span className="font-medium">Check ticket status every 10 minutes</span>
              </Label>
            </div>
            <div className="flex items-start gap-3">
              <Switch
                id={`${uid}-retest`}
                checked={form.retest_on_close}
                onCheckedChange={(v) => setForm((f) => (f ? { ...f, retest_on_close: v } : f))}
                className="mt-0.5"
              />
              <Label htmlFor={`${uid}-retest`} className="grid gap-0.5 font-normal">
                <span className="font-medium">Retest when a ticket is closed</span>
                <span className="text-muted-foreground text-xs">
                  Off: a closed ticket marks the finding resolved. On: a retest checks the fix instead.
                </span>
              </Label>
            </div>
          </div>
          <div>
            <Button type="submit">
              <SaveIcon aria-hidden="true" />
              Save
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
