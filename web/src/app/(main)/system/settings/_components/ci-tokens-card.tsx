"use client";

import * as React from "react";

import { CopyIcon, PlusIcon, Trash2Icon, WorkflowIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, type CIToken } from "@/lib/api";

// CITokensCard manages the tokens CI pipelines use to launch regression
// campaigns and read their verdict (docs/ci.md). A token is shown once.
export function CITokensCard({ className }: { className?: string }) {
  const [tokens, setTokens] = React.useState<CIToken[] | null>(null);
  const [name, setName] = React.useState("");
  const [fresh, setFresh] = React.useState<string | null>(null);

  const load = React.useCallback(() => {
    api
      .ciTokens()
      .then(setTokens)
      .catch((e: Error) => toast.error(e.message));
  }, []);
  React.useEffect(load, [load]);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    try {
      const r = await api.createCIToken(name.trim());
      setFresh(r.token);
      setName("");
      load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  async function revoke(t: CIToken) {
    if (!window.confirm(`Revoke "${t.name}"? Pipelines using it stop working.`)) return;
    try {
      await api.deleteCIToken(t.id);
      load();
    } catch (err) {
      toast.error((err as Error).message);
    }
  }

  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <WorkflowIcon className="size-4" />
          CI tokens
        </CardTitle>
        <CardDescription>
          Let a CI pipeline launch a regression campaign and fail the build on a reproduced gap or a high-severity
          finding: <code className="text-xs">POST /api/ci/campaigns/{"{id}"}/launch</code>, then poll{" "}
          <code className="text-xs">GET /api/ci/runs/{"{id}"}?fail_on=high</code>. See docs/ci.md for a GitHub Actions
          example.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <form onSubmit={create} className="flex gap-2">
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Token name, e.g. github-actions"
            aria-label="Token name"
            maxLength={80}
          />
          <Button type="submit" disabled={!name.trim()}>
            <PlusIcon aria-hidden="true" />
            Create
          </Button>
        </form>
        {fresh && (
          <div className="grid gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
            <span>Copy this token now. It is not shown again.</span>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 break-all rounded bg-background px-2 py-1 text-xs">{fresh}</code>
              <Button
                size="icon"
                variant="ghost"
                aria-label="Copy token"
                onClick={() => void navigator.clipboard.writeText(fresh).then(() => toast.success("Copied"))}
              >
                <CopyIcon aria-hidden="true" />
              </Button>
            </div>
          </div>
        )}
        {tokens && tokens.length > 0 ? (
          <ul className="divide-y rounded-md border text-sm">
            {tokens.map((t) => (
              <li key={t.id} className="flex items-center gap-3 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className="font-medium">{t.name}</div>
                  <div className="text-muted-foreground text-xs">
                    <code>{t.prefix}…</code> · created {new Date(t.created_at).toLocaleDateString()} ·{" "}
                    {t.last_used_at ? `last used ${new Date(t.last_used_at).toLocaleString()}` : "never used"}
                  </div>
                </div>
                <Button size="icon" variant="ghost" aria-label={`Revoke ${t.name}`} onClick={() => void revoke(t)}>
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        ) : (
          tokens && <p className="text-muted-foreground text-sm">No tokens yet.</p>
        )}
      </CardContent>
    </Card>
  );
}
