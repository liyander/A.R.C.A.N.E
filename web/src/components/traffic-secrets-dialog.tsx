"use client";

import * as React from "react";

import { KeyRoundIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api, type TrafficSecret } from "@/lib/api";

// TrafficSecretsDialog scans recorded traffic for exposed keys, tokens and
// passwords. Values arrive masked; the exchange id opens the full flow.
export function TrafficSecretsDialog({ host, onOpenExchange }: { host: string; onOpenExchange: (id: string) => void }) {
  const [open, setOpen] = React.useState(false);
  const [limit, setLimit] = React.useState(500);
  const [data, setData] = React.useState<{ scanned: number; secrets: TrafficSecret[] } | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function scan(n = limit) {
    setBusy(true);
    try {
      setData(await api.trafficSecrets(host, n));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Button
        variant="outline"
        size="sm"
        onClick={() => {
          setOpen(true);
          void scan();
        }}
      >
        <KeyRoundIcon className="size-3.5" />
        Scan for secrets
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[85vh] overflow-hidden sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle>Secrets in recorded traffic</DialogTitle>
            <DialogDescription>
              API keys, cloud credentials, tokens, private keys and passwords found in the newest {limit} exchanges
              {host ? ` for hosts matching “${host}”` : ""}. Values are masked here; open the exchange to see it in
              context. A key in a response is usually a finding.
            </DialogDescription>
          </DialogHeader>
          <div className="flex items-center gap-2 text-sm">
            <span className="text-muted-foreground">Scan the newest</span>
            <select
              value={limit}
              onChange={(e) => {
                const n = Number(e.target.value);
                setLimit(n);
                void scan(n);
              }}
              className="h-8 rounded-md border bg-background px-2 text-sm"
              aria-label="Exchanges to scan"
            >
              {[200, 500, 1000, 3000].map((n) => (
                <option key={n} value={n}>
                  {n} exchanges
                </option>
              ))}
            </select>
            {busy && <Loader2Icon aria-hidden="true" className="size-4 animate-spin text-muted-foreground" />}
            {data && !busy && <span className="text-muted-foreground">{data.scanned} scanned</span>}
          </div>
          <div className="min-h-0 overflow-auto rounded-md border" style={{ maxHeight: "55vh" }}>
            {!data ? (
              <p className="p-6 text-center text-muted-foreground text-sm">Scanning…</p>
            ) : data.secrets.length === 0 ? (
              <p className="p-6 text-center text-muted-foreground text-sm">No secrets found.</p>
            ) : (
              <table className="w-full text-xs">
                <tbody>
                  {data.secrets.map((s) => (
                    <tr key={`${s.kind}-${s.masked}-${s.exchange_id}`} className="border-b align-top last:border-0">
                      <td className="px-3 py-2">
                        <Badge variant={s.where === "response" ? "destructive" : "secondary"} className="text-[10px]">
                          {s.where}
                        </Badge>
                      </td>
                      <td className="px-2 py-2">
                        <div className="font-medium">{s.kind}</div>
                        <div className="font-mono text-muted-foreground">{s.masked}</div>
                      </td>
                      <td className="w-full break-all px-2 py-2">
                        <button
                          type="button"
                          className="text-left hover:text-primary hover:underline"
                          onClick={() => {
                            setOpen(false);
                            onOpenExchange(s.exchange_id);
                          }}
                        >
                          {s.url}
                        </button>
                        {s.count > 1 && <span className="ml-2 text-muted-foreground">seen {s.count}×</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
