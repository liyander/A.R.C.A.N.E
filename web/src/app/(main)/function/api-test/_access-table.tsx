import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { ScanCell, ScanData } from "@/lib/api";
import { cn } from "@/lib/utils";

const VERDICT: Record<ScanCell["verdict"], { label: string; tone: string }> = {
  yes: { label: "Yes", tone: "" },
  same: { label: "Same data", tone: "font-medium" },
  other: { label: "Other data", tone: "" },
  denied: { label: "No", tone: "text-muted-foreground" },
  error: { label: "Error", tone: "text-muted-foreground" },
};

export function AccessTable({ data }: { data?: ScanData | null }) {
  const rows = data?.rows ?? [];
  const accounts = data?.accounts ?? [];
  if (rows.length === 0) return null;
  return (
    <section className="grid gap-2">
      <h3 className="font-medium text-sm">Who can reach what</h3>
      <p className="max-w-prose text-muted-foreground text-sm">
        "Same data" means the same answer as the account that owns it or has the most rights. That is right for public
        things and wrong for private ones. The results below say which is which.
      </p>
      <div className="max-h-[32rem] overflow-auto rounded-lg border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Operation</TableHead>
              {accounts.map((a) => (
                <TableHead key={a}>{a}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((r, i) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: a stored list that never changes
              <TableRow key={i}>
                <TableCell className="max-w-md whitespace-normal">
                  <span className="break-all font-mono text-xs">
                    <span className="text-muted-foreground">{r.method}</span> {r.url}
                  </span>
                  {r.note && <span className="block text-muted-foreground text-xs">{r.note}</span>}
                </TableCell>
                {accounts.map((a) => {
                  const c = r.cells[a];
                  if (!c) {
                    return (
                      <TableCell key={a} className="text-muted-foreground">
                        <span className="sr-only">not tried</span>
                        <span aria-hidden="true">–</span>
                      </TableCell>
                    );
                  }
                  return (
                    <TableCell key={a} className={cn("text-sm", VERDICT[c.verdict].tone)}>
                      {VERDICT[c.verdict].label}
                      {c.status > 0 && <span className="ml-1.5 text-muted-foreground text-xs">{c.status}</span>}
                    </TableCell>
                  );
                })}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </section>
  );
}
