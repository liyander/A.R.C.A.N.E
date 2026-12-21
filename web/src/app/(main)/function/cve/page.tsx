"use client";

import * as React from "react";

import { ExternalLinkIcon, SearchIcon, ShieldXIcon, StarIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api, type CVEExploit, type CVEItem } from "@/lib/api";
import { cn } from "@/lib/utils";

const SEV_TONE: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-500 text-white",
  medium: "bg-amber-400 text-black",
  low: "bg-sky-500 text-white",
};

/** Look up published CVEs for a product version, with public exploit repositories to review. */
export default function CVEPage() {
  const [product, setProduct] = React.useState("");
  const [version, setVersion] = React.useState("");
  const [items, setItems] = React.useState<CVEItem[] | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [exploits, setExploits] = React.useState<Record<string, CVEExploit[] | "loading">>({});

  const search = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!product.trim()) return;
    setBusy(true);
    setItems(null);
    try {
      setItems(await api.cveLookup(product.trim(), version.trim()));
    } catch (err) {
      toast.error((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const findExploits = async (id: string) => {
    setExploits((cur) => ({ ...cur, [id]: "loading" }));
    try {
      const list = await api.cveExploits(id);
      setExploits((cur) => ({ ...cur, [id]: list }));
    } catch (err) {
      toast.error((err as Error).message);
      setExploits((cur) => ({ ...cur, [id]: [] }));
    }
  };

  return (
    <div className="space-y-4">
      <div>
        <h1 className="page-title flex items-center gap-2">
          <ShieldXIcon className="size-6" /> CVE lookup
        </h1>
        <p className="page-description">
          Published CVEs (from NVD) whose affected versions include the version you give, worst first, with public
          exploit and proof-of-concept repositories to review. Agents use the same lookup (cve_lookup) when they
          identify a product version. Only the product name and version are sent out, never a target's address. Exploit
          code is listed, never downloaded or run.
        </p>
      </div>

      <Card>
        <CardContent className="pt-4">
          <form onSubmit={search} className="flex flex-wrap items-center gap-2">
            <Input
              className="w-64"
              placeholder="Product, e.g. jquery or apache http server"
              value={product}
              onChange={(e) => setProduct(e.target.value)}
              aria-label="Product"
            />
            <Input
              className="w-36"
              placeholder="Version, e.g. 1.8.3"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              aria-label="Version"
            />
            <Button type="submit" disabled={busy || !product.trim()}>
              <SearchIcon className="size-4" /> {busy ? "Searching NVD…" : "Look up"}
            </Button>
            <span className="text-muted-foreground text-xs">
              Results are cached for a day. NVD allows a few lookups a minute.
            </span>
          </form>
        </CardContent>
      </Card>

      {items && items.length === 0 && <p className="text-muted-foreground text-sm">No CVEs found for that version.</p>}
      {items && items.length > 0 && (
        <p className="text-muted-foreground text-sm">
          {items.length} CVEs. A CVE applies only if the vulnerable feature is reachable: confirm it by testing before
          reporting.
        </p>
      )}
      <div className="space-y-2">
        {items?.map((c) => {
          const ex = exploits[c.id];
          return (
            <Card key={c.id}>
              <CardContent className="space-y-2 pt-4">
                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={`https://nvd.nist.gov/vuln/detail/${c.id}`}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono font-semibold hover:underline"
                  >
                    {c.id}
                  </a>
                  {c.severity && (
                    <span
                      className={cn("rounded px-1.5 py-0.5 font-medium text-xs", SEV_TONE[c.severity] ?? "bg-muted")}
                    >
                      {c.score.toFixed(1)} {c.severity}
                    </span>
                  )}
                  {c.known_exploited && <Badge variant="destructive">Known exploited (CISA)</Badge>}
                  <Badge variant="outline" className="font-normal">
                    {c.match}
                  </Badge>
                  <span className="text-muted-foreground text-xs">{c.published}</span>
                </div>
                <p className="text-sm">{c.summary}</p>
                {(c.exploit_refs?.length ?? 0) > 0 && (
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
                    <span className="text-muted-foreground">Exploit references:</span>
                    {c.exploit_refs?.map((u) => (
                      <a
                        key={u}
                        href={u}
                        target="_blank"
                        rel="noreferrer"
                        className="break-all text-primary hover:underline"
                      >
                        {u}
                      </a>
                    ))}
                  </div>
                )}
                {ex === undefined && (
                  <Button variant="outline" size="sm" onClick={() => void findExploits(c.id)}>
                    Find public exploits
                  </Button>
                )}
                {ex === "loading" && <p className="text-muted-foreground text-xs">Searching GitHub…</p>}
                {Array.isArray(ex) && ex.length === 0 && (
                  <p className="text-muted-foreground text-xs">
                    No public repositories found (or GitHub's rate limit was hit).
                  </p>
                )}
                {Array.isArray(ex) && ex.length > 0 && (
                  <ul className="space-y-1 text-xs">
                    {ex.map((r) => (
                      <li key={r.url} className="flex flex-wrap items-center gap-2">
                        <a
                          href={r.url}
                          target="_blank"
                          rel="noreferrer"
                          className="font-mono text-primary hover:underline"
                        >
                          {r.name} <ExternalLinkIcon className="inline size-3" />
                        </a>
                        <span className="flex items-center gap-0.5 text-muted-foreground">
                          <StarIcon className="size-3" /> {r.stars}
                        </span>
                        {r.description && <span className="text-muted-foreground">{r.description}</span>}
                      </li>
                    ))}
                    <li className="text-muted-foreground">
                      Review code before use. Never run it against systems you are not authorised to test.
                    </li>
                  </ul>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
}
