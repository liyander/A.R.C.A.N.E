"use client";

import * as React from "react";

import { CopyIcon, DownloadIcon, Loader2Icon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api, type CryptoScan, type FridaResult } from "@/lib/api";
import { cn } from "@/lib/utils";

function Busy({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-center gap-2 text-muted-foreground text-sm">
      <Loader2Icon aria-hidden="true" className="size-4 animate-spin" />
      {children}
    </p>
  );
}

// FridaView builds a Frida script from templates. Nothing runs here: the
// operator runs it with frida on their own test device.
export function FridaView({ path, onAsk }: { path: string; onAsk?: (text: string) => void }) {
  const [base, setBase] = React.useState<FridaResult | null>(null);
  const [chosen, setChosen] = React.useState<Set<string>>(new Set());
  const [extra, setExtra] = React.useState("");
  const [natives, setNatives] = React.useState("");
  const [ssl, setSSL] = React.useState(true);
  const [root, setRoot] = React.useState(false);
  const [crypto, setCrypto] = React.useState(false);
  const [script, setScript] = React.useState<FridaResult | null>(null);
  const [error, setError] = React.useState("");
  const uid = React.useId();

  React.useEffect(() => {
    setBase(null);
    setScript(null);
    setChosen(new Set());
    setError("");
    api
      .reverseFrida({ path, suggest: true })
      .then(setBase)
      .catch((e: Error) => setError(e.message));
  }, [path]);

  async function build() {
    const classes = [
      ...chosen,
      ...extra
        .split("\n")
        .map((x) => x.trim())
        .filter(Boolean),
    ].map((line) => {
      const [name, methods] = line.split("#");
      return { name: name.trim(), methods: methods ? methods.split(",").map((m) => m.trim()) : [] };
    });
    try {
      setScript(
        await api.reverseFrida({
          path,
          classes,
          natives: natives
            .split("\n")
            .map((x) => x.trim())
            .filter(Boolean),
          ssl_bypass: ssl,
          root_bypass: root,
          trace_crypto: crypto,
        }),
      );
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  function download() {
    if (!script) return;
    const url = URL.createObjectURL(new Blob([script.script], { type: "text/javascript" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${script.package || "hooks"}.js`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (error) return <p className="text-destructive text-sm">{error}</p>;
  if (!base) return <Busy>Reading classes…</Busy>;
  const toggle = (c: string, on: boolean) =>
    setChosen((s) => {
      const n = new Set(s);
      if (on) n.add(c);
      else n.delete(c);
      return n;
    });

  return (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <p className="text-muted-foreground text-sm">
        Build a Frida script from templates and run it on your own test device:{" "}
        <code>frida -U -f {base.package || "<package>"} -l script.js</code>. Nothing is executed from here.
      </p>
      <div className="grid grid-cols-1 gap-4 2xl:grid-cols-2">
        <div className="grid content-start gap-3">
          <h3 className="font-medium text-sm">
            Classes to hook{" "}
            {base.app_classes !== undefined && (
              <span className="font-normal text-muted-foreground">({base.app_classes} app classes)</span>
            )}
          </h3>
          {(base.suggested_classes ?? []).length > 0 ? (
            <div className="grid max-h-72 gap-1.5 overflow-auto rounded-md border p-2">
              {(base.suggested_classes ?? []).map((s) => (
                <div key={s.class} className="flex items-start gap-2 text-sm">
                  <Checkbox
                    id={`${uid}-${s.class}`}
                    checked={chosen.has(s.class)}
                    onCheckedChange={(v) => toggle(s.class, v === true)}
                    className="mt-0.5"
                  />
                  <Label htmlFor={`${uid}-${s.class}`} className="grid gap-0 font-normal">
                    <span className="break-all font-mono text-xs">{s.class}</span>
                    <span className="text-muted-foreground text-xs">{s.reason}</span>
                  </Label>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground text-xs">No suggestions for this file.</p>
          )}
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-extra`}>More classes, one per line (add #method1,method2 to limit)</Label>
            <Textarea
              id={`${uid}-extra`}
              rows={3}
              className="font-mono text-xs"
              placeholder="com.example.app.net.ApiClient#login,refreshToken"
              value={extra}
              onChange={(e) => setExtra(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor={`${uid}-nat`}>Native exports, one per line</Label>
            <Textarea
              id={`${uid}-nat`}
              rows={2}
              className="font-mono text-xs"
              placeholder="libnative-lib.so!Java_com_example_Native_check"
              value={natives}
              onChange={(e) => setNatives(e.target.value)}
            />
            {(base.exports ?? []).length > 0 && (
              <p className="text-muted-foreground text-xs">Exports: {(base.exports ?? []).slice(0, 20).join(", ")}</p>
            )}
          </div>
          <div className="flex flex-wrap gap-4 text-sm">
            {(
              [
                ["ssl", "SSL pinning bypass", ssl, setSSL],
                ["root", "Root detection bypass", root, setRoot],
                ["crypto", "Trace crypto (keys, IVs, data)", crypto, setCrypto],
              ] as const
            ).map(([k, label, v, set]) => (
              <div key={k} className="flex items-center gap-2">
                <Checkbox id={`${uid}-${k}`} checked={v} onCheckedChange={(x) => set(x === true)} />
                <Label htmlFor={`${uid}-${k}`} className="font-normal">
                  {label}
                </Label>
              </div>
            ))}
          </div>
          <div className="flex gap-2">
            <Button onClick={() => void build()}>Build script</Button>
            {onAsk && (
              <Button
                variant="outline"
                onClick={() =>
                  onAsk(
                    "Look at this app and tell me which classes and methods to hook with Frida to see how it authenticates and protects its traffic. Use re_frida to build the script.",
                  )
                }
              >
                <SparklesIcon aria-hidden="true" />
                Ask AI what to hook
              </Button>
            )}
          </div>
        </div>
        <div className="grid content-start gap-2">
          <div className="flex items-center gap-2">
            <h3 className="font-medium text-sm">Script</h3>
            {script && (
              <>
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto"
                  onClick={() => void navigator.clipboard.writeText(script.script).then(() => toast.success("Copied."))}
                >
                  <CopyIcon aria-hidden="true" />
                  Copy
                </Button>
                <Button size="sm" variant="ghost" onClick={download}>
                  <DownloadIcon aria-hidden="true" />
                  Download
                </Button>
              </>
            )}
          </div>
          {script?.skipped?.length ? (
            <p className="text-amber-700 text-xs dark:text-amber-400">
              Skipped invalid names: {script.skipped.join(", ")}
            </p>
          ) : null}
          <pre className="max-h-[36rem] min-h-60 overflow-auto rounded-md border bg-muted/30 p-3 font-mono text-xs">
            {script?.script ?? "Choose what to hook, then Build script."}
          </pre>
        </div>
      </div>
    </div>
  );
}

const SEV_STYLE: Record<string, string> = {
  high: "bg-destructive/15 text-destructive",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  low: "bg-muted text-foreground",
  info: "bg-muted text-muted-foreground",
};

export function CryptoView({ path, onAsk }: { path: string; onAsk?: (text: string) => void }) {
  const [data, setData] = React.useState<CryptoScan | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(() => {
    setData(null);
    setError("");
    api
      .reverseCrypto(path)
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, [path]);
  React.useEffect(load, [load]);

  if (error) return <p className="text-destructive text-sm">{error}</p>;
  if (!data) return <Busy>Scanning…</Busy>;
  const counts = data.issues.reduce<Record<string, number>>((m, i) => {
    m[i.severity] = (m[i.severity] ?? 0) + 1;
    return m;
  }, {});

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted-foreground">
          Scanned {data.source}
          {data.files_scanned ? ` (${data.files_scanned} files)` : ""}:
        </span>
        {(["high", "medium", "low"] as const).map((s) => (
          <Badge key={s} className={SEV_STYLE[s]}>
            {counts[s] ?? 0} {s}
          </Badge>
        ))}
        <Button size="sm" variant="ghost" className="ml-auto" onClick={load}>
          Scan again
        </Button>
      </div>
      {data.hint && <p className="text-muted-foreground text-xs">{data.hint}</p>}
      {data.issues.length === 0 ? (
        <p className="text-muted-foreground text-sm">No crypto misuse found by the rules.</p>
      ) : (
        <div className="divide-y rounded-md border">
          {data.issues.map((i, n) => (
            <div
              // biome-ignore lint/suspicious/noArrayIndexKey: issues have no id
              key={n}
              className="grid gap-1 px-3 py-2 text-sm"
            >
              <div className="flex flex-wrap items-center gap-2">
                <Badge className={cn(SEV_STYLE[i.severity])}>{i.severity}</Badge>
                <span className="font-medium">{i.title}</span>
                {i.file && (
                  <code className="text-muted-foreground text-xs">
                    {i.file}
                    {i.line ? `:${i.line}` : ""}
                  </code>
                )}
                {onAsk && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto h-7"
                    onClick={() =>
                      onAsk(
                        `Is this crypto issue exploitable in this app? ${i.title}${i.file ? ` in ${i.file}:${i.line}` : ""}: ${i.snippet}`,
                      )
                    }
                  >
                    <SparklesIcon aria-hidden="true" />
                    Ask AI
                  </Button>
                )}
              </div>
              <code className="break-all rounded bg-muted/50 px-2 py-1 text-xs">{i.snippet}</code>
              <p className="text-muted-foreground text-xs">{i.advice}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
