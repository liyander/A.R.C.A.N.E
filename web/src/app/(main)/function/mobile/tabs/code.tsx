"use client";

import * as React from "react";

import { SearchIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type CodeHit, type MobileApp, mobileApi } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { useDebounced, useResource } from "../hooks";
import { Loaded } from "../shared";

const LINE_REM = 1.125;

/** What the Code tab should show; `n` changes on each request, so the same class can be opened again. */
export interface CodeTarget {
  name: string;
  line?: number;
  n: number;
}

const shortName = (cls: string) => cls.slice(cls.lastIndexOf(".") + 1);
const packageOf = (cls: string) => cls.slice(0, Math.max(0, cls.lastIndexOf(".")));

function SourceView({ app, target }: { app: MobileApp; target: CodeTarget }) {
  const source = useResource(`source-${app.id}-${target.name}`, () => mobileApi.source(app.id, target.name));
  const box = React.useRef<HTMLDivElement>(null);
  const code = source.data?.code;
  const lines = code === undefined ? 0 : code.split("\n").length;

  // biome-ignore lint/correctness/useExhaustiveDependencies: `n` means "go there again".
  React.useEffect(() => {
    const el = box.current;
    if (!el || code === undefined) return;
    const rem = Number.parseFloat(getComputedStyle(document.documentElement).fontSize);
    el.scrollTo({ top: target.line ? Math.max(0, (target.line - 5) * LINE_REM * rem) : 0, left: 0 });
  }, [code, target.line, target.n]);

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col">
      <div className="flex items-center gap-2 border-b px-3 py-1.5">
        <span className="min-w-0 flex-1 truncate font-mono text-xs" title={target.name}>
          {target.name}
        </span>
        {source.data && <Badge variant="outline">{source.data.lang === "java" ? "Java" : "Smali"}</Badge>}
        <CopyButton text={code} size="xs" variant="ghost" successMessage="Source copied" />
      </div>
      {source.data?.lang === "smali" && !app.static.decompiled && (
        <p className="border-b bg-muted/50 px-3 py-1 text-muted-foreground text-xs">
          Low-level code for now. Readable Java appears once decompiling is done.
        </p>
      )}
      <Loaded from={source} rowClass="h-5" pad="p-3">
        {(src) => (
          <section
            ref={box}
            aria-label={`Source of ${target.name}`}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: a scroll area must be reachable by keyboard
            tabIndex={0}
            className="min-h-0 flex-1 overflow-auto font-mono text-xs outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
            style={{ lineHeight: `${LINE_REM}rem` }}
          >
            <div className="relative flex w-max min-w-full py-2">
              {target.line !== undefined && target.line > 0 && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bg-amber-500/20"
                  style={{ top: `calc(0.5rem + ${(target.line - 1) * LINE_REM}rem)`, height: `${LINE_REM}rem` }}
                />
              )}
              <pre
                aria-hidden="true"
                className="sticky left-0 select-none border-r bg-card px-2 text-right text-muted-foreground/70"
              >
                {Array.from({ length: lines }, (_, i) => i + 1).join("\n")}
              </pre>
              <pre className="relative px-3 [tab-size:4]">{src.code}</pre>
            </div>
          </section>
        )}
      </Loaded>
    </div>
  );
}

function ResultButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-current={active}
      className={cn(
        "block w-full border-b px-3 py-1.5 text-left hover:bg-accent/60 focus-visible:outline-2 focus-visible:-outline-offset-2",
        active && "bg-accent",
      )}
      onClick={onClick}
    >
      {children}
    </button>
  );
}

function ClassList({
  app,
  open,
  onOpen,
}: {
  app: MobileApp;
  open: string | undefined;
  onOpen: (name: string) => void;
}) {
  // Start in the app's own package: the rest is mostly libraries.
  const [q, setQ] = React.useState(app.package);
  const settled = useDebounced(q.trim());
  const classes = useResource(`classes-${app.id}-${settled}`, () => mobileApi.classes(app.id, settled));
  return (
    <>
      <div className="border-b p-2">
        <Input
          type="search"
          className="h-8 font-mono text-xs"
          aria-label="Find a class"
          placeholder="Find a class"
          spellCheck={false}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <Loaded from={classes} rowClass="h-8" pad="p-2">
          {(list) =>
            list.length === 0 ? (
              <p className="p-3 text-muted-foreground text-sm">No class matches “{settled}”.</p>
            ) : (
              list.map((c) => (
                <ResultButton key={c} active={c === open} onClick={() => onOpen(c)}>
                  <span className="block truncate font-medium font-mono text-xs" title={c}>
                    {shortName(c)}
                  </span>
                  <span className="block truncate font-mono text-muted-foreground text-xs">{packageOf(c)}</span>
                </ResultButton>
              ))
            )
          }
        </Loaded>
      </div>
    </>
  );
}

function CodeSearch({
  app,
  open,
  onOpen,
}: {
  app: MobileApp;
  open: CodeTarget | null;
  onOpen: (hit: CodeHit) => void;
}) {
  const [draft, setDraft] = React.useState("");
  const [q, setQ] = React.useState("");
  const hits = useResource(q ? `search-${app.id}-${q}` : null, () => mobileApi.search(app.id, q));
  return (
    <>
      <form
        className="flex gap-1.5 border-b p-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (draft.trim() === q) hits.reload();
          setQ(draft.trim());
        }}
      >
        <Input
          type="search"
          className="h-8 font-mono text-xs"
          aria-label="Search the code with a regular expression"
          placeholder="Regex, e.g. api_?key"
          spellCheck={false}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
        />
        <Button type="submit" size="icon" variant="outline" aria-label="Search" disabled={!draft.trim()}>
          <SearchIcon aria-hidden="true" />
        </Button>
      </form>
      <div className="min-h-0 flex-1 overflow-y-auto">
        {q ? (
          <Loaded from={hits} rowClass="h-10" pad="p-2">
            {(list) =>
              list.length === 0 ? (
                <p className="p-3 text-muted-foreground text-sm">No matches.</p>
              ) : (
                <>
                  <p role="status" className="num border-b px-3 py-1 text-muted-foreground text-xs">
                    {list.length} {list.length === 1 ? "match" : "matches"}
                  </p>
                  {list.map((h, i) => (
                    <ResultButton
                      // biome-ignore lint/suspicious/noArrayIndexKey: one line can match twice, and the list is replaced as a whole
                      key={`${h.class}-${h.line}-${i}`}
                      active={open?.name === h.class && open.line === h.line}
                      onClick={() => onOpen(h)}
                    >
                      <span className="block truncate font-mono text-xs" title={h.text}>
                        {h.text.trim()}
                      </span>
                      <span className="block truncate font-mono text-muted-foreground text-xs" title={h.class}>
                        {shortName(h.class)}
                        {h.method ? `.${h.method}` : ""}
                        {h.line ? `:${h.line}` : ""}
                      </span>
                    </ResultButton>
                  ))}
                </>
              )
            }
          </Loaded>
        ) : (
          <p className="p-3 text-muted-foreground text-sm">Searches every class, including libraries.</p>
        )}
      </div>
    </>
  );
}

export function CodeTab({
  app,
  target,
  onTarget,
}: {
  app: MobileApp;
  target: CodeTarget | null;
  onTarget: (t: CodeTarget) => void;
}) {
  const [mode, setMode] = React.useState<"classes" | "search">("classes");
  const open = (name: string, line?: number) => onTarget({ name, line, n: target ? target.n + 1 : 1 });
  return (
    <div className="@container h-full min-h-112 lg:min-h-80">
      <div className="flex h-full min-h-0 @2xl:flex-row flex-col overflow-hidden rounded-md border">
        <div className="flex @2xl:h-auto h-56 @2xl:w-64 @4xl:w-80 shrink-0 flex-col @2xl:border-r border-b @2xl:border-b-0">
          <div className="border-b p-2">
            <ToggleGroup
              type="single"
              size="sm"
              spacing={1}
              aria-label="Look in"
              value={mode}
              onValueChange={(v) => v && setMode(v as typeof mode)}
            >
              <ToggleGroupItem value="classes">Classes</ToggleGroupItem>
              <ToggleGroupItem value="search">Search code</ToggleGroupItem>
            </ToggleGroup>
          </div>
          <div className={cn("flex min-h-0 flex-1 flex-col", mode !== "classes" && "hidden")}>
            <ClassList app={app} open={target?.name} onOpen={(c) => open(c)} />
          </div>
          <div className={cn("flex min-h-0 flex-1 flex-col", mode !== "search" && "hidden")}>
            <CodeSearch app={app} open={target} onOpen={(h) => open(h.class, h.line)} />
          </div>
        </div>
        {target ? (
          <SourceView app={app} target={target} />
        ) : (
          <p className="grid flex-1 place-items-center p-6 text-center text-muted-foreground text-sm">
            Pick a class to read its code.
          </p>
        )}
      </div>
    </div>
  );
}
