"use client";

import * as React from "react";

import { ShieldCheckIcon, TriangleAlertIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import type { MobileApp, StaticReport } from "@/lib/mobile-api";
import { cn } from "@/lib/utils";

import { fmtBytes, SeverityCounts, scoreMeta } from "../shared";

// Android asks the user before granting these (its "dangerous" protection level).
const SENSITIVE =
  /\.(CAMERA|RECORD_AUDIO|(READ|WRITE)_(CONTACTS|CALENDAR|CALL_LOG|EXTERNAL_STORAGE)|READ_MEDIA_\w+|ACCESS_(FINE|COARSE|BACKGROUND)_LOCATION|(READ|SEND|RECEIVE)_SMS|RECEIVE_(MMS|WAP_PUSH)|READ_PHONE_(STATE|NUMBERS)|CALL_PHONE|ANSWER_PHONE_CALLS|PROCESS_OUTGOING_CALLS|GET_ACCOUNTS|BODY_SENSORS\w*|ACTIVITY_RECOGNITION|MANAGE_EXTERNAL_STORAGE|SYSTEM_ALERT_WINDOW|REQUEST_INSTALL_PACKAGES)$/;

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="break-words">{children}</dd>
    </div>
  );
}

function Section({ title, count, children }: { title: string; count?: number; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 font-semibold text-sm">
        {title}
        {count !== undefined && <span className="num ml-1.5 font-normal text-muted-foreground text-xs">{count}</span>}
      </h3>
      {children}
    </section>
  );
}

const PREVIEW = 12;

function LongList({ items, empty }: { items: string[]; empty: string }) {
  const [all, setAll] = React.useState(false);
  if (items.length === 0) return <p className="text-muted-foreground text-sm">{empty}</p>;
  const shown = all ? items : items.slice(0, PREVIEW);
  return (
    <>
      <ul className="divide-y rounded-md border font-mono text-xs">
        {shown.map((v) => (
          <li key={v} className="break-all px-3 py-1.5">
            {v}
          </li>
        ))}
      </ul>
      {items.length > PREVIEW && (
        <button
          type="button"
          className="mt-1.5 text-primary text-sm underline-offset-2 hover:underline"
          onClick={() => setAll((v) => !v)}
        >
          {all ? "Show fewer" : `Show all ${items.length}`}
        </button>
      )}
    </>
  );
}

export function OverviewTab({ app, report }: { app: MobileApp; report: StaticReport }) {
  const score = scoreMeta(report.score);
  const sensitive = report.permissions.filter((p) => SENSITIVE.test(p));
  const permissions = [...sensitive, ...report.permissions.filter((p) => !sensitive.includes(p))];
  return (
    <div className="@container space-y-6">
      <div className="grid @md:grid-cols-[auto_minmax(0,1fr)] @md:items-center gap-4">
        <div className="flex items-baseline gap-2 @md:border-r @md:pr-6">
          <span className={cn("num font-semibold text-4xl leading-none", score.className)}>{report.score}</span>
          <span className="text-sm">
            <span className="block font-medium">{score.label}</span>
            <span className="block text-muted-foreground text-xs">of 100, higher is safer</span>
          </span>
        </div>
        <dl className="flex flex-wrap gap-x-8 gap-y-2 text-sm">
          <div>
            <dt className="mb-1 text-muted-foreground text-xs">Leads from the code</dt>
            <dd>
              <SeverityCounts counts={app.static.counts} />
            </dd>
          </div>
          <div>
            <dt className="mb-1 text-muted-foreground text-xs">Proven findings</dt>
            <dd>
              <SeverityCounts counts={app.findings} empty="None yet" />
            </dd>
          </div>
        </dl>
      </div>

      <Section title="App">
        <dl className="grid @2xl:grid-cols-3 @sm:grid-cols-2 grid-cols-1 gap-x-6 gap-y-3 text-sm">
          <Fact label="Package">
            <span className="font-mono text-xs">{report.package}</span>
          </Fact>
          <Fact label="Version">
            {[report.version_name, report.version_code && `(${report.version_code})`].filter(Boolean).join(" ") ||
              "Unknown"}
          </Fact>
          <Fact label="Android versions">
            {report.min_sdk > 0 ? `API ${report.min_sdk} and later, built for ${report.target_sdk}` : "Unknown"}
          </Fact>
          <Fact label="Size">{fmtBytes(report.size_bytes)}</Fact>
          <Fact label="Built with">{report.frameworks.join(", ") || "Native Android"}</Fact>
          <Fact label="Processors">{report.abis.join(", ") || "Any"}</Fact>
          <Fact label="Source code">{report.decompiled ? "Java, decompiled" : "Smali (Java not ready)"}</Fact>
          <Fact label="Uploaded file">{app.file_name}</Fact>
        </dl>
        <div className="mt-3 flex items-center gap-2 text-xs">
          <span className="shrink-0 whitespace-nowrap text-muted-foreground">SHA-256</span>
          <code className="min-w-0 truncate" title={report.sha256}>
            {report.sha256}
          </code>
          <CopyButton text={report.sha256} size="xs" variant="ghost" successMessage="SHA-256 copied" />
        </div>
      </Section>

      <Section title="Protections">
        {report.protections.length === 0 ? (
          <p className="flex items-center gap-2 text-sm">
            <TriangleAlertIcon aria-hidden="true" className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            None found: no certificate pinning, root detection or obfuscation.
          </p>
        ) : (
          <ul className="flex flex-wrap gap-1.5">
            {report.protections.map((p) => (
              <li key={p}>
                <Badge variant="outline" className="h-auto max-w-full whitespace-normal py-1">
                  <ShieldCheckIcon aria-hidden="true" className="text-emerald-600" />
                  {p}
                </Badge>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Permissions" count={report.permissions.length}>
        {permissions.length === 0 ? (
          <p className="text-muted-foreground text-sm">The app asks for none.</p>
        ) : (
          <>
            {sensitive.length > 0 && (
              <p className="mb-2 text-muted-foreground text-sm">
                Highlighted ones reach personal data or sensitive features.
              </p>
            )}
            <ul className="flex flex-wrap gap-1.5">
              {permissions.map((p) => (
                <li
                  key={p}
                  title={p}
                  className={cn(
                    "max-w-full break-all rounded border px-1.5 py-0.5 font-mono text-xs",
                    sensitive.includes(p) && "border-amber-500/50 bg-amber-500/10",
                  )}
                >
                  {p.replace(/^android\.permission\./, "")}
                </li>
              ))}
            </ul>
          </>
        )}
      </Section>

      <div className="grid @3xl:grid-cols-2 gap-6">
        <Section title="Backend hosts" count={report.hosts.length}>
          <LongList items={report.hosts} empty="No hosts found in the code." />
        </Section>
        <Section title="URLs and API paths" count={report.endpoints.length}>
          <LongList items={report.endpoints} empty="No URLs found in the code." />
        </Section>
      </div>

      <Section title="Signing">
        <LongList items={report.signing} empty="No signature details." />
      </Section>
    </div>
  );
}
