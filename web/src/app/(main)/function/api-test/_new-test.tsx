"use client";

import * as React from "react";

import { PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Check, FilePick, pairs, ScanForm, TextField } from "@/components/scans/form";
import { Button } from "@/components/ui/button";
import { api, type ScanJob, type ScanSpec } from "@/lib/api";

type Account = { id: number; name: string; admin: boolean; headers: string; values: string };

export function NewAPITest({ onDone }: { onDone: (id?: number) => void }) {
  const next = React.useRef(3);
  const [source, setSource] = React.useState("");
  const [file, setFile] = React.useState<{ text: string; name: string } | null>(null);
  const [base, setBase] = React.useState("");
  const [spec, setSpec] = React.useState<ScanSpec | null>(null);
  const [reading, setReading] = React.useState(false);
  const [accounts, setAccounts] = React.useState<Account[]>([
    { id: 1, name: "User A", admin: false, headers: "", values: "" },
    { id: 2, name: "User B", admin: false, headers: "", values: "" },
  ]);
  const [writes, setWrites] = React.useState(false);
  const [burst, setBurst] = React.useState(false);
  const [delay, setDelay] = React.useState("100");
  const [max, setMax] = React.useState("3000");

  const edit = (id: number, p: Partial<Account>) =>
    setAccounts((l) => l.map((a) => (a.id === id ? { ...a, ...p } : a)));
  const build = (): ScanJob => ({
    kind: "api",
    name: "",
    authorized: false,
    api: {
      source: file ? "" : source.trim(),
      spec: file?.text ?? "",
      base: base.trim(),
      accounts: accounts
        .filter((a) => a.headers.trim())
        .map((a) => ({ name: a.name, admin: a.admin, headers: pairs(a.headers), values: pairs(a.values) })),
      writes,
      burst,
      delay_ms: Number(delay) || 0,
      max: Number(max) || 0,
    },
  });
  async function read() {
    setReading(true);
    setSpec(null);
    try {
      setSpec(await api.readAPISpec(build()));
    } catch (e) {
      toast.error((e as Error).message);
    }
    setReading(false);
  }

  return (
    <ScanForm
      title="New API test"
      about="ARCANE only reads, unless you allow more. It never sends a delete operation."
      confirm="I own this API or have permission to test it, and the accounts are mine to use."
      build={build}
      onDone={onDone}
    >
      <fieldset className="grid gap-4">
        <legend className="mb-3 font-medium text-sm">The API</legend>
        {file ? (
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-mono text-xs">{file.name}</span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setFile(null);
                setSpec(null);
              }}
            >
              Remove
            </Button>
          </p>
        ) : (
          <div className="grid gap-2">
            <TextField
              label="Address of its description"
              value={source}
              onChange={setSource}
              mono
              placeholder="https://api.example.com/openapi.json"
              hint="OpenAPI, Swagger, a Postman collection or a GraphQL schema."
            />
            <FilePick accept=".json,.yaml,.yml,.graphql,.gql,.txt" onText={(text, name) => setFile({ text, name })}>
              Or choose a file
            </FilePick>
          </div>
        )}
        <TextField
          label="Address of the API"
          value={base}
          onChange={setBase}
          mono
          placeholder="https://staging.example.com/v1"
          hint="Only if the description does not say it, or to test another copy. Requests go to this host only."
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="w-fit"
          disabled={reading || (!file && !source.trim())}
          onClick={() => void read()}
        >
          {reading ? "Reading…" : "Read the description"}
        </Button>
        {spec && (
          <div className="grid gap-1 rounded-md border p-3 text-sm" aria-live="polite">
            <p>
              {spec.count} {spec.count === 1 ? "operation" : "operations"} on{" "}
              <span className="font-mono text-xs">{spec.host}</span>:{" "}
              {Object.entries(spec.methods)
                .map(([m, n]) => `${n} ${m}`)
                .join(", ")}
              .
            </p>
            {spec.graphql && <p>The GraphQL schema is read from the API itself when the scan starts.</p>}
            {spec.values.length > 0 && (
              <p className="text-muted-foreground">
                Values it needs: {spec.values.slice(0, 30).join(", ")}. ARCANE takes them from the lists each account
                can see. Give an account its own below where there is no such list.
              </p>
            )}
          </div>
        )}
      </fieldset>

      <fieldset className="grid gap-3">
        <legend className="mb-1 font-medium text-sm">Accounts</legend>
        <p className="max-w-prose text-muted-foreground text-sm">
          Two normal accounts of different people work best. ARCANE also tries everything without signing in.
        </p>
        {accounts.map((a) => (
          <div key={a.id} className="grid gap-3 rounded-md border p-3">
            <div className="flex items-end justify-between gap-3">
              <TextField
                label="Name"
                value={a.name}
                onChange={(name) => edit(a.id, { name })}
                className="min-w-0 flex-1 sm:max-w-xs"
              />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                aria-label={`Remove ${a.name}`}
                onClick={() => setAccounts((l) => l.filter((x) => x.id !== a.id))}
              >
                <Trash2Icon aria-hidden="true" />
              </Button>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <TextField
                label="Headers that sign it in"
                value={a.headers}
                onChange={(headers) => edit(a.id, { headers })}
                rows={3}
                mono
                placeholder="Authorization: Bearer …"
                hint="One per line. The values stay in memory and are never stored."
              />
              <TextField
                label="Its own values"
                value={a.values}
                onChange={(values) => edit(a.id, { values })}
                rows={3}
                mono
                placeholder="orderId: 1234"
                hint="Optional. Things that belong to this account."
              />
            </div>
            <Check checked={a.admin} onChange={(admin) => edit(a.id, { admin })}>
              This is an administrator
            </Check>
          </div>
        ))}
        {accounts.length < 6 && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="w-fit"
            onClick={() =>
              setAccounts((l) => [
                ...l,
                { id: next.current++, name: `Account ${l.length + 1}`, admin: false, headers: "", values: "" },
              ])
            }
          >
            <PlusIcon aria-hidden="true" />
            Add an account
          </Button>
        )}
      </fieldset>

      <fieldset className="grid gap-4">
        <legend className="mb-3 font-medium text-sm">How far to go</legend>
        <Check
          checked={writes}
          onChange={setWrites}
          hint="Sends each one once, empty and without signing in, to see whether it asks for a sign-in. A badly protected one may still change something, so use a test copy."
        >
          Also try operations that change data
        </Check>
        <Check checked={burst} onChange={setBurst} hint="Sends 40 requests in a row to one operation.">
          Check whether requests are limited
        </Check>
        <div className="grid max-w-xl grid-cols-2 gap-4">
          <TextField label="Pause between requests (ms)" type="number" min={0} value={delay} onChange={setDelay} />
          <TextField label="Most requests" type="number" min={1} max={50000} value={max} onChange={setMax} />
        </div>
      </fieldset>
    </ScanForm>
  );
}
