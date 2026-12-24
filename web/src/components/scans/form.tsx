"use client";

import * as React from "react";

import { UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { api, type ScanJob } from "@/lib/api";

export const lines = (s: string) =>
  s
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);

/** Reads "Name: value" lines. */
export function pairs(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const l of lines(s)) {
    const i = l.indexOf(":");
    if (i > 0) out[l.slice(0, i).trim()] = l.slice(i + 1).trim();
  }
  return out;
}

export function Field({
  label,
  hint,
  children,
  className,
}: {
  label: string;
  hint?: React.ReactNode;
  children: (id: string) => React.ReactNode;
  className?: string;
}) {
  const id = React.useId();
  return (
    <div className={`grid content-start gap-1.5 ${className ?? ""}`}>
      <Label htmlFor={id}>{label}</Label>
      {children(id)}
      {hint && <p className="text-muted-foreground text-xs">{hint}</p>}
    </div>
  );
}

export function TextField({
  label,
  hint,
  value,
  onChange,
  rows,
  mono,
  className,
  ...rest
}: {
  label: string;
  hint?: React.ReactNode;
  value: string;
  onChange: (v: string) => void;
  rows?: number;
  mono?: boolean;
  className?: string;
  placeholder?: string;
  type?: string;
  required?: boolean;
  min?: number;
  max?: number;
}) {
  const font = mono ? "font-mono text-xs" : "";
  return (
    <Field label={label} hint={hint} className={className}>
      {(id) =>
        rows ? (
          <Textarea
            id={id}
            rows={rows}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            className={font}
            spellCheck={!mono}
            placeholder={rest.placeholder}
            required={rest.required}
          />
        ) : (
          <Input
            id={id}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            className={font}
            autoComplete="off"
            {...rest}
          />
        )
      }
    </Field>
  );
}

export function Check({
  checked,
  onChange,
  children,
  hint,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: React.ReactNode;
  hint?: string;
}) {
  const id = React.useId();
  return (
    <div className="flex items-start gap-2">
      <Checkbox id={id} checked={checked} onCheckedChange={(v) => onChange(v === true)} className="mt-0.5" />
      <div className="grid gap-0.5">
        <Label htmlFor={id} className="font-normal leading-snug">
          {children}
        </Label>
        {hint && <p className="text-muted-foreground text-xs">{hint}</p>}
      </div>
    </div>
  );
}

export function FilePick({
  children,
  accept,
  onText,
}: {
  children: React.ReactNode;
  accept?: string;
  onText: (text: string, name: string) => void;
}) {
  const ref = React.useRef<HTMLInputElement>(null);
  return (
    <>
      <input
        ref={ref}
        type="file"
        accept={accept}
        className="sr-only"
        tabIndex={-1}
        aria-hidden="true"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (!f) return;
          if (f.size > 60 << 20) {
            toast.error("The file is larger than 60 MB.");
            return;
          }
          void f.text().then((t) => onText(t, f.name));
        }}
      />
      <Button type="button" variant="outline" size="sm" className="w-fit" onClick={() => ref.current?.click()}>
        <UploadIcon aria-hidden="true" />
        {children}
      </Button>
    </>
  );
}

/** The frame of all three forms: name, confirmation, start. */
export function ScanForm({
  title,
  about,
  confirm,
  build,
  onDone,
  children,
}: {
  title: string;
  about: string;
  confirm: string;
  build: () => ScanJob;
  onDone: (id?: number) => void;
  children: React.ReactNode;
}) {
  const [name, setName] = React.useState("");
  const [ok, setOk] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const r = await api.createScan({ ...build(), name, authorized: ok });
      onDone(r.id);
    } catch (err) {
      toast.error((err as Error).message);
      setBusy(false);
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{title}</CardTitle>
        <CardDescription>{about}</CardDescription>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="grid gap-6">
          {children}
          <TextField label="Name" value={name} onChange={setName} placeholder="Optional" className="max-w-xl" />
          <Check checked={ok} onChange={setOk}>
            {confirm}
          </Check>
          <div className="flex gap-2">
            <Button type="submit" disabled={busy || !ok}>
              {busy ? "Starting…" : "Start"}
            </Button>
            <Button type="button" variant="ghost" onClick={() => onDone()}>
              Cancel
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
