"use client";

import * as React from "react";

import { Field, FilePick, ScanForm, TextField } from "@/components/scans/form";
import { Button } from "@/components/ui/button";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import type { ScanJob } from "@/lib/api";

type Way = {
  label: string;
  fields: { key: string; label: string; secret?: boolean; hint?: string; placeholder?: string; optional?: boolean }[];
  file?: { key: "file" | "config"; label: string; accept: string };
  help: string;
  command?: string;
};

const CLOUDS: Record<string, { label: string; ways: Record<string, Way> }> = {
  aws: {
    label: "AWS",
    ways: {
      key: {
        label: "Access key",
        help: "Use a user or role that has only the AWS policies SecurityAudit and ViewOnlyAccess.",
        fields: [
          { key: "key_id", label: "Access key ID", placeholder: "AKIA…" },
          { key: "secret", label: "Secret access key", secret: true },
          { key: "session", label: "Session token", secret: true, optional: true, hint: "Only for temporary keys." },
          {
            key: "regions",
            label: "Regions",
            optional: true,
            placeholder: "eu-west-1, us-east-1",
            hint: "Empty: all regions that are switched on.",
          },
        ],
      },
      file: {
        label: "File, without a key",
        help: "Checks users, roles and policies only. Run this where you are signed in, and choose the file it writes:",
        command: "aws iam get-account-authorization-details > iam.json",
        fields: [],
        file: { key: "file", label: "Choose iam.json", accept: ".json" },
      },
    },
  },
  azure: {
    label: "Azure",
    ways: {
      app: {
        label: "App registration",
        help: "Give the app the role Reader on the subscriptions to review.",
        fields: [
          { key: "tenant", label: "Tenant ID" },
          { key: "client", label: "Client ID" },
          { key: "secret", label: "Client secret", secret: true },
          { key: "subscriptions", label: "Subscriptions", optional: true, hint: "IDs. Empty: all it can see." },
        ],
      },
      token: {
        label: "Token",
        help: "Works for about an hour with your own rights. Get one with:",
        command: "az account get-access-token --query accessToken -o tsv",
        fields: [
          { key: "token", label: "Token", secret: true },
          { key: "subscriptions", label: "Subscriptions", optional: true, hint: "IDs. Empty: all it can see." },
        ],
      },
    },
  },
  gcp: {
    label: "Google Cloud",
    ways: {
      token: {
        label: "Token",
        help: "Works for about an hour with your own rights. Get one with:",
        command: "gcloud auth print-access-token",
        fields: [
          { key: "token", label: "Token", secret: true },
          { key: "project", label: "Project ID" },
        ],
      },
      file: {
        label: "Service account key",
        help: "Give the service account the roles Viewer and Security Reviewer.",
        fields: [{ key: "project", label: "Project ID", optional: true, hint: "Empty: the one in the key file." }],
        file: { key: "config", label: "Choose the key file", accept: ".json" },
      },
    },
  },
  kubernetes: {
    label: "Kubernetes",
    ways: {
      config: {
        label: "Kubeconfig",
        help: "It must hold a token or client certificate. ARCANE runs no sign-in programs that a kubeconfig names. Write a complete one with:",
        command: "kubectl config view --raw --flatten --minify > arcane.yaml",
        fields: [],
        file: { key: "config", label: "Choose the kubeconfig", accept: ".yaml,.yml,.json,.conf,.txt" },
      },
      file: {
        label: "File, without access",
        help: "Run this where you are signed in, and choose the file it writes:",
        command:
          "kubectl get ns,pods,svc,sa,clusterroles,clusterrolebindings,roles,rolebindings,networkpolicies,ingresses -A -o json > cluster.json",
        fields: [],
        file: { key: "file", label: "Choose cluster.json", accept: ".json" },
      },
    },
  },
};

export function NewCloudReview({ onDone }: { onDone: (id?: number) => void }) {
  const [cloud, setCloud] = React.useState("aws");
  const [way, setWay] = React.useState("key");
  const [values, setValues] = React.useState<Record<string, string>>({});
  const [file, setFile] = React.useState<{ text: string; name: string } | null>(null);
  const w = CLOUDS[cloud].ways[way];
  const pick = (c: string, k: string) => {
    setCloud(c);
    setWay(k);
    setValues({});
    setFile(null);
  };
  const build = (): ScanJob => {
    if (w.file && !file) throw new Error(`${w.file.label} first.`);
    const list = (s?: string) => (s ?? "").split(/[\s,]+/).filter(Boolean);
    const { regions, subscriptions, ...rest } = values;
    return {
      kind: "cloud",
      name: "",
      authorized: false,
      cloud: {
        provider: cloud,
        ...rest,
        regions: list(regions),
        subscriptions: list(subscriptions),
        ...(w.file && file ? { [w.file.key]: file.text } : {}),
      },
    };
  };
  return (
    <ScanForm
      title="New cloud review"
      about="ARCANE only reads settings, straight from the provider. Your keys stay in memory until the review ends."
      confirm="This is my cloud, or I have permission to review it."
      build={build}
      onDone={onDone}
    >
      <div className="grid max-w-xl gap-4 sm:grid-cols-2">
        <Field label="Cloud">
          {(id) => (
            <NativeSelect
              id={id}
              className="w-full"
              value={cloud}
              onChange={(e) => pick(e.target.value, Object.keys(CLOUDS[e.target.value].ways)[0])}
            >
              {Object.entries(CLOUDS).map(([k, c]) => (
                <NativeSelectOption key={k} value={k}>
                  {c.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          )}
        </Field>
        <Field label="Sign in with">
          {(id) => (
            <NativeSelect id={id} className="w-full" value={way} onChange={(e) => pick(cloud, e.target.value)}>
              {Object.entries(CLOUDS[cloud].ways).map(([k, x]) => (
                <NativeSelectOption key={k} value={k}>
                  {x.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          )}
        </Field>
      </div>
      <div className="grid gap-2 text-sm">
        <p className="max-w-prose text-muted-foreground">{w.help}</p>
        {w.command && (
          <pre className="w-fit max-w-full overflow-x-auto whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-3 font-mono text-xs">
            {w.command}
          </pre>
        )}
      </div>
      {w.file &&
        (file ? (
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-mono text-xs">{file.name}</span>
            <Button type="button" variant="ghost" size="sm" onClick={() => setFile(null)}>
              Remove
            </Button>
          </p>
        ) : (
          <FilePick accept={w.file.accept} onText={(text, name) => setFile({ text, name })}>
            {w.file.label}
          </FilePick>
        ))}
      {w.fields.length > 0 && (
        <div className="grid max-w-3xl gap-4 md:grid-cols-2">
          {w.fields.map((f) => (
            <TextField
              key={f.key}
              label={f.label}
              value={values[f.key] ?? ""}
              onChange={(v) => setValues((x) => ({ ...x, [f.key]: v }))}
              type={f.secret ? "password" : "text"}
              mono
              required={!f.optional}
              hint={f.hint}
              placeholder={f.placeholder}
            />
          ))}
        </div>
      )}
    </ScanForm>
  );
}
