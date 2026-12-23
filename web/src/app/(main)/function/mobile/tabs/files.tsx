"use client";

import * as React from "react";

import { DownloadIcon, FileIcon, FolderIcon, Loader2Icon, RotateCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DEVICE_FILE_MAX_BYTES, type DeviceFile, type MobileApp, mobileApi, saveBlob } from "@/lib/mobile-api";

import { useResource } from "../hooks";
import { EmptyNote, fmtBytes, Loaded } from "../shared";

const nameOf = (path: string) => path.replace(/\/+$/, "").split("/").pop() || "/";
const join = (dir: string, path: string) => (path.startsWith("/") ? path : `${dir.replace(/\/+$/, "")}/${path}`);

function Breadcrumbs({ path, onOpen }: { path: string; onOpen: (p: string) => void }) {
  const parts = path.split("/").filter(Boolean);
  return (
    <nav aria-label="Folder" className="flex min-w-0 flex-wrap items-center font-mono text-xs">
      <button
        type="button"
        className="rounded px-1 py-0.5 hover:bg-accent"
        aria-label="Root"
        onClick={() => onOpen("/")}
      >
        /
      </button>
      {parts.map((p, i) => {
        const to = `/${parts.slice(0, i + 1).join("/")}`;
        const last = i === parts.length - 1;
        return (
          <React.Fragment key={to}>
            {i > 0 && <span className="text-muted-foreground">/</span>}
            <button
              type="button"
              aria-current={last ? "page" : undefined}
              className={`break-all rounded px-1 py-0.5 hover:bg-accent ${last ? "font-semibold" : ""}`}
              onClick={() => onOpen(to)}
            >
              {p}
            </button>
          </React.Fragment>
        );
      })}
    </nav>
  );
}

function Listing({
  files,
  dir,
  saving,
  onOpen,
  onSave,
}: {
  files: DeviceFile[];
  dir: string;
  saving: string;
  onOpen: (path: string) => void;
  onSave: (f: DeviceFile) => void;
}) {
  if (files.length === 0) return <EmptyNote title="This folder is empty" />;
  const sorted = files
    .slice()
    .sort((a, b) => Number(b.dir) - Number(a.dir) || nameOf(a.path).localeCompare(nameOf(b.path)));
  return (
    <div className="overflow-hidden rounded-md border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead className="text-right">Size</TableHead>
            <TableHead className="hidden md:table-cell">Permissions</TableHead>
            <TableHead className="hidden xl:table-cell">Changed</TableHead>
            <TableHead className="w-10">
              <span className="sr-only">Download</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sorted.map((f) => {
            const name = nameOf(f.path);
            const tooBig = f.size > DEVICE_FILE_MAX_BYTES;
            return (
              <TableRow key={f.path}>
                <TableCell className="max-w-0 md:w-1/2">
                  {f.dir ? (
                    <button
                      type="button"
                      className="flex w-full min-w-0 items-center gap-2 text-left hover:text-primary"
                      onClick={() => onOpen(join(dir, f.path))}
                    >
                      <FolderIcon aria-hidden="true" className="size-4 shrink-0 text-primary" />
                      <span className="truncate font-mono text-xs" title={name}>
                        {name}
                      </span>
                    </button>
                  ) : (
                    <span className="flex min-w-0 items-center gap-2">
                      <FileIcon aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
                      <span className="truncate font-mono text-xs" title={name}>
                        {name}
                      </span>
                    </span>
                  )}
                </TableCell>
                <TableCell className="num text-right text-xs">{f.dir ? "" : fmtBytes(f.size)}</TableCell>
                <TableCell className="hidden font-mono text-muted-foreground text-xs md:table-cell">{f.mode}</TableCell>
                <TableCell className="hidden whitespace-nowrap text-muted-foreground text-xs xl:table-cell">
                  {new Date(f.mod_time).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}
                </TableCell>
                <TableCell className="py-1 text-right">
                  {!f.dir && (
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label={tooBig ? `${name} is larger than 32 MB` : `Download ${name}`}
                      title={tooBig ? "Files over 32 MB can't be downloaded" : undefined}
                      disabled={tooBig || saving !== ""}
                      onClick={() => onSave(f)}
                    >
                      {saving === f.path ? (
                        <Loader2Icon aria-hidden="true" className="animate-spin" />
                      ) : (
                        <DownloadIcon aria-hidden="true" />
                      )}
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

export function FilesTab({ app, on, active }: { app: MobileApp; on: boolean; active: boolean }) {
  const [path, setPath] = React.useState(`/data/data/${app.package}`);
  const [typed, setTyped] = React.useState("");
  const [saving, setSaving] = React.useState("");
  const dir = useResource(on && active ? `files-${path}` : null, () => mobileApi.files(path));

  const places = [
    { label: "Private storage", path: `/data/data/${app.package}` },
    { label: "App's shared folder", path: `/sdcard/Android/data/${app.package}` },
    { label: "Shared storage", path: "/sdcard" },
  ];

  const save = async (f: DeviceFile) => {
    const from = join(path, f.path);
    setSaving(f.path);
    try {
      saveBlob(await mobileApi.file(from), nameOf(from));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving("");
    }
  };

  if (!on) return <EmptyNote title="The phone is off">Turn it on to look at the files the app keeps on it.</EmptyNote>;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        {places.map((p) => (
          <Button
            key={p.path}
            size="sm"
            variant={path === p.path ? "secondary" : "outline"}
            onClick={() => setPath(p.path)}
          >
            {p.label}
          </Button>
        ))}
        <form
          className="min-w-40 flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            if (typed.trim().startsWith("/")) setPath(typed.trim().replace(/(.)\/+$/, "$1"));
            setTyped("");
          }}
        >
          <Input
            className="h-7 font-mono text-xs"
            aria-label="Go to a folder"
            placeholder="/data/local/tmp"
            spellCheck={false}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
          />
        </form>
        <Button size="icon-sm" variant="ghost" aria-label="Refresh" onClick={dir.reload}>
          <RotateCwIcon aria-hidden="true" />
        </Button>
      </div>
      <Breadcrumbs path={path} onOpen={setPath} />
      <Loaded from={dir} rows={6} rowClass="h-8">
        {(listing) => (
          <Listing files={listing.files} dir={path} saving={saving} onOpen={setPath} onSave={(f) => void save(f)} />
        )}
      </Loaded>
    </div>
  );
}
