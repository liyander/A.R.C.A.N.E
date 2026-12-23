// Client for the mobile app testing module (/api/mobile/*). Types mirror the
// module's HTTP contract; Go nil slices arrive as null and are coerced here.
import { auth } from "@/lib/auth";
import { ApiError, http } from "@/lib/http";

// ---- Emulator setup ----

export type SetupComponentState = "missing" | "downloading" | "extracting" | "ready" | "error";

export interface SetupComponent {
  id: string;
  name: string;
  version: string;
  size_bytes: number;
  license: string;
  required: boolean;
  state: SetupComponentState;
  done_bytes: number;
  error?: string;
}

export interface AccelStatus {
  ok: boolean;
  kind: string;
  detail: string;
  can_fix: boolean;
}

export interface SetupStatus {
  state: "missing" | "installing" | "ready" | "error" | "unsupported";
  error?: string;
  components: SetupComponent[];
  accel: AccelStatus;
  free_bytes: number;
  need_bytes: number;
  license_url: string;
}

// ---- Device ----

export type DeviceState = "not_installed" | "stopped" | "booting" | "ready" | "stopping" | "error";
export type DeviceHolder = "agent" | "operator";

export interface DeviceControl {
  holder: DeviceHolder;
  reason?: string;
  /** An agent is waiting for the operator (the login handoff). */
  requested: boolean;
  since: string;
}

export interface DeviceStatus {
  state: DeviceState;
  error?: string;
  /** While booting: the saved state the phone goes back to. */
  restoring?: string;
  serial?: string;
  android?: string;
  sdk?: number;
  abis?: string;
  width: number;
  height: number;
  rooted: boolean;
  recording: boolean;
  /** Package running with certificate pinning disabled. */
  unpinned?: string;
  foreground?: string;
  control: DeviceControl;
  booted_at?: string;
}

export type DeviceKey =
  | "back"
  | "home"
  | "recents"
  | "enter"
  | "backspace"
  | "tab"
  | "del"
  | "power"
  | "volume_up"
  | "volume_down"
  | "menu";

/** One touch, key or text event. Positions are fractions of the screen (0..1). */
export type DeviceInput =
  | { type: "down" | "move" | "up"; x: number; y: number }
  | { type: "swipe"; x: number; y: number; x2: number; y2: number; ms: number }
  | { type: "text"; text: string }
  | { type: "key"; key: DeviceKey }
  | { type: "rotate" };

export interface DeviceLogLine {
  time: string;
  level: string;
  tag: string;
  pid: number;
  message: string;
}

export interface DeviceFile {
  path: string;
  size: number;
  mode: string;
  dir: boolean;
  mod_time: string;
}

export interface DeviceSnapshot {
  name: string;
  created_at: string;
  size_bytes: number;
}

// ---- Apps ----

export type MobileSeverity = "critical" | "high" | "medium" | "low" | "info";
export type SeverityTotals = Record<MobileSeverity, number>;
export type MobilePhase =
  | "idle"
  | "static"
  | "install"
  | "explore"
  | "login"
  | "dynamic"
  | "done"
  | "stopped"
  | "error";

export interface MobileApp {
  id: number;
  name: string;
  package: string;
  version_name: string;
  file_name: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
  static: {
    state: "pending" | "running" | "done" | "error";
    error?: string;
    score: number;
    counts: SeverityTotals;
    decompiled: boolean;
  };
  task_id: number | null;
  task_status: string;
  phase: MobilePhase;
  phase_detail: string;
  findings: SeverityTotals;
}

export interface StaticIssue {
  id: string;
  title: string;
  severity: MobileSeverity;
  confidence: string;
  masvs: string;
  cwe: string;
  detail: string;
  evidence: string[];
  fix: string;
  verify: string;
}

export interface EntryPoint {
  kind: string;
  name: string;
  permission?: string;
  detail: string[];
  command: string;
}

export interface StaticReport {
  package: string;
  label: string;
  version_name: string;
  version_code: string;
  min_sdk: number;
  target_sdk: number;
  sha256: string;
  size_bytes: number;
  permissions: string[];
  frameworks: string[];
  abis: string[];
  protections: string[];
  signing: string[];
  hosts: string[];
  endpoints: string[];
  entry_points: EntryPoint[];
  issues: StaticIssue[];
  score: number;
  decompiled: boolean;
  duration_ms: number;
}

export interface CodeHit {
  class: string;
  method?: string;
  line?: number;
  text: string;
}

export interface CodeSource {
  class: string;
  lang: "java" | "smali";
  code: string;
}

export interface MobileCheck {
  id: string;
  group: string;
  title: string;
  status: "untested" | "pass" | "fail" | "na";
  note: string;
  finding_ids: number[];
  evidence: string;
}

export interface MobileEvent {
  id: number;
  at: string;
  kind: "phase" | "tool" | "login" | "finding" | "error" | "note";
  text: string;
  screenshot?: string;
  /** A short GIF or MP4 of what the agent did. */
  clip?: string;
}

export type AppAction = "launch" | "stop" | "clear" | "uninstall" | "unpin";

export interface AssessRequest {
  mode: "static" | "full";
  login: "operator" | "account" | "none";
  /** 2 asks the operator to sign in twice, as account A and then as account B. */
  accounts: 1 | 2;
  username: string;
  password: string;
  hosts: string[];
  record_login: boolean;
  timeout_minutes: number;
  llm_profile_id: number | null;
  instructions: string;
}

// ---- Requests ----

/** The server has no such route: this build does not include the feature. */
export class NotAvailableError extends Error {
  constructor() {
    super("Not available on this server version");
    this.name = "NotAvailableError";
  }
}

/**
 * A handler's own 404 ("no such app") carries a message. An unknown route is
 * answered by the router without one, which http() reports as "GET /path: 404".
 */
async function call<T>(path: string, init?: RequestInit): Promise<T> {
  try {
    return await http<T>(path, init);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404 && e.message.endsWith(`${path}: 404`)) throw new NotAvailableError();
    throw e;
  }
}

const send = <T>(method: "POST" | "DELETE", path: string, body?: unknown) =>
  call<T>(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });

const list = <T>(v: T[] | null | undefined): T[] => v ?? [];
const NO_TOTALS: SeverityTotals = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

function asApp(a: MobileApp): MobileApp {
  return {
    ...a,
    static: { ...a.static, counts: { ...NO_TOTALS, ...a.static.counts } },
    findings: { ...NO_TOTALS, ...a.findings },
  };
}

function asReport(r: StaticReport): StaticReport {
  return {
    ...r,
    permissions: list(r.permissions),
    frameworks: list(r.frameworks),
    abis: list(r.abis),
    protections: list(r.protections),
    signing: list(r.signing),
    hosts: list(r.hosts),
    endpoints: list(r.endpoints),
    entry_points: list(r.entry_points).map((e) => ({ ...e, detail: list(e.detail) })),
    issues: list(r.issues).map((i) => ({ ...i, evidence: list(i.evidence) })),
  };
}

const asSetup = (s: SetupStatus): SetupStatus => ({ ...s, components: list(s.components) });

function query(params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** Fetches a file with the session header, so a failure becomes an error message instead of a saved error page. */
async function blob(path: string): Promise<Blob> {
  const token = auth.getToken();
  const r = await fetch(`/api${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (r.ok) return r.blob();
  let message = "";
  try {
    message = ((await r.json()) as { error?: string }).error ?? "";
  } catch {
    // not JSON: an unknown route
  }
  if (r.status === 404 && !message) throw new NotAvailableError();
  throw new ApiError(message || `Request failed (${r.status})`, r.status);
}

export function saveBlob(data: Blob, name: string) {
  const url = URL.createObjectURL(data);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export const APK_MAX_BYTES = 500 * 1024 * 1024;
export const DEVICE_FILE_MAX_BYTES = 32 * 1024 * 1024;

/** Uploads with progress (0..1); fetch cannot report how much of a request body went out. */
export function uploadMobileApp(
  file: File,
  onProgress: (fraction: number) => void,
  signal?: AbortSignal,
): Promise<MobileApp> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/mobile/apps");
    const token = auth.getToken();
    if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      let body: (MobileApp & { error?: string }) | null = null;
      try {
        body = JSON.parse(xhr.responseText) as MobileApp & { error?: string };
      } catch {
        // handled by the status below
      }
      if (xhr.status >= 200 && xhr.status < 300 && body) resolve(asApp(body));
      else if (xhr.status === 404 && !body?.error) reject(new NotAvailableError());
      else reject(new ApiError(body?.error || `Upload failed (${xhr.status})`, xhr.status));
    };
    xhr.onerror = () => reject(new Error("The upload was interrupted. Check the connection to ARCANE and try again."));
    xhr.onabort = () => reject(new DOMException("Upload cancelled", "AbortError"));
    signal?.addEventListener("abort", () => xhr.abort(), { once: true });
    const form = new FormData();
    form.append("file", file);
    xhr.send(form);
  });
}

/**
 * The live screen's socket. It signs in with the session cookie, which the
 * browser sends for this host on any port, so no token appears in the URL.
 * In `next dev` it goes straight to the Go server, like the other live streams.
 */
export function deviceSocketUrl(): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV === "production" ? "" : `${window.location.protocol}//${window.location.hostname}:2705`);
  const u = new URL(`${base}/api/mobile/device/ws`, window.location.href);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  return u.toString();
}

/** Same-origin images load with the session cookie. Anything that is not our own evidence is dropped. */
export function evidenceUrl(path: string | undefined): string {
  return path?.startsWith("/api/evidence/") ? path : "";
}

export const mobileApi = {
  setup: () => call<SetupStatus>("/mobile/setup").then(asSetup),
  startSetup: () => send<SetupStatus>("POST", "/mobile/setup", { accept_licenses: true }).then(asSetup),
  cancelSetup: () => send<{ ok: boolean }>("DELETE", "/mobile/setup"),
  fixAccel: () => send<{ ok: boolean; reboot: boolean; detail: string }>("POST", "/mobile/setup/accel"),

  device: () => call<DeviceStatus>("/mobile/device"),
  boot: () => send<DeviceStatus>("POST", "/mobile/device/boot"),
  shutdown: () => send<DeviceStatus>("POST", "/mobile/device/stop"),
  screenshot: () => blob("/mobile/device/screenshot"),
  setRecording: (on: boolean) => send<DeviceStatus>("POST", "/mobile/device/recording", { on }),
  setControl: (holder: DeviceHolder, reason = "") =>
    send<DeviceStatus>("POST", "/mobile/device/control", { holder, reason }),
  logcat: (q: { package?: string; level?: string; grep?: string; max?: number; since?: string }) =>
    call<{ lines: DeviceLogLine[] | null }>(`/mobile/device/logcat${query(q)}`).then((r) => list(r.lines)),
  files: (path: string) =>
    call<{ path: string; files: DeviceFile[] | null }>(`/mobile/device/files${query({ path })}`).then((r) => ({
      path: r.path,
      files: list(r.files),
    })),
  file: (path: string) => blob(`/mobile/device/file${query({ path })}`),
  snapshots: () =>
    call<{ snapshots: DeviceSnapshot[] | null }>("/mobile/device/snapshots").then((r) => list(r.snapshots)),
  saveSnapshot: (name: string) => send<{ ok: boolean }>("POST", "/mobile/device/snapshots", { name }),
  loadSnapshot: (name: string) =>
    send<DeviceStatus>("POST", `/mobile/device/snapshots/${encodeURIComponent(name)}/load`),

  apps: () => call<{ apps: MobileApp[] | null }>("/mobile/apps").then((r) => list(r.apps).map(asApp)),
  app: (id: number) => call<MobileApp>(`/mobile/apps/${id}`).then(asApp),
  deleteApp: (id: number) => send<{ ok: boolean }>("DELETE", `/mobile/apps/${id}`),
  report: (id: number) => call<StaticReport>(`/mobile/apps/${id}/report`).then(asReport),
  reanalyze: (id: number) => send<MobileApp>("POST", `/mobile/apps/${id}/reanalyze`).then(asApp),
  classes: (id: number, q: string) =>
    call<{ classes: string[] | null }>(`/mobile/apps/${id}/classes${query({ q })}`).then((r) => list(r.classes)),
  source: (id: number, name: string) => call<CodeSource>(`/mobile/apps/${id}/source${query({ class: name })}`),
  search: (id: number, q: string) =>
    call<{ hits: CodeHit[] | null }>(`/mobile/apps/${id}/search${query({ q })}`).then((r) => list(r.hits)),

  install: (id: number) => send<{ ok: boolean }>("POST", `/mobile/apps/${id}/install`),
  action: (id: number, action: AppAction) =>
    send<{ ok: boolean; detail?: string }>("POST", `/mobile/apps/${id}/action`, { action }),
  assess: (id: number, req: AssessRequest) => send<MobileApp>("POST", `/mobile/apps/${id}/assess`, req).then(asApp),
  continueAssessment: (id: number) => send<MobileApp>("POST", `/mobile/apps/${id}/continue`).then(asApp),
  stopAssessment: (id: number) => send<MobileApp>("POST", `/mobile/apps/${id}/stop`).then(asApp),
  checks: (id: number) =>
    call<{ checks: MobileCheck[] | null }>(`/mobile/apps/${id}/checks`).then((r) =>
      list(r.checks).map((c) => ({ ...c, finding_ids: list(c.finding_ids) })),
    ),
  events: (id: number, after: number) =>
    call<{ events: MobileEvent[] | null }>(`/mobile/apps/${id}/events${query({ after })}`).then((r) => list(r.events)),
};

export const appIconUrl = (id: number) => `/api/mobile/apps/${id}/icon`;
export const printableReportUrl = (id: number) => `/api/mobile/apps/${id}/report.html`;
