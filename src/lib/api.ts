// Typed wrappers over the Tauri commands. The frontend can only call these:
// no shell, no filesystem access, nothing that changes the system.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Safety = "safe" | "review" | "risky" | "info";

export interface Finding {
  rule: string;
  category: string;
  path: string;
  size: number;
  reclaimable: number;
  last_modified: number | null;
  last_accessed: number | null;
  safety: Safety;
  explanation: string;
  command: string | null;
}

export interface ProbeItem {
  kind: string;
  label: string;
  path: string | null;
  size: number;
  reclaimable: number;
  mtime: number | null;
  atime: number | null;
  meta: Record<string, unknown>;
}

export type ProbeStatus = { state: "ok" } | { state: "skipped"; detail: string } | { state: "error"; detail: string };

export interface ProbeReport {
  id: string;
  name: string;
  group: string;
  status: ProbeStatus;
  items: ProbeItem[];
  duration_ms: number;
}

export interface FileRecord {
  path: string;
  size: number;
  apparent: number;
  mtime: number;
  atime: number;
}

export interface WalkResult {
  root: string;
  bytes: number;
  apparent_bytes: number;
  files: number;
  dirs: number;
  permission_denied: number;
  other_errors: number;
  denied_samples: string[];
  skipped_mounts: string[];
  excluded: string[];
  hardlink_bytes_deduped: number;
  top_files: FileRecord[];
  duration_ms: number;
  cancelled: boolean;
  elevated: boolean;
}

export interface MountInfo {
  mount_point: string;
  source: string;
  fstype: string;
  dev: number;
  total: number;
  used: number;
  avail: number;
  reserved: number;
}

export interface MountView extends MountInfo {
  selected: boolean;
}

export interface Reconciliation {
  mount_point: string;
  used: number;
  walked: number;
  docker: number;
  deleted_open: number;
  snapshots: number;
  unexplained: number;
  notes: string[];
}

export interface Snapshot {
  id: number | null;
  started_at: number;
  finished_at: number;
  hostname: string;
  home: string;
  mounts: MountInfo[];
  walks: WalkResult[];
  probes: ProbeReport[];
  findings: Finding[];
  reconciliation: Reconciliation[];
  cancelled: boolean;
}

export interface ScanSummary {
  id: number;
  started_at: number;
  finished_at: number;
  used: number;
  walked: number;
  reclaimable_safe: number;
  reclaimable_total: number;
  findings: number;
  cancelled: boolean;
  roots: string[];
}

export interface TreeNode {
  path: string;
  name: string;
  size: number;
  own_bytes: number;
  files: number;
  dirs: number;
  mtime_max: number;
  other: number;
  children: TreeNode[];
}

export interface DirDelta {
  path: string;
  old_size: number;
  new_size: number;
  delta: number;
}

export interface CategoryDelta {
  category: string;
  old_size: number;
  new_size: number;
  delta: number;
}

export interface Diff {
  old: ScanSummary;
  new: ScanSummary;
  used_delta: number;
  grew: DirDelta[];
  shrank: DirDelta[];
  categories: CategoryDelta[];
}

export type Provider =
  | "anthropic"
  | "open_ai"
  | "gemini"
  | "open_router"
  | "groq"
  | "mistral"
  | "deep_seek"
  | "xai"
  | "ollama"
  | "open_ai_compatible";
export type Redaction = "off" | "home" | "strict";

export interface Settings {
  roots: string[];
  min_dir_mb: number;
  large_file_gb: number;
  old_days: number;
  stale_days: number;
  keep_scans: number;
  unused_months: number;
  find_duplicates: boolean;
  perf_history: boolean;
  security_watch: boolean;
  schedule_hours: number;
  llm: {
    enabled: boolean;
    provider: Provider;
    model: string;
    base_url: string;
    redaction: Redaction;
    top_n: number;
  };
}

export interface Environment {
  os: "linux" | "macos" | "windows" | string;
  can_elevate: boolean;
  helper: string | null;
  helper_installed: boolean;
  db_path: string;
  settings_path: string;
  export_dir: string;
  schedule_label: string;
  schedule_hint: string;
}

export interface Analysis {
  id: number;
  scan_id: number;
  created_at: number;
  provider: string;
  model: string;
  text: string;
}

export type AppKind = "app" | "tool" | "system" | "container" | "vm";

export interface Proc {
  pid: number;
  name: string;
  role: string | null;
  user: string;
  cpu: number;
  memory: number;
  disk: number;
  net: number;
  started: number;
  path: string;
  mine: boolean;
}

export interface PerfApp {
  key: string;
  name: string;
  kind: AppKind;
  about: string | null;
  started_by: string | null;
  cpu: number;
  cores: number;
  memory: number;
  swap: number;
  disk_read: number;
  disk_write: number;
  rx: number;
  tx: number;
  processes: number;
  cpu_trend: number[];
  memory_trend: number[];
  procs: Proc[];
}

export interface Point {
  t: number;
  cpu: number;
  memory: number;
  swap: number;
  disk_read: number;
  disk_write: number;
  rx: number;
  tx: number;
}

export interface Advice {
  id: string;
  level: "serious" | "warning" | "info";
  title: string;
  detail: string;
  action: string;
  apps: string[];
}

export interface Sample {
  t: number;
  uptime: number;
  cpu: {
    usage: number;
    cores: number[];
    brand: string;
    mhz: number;
    load: number | null;
    temp: number | null;
    temp_critical: number | null;
    pressure: number | null;
    throttled: number;
  };
  memory: {
    total: number;
    used: number;
    available: number;
    cache: number;
    free: number;
    swap_total: number;
    swap_used: number;
    swap_in: number;
    swap_out: number;
    pressure: number | null;
    oom_kills: number | null;
  };
  disk: { read: number; write: number; pressure: number | null };
  net: { rx: number; tx: number; interfaces: { name: string; rx: number; tx: number }[]; coverage: "tcp_own" | "all" | "none" };
  apps: PerfApp[];
  processes: number;
  history: Point[];
  advice: Advice[];
}

export interface Connection {
  app: string | null;
  key: string | null;
  pid: number | null;
  proto: string;
  address: string;
  port: number;
  listening: boolean;
  exposed: boolean;
  about: string | null;
  count: number;
}

/** One minute of saved history; apps are [name, percent of the machine, memory]. */
export interface PerfMinute {
  point: Point;
  apps: [string, number, number][];
}

export type Confidence = "high" | "medium" | "low";

export interface SecurityAlert {
  id: string;
  confidence: Confidence;
  title: string;
  why: string;
  evidence: [string, string][];
  inspect: string | null;
  remove: string | null;
  trusted: boolean;
}

export interface StartupItem {
  id: string;
  kind: string;
  name: string;
  command: string;
  defined_in: string;
  target: string | null;
  system_wide: boolean;
  packaged: boolean;
  signed: string | null;
  modified: number | null;
  new: boolean;
}

export interface SecurityReport {
  checked_at: number;
  duration_ms: number;
  alerts: SecurityAlert[];
  startup: StartupItem[];
  listeners: { port: number; proto: string; address: string; exposed: boolean; program: string | null; pid: number | null; about: string | null }[];
  protection: { name: string; state: "on" | "off" | "unknown"; detail: string; advice: string | null }[];
  limits: string[];
  processes: number;
  clamav: boolean;
}

export type Progress =
  | { phase: "walk"; root: string; files: number; dirs: number; bytes: number; denied: number; current: string }
  | { phase: "probe"; id: string; name: string }
  | { phase: "message"; text: string };

export const api = {
  startScan: (elevated: boolean) => invoke<void>("start_scan", { elevated }),
  cancelScan: () => invoke<void>("cancel_scan"),
  scanRunning: () => invoke<boolean>("scan_running"),
  mounts: () => invoke<MountView[]>("get_mounts"),
  listScans: () => invoke<ScanSummary[]>("list_scans"),
  snapshot: (id?: number) => invoke<Snapshot | null>("get_snapshot", { id: id ?? null }),
  tree: (id: number, path: string, depth = 2) => invoke<TreeNode | null>("get_tree", { id, path, depth }),
  diff: (oldId: number, newId: number) => invoke<Diff>("diff_scans", { oldId, newId }),
  deleteScan: (id: number) => invoke<void>("delete_scan", { id }),
  exportScan: (id: number) => invoke<string>("export_scan", { id }),
  exportScript: (id: number) => invoke<string>("export_script", { id }),
  perfSample: (expand: string[], watchNet: boolean) => invoke<Sample>("perf_sample", { expand, watchNet }),
  perfConnections: () => invoke<Connection[]>("perf_connections"),
  perfHistory: (hours: number) => invoke<PerfMinute[]>("perf_history", { hours }),
  clearPerfHistory: () => invoke<void>("clear_perf_history"),
  securityCheck: () => invoke<SecurityReport>("security_check"),
  clamavScan: () => invoke<SecurityAlert[]>("clamav_scan"),
  securityCancel: () => invoke<void>("security_cancel"),
  securityReport: () => invoke<SecurityReport | null>("security_report"),
  securityTrust: (id: string, on: boolean) => invoke<void>("security_trust", { id, on }),
  securityStartupSeen: () => invoke<void>("security_startup_seen"),
  settings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  environment: () => invoke<Environment>("get_environment"),
  setApiKey: (provider: Provider, key: string) => invoke<void>("set_api_key", { provider, key }),
  deleteApiKey: (provider: Provider) => invoke<void>("delete_api_key", { provider }),
  apiKeyStatus: (provider: Provider) => invoke<boolean>("api_key_status", { provider }),
  listModels: (provider: Provider, baseUrl: string) => invoke<string[]>("list_models", { provider, baseUrl }),
  llmPreview: (id: number) => invoke<string>("llm_preview", { id }),
  llmAnalyze: (id: number) => invoke<Analysis>("llm_analyze", { id }),
  analyses: (id: number) => invoke<Analysis[]>("list_analyses", { id }),
};

export const events = {
  started: (f: (p: { elevated: boolean; trigger: string }) => void): Promise<UnlistenFn> =>
    listen("scan://started", (e) => f(e.payload as { elevated: boolean; trigger: string })),
  progress: (f: (p: Progress) => void): Promise<UnlistenFn> => listen("scan://progress", (e) => f(e.payload as Progress)),
  done: (f: (p: { id: number; cancelled: boolean }) => void): Promise<UnlistenFn> =>
    listen("scan://done", (e) => f(e.payload as { id: number; cancelled: boolean })),
  error: (f: (p: { message: string }) => void): Promise<UnlistenFn> =>
    listen("scan://error", (e) => f(e.payload as { message: string })),
  securityStep: (f: (p: string) => void): Promise<UnlistenFn> => listen("security://step", (e) => f(e.payload as string)),
  securityNews: (f: () => void): Promise<UnlistenFn> => listen("security://news", () => f()),
};
