import { api, events, type Environment, type Progress, type ScanSummary, type Settings, type Snapshot } from "./api";

export type View = "overview" | "explore" | "findings" | "history" | "performance" | "security" | "ai" | "settings";

interface ScanProgress {
  root: string;
  files: number;
  dirs: number;
  bytes: number;
  denied: number;
  current: string;
}

export const app = $state({
  view: "overview" as View,
  snapshot: null as Snapshot | null,
  scans: [] as ScanSummary[],
  settings: null as Settings | null,
  env: null as Environment | null,
  running: false,
  elevated: false,
  startedAt: 0,
  walk: null as ScanProgress | null,
  probe: "",
  message: "",
  error: "",
  toast: "",
  exploreTarget: "" as string,
});

let toastTimer: ReturnType<typeof setTimeout> | undefined;
export function toast(msg: string) {
  app.toast = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (app.toast = ""), 3500);
}

export async function loadSnapshot(id?: number) {
  app.snapshot = await api.snapshot(id);
}

export async function refreshScans() {
  app.scans = await api.listScans();
}

export async function init() {
  app.settings = await api.settings();
  app.env = await api.environment();
  app.running = await api.scanRunning();
  await Promise.all([loadSnapshot(), refreshScans()]);

  await events.started((p) => {
    app.running = true;
    app.elevated = p.elevated;
    app.startedAt = Date.now();
    app.walk = null;
    app.probe = "";
    app.message = p.trigger === "schedule" ? "Scheduled scan started" : "";
    app.error = "";
  });
  await events.progress((p: Progress) => {
    if (p.phase === "walk") {
      app.walk = { root: p.root, files: p.files, dirs: p.dirs, bytes: p.bytes, denied: p.denied, current: p.current };
      app.probe = "";
    } else if (p.phase === "probe") {
      app.probe = p.name;
    } else {
      app.message = p.text;
    }
  });
  await events.done(async (p) => {
    app.running = false;
    await Promise.all([loadSnapshot(p.id), refreshScans()]);
    toast(p.cancelled ? "Scan cancelled: partial results saved" : "Scan finished");
  });
  await events.error((p) => {
    app.running = false;
    app.error = p.message;
  });
}

export async function startScan(elevated: boolean) {
  app.error = "";
  try {
    await api.startScan(elevated);
  } catch (e) {
    app.error = String(e);
  }
}

export function explore(path: string) {
  app.exploreTarget = path;
  app.view = "explore";
}
