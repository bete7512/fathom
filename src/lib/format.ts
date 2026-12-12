export function bytes(n: number | null | undefined, digits = 1): string {
  if (n == null || !isFinite(n)) return "–";
  const neg = n < 0;
  let v = Math.abs(n);
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  const s = i === 0 ? `${v} B` : `${v.toFixed(v >= 100 ? 0 : digits)} ${units[i]}`;
  return neg ? `−${s}` : s;
}

/** Bytes per second. */
export function rate(n: number): string {
  return n < 1 ? "0 B/s" : `${bytes(Math.round(n))}/s`;
}

export function percent(n: number): string {
  return n > 0 && n < 0.1 ? "<0.1%" : `${n.toFixed(n >= 10 ? 0 : 1)}%`;
}

export function duration(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
}

export function signedBytes(n: number): string {
  return (n > 0 ? "+" : "") + bytes(n);
}

export function count(n: number): string {
  return n.toLocaleString();
}

export function date(unix: number | null | undefined): string {
  if (!unix) return "–";
  return new Date(unix * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function dateTime(unix: number | null | undefined): string {
  if (!unix) return "–";
  return new Date(unix * 1000).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function ago(unix: number | null | undefined): string {
  if (!unix) return "–";
  const s = Date.now() / 1000 - unix;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  if (d < 60) return `${d} days ago`;
  if (d < 730) return `${Math.floor(d / 30)} months ago`;
  return `${Math.floor(d / 365)} years ago`;
}

export function pct(part: number, whole: number): string {
  if (!whole) return "0%";
  const p = (part / whole) * 100;
  return p < 1 && p > 0 ? "<1%" : `${Math.round(p)}%`;
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

export const SAFETY_LABEL: Record<string, string> = {
  safe: "Safe",
  review: "Review",
  risky: "Risky",
  info: "Info",
};

/** `path` is `root` or inside it. Roots are "/" or "/mnt/x" (Unix) or "C:/" (Windows). */
export function under(path: string, root: string): boolean {
  return path === root || path.startsWith(root.endsWith("/") ? root : root + "/");
}

/** `path` relative to `dir`, without a leading slash. */
export function relative(path: string, dir: string): string {
  return path.slice(dir.length).replace(/^\//, "");
}
