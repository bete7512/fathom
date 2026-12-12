<script lang="ts">
  import { app, explore, startScan } from "../state.svelte";
  import { bytes, count, pct, ago } from "../format";
  import SafetyBadge from "../SafetyBadge.svelte";

  let snap = $derived(app.snapshot);

  let totals = $derived.by(() => {
    const f = snap?.findings ?? [];
    const sum = (s: string) => f.filter((x) => x.safety === s).reduce((a, x) => a + x.reclaimable, 0);
    return { safe: sum("safe"), review: sum("review"), risky: sum("risky") };
  });

  // Known categories: sum of probe items, excluding totals and non-space info.
  let categories = $derived.by(() => {
    if (!snap) return [];
    const skip = new Set(["docker.total", "hidden.reserved", "hidden.swapfile", "user.large_file", "system.log.large"]);
    const m = new Map<string, number>();
    for (const p of snap.probes) {
      for (const i of p.items) {
        // Unused files are already counted where they belong.
        if (skip.has(i.kind) || i.kind.startsWith("unused.")) continue;
        m.set(p.name, (m.get(p.name) ?? 0) + i.size);
      }
    }
    const docker = snap.probes.find((p) => p.id === "docker")?.items.find((i) => i.kind === "docker.total");
    if (docker) m.set("Docker (all data)", docker.size);
    m.delete("Docker");
    return [...m.entries()].filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, 14);
  });
  let catMax = $derived(categories[0]?.[1] ?? 1);

  let top = $derived((snap?.findings ?? []).filter((f) => f.reclaimable > 0).slice(0, 6));

  function mountFor(mp: string) {
    return snap?.mounts.find((m) => m.mount_point === mp);
  }
</script>

{#if !snap}
  <div class="empty">
    <div style="max-width: 520px">
      <h2>Where did the disk space go?</h2>
      <p>
        Fathom walks your filesystems, asks Docker, package managers and developer tools what they keep, and lists
        what can be reclaimed, with a safety level for each. It only recommends: it cannot delete anything.
      </p>
      <div class="row" style="justify-content:center; margin-top: 16px">
        <button class="primary" onclick={() => startScan(false)} disabled={app.running}>Scan now</button>
        {#if app.env?.can_elevate}
          <button onclick={() => startScan(true)} disabled={app.running}>Scan as root…</button>
        {/if}
      </div>
      <p class="faint" style="margin-top: 14px; font-size: 12px">
        A normal scan reads what your user can read.{#if app.env?.can_elevate}
          A root scan asks for your password and uses a small read-only helper to measure the rest.{/if}
      </p>
    </div>
  </div>
{:else}
  <div class="grid">
    <div class="stats">
      <div class="panel stat">
        <div class="muted">Safe to reclaim</div>
        <div class="big" style="color: var(--safe)">{bytes(totals.safe)}</div>
        <div class="faint">caches and leftovers that are rebuilt or re-downloaded</div>
      </div>
      <div class="panel stat">
        <div class="muted">Worth reviewing</div>
        <div class="big" style="color: var(--review)">{bytes(totals.review)}</div>
        <div class="faint">probably fine, but look first</div>
      </div>
      <div class="panel stat">
        <div class="muted">Risky</div>
        <div class="big" style="color: var(--risky)">{bytes(totals.risky)}</div>
        <div class="faint">may hold data you cannot get back</div>
      </div>
      <div class="panel stat">
        <div class="muted">Scanned</div>
        <div class="big">{count(snap.walks.reduce((a, w) => a + w.files, 0))}</div>
        <div class="faint">
          files in {(snap.walks.reduce((a, w) => a + w.duration_ms, 0) / 1000).toFixed(0)}s, {ago(snap.finished_at)}
          {#if snap.cancelled}<span style="color: var(--review)"> · cancelled, partial</span>{/if}
        </div>
      </div>
    </div>

    <div class="panel">
      <h3>df vs. what Fathom found</h3>
      <p class="faint small">
        Each bar is one filesystem's used space. The part no collector explains is the gap between df and du.
      </p>
      {#each snap.reconciliation as r}
        {@const m = mountFor(r.mount_point)}
        {@const un = Math.max(0, r.unexplained)}
        {@const denom = Math.max(r.used, r.walked + r.docker + r.deleted_open)}
        <div class="recon">
          <div class="row">
            <b class="mono">{r.mount_point}</b>
            <span class="faint">{m?.fstype} · {m?.source}</span>
            <span class="spacer"></span>
            <span class="muted">{bytes(r.used)} used of {bytes(m?.total ?? 0)}, {bytes(m?.avail ?? 0)} available</span>
          </div>
          <div class="bar tall">
            <span style="width:{(r.walked / denom) * 100}%; background: var(--accent)" title="Files found by the walk"></span>
            <span style="width:{(r.docker / denom) * 100}%; background: #2496ed" title="Docker"></span>
            <span style="width:{(r.deleted_open / denom) * 100}%; background: var(--review)" title="Deleted but still open"></span>
            <span style="width:{(un / denom) * 100}%" class="unexplained" title="Not explained"></span>
          </div>
          <div class="legend">
            <span><i style="background: var(--accent)"></i>Files {bytes(r.walked)}</span>
            {#if r.docker}<span><i style="background:#2496ed"></i>Docker {bytes(r.docker)}</span>{/if}
            {#if r.deleted_open}<span><i style="background: var(--review)"></i>Deleted, still open {bytes(r.deleted_open)}</span>{/if}
            <span><i class="unexplained"></i>Unexplained {bytes(r.unexplained)} ({pct(Math.max(0, r.unexplained), r.used)})</span>
            {#if m?.reserved}<span class="faint">+ {bytes(m.reserved)} reserved for root (not in "used")</span>{/if}
          </div>
          {#each r.notes as n}<div class="note">ⓘ {n}</div>{/each}
        </div>
      {/each}
    </div>

    <div class="two">
      <div class="panel">
        <div class="row"><h3>Biggest recommendations</h3><span class="spacer"></span>
          <button class="ghost" onclick={() => (app.view = "findings")}>All findings →</button></div>
        <table>
          <tbody>
            {#each top as f}
              <tr>
                <td style="width: 80px"><SafetyBadge safety={f.safety} /></td>
                <td>
                  <div>{f.category}</div>
                  <div class="faint mono ellipsis small" style="max-width: 360px" title={f.path}>{f.path}</div>
                </td>
                <td class="num"><b>{bytes(f.reclaimable)}</b></td>
              </tr>
            {:else}
              <tr><td class="muted">Nothing to reclaim. Tidy machine.</td></tr>
            {/each}
          </tbody>
        </table>
      </div>

      <div class="panel">
        <h3>Known categories</h3>
        <div class="cats">
          {#each categories as [name, size]}
            <div class="cat">
              <span class="ellipsis">{name}</span>
              <div class="bar"><span style="width:{(size / catMax) * 100}%; background: var(--accent-2)"></span></div>
              <span class="num">{bytes(size)}</span>
            </div>
          {/each}
        </div>
      </div>
    </div>

    <div class="two">
      <div class="panel">
        <h3>Collectors</h3>
        <div class="probes">
          {#each snap.probes as p}
            <span
              class="chip {p.status.state}"
              title={p.status.state === "ok" ? `${p.items.length} items, ${p.duration_ms} ms` : p.status.detail}
            >
              {p.status.state === "ok" ? "●" : p.status.state === "skipped" ? "○" : "✕"} {p.name}
            </span>
          {/each}
        </div>
        {#each snap.probes.filter((p) => p.status.state === "error") as p}
          <div class="note" style="color: var(--risky)">✕ {p.name}: {p.status.state === "error" ? p.status.detail : ""}</div>
        {/each}
      </div>

      <div class="panel">
        <h3>Walks</h3>
        <table class="small">
          <thead><tr><th>Root</th><th class="num">Size</th><th class="num">Files</th><th class="num">Unreadable</th><th class="num">Hardlinks deduped</th></tr></thead>
          <tbody>
            {#each snap.walks as w}
              <tr class="clickable" onclick={() => explore(w.root)}>
                <td class="mono">{w.root}{w.elevated ? " (root)" : ""}</td>
                <td class="num">{bytes(w.bytes)}</td>
                <td class="num">{count(w.files)}</td>
                <td class="num" style:color={w.permission_denied ? "var(--review)" : ""}>{count(w.permission_denied)}</td>
                <td class="num">{bytes(w.hardlink_bytes_deduped)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if snap.walks.some((w) => w.excluded.length)}
          <div class="faint small" style="margin-top: 8px">
            Skipped: {[...new Set(snap.walks.flatMap((w) => w.excluded))].join(", ")}
          </div>
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .grid {
    display: flex;
    flex-direction: column;
    gap: 16px;
    max-width: 1300px;
  }
  .stats {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 16px;
  }
  .stat .big {
    font-size: 26px;
    font-weight: 700;
    margin: 4px 0;
    font-variant-numeric: tabular-nums;
  }
  .stat .faint {
    font-size: 12px;
  }
  .small {
    font-size: 12px;
  }
  .recon {
    margin-top: 14px;
  }
  .bar.tall {
    height: 16px;
    margin: 8px 0 6px;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    font-size: 12px;
    color: var(--muted);
  }
  .legend i {
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 2px;
    margin-right: 5px;
    vertical-align: -1px;
  }
  .unexplained {
    background: repeating-linear-gradient(45deg, var(--faint) 0 4px, transparent 4px 8px);
  }
  .note {
    font-size: 12px;
    color: var(--muted);
    margin-top: 4px;
  }
  .two {
    display: grid;
    grid-template-columns: 1.2fr 1fr;
    gap: 16px;
  }
  .cats {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-top: 10px;
  }
  .cat {
    display: grid;
    grid-template-columns: 170px 1fr 80px;
    gap: 10px;
    align-items: center;
  }
  .probes {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin: 10px 0 6px;
  }
  .chip {
    font-size: 12px;
    padding: 3px 9px;
    border-radius: 999px;
    border: 1px solid var(--line);
    background: var(--panel-2);
  }
  .chip.ok {
    color: var(--text);
  }
  .chip.ok::first-letter {
    color: var(--safe);
  }
  .chip.skipped {
    color: var(--faint);
  }
  .chip.error {
    color: var(--risky);
  }
  h3 + table,
  .row + table {
    margin-top: 8px;
  }
</style>
