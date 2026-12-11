<script lang="ts">
  import { api, type Diff } from "../api";
  import { app, loadSnapshot, refreshScans, toast } from "../state.svelte";
  import { bytes, dateTime, signedBytes, ago } from "../format";

  let oldId = $state<number | null>(null);
  let newId = $state<number | null>(null);
  let diff = $state<Diff | null>(null);
  let error = $state("");
  let busy = $state(false);

  // Default comparison: latest vs. the one before it.
  $effect(() => {
    if (app.scans.length >= 2 && newId == null) {
      newId = app.scans[0].id;
      oldId = app.scans[1].id;
    }
  });

  $effect(() => {
    const o = oldId;
    const n = newId;
    if (o == null || n == null || o === n) {
      diff = null;
      return;
    }
    busy = true;
    error = "";
    api
      .diff(o, n)
      .then((d) => (diff = d))
      .catch((e) => (error = String(e)))
      .finally(() => (busy = false));
  });

  async function open(id: number) {
    await loadSnapshot(id);
    app.view = "overview";
  }

  async function remove(id: number) {
    if (!confirm("Delete this saved scan from Fathom's history? (This only removes Fathom's own record.)")) return;
    await api.deleteScan(id);
    if (oldId === id) oldId = null;
    if (newId === id) newId = null;
    await refreshScans();
    if (app.snapshot?.id === id) await loadSnapshot();
  }

  async function exportJson(id: number) {
    try {
      const p = await api.exportScan(id);
      toast(`Saved ${p}`);
    } catch (e) {
      toast(`Export failed: ${e}`);
    }
  }

  let maxGrow = $derived(Math.max(1, ...(diff?.grew.map((d) => d.delta) ?? [1])));
</script>

<div class="wrap">
  <div class="panel">
    <h3>Saved scans</h3>
    <table>
      <thead>
        <tr>
          <th>When</th><th>Roots</th><th class="num">Used (df)</th><th class="num">Found</th>
          <th class="num">Safe to reclaim</th><th class="num">Findings</th><th>Compare</th><th></th>
        </tr>
      </thead>
      <tbody>
        {#each app.scans as s}
          <tr class:current={app.snapshot?.id === s.id}>
            <td>{dateTime(s.finished_at)} <span class="faint">({ago(s.finished_at)})</span>{#if s.cancelled}<span class="faint"> · partial</span>{/if}</td>
            <td class="mono small">{s.roots.join(", ")}</td>
            <td class="num">{bytes(s.used)}</td>
            <td class="num">{bytes(s.walked)}</td>
            <td class="num" style="color: var(--safe)">{bytes(s.reclaimable_safe)}</td>
            <td class="num">{s.findings}</td>
            <td>
              <label class="small"><input type="radio" name="old" checked={oldId === s.id} onchange={() => (oldId = s.id)} /> old</label>
              <label class="small"><input type="radio" name="new" checked={newId === s.id} onchange={() => (newId = s.id)} /> new</label>
            </td>
            <td class="actions">
              <button class="ghost" onclick={() => open(s.id)}>Open</button>
              <button class="ghost" onclick={() => exportJson(s.id)} title="Write the snapshot as JSON to your Downloads folder">Export JSON</button>
              <button class="ghost danger" onclick={() => remove(s.id)}>Delete</button>
            </td>
          </tr>
        {:else}
          <tr><td colspan="8" class="muted">No scans yet.</td></tr>
        {/each}
      </tbody>
    </table>
  </div>

  {#if error}<div class="panel" style="color: var(--risky)">{error}</div>{/if}

  {#if diff}
    <div class="panel" class:dim={busy}>
      <div class="row">
        <h3>What changed</h3>
        <span class="muted">{dateTime(diff.old.finished_at)} → {dateTime(diff.new.finished_at)}</span>
        <span class="spacer"></span>
        <span class="big" style:color={diff.used_delta > 0 ? "var(--review)" : "var(--safe)"}>{signedBytes(diff.used_delta)} used</span>
      </div>

      <div class="cols">
        <div>
          <h4>Grew</h4>
          <table>
            <tbody>
              {#each diff.grew as d}
                <tr>
                  <td>
                    <div class="mono small ellipsis" title={d.path}>{d.path}</div>
                    <div class="bar thin"><span style="width:{(d.delta / maxGrow) * 100}%; background: var(--review)"></span></div>
                  </td>
                  <td class="num" style="color: var(--review)">{signedBytes(d.delta)}</td>
                  <td class="num faint small">{bytes(d.old_size)} → {bytes(d.new_size)}</td>
                </tr>
              {:else}<tr><td class="muted">Nothing grew.</td></tr>{/each}
            </tbody>
          </table>
        </div>
        <div>
          <h4>Shrank</h4>
          <table>
            <tbody>
              {#each diff.shrank.slice(0, 20) as d}
                <tr>
                  <td class="mono small ellipsis" title={d.path}>{d.path}</td>
                  <td class="num" style="color: var(--safe)">{signedBytes(d.delta)}</td>
                </tr>
              {:else}<tr><td class="muted">Nothing shrank.</td></tr>{/each}
            </tbody>
          </table>
          <h4 style="margin-top: 18px">Categories</h4>
          <table>
            <tbody>
              {#each diff.categories.slice(0, 15) as c}
                <tr>
                  <td>{c.category}</td>
                  <td class="num" style:color={c.delta > 0 ? "var(--review)" : "var(--safe)"}>{signedBytes(c.delta)}</td>
                </tr>
              {:else}<tr><td class="muted">No change.</td></tr>{/each}
            </tbody>
          </table>
        </div>
      </div>
      <p class="faint small">
        Folders are listed at the deepest level that explains the change. Only folders above the size threshold are
        kept per scan, so very small changes are not shown.
      </p>
    </div>
  {:else if app.scans.length < 2}
    <div class="panel muted">Run at least two scans to see what grew between them.</div>
  {/if}
</div>

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 16px;
    max-width: 1300px;
  }
  .small {
    font-size: 12px;
  }
  tr.current td {
    background: color-mix(in srgb, var(--accent) 8%, transparent);
  }
  .actions {
    white-space: nowrap;
    text-align: right;
  }
  .actions button {
    padding: 3px 8px;
  }
  .cols {
    display: grid;
    grid-template-columns: 1.3fr 1fr;
    gap: 24px;
    margin-top: 12px;
  }
  h4 {
    margin: 0 0 6px;
    font-weight: 500;
    color: var(--muted);
  }
  .big {
    font-size: 18px;
    font-weight: 700;
  }
  .bar.thin {
    height: 3px;
    margin-top: 4px;
  }
  .cols > div {
    min-width: 0;
  }
  .cols table {
    table-layout: fixed;
  }
  .cols td:first-child {
    width: auto;
  }
  .cols td.num {
    width: 96px;
  }
  .cols td.num.faint {
    width: 140px;
  }
  .dim {
    opacity: 0.6;
  }
  label {
    margin-right: 6px;
    white-space: nowrap;
  }
</style>
