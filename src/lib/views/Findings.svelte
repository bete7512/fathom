<script lang="ts">
  import { api, type Finding, type Safety } from "../api";
  import { app, explore, toast } from "../state.svelte";
  import { ago, bytes, copyText, date, under } from "../format";
  import SafetyBadge from "../SafetyBadge.svelte";

  let snap = $derived(app.snapshot);
  let show = $state<Record<Safety, boolean>>({ safe: true, review: true, risky: true, info: false });
  let category = $state("");
  let q = $state("");
  let sort = $state<"reclaimable" | "size" | "age">("reclaimable");
  let open = $state<number | null>(null);

  let categories = $derived([...new Set((snap?.findings ?? []).map((f) => f.category))].sort());

  let list = $derived.by(() => {
    const ql = q.trim().toLowerCase();
    const items = (snap?.findings ?? []).filter(
      (f) =>
        show[f.safety] &&
        (!category || f.category === category) &&
        (!ql || f.path.toLowerCase().includes(ql) || f.category.toLowerCase().includes(ql) || f.explanation.toLowerCase().includes(ql)),
    );
    const by: Record<typeof sort, (a: Finding, b: Finding) => number> = {
      reclaimable: (a, b) => b.reclaimable - a.reclaimable || b.size - a.size,
      size: (a, b) => b.size - a.size,
      age: (a, b) => (a.last_modified ?? Infinity) - (b.last_modified ?? Infinity),
    };
    return [...items].sort(by[sort]);
  });

  let total = $derived(list.reduce((a, f) => a + f.reclaimable, 0));
  let counts = $derived.by(() => {
    const c: Record<Safety, number> = { safe: 0, review: 0, risky: 0, info: 0 };
    for (const f of snap?.findings ?? []) c[f.safety]++;
    return c;
  });

  function inWalk(p: string) {
    return snap?.walks.some((w) => under(p, w.root)) && !p.includes(" (");
  }

  async function copy(cmd: string) {
    if (await copyText(cmd)) toast("Command copied. Review it before running it in a terminal.");
  }

  async function saveScript() {
    try {
      toast(`Saved to ${await api.exportScript(snap!.id!)}. Every command in it is commented out.`);
    } catch (e) {
      toast(`Could not save: ${e}`);
    }
  }
</script>

{#if !snap}
  <div class="empty">Run a scan first.</div>
{:else}
  <div class="wrap">
    <div class="filters row">
      {#each ["safe", "review", "risky", "info"] as const as s}
        <label class="toggle {s}" class:on={show[s]}>
          <input type="checkbox" bind:checked={show[s]} />
          {s[0].toUpperCase() + s.slice(1)} <span class="faint">{counts[s]}</span>
        </label>
      {/each}
      <select bind:value={category}>
        <option value="">All categories</option>
        {#each categories as c}<option value={c}>{c}</option>{/each}
      </select>
      <input placeholder="Filter by path or text" bind:value={q} style="width: 220px" />
      <span class="spacer"></span>
      <label class="muted">Sort
        <select bind:value={sort}>
          <option value="reclaimable">Reclaimable</option>
          <option value="size">Size</option>
          <option value="age">Oldest first</option>
        </select>
      </label>
    </div>

    <div class="summary muted">
      {list.length} findings, <b style="color: var(--text)">{bytes(total)}</b> reclaimable.
      Fathom never runs these commands; copy one only after reading what it does.
      {#if snap.id != null}<button class="ghost link" onclick={saveScript} title="A file in Downloads with every command commented out">Save all as a script to review</button>{/if}
    </div>

    <div class="panel list">
      {#each list as f, i (f.rule + f.path)}
        <div class="item" class:open={open === i}>
          <button class="head ghost" onclick={() => (open = open === i ? null : i)}>
            <SafetyBadge safety={f.safety} />
            <div class="what">
              <div class="row"><b>{f.category}</b><span class="faint small">{f.last_modified ? `changed ${ago(f.last_modified)}` : ""}</span></div>
              <div class="mono faint ellipsis small" title={f.path}>{f.path}</div>
            </div>
            <div class="sizes num">
              <div><b>{bytes(f.reclaimable)}</b></div>
              {#if f.reclaimable !== f.size}<div class="faint small">of {bytes(f.size)}</div>{/if}
            </div>
            <span class="chev faint">{open === i ? "▾" : "▸"}</span>
          </button>
          {#if open === i}
            <div class="detail">
              <p>{f.explanation}</p>
              <div class="meta faint small">
                <span>Size {bytes(f.size)}</span>
                <span>Estimated reclaimable {bytes(f.reclaimable)}</span>
                {#if f.last_modified}<span>Last modified {date(f.last_modified)}</span>{/if}
                {#if f.last_accessed}<span>Last accessed {date(f.last_accessed)}</span>{/if}
                <span>Rule <code>{f.rule}</code></span>
              </div>
              {#if f.command}
                <div class="cmdrow">
                  <pre class="cmd">{f.command}</pre>
                  <button onclick={() => copy(f.command!)}>Copy</button>
                </div>
              {/if}
              {#if inWalk(f.path)}
                <button class="ghost" onclick={() => explore(f.path)}>Show in Explore →</button>
              {/if}
            </div>
          {/if}
        </div>
      {:else}
        <div class="muted" style="padding: 20px">No findings match these filters.</div>
      {/each}
    </div>
  </div>
{/if}

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-width: 1200px;
  }
  .filters {
    flex-wrap: wrap;
  }
  .toggle {
    display: inline-flex;
    gap: 6px;
    align-items: center;
    padding: 5px 10px;
    border: 1px solid var(--line);
    border-radius: 999px;
    cursor: pointer;
    opacity: 0.55;
    user-select: none;
  }
  .toggle.on {
    opacity: 1;
  }
  .toggle input {
    display: none;
  }
  .toggle.safe.on {
    border-color: var(--safe);
  }
  .toggle.review.on {
    border-color: var(--review);
  }
  .toggle.risky.on {
    border-color: var(--risky);
  }
  .toggle.info.on {
    border-color: var(--info);
  }
  .summary {
    font-size: 13px;
  }
  .link {
    color: var(--accent);
    padding: 0 4px;
  }
  .list {
    padding: 0;
  }
  .item {
    border-bottom: 1px solid var(--line);
  }
  .item:last-child {
    border-bottom: none;
  }
  .head {
    width: 100%;
    display: grid;
    grid-template-columns: 76px 1fr 110px 16px;
    gap: 12px;
    align-items: center;
    text-align: left;
    padding: 10px 14px;
    border-radius: 0;
  }
  .what {
    min-width: 0;
  }
  .small {
    font-size: 12px;
  }
  .detail {
    padding: 0 14px 14px 102px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    align-items: flex-start;
  }
  .detail p {
    margin: 0;
  }
  .meta {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
  }
  .cmdrow {
    display: flex;
    gap: 8px;
    align-items: flex-start;
    width: 100%;
  }
  .cmdrow pre {
    flex: 1;
  }
  .item.open {
    background: color-mix(in srgb, var(--panel-2) 50%, transparent);
  }
</style>
