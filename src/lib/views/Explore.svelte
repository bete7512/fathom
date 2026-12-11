<script lang="ts">
  import { api, type TreeNode } from "../api";
  import { app } from "../state.svelte";
  import { bytes, count, date, pct } from "../format";
  import Treemap from "../Treemap.svelte";

  let snap = $derived(app.snapshot);
  let roots = $derived(snap?.walks.map((w) => w.root) ?? []);
  let path = $state("");
  let node = $state<TreeNode | null>(null);
  let loading = $state(false);
  let error = $state("");

  // Pick the starting folder: an explicit target, else the first walked root.
  $effect(() => {
    if (!snap) return;
    const target = app.exploreTarget;
    if (target) {
      path = target;
      app.exploreTarget = "";
    } else if (!path || !roots.some((r) => path === r || path.startsWith(r === "/" ? "/" : r + "/"))) {
      path = roots[0] ?? "";
    }
  });

  $effect(() => {
    const id = snap?.id;
    const p = path;
    if (id == null || !p) return;
    loading = true;
    error = "";
    api
      .tree(id, p, 2)
      .then((n) => {
        if (n) node = n;
        else error = `${p} is too small to have been kept in this scan.`;
      })
      .catch((e) => (error = String(e)))
      .finally(() => (loading = false));
  });

  let root = $derived(
    roots.filter((r) => path === r || path.startsWith(r === "/" ? "/" : r + "/")).sort((a, b) => b.length - a.length)[0] ?? "/",
  );
  let crumbs = $derived.by(() => {
    const out = [{ name: root, path: root }];
    const rest = path.slice(root.length).split("/").filter(Boolean);
    let acc = root === "/" ? "" : root;
    for (const seg of rest) {
      acc += "/" + seg;
      out.push({ name: seg, path: acc });
    }
    return out;
  });

  let files = $derived(
    (snap?.walks.flatMap((w) => w.top_files) ?? [])
      .filter((f) => f.path.startsWith(path === "/" ? "/" : path + "/"))
      .slice(0, 12),
  );

  function up() {
    if (crumbs.length > 1) path = crumbs[crumbs.length - 2].path;
  }
</script>

{#if !snap}
  <div class="empty">Run a scan first.</div>
{:else}
  <div class="layout">
    <div class="top row">
      <button onclick={up} disabled={crumbs.length < 2} title="Up one level">↑</button>
      <div class="crumbs">
        {#each crumbs as c, i}
          {#if i > 0}<span class="faint">/</span>{/if}
          <button class="ghost crumb" class:current={c.path === path} onclick={() => (path = c.path)}>{c.name}</button>
        {/each}
      </div>
      <span class="spacer"></span>
      {#if roots.length > 1}
        <select value={root} onchange={(e) => (path = (e.target as HTMLSelectElement).value)}>
          {#each roots as r}<option value={r}>{r}</option>{/each}
        </select>
      {/if}
      {#if node}<span class="muted">{bytes(node.size)} · {count(node.files)} files</span>{/if}
    </div>

    {#if error}
      <div class="panel muted">{error}</div>
    {:else if node}
      <div class="body">
        <div class="map panel" class:dim={loading}>
          <Treemap {node} onopen={(p) => (path = p)} />
        </div>
        <div class="side panel scroll">
          <table>
            <thead>
              <tr><th>Folder</th><th class="num">Size</th><th class="num">Share</th><th class="num">Changed</th></tr>
            </thead>
            <tbody>
              {#each node.children as c}
                <tr class="clickable" onclick={() => (path = c.path)}>
                  <td>
                    <div class="ellipsis name" title={c.path}>{c.name}</div>
                    <div class="bar thin"><span style="width:{pct(c.size, node.size)}; background: var(--accent)"></span></div>
                  </td>
                  <td class="num">{bytes(c.size)}</td>
                  <td class="num faint">{pct(c.size, node.size)}</td>
                  <td class="num faint">{date(c.mtime_max)}</td>
                </tr>
              {/each}
              {#if node.other > 0}
                <tr>
                  <td class="muted">Files and small folders</td>
                  <td class="num">{bytes(node.other)}</td>
                  <td class="num faint">{pct(node.other, node.size)}</td>
                  <td></td>
                </tr>
              {/if}
            </tbody>
          </table>
          {#if files.length}
            <h3 style="margin: 18px 0 6px">Largest files here</h3>
            <table>
              <tbody>
                {#each files as f}
                  <tr>
                    <td class="mono ellipsis small" title={f.path}>{f.path.slice(path.length + (path === "/" ? 0 : 1))}</td>
                    <td class="num">{bytes(f.size)}</td>
                    <td class="num faint">{date(f.mtime)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {/if}
        </div>
      </div>
    {/if}
  </div>
{/if}

<style>
  .layout {
    display: flex;
    flex-direction: column;
    gap: 12px;
    height: 100%;
  }
  .top {
    flex-wrap: wrap;
  }
  .crumbs {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 2px;
    min-width: 0;
  }
  .crumb {
    padding: 3px 6px;
    font-family: var(--mono);
    font-size: 13px;
  }
  .crumb.current {
    color: var(--accent);
  }
  .body {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: 1fr 420px;
    gap: 12px;
  }
  .map {
    padding: 8px;
    min-height: 0;
    transition: opacity 0.15s;
  }
  .map.dim {
    opacity: 0.6;
  }
  .side {
    padding: 8px 10px;
    min-height: 0;
  }
  .side table {
    table-layout: fixed;
  }
  .side :global(th.num),
  .side td.num {
    width: 86px;
  }
  .name {
    max-width: 210px;
  }
  .bar.thin {
    height: 3px;
    margin-top: 4px;
  }
  .small {
    font-size: 12px;
  }
</style>
