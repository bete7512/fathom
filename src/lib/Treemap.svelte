<script lang="ts">
  import { hierarchy, treemap, treemapSquarify, type HierarchyRectangularNode } from "d3-hierarchy";
  import type { TreeNode } from "./api";
  import { bytes, pct } from "./format";

  let { node, onopen }: { node: TreeNode; onopen: (path: string) => void } = $props();

  let w = $state(0);
  let h = $state(0);
  let hover = $state<{ x: number; y: number; name: string; path: string; size: number } | null>(null);

  interface Cell {
    name: string;
    path: string | null;
    size: number;
    other?: boolean;
    children?: Cell[];
    top?: number;
  }

  const PALETTE = [
    [199, 89, 60],
    [172, 66, 50],
    [43, 96, 56],
    [262, 70, 70],
    [330, 70, 65],
    [142, 60, 50],
    [24, 90, 60],
    [215, 60, 65],
    [290, 50, 62],
    [90, 50, 50],
  ];

  function toCell(n: TreeNode, depth: number): Cell {
    const kids: Cell[] = depth > 0 ? n.children.map((c) => toCell(c, depth - 1)) : [];
    if (kids.length && n.other > 0) kids.push({ name: "files & small folders", path: null, size: n.other, other: true });
    return kids.length ? { name: n.name, path: n.path, size: 0, children: kids } : { name: n.name, path: n.path, size: n.size };
  }

  let leaves = $derived.by(() => {
    if (!w || !h) return [] as HierarchyRectangularNode<Cell>[];
    const root = hierarchy<Cell>(toCell(node, 2))
      .sum((d) => (d.children ? 0 : d.size))
      .sort((a, b) => (b.value ?? 0) - (a.value ?? 0));
    root.children?.forEach((c, i) => c.each((d) => (d.data.top = i)));
    treemap<Cell>()
      .tile(treemapSquarify.ratio(1.3))
      .size([w, h])
      .paddingInner(1)
      // paddingOuter sets all four sides, so it must come before paddingTop.
      .paddingOuter((d) => (d.depth === 1 ? 2 : 0))
      .paddingTop((d) => (d.depth === 1 && d.y1 - d.y0 > 40 && d.x1 - d.x0 > 60 ? 18 : d.depth === 1 ? 2 : 0))
      .round(true)(root);
    return root.descendants().filter((d) => d.depth > 0) as HierarchyRectangularNode<Cell>[];
  });

  function color(d: HierarchyRectangularNode<Cell>) {
    if (d.data.other) return "var(--panel-2)";
    const [hh, s, l] = PALETTE[(d.data.top ?? 0) % PALETTE.length];
    const light = d.depth === 1 ? l - 18 : l - 4 - (d.depth - 2) * 6;
    return `hsl(${hh} ${s}% ${light}%)`;
  }

  function topPath(d: HierarchyRectangularNode<Cell>): string | null {
    let n: HierarchyRectangularNode<Cell> | null = d;
    while (n && n.depth > 1) n = n.parent as HierarchyRectangularNode<Cell>;
    return n?.data.path ?? null;
  }

  function click(d: HierarchyRectangularNode<Cell>) {
    // Open the deepest real folder under the pointer.
    const p = d.data.path && !d.data.other ? d.data.path : topPath(d);
    if (p && p !== node.path) onopen(p);
  }
</script>

<div class="tm" bind:clientWidth={w} bind:clientHeight={h} role="presentation" onmouseleave={() => (hover = null)}>
  {#each leaves as d (d.data.path ?? `${d.parent?.data.path}-other-${d.depth}`)}
    {@const cw = d.x1 - d.x0}
    {@const ch = d.y1 - d.y0}
    <button
      class="cell"
      class:group={d.children}
      class:other={d.data.other}
      style="left:{d.x0}px; top:{d.y0}px; width:{cw}px; height:{ch}px; background:{color(d)}"
      onclick={() => click(d)}
      onmousemove={(e) => (hover = { x: e.offsetX + d.x0, y: e.offsetY + d.y0, name: d.data.name, path: d.data.path ?? "", size: d.value ?? 0 })}
    >
      {#if d.children ? ch > 40 && cw > 60 : cw > 46 && ch > 18}
        <span class="label" class:head={d.children}>{d.data.name}{#if cw > 110} <em>{bytes(d.value ?? 0)}</em>{/if}</span>
      {/if}
    </button>
  {/each}
  {#if hover}
    <div class="tip" style="left:{Math.min(hover.x + 14, w - 260)}px; top:{Math.min(hover.y + 14, h - 70)}px">
      <b>{hover.name}</b> · {bytes(hover.size)} · {pct(hover.size, node.size)}
      {#if hover.path}<div class="mono faint">{hover.path}</div>{/if}
    </div>
  {/if}
</div>

<style>
  .tm {
    position: relative;
    width: 100%;
    height: 100%;
    min-height: 300px;
    border-radius: 8px;
    overflow: hidden;
    background: var(--bg);
  }
  .cell {
    position: absolute;
    border: none;
    border-radius: 2px;
    padding: 0;
    overflow: hidden;
    text-align: left;
    color: #0b1520;
  }
  .cell.group {
    background-blend-mode: multiply;
  }
  .cell:hover:not(.group) {
    filter: brightness(1.15);
  }
  .cell.other {
    color: var(--muted);
    background-image: repeating-linear-gradient(45deg, transparent 0 6px, rgba(127, 127, 127, 0.08) 6px 12px) !important;
  }
  .label {
    position: absolute;
    left: 5px;
    top: 3px;
    right: 4px;
    font-size: 11.5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    pointer-events: none;
    font-weight: 500;
  }
  .label.head {
    font-weight: 700;
    color: #f8fafc;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.4);
  }
  .label em {
    margin-left: 5px;
    font-style: normal;
    opacity: 0.75;
    font-weight: 400;
  }
  .tip {
    position: absolute;
    pointer-events: none;
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 12px;
    max-width: 380px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35);
    z-index: 2;
  }
  .tip .mono {
    font-size: 11px;
    word-break: break-all;
  }
</style>
