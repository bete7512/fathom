<script lang="ts">
  /** A time chart with a crosshair. One axis; at most a few lines in the same unit. */
  interface Row {
    t: number;
    v: number[];
    note?: string;
  }
  let {
    rows,
    series,
    format,
    max = 0,
    height = 106,
    from,
    to,
    gap = 15_000,
    long = false,
  }: {
    rows: Row[];
    series: { label: string; color: string }[];
    format: (n: number) => string;
    /** Fixed top of the axis; 0 fits the data. */
    max?: number;
    height?: number;
    from: number;
    to: number;
    /** Longer silences break the line instead of inventing data. */
    gap?: number;
    long?: boolean;
  } = $props();

  let width = $state(300);
  let hover = $state<number | null>(null);
  const TOP = 16;
  const BOTTOM = 16;

  function nice(n: number): number {
    if (n <= 0) return 1024;
    const p = Math.pow(10, Math.floor(Math.log10(n)));
    return [1, 2, 2.5, 5, 10].map((k) => k * p).find((k) => k >= n) ?? n;
  }
  let top = $derived(max || nice(Math.max(...rows.flatMap((r) => r.v), 1)));
  let x = $derived((t: number) => ((t - from) / Math.max(1, to - from)) * width);
  let y = $derived((v: number) => TOP + (1 - Math.min(v, top) / top) * (height - TOP - BOTTOM));
  let shown = $derived(rows.filter((r) => r.t >= from && r.t <= to));

  let runs = $derived.by(() => {
    const out: Row[][] = [];
    for (const r of shown) {
      const last = out.at(-1)?.at(-1);
      if (!last || r.t - last.t > gap) out.push([r]);
      else out.at(-1)!.push(r);
    }
    return out;
  });
  const line = (run: Row[], i: number) => run.map((r, k) => `${k ? "L" : "M"}${x(r.t).toFixed(1)} ${y(r.v[i]).toFixed(1)}`).join("");
  const area = (run: Row[], i: number) => `${line(run, i)}L${x(run.at(-1)!.t).toFixed(1)} ${height - BOTTOM}L${x(run[0].t).toFixed(1)} ${height - BOTTOM}Z`;

  let point = $derived.by(() => {
    if (hover == null || !shown.length) return null;
    const t = from + (hover / width) * (to - from);
    return shown.reduce((a, b) => (Math.abs(b.t - t) < Math.abs(a.t - t) ? b : a));
  });
  function clock(t: number): string {
    const d = new Date(t);
    if (long) return d.toLocaleString(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit" });
    return d.toLocaleTimeString();
  }
  function ago(ms: number): string {
    const m = ms / 60000;
    return m < 1.5 ? `${Math.round(ms / 1000)} s ago` : m < 90 ? `${Math.round(m)} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`;
  }
</script>

<div class="chart" bind:clientWidth={width}>
  <svg {width} {height} role="img" aria-label={`${series.map((s) => s.label).join(", ")} over time`}
    onpointermove={(e) => (hover = e.offsetX)} onpointerleave={() => (hover = null)}>
    {#each [0, 0.5, 1] as g}
      <line x1="0" x2={width} y1={y(g * top)} y2={y(g * top)} class="grid" />
    {/each}
    {#each runs as run}
      {#each series as s, i}
        {#if series.length === 1 && run.length > 1}<path d={area(run, i)} fill={s.color} opacity="0.1" />{/if}
        {#if run.length > 1}<path d={line(run, i)} fill="none" stroke={s.color} stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
        {:else}<circle cx={x(run[0].t)} cy={y(run[0].v[i])} r="1.5" fill={s.color} />{/if}
      {/each}
    {/each}
    {#if point}
      <line x1={x(point.t)} x2={x(point.t)} y1={TOP} y2={height - BOTTOM} class="cross" />
      {#each series as s, i}<circle cx={x(point.t)} cy={y(point.v[i])} r="4" fill={s.color} stroke="var(--panel)" stroke-width="2" />{/each}
    {/if}
    <text x="0" y={height - 3}>{ago(to - from)}</text>
    <text x={width} y={height - 3} text-anchor="end">now</text>
    <text x={width} y={TOP - 5} text-anchor="end">{format(top)}</text>
  </svg>
  {#if point}
    <div class="tip" style={x(point.t) > width / 2 ? `right:${width - x(point.t) + 10}px` : `left:${x(point.t) + 10}px`}>
      <div class="faint">{clock(point.t)}</div>
      {#each series as s, i}<div><i style="background:{s.color}"></i><b>{format(point.v[i])}</b> <span class="muted">{s.label}</span></div>{/each}
      {#if point.note}<div class="muted note">{point.note}</div>{/if}
    </div>
  {/if}
</div>

<style>
  .chart {
    position: relative;
    min-width: 0;
  }
  svg {
    display: block;
  }
  .grid {
    stroke: var(--line);
    stroke-width: 1;
  }
  .cross {
    stroke: var(--muted);
    stroke-width: 1;
  }
  text {
    fill: var(--muted);
    font-size: 10.5px;
    pointer-events: none;
  }
  .tip {
    position: absolute;
    top: 0;
    z-index: 5;
    background: var(--panel-2);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 6px 9px;
    font-size: 12px;
    pointer-events: none;
    white-space: nowrap;
    box-shadow: 0 4px 14px rgb(0 0 0 / 0.18);
  }
  .tip i {
    display: inline-block;
    width: 10px;
    height: 3px;
    border-radius: 2px;
    margin-right: 6px;
    vertical-align: middle;
  }
  .note {
    max-width: 240px;
    white-space: normal;
  }
</style>
