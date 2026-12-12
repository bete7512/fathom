<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { api, type Connection, type PerfApp, type PerfMinute, type Proc, type Sample } from "../api";
  import { app, toast } from "../state.svelte";
  import { ago, bytes, copyText, count, duration, percent, rate, signedBytes } from "../format";
  import LineChart from "../LineChart.svelte";

  type SortKey = "cpu" | "memory" | "net" | "disk";
  type Range = "live" | "day" | "week";

  let s = $state.raw<Sample | null>(null);
  let error = $state("");
  let paused = $state(false);
  let every = $state(2000);
  let range = $state<Range>("live");
  let sort = $state<SortKey>("cpu");
  let q = $state("");
  let showAll = $state(false);
  let expanded = $state<string[]>([]);
  let showNet = $state(false);
  let conns = $state.raw<Connection[]>([]);
  let past = $state.raw<PerfMinute[]>([]);
  let pastLoaded = $state(false);

  /** The order of the rows, held still while the pointer is over them. */
  let order = $state.raw<string[]>([]);
  let hovering = $state(false);

  const value: Record<SortKey, (a: PerfApp) => number> = {
    cpu: (a) => a.cpu,
    memory: (a) => a.memory,
    net: (a) => a.rx + a.tx,
    disk: (a) => a.disk_read + a.disk_write,
  };
  const KIND: Record<string, string> = { container: "container", vm: "virtual machine", system: "system" };
  const OS = $derived(app.env?.os ?? "linux");

  function reorder() {
    if (!s) return;
    const v = value[sort];
    // Programs that use nothing of this keep a steady order, by memory.
    order = [...s.apps].sort((a, b) => v(b) - v(a) || b.memory - a.memory).map((a) => a.key);
  }

  let rows = $derived.by(() => {
    if (!s) return [];
    const at = new Map(order.map((k, i) => [k, i]));
    const ql = q.trim().toLowerCase();
    return s.apps
      .filter((a) => !ql || [a.name, a.about, a.started_by, ...a.procs.map((p) => `${p.pid} ${p.name}`)].some((t) => t?.toLowerCase().includes(ql)))
      .sort((a, b) => (at.get(a.key) ?? 1e9) - (at.get(b.key) ?? 1e9));
  });
  let visible = $derived(showAll || q ? rows : rows.slice(0, 12));

  onMount(() => {
    let timer: ReturnType<typeof setTimeout>;
    let gone = false;
    let connsAt = 0;
    async function tick() {
      if (!paused && !document.hidden) {
        try {
          s = await api.perfSample($state.snapshot(expanded), sort === "net" || showNet);
          error = "";
          if (!hovering) reorder();
          if (showNet && Date.now() - connsAt > 5000) {
            connsAt = Date.now();
            conns = await api.perfConnections();
          }
        } catch (e) {
          error = String(e);
        }
      }
      if (!gone) timer = setTimeout(tick, every);
    }
    tick();
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  });

  $effect(() => {
    void sort;
    untrack(reorder);
  });
  $effect(() => {
    if (showNet) api.perfConnections().then((c) => (conns = c)).catch(() => {});
  });

  // ---- saved history
  $effect(() => {
    if (range === "live") return;
    const load = () =>
      api
        .perfHistory(range === "day" ? 48 : 168)
        .then((p) => ((past = p), (pastLoaded = true)))
        .catch((e) => (error = String(e)));
    load();
    const t = setInterval(load, 60_000);
    return () => clearInterval(t);
  });
  async function turnOn() {
    if (!app.settings) return;
    const next = { ...$state.snapshot(app.settings), perf_history: true };
    try {
      await api.saveSettings(next);
      app.settings = next;
      toast("From now on, history is kept while Fathom is open");
    } catch (e) {
      toast(`Could not save: ${e}`);
    }
  }

  const SPAN: Record<Range, number> = { live: 5 * 60_000, day: 86_400_000, week: 7 * 86_400_000 };
  let to = $derived(range === "live" ? (s?.t ?? Date.now()) : Math.max(s?.t ?? 0, past.at(-1)?.point.t ?? 0));
  let from = $derived(to - SPAN[range]);

  /** Points for the charts: live readings, or saved minutes averaged to what fits on screen. */
  let points = $derived.by(() => {
    if (range === "live") return (s?.history ?? []).map((p) => ({ ...p, note: "" }));
    const step = SPAN[range] / 360;
    const out: { p: PerfMinute["point"]; n: number; apps: PerfMinute["apps"]; slot: number }[] = [];
    for (const m of past) {
      if (m.point.t < from) continue;
      const slot = Math.floor(m.point.t / step);
      const last = out.at(-1);
      if (last?.slot === slot) {
        const k = last.n++;
        for (const f of ["cpu", "memory", "swap", "disk_read", "disk_write", "rx", "tx"] as const) last.p[f] = (last.p[f] * k + m.point[f]) / (k + 1);
        last.p.t = m.point.t;
        last.apps = m.apps;
      } else out.push({ p: { ...m.point }, n: 1, apps: m.apps, slot });
    }
    return out.map((o) => {
      const cpu = [...o.apps].sort((a, b) => b[1] - a[1]).slice(0, 2).map((a) => `${a[0]} ${percent(a[1])}`);
      const mem = [...o.apps].sort((a, b) => b[2] - a[2]).slice(0, 2).map((a) => `${a[0]} ${bytes(a[2])}`);
      return { ...o.p, note: `Most: ${[...cpu, ...mem].join(", ")}` };
    });
  });
  let gap = $derived(range === "live" ? Math.max(15_000, every * 4) : range === "day" ? 12 * 60_000 : 60 * 60_000);

  /** Memory of the big programs: the last day against the day before. */
  let changes = $derived.by(() => {
    if (range !== "day") return [];
    const days = [past.filter((m) => m.point.t < from), past.filter((m) => m.point.t >= from)];
    // Less than an hour of readings says little about a day.
    if (days.some((d) => d.length < 60)) return [];
    const avg = days.map((d) => {
      const m = new Map<string, { sum: number; n: number }>();
      for (const x of d) for (const [name, , mem] of x.apps) {
        const e = m.get(name) ?? { sum: 0, n: 0 };
        e.sum += mem;
        e.n++;
        m.set(name, e);
      }
      return new Map([...m].filter(([, e]) => e.n >= d.length / 4).map(([k, e]) => [k, e.sum / e.n]));
    });
    return [...avg[1]]
      .filter(([k]) => avg[0].has(k))
      .map(([name, now]) => ({ name, now, delta: now - avg[0].get(name)! }))
      .filter((c) => Math.abs(c.delta) > 200e6 && Math.abs(c.delta) > c.now * 0.1)
      .sort((a, b) => Math.abs(b.delta) - Math.abs(a.delta))
      .slice(0, 5);
  });

  // ---- cards
  let memory = $derived.by(() => {
    if (!s) return [];
    const m = s.memory;
    const programs = Math.min(m.used, s.apps.reduce((a, x) => a + x.memory, 0));
    const cache = Math.max(0, m.available - m.free);
    return [
      { label: "Programs", v: programs, color: "var(--c1)", tip: "Memory of all programs in the list below" },
      { label: "System and shared", v: m.used - programs, color: "var(--c2)", tip: "The system itself, graphics, and memory that belongs to no single program" },
      { label: "File cache", v: cache, color: "var(--c3)", tip: "Recently used files, kept to make things faster. Given back as soon as a program needs the memory" },
      { label: "Free", v: Math.max(0, m.total - m.used - cache), color: "var(--panel-2)", tip: "Not used for anything right now" },
    ].filter((m) => m.v >= 1e6);
  });
  function leaders(k: SortKey, show: (n: number) => string): string {
    const v = value[k];
    const min = { cpu: 0.5, memory: 1, net: 1000, disk: 10_000 }[k];
    const t = [...(s?.apps ?? [])].filter((a) => v(a) >= min).sort((a, b) => v(b) - v(a)).slice(0, 3);
    return t.length ? t.map((a) => `${a.name} ${show(v(a))}`).join(" · ") : "Nothing in particular";
  }
  const nameOf = (key: string) => s?.apps.find((a) => a.key === key)?.name;

  function toggle(key: string) {
    expanded = expanded.includes(key) ? expanded.filter((k) => k !== key) : [...expanded, key];
  }
  function focus(key: string) {
    q = nameOf(key) ?? "";
    if (!expanded.includes(key)) toggle(key);
    document.getElementById("who")?.scrollIntoView({ behavior: "smooth" });
  }
  async function copyStop(p: Proc) {
    if (await copyText(OS === "windows" ? `taskkill /PID ${p.pid}` : `kill ${p.pid}`)) toast(`Copied. Running it closes ${p.name}; save your work in it first.`);
  }
  function spark(v: number[], top: number): string {
    const n = Math.max(v.length - 1, 1);
    return v.map((x, i) => `${i ? "L" : "M"}${((i / n) * 64).toFixed(1)} ${(17 - (Math.min(x, top) / top) * 15).toFixed(1)}`).join("");
  }
  const ICON = { serious: "▲", warning: "!", info: "i" };
  const LEVEL = { serious: "Slowing you down", warning: "Warning", info: "Good to know" };
  let listening = $derived(conns.filter((c) => c.listening));
  let outgoing = $derived(conns.filter((c) => !c.listening));
</script>

{#if !s}
  <div class="empty">{error || "Taking the first reading…"}</div>
{:else}
  <div class="wrap">
    <div class="row top">
      <span class="live" class:off={paused}><i></i>{paused ? "Paused" : "Live"}</span>
      <button onclick={() => (paused = !paused)}>{paused ? "Resume" : "Pause"}</button>
      <label class="muted small">Every
        <select bind:value={every}>
          <option value={1000}>1 second</option>
          <option value={2000}>2 seconds</option>
          <option value={5000}>5 seconds</option>
        </select>
      </label>
      <span class="muted small">{count(s.processes)} processes · running for {duration(s.uptime)}</span>
      <span class="spacer"></span>
      <div class="seg" role="group" aria-label="Time shown">
        {#each [["live", "Last 5 minutes"], ["day", "24 hours"], ["week", "7 days"]] as [k, label]}
          <button class:on={range === k} aria-pressed={range === k} onclick={() => (range = k as Range)}>{label}</button>
        {/each}
      </div>
    </div>
    {#if error}<div class="small" style="color: var(--risky)">{error}</div>{/if}

    {#if range !== "live" && app.settings && !app.settings.perf_history}
      <div class="panel row">
        <div class="grow">History is off. When on, Fathom saves two readings a minute while it is open, keeps them for a week, and only on this computer.</div>
        <button class="primary" onclick={turnOn}>Keep history</button>
      </div>
    {:else if range !== "live" && pastLoaded && past.length < 2}
      <div class="panel muted">No history yet. The first points appear after a couple of minutes.</div>
    {/if}

    {#each s.advice as a (a.id)}
      <div class="panel advice {a.level}">
        <span class="lvl" title={LEVEL[a.level]}>{ICON[a.level]}</span>
        <div class="grow">
          <div><b>{a.title}</b> <span class="faint small">{LEVEL[a.level]}</span></div>
          <div class="muted">{a.detail}</div>
          <div>{a.action}</div>
          {#if a.apps.some(nameOf)}
            <div class="chips">{#each a.apps.filter(nameOf) as k}<button onclick={() => focus(k)}>{nameOf(k)}</button>{/each}</div>
          {/if}
        </div>
      </div>
    {/each}

    <div class="cards">
      <section class="panel">
        <div class="head"><h3>Processor</h3><span class="big">{percent(s.cpu.usage)}</span></div>
        <div class="muted small sub">
          {[
            `${s.cpu.cores.length} cores`,
            s.cpu.temp && `${Math.round(s.cpu.temp)} °C`,
            s.cpu.mhz && `${(s.cpu.mhz / 1000).toFixed(1)} GHz`,
            (s.cpu.pressure ?? 0) >= 1 && `programs waited ${percent(s.cpu.pressure!)} of the time`,
          ].filter(Boolean).join(" · ")}
        </div>
        <LineChart rows={points.map((p) => ({ t: p.t, v: [p.cpu], note: p.note }))} series={[{ label: "in use", color: "var(--c1)" }]} format={percent} max={100} {from} {to} {gap} long={range !== "live"} />
        <div class="cores" aria-label="Each core">
          {#each s.cpu.cores as c, i}<span title={`Core ${i + 1}: ${percent(c)}`}><i style="height:{Math.max(3, c)}%"></i></span>{/each}
        </div>
        <div class="small who"><span class="faint">Most:</span> {leaders("cpu", percent)}</div>
      </section>

      <section class="panel">
        <div class="head"><h3>Memory</h3><span class="big">{bytes(s.memory.used)}</span></div>
        <div class="muted small sub">
          of {bytes(s.memory.total)}, {bytes(s.memory.available)} available
          {#if s.memory.swap_total} · swap {bytes(s.memory.swap_used)} of {bytes(s.memory.swap_total)}{/if}
        </div>
        <LineChart rows={points.map((p) => ({ t: p.t, v: [p.memory], note: p.note }))} series={[{ label: "in use", color: "var(--c1)" }]} format={bytes} max={s.memory.total} {from} {to} {gap} long={range !== "live"} />
        <div class="comp">
          {#each memory as m}<span title={`${m.label}: ${bytes(m.v)}. ${m.tip}`} style="flex:{m.v / s.memory.total}; background:{m.color}"></span>{/each}
        </div>
        <div class="legend small">
          {#each memory as m}<span title={m.tip}><i style="background:{m.color}"></i>{m.label} <b>{bytes(m.v)}</b></span>{/each}
        </div>
        <div class="small who"><span class="faint">Most:</span> {leaders("memory", bytes)}</div>
      </section>

      <section class="panel">
        <div class="head"><h3>Disk</h3><span class="big">{rate(s.disk.read + s.disk.write)}</span></div>
        <div class="legend small sub"><span><i style="background:var(--c1)"></i>Reading <b>{rate(s.disk.read)}</b></span><span><i style="background:var(--c2)"></i>Writing <b>{rate(s.disk.write)}</b></span></div>
        <LineChart rows={points.map((p) => ({ t: p.t, v: [p.disk_read, p.disk_write] }))} series={[{ label: "reading", color: "var(--c1)" }, { label: "writing", color: "var(--c2)" }]} format={rate} {from} {to} {gap} long={range !== "live"} />
        <div class="small who"><span class="faint">Most:</span> {leaders("disk", rate)}</div>
      </section>

      <section class="panel">
        <div class="head"><h3>Network</h3><span class="big">{rate(s.net.rx + s.net.tx)}</span></div>
        <div class="legend small sub"><span><i style="background:var(--c1)"></i>Receiving <b>{rate(s.net.rx)}</b></span><span><i style="background:var(--c2)"></i>Sending <b>{rate(s.net.tx)}</b></span></div>
        <LineChart rows={points.map((p) => ({ t: p.t, v: [p.rx, p.tx] }))} series={[{ label: "receiving", color: "var(--c1)" }, { label: "sending", color: "var(--c2)" }]} format={rate} {from} {to} {gap} long={range !== "live"} />
        <div class="small who"><span class="faint">Most:</span> {s.net.coverage === "none" ? "this system does not say which program it is" : leaders("net", rate)}</div>
      </section>
    </div>

    {#if changes.length}
      <section class="panel">
        <h3>Memory: the last 24 hours against the day before</h3>
        <table class="plain"><tbody>
          {#each changes as c}<tr><td>{c.name}</td><td class="num">{signedBytes(c.delta)}</td><td class="num muted">now {bytes(c.now)} on average</td></tr>{/each}
        </tbody></table>
      </section>
    {/if}

    <section class="panel list" id="who">
      <div class="row lead">
        <h3>Who is using it</h3>
        <span class="spacer"></span>
        <input placeholder="Find a program" aria-label="Find a program" bind:value={q} />
      </div>
      <!-- Rows stay where they are while the pointer is on them. -->
      <table onpointerenter={() => (hovering = true)} onpointerleave={() => { hovering = false; reorder(); }}>
        <thead>
          <tr>
            <th>Program</th>
            {#each [["cpu", "Processor"], ["memory", "Memory"], ["net", "Network"], ["disk", "Disk"]] as [k, label]}
              <th class="r" aria-sort={sort === k ? "descending" : "none"}><button class="ghost th" class:on={sort === k} onclick={() => (sort = k as SortKey)}>{label}{sort === k ? " ↓" : ""}</button></th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each visible as a (a.key)}
            <tr class="clickable" onclick={() => toggle(a.key)}>
              <td><div class="name">
                <button class="ghost exp" aria-expanded={expanded.includes(a.key)} aria-label={`Processes of ${a.name}`}>{expanded.includes(a.key) ? "▾" : "▸"}</button>
                <div class="ellipsis">
                  <div class="ellipsis"><b>{a.name}</b>{#if KIND[a.kind] && !a.name.toLowerCase().includes(KIND[a.kind])} <span class="tag">{KIND[a.kind]}</span>{/if}</div>
                  <div class="faint small ellipsis">
                    {[a.about, a.started_by && `started from ${a.started_by}`, a.processes > 1 && `${a.processes} processes`].filter(Boolean).join(" · ") || " "}
                  </div>
                </div>
              </div></td>
              <td class="num" title={`${a.cores.toFixed(2)} of ${s.cpu.cores.length} cores`}>
                <div class="cell">
                  <svg width="64" height="18" aria-hidden="true"><path d={spark(a.cpu_trend, Math.max(5, ...a.cpu_trend))} /></svg>
                  <span class="v">{percent(a.cpu)}</span>
                </div>
                {#if a.cores >= 1}<div class="faint small">{a.cores.toFixed(1)} cores</div>{/if}
              </td>
              <td class="num">
                <div class="meter"><span style="width:{(a.memory / s.memory.total) * 100}%"></span></div>
                {#if a.memory}{bytes(a.memory)}{:else}<span class="faint">–</span>{/if}
                {#if a.swap > 50e6}<div class="faint small">+ {bytes(a.swap)} in swap</div>{/if}
              </td>
              <td class="num">{#if a.rx + a.tx >= 1}{rate(a.rx + a.tx)}<div class="faint small">↓ {rate(a.rx)} ↑ {rate(a.tx)}</div>{:else}<span class="faint">–</span>{/if}</td>
              <td class="num">{#if a.disk_read + a.disk_write >= 1}{rate(a.disk_read + a.disk_write)}{:else}<span class="faint">–</span>{/if}</td>
            </tr>
            {#if expanded.includes(a.key)}
              <tr class="procs"><td colspan="5">
                {#if a.procs.length}
                  <div class="inner"><table class="plain">
                    <thead><tr><th>Process</th><th>User</th><th>Started</th><th class="r">Processor</th><th class="r">Memory</th><th></th></tr></thead>
                    <tbody>
                      {#each a.procs.slice(0, 40) as p (p.pid)}
                        <tr>
                          <td class="pname"><div>{p.role ?? p.name} <span class="faint mono">{p.pid}</span></div>{#if p.path}<div class="faint mono ellipsis small" title={p.path}>{p.path}</div>{/if}</td>
                          <td class="muted">{p.user}</td>
                          <td class="muted">{ago(p.started)}</td>
                          <td class="num">{percent(p.cpu)}</td>
                          <td class="num">{bytes(p.memory)}</td>
                          <td class="num">{#if p.mine}<button class="ghost small stop" title="Copies a command as text. Fathom never closes programs itself." onclick={() => copyStop(p)}>Copy stop command</button>{/if}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table></div>
                  {#if a.procs.length > 40}<div class="faint small">and {a.procs.length - 40} more</div>{/if}
                {:else}<span class="faint">Loading…</span>{/if}
              </td></tr>
            {/if}
          {:else}
            <tr><td colspan="5" class="muted">No program matches.</td></tr>
          {/each}
        </tbody>
      </table>
      {#if !q && rows.length > 12}
        <button class="ghost more" onclick={() => (showAll = !showAll)}>{showAll ? "Show fewer" : `Show all ${rows.length}`}</button>
      {/if}
      <p class="faint small foot">
        Processor is a share of the whole computer. Memory shared between programs is split among them, so the numbers add up.
        {#if s.net.coverage === "tcp_own"}Network per program covers the TCP connections of your own programs; video calls and some web traffic (QUIC) and other users' programs are missing.
        {:else if s.net.coverage === "none"}This system does not let programs read network use per program without administrator rights.{/if}
      </p>
    </section>

    <section class="panel">
      <button class="ghost fold" aria-expanded={showNet} onclick={() => (showNet = !showNet)}><h3>{showNet ? "▾" : "▸"} Who is connected</h3><span class="muted small">open connections and programs that accept them</span></button>
      {#if showNet}
        <div class="two">
          <div>
            <h4>Accepting connections</h4>
            <table class="plain"><tbody>
              {#each listening as c}
                <tr><td><b>{c.app ?? "Another user's program"}</b><div class="faint small">{c.about ?? ""}</div></td>
                  <td class="mono">{c.proto} {c.port}</td>
                  <td class="small">{c.exposed ? "Reachable from your network" : "Only this computer"}</td></tr>
              {:else}<tr><td class="muted">None seen.</td></tr>{/each}
            </tbody></table>
          </div>
          <div>
            <h4>Connected to</h4>
            <table class="plain"><tbody>
              {#each outgoing.slice(0, 80) as c}
                <tr><td><b>{c.app ?? "Another user's program"}</b></td><td class="mono addr">{c.address}</td><td class="mono">{c.proto} {c.port}</td><td class="num muted">{c.count > 1 ? `×${c.count}` : ""}</td></tr>
              {:else}<tr><td class="muted">None seen.</td></tr>{/each}
            </tbody></table>
          </div>
        </div>
        <p class="faint small foot">Addresses are shown as numbers: looking up their names would tell a name server what you are connected to. "Reachable" assumes no firewall is in the way.</p>
      {/if}
    </section>
  </div>
{/if}

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 14px;
    max-width: 1280px;
  }
  .small {
    font-size: 12px;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .top {
    flex-wrap: wrap;
    gap: 12px;
  }
  .live {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-weight: 600;
    min-width: 66px;
  }
  .live i {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--safe);
    animation: pulse 2s infinite;
  }
  .live.off i {
    background: var(--faint);
    animation: none;
  }
  @keyframes pulse {
    50% {
      opacity: 0.35;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .live i {
      animation: none;
    }
  }
  .seg {
    display: flex;
    border: 1px solid var(--line);
    border-radius: 8px;
    overflow: hidden;
  }
  .seg button {
    border: 0;
    border-radius: 0;
    background: transparent;
    color: var(--muted);
  }
  .seg button.on {
    background: var(--panel-2);
    color: var(--text);
    font-weight: 600;
  }
  .advice {
    display: flex;
    gap: 12px;
    padding: 12px 16px;
  }
  .lvl {
    flex: none;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    font-size: 12px;
    font-weight: 700;
    border: 1.5px solid currentColor;
    color: var(--info);
  }
  .advice.serious .lvl {
    color: var(--risky);
  }
  .advice.warning .lvl {
    color: var(--review);
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 6px;
  }
  .chips button {
    padding: 2px 10px;
    font-size: 12px;
    border-radius: 999px;
  }
  .cards {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }
  .cards .panel {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
  }
  .big {
    font-size: 22px;
    font-weight: 650;
  }
  .sub {
    min-height: 18px;
  }
  .who {
    margin-top: auto;
    padding-top: 4px;
  }
  .cores {
    display: flex;
    gap: 2px;
    height: 22px;
  }
  .cores span {
    flex: 1;
    max-width: 26px;
    background: var(--panel-2);
    border-radius: 2px;
    display: flex;
    align-items: flex-end;
    overflow: hidden;
  }
  .cores i {
    display: block;
    width: 100%;
    background: var(--c1);
    transition: height 0.4s;
  }
  .comp {
    display: flex;
    gap: 2px;
    height: 12px;
  }
  .comp span {
    border-radius: 2px;
    min-width: 2px;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 3px 14px;
    color: var(--muted);
  }
  .legend b {
    color: var(--text);
    font-weight: 600;
  }
  .legend i {
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 2px;
    margin-right: 5px;
    border: 1px solid var(--line);
  }
  .list {
    padding: 14px 0 0;
  }
  .lead {
    padding: 0 16px 8px;
  }
  .list > table > thead th:first-child,
  .list > table > tbody > tr > td:first-child {
    padding-left: 12px;
  }
  .list > table > thead th:last-child,
  .list > table > tbody > tr > td:last-child {
    padding-right: 16px;
  }
  .list > table {
    table-layout: fixed;
  }
  .list > table > thead th:nth-child(2) {
    width: 150px;
  }
  .list > table > thead th:nth-child(3) {
    width: 130px;
  }
  .list > table > thead th:nth-child(4) {
    width: 165px;
  }
  .list > table > thead th:nth-child(5) {
    width: 105px;
  }
  .r {
    text-align: right;
  }
  .th {
    padding: 2px 4px;
    color: var(--muted);
    font-size: 12px;
  }
  .th.on {
    color: var(--text);
    font-weight: 600;
  }
  .name {
    min-width: 0;
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .exp {
    padding: 2px 4px;
    color: var(--faint);
  }
  .tag {
    margin-left: 6px;
    font-size: 11px;
    color: var(--muted);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 0 5px;
  }
  .cell {
    display: flex;
    justify-content: flex-end;
    align-items: center;
    gap: 8px;
  }
  .cell .v {
    min-width: 46px;
  }
  .cell path {
    fill: none;
    stroke: var(--c1);
    stroke-width: 1.5;
  }
  .meter {
    height: 4px;
    border-radius: 2px;
    background: var(--panel-2);
    margin-bottom: 3px;
    overflow: hidden;
  }
  .meter span {
    display: block;
    height: 100%;
    background: var(--c1);
  }
  .procs > td {
    background: color-mix(in srgb, var(--panel-2) 45%, transparent);
    padding: 8px 16px 12px 40px;
  }
  .inner {
    max-height: 340px;
    overflow: auto;
  }
  .stop {
    color: var(--accent);
    padding: 2px 6px;
  }
  .plain th,
  .list > table > thead th {
    position: static;
    background: transparent;
  }
  .plain {
    font-size: 12.5px;
  }
  .pname {
    max-width: 320px;
  }
  .more {
    margin: 6px 12px;
    color: var(--accent);
  }
  .foot {
    margin: 0;
    padding: 8px 16px 14px;
  }
  .fold {
    display: flex;
    align-items: baseline;
    gap: 10px;
    width: 100%;
    text-align: left;
    padding: 2px 4px;
  }
  .two {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 24px;
    margin-top: 10px;
  }
  h4 {
    margin: 0 0 4px;
    font-size: 12.5px;
    color: var(--muted);
    font-weight: 600;
  }
  .addr {
    word-break: break-all;
  }
  @media (max-width: 1000px) {
    .cards,
    .two {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
