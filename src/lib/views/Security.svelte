<script lang="ts">
  import { onMount } from "svelte";
  import { api, events, type Confidence, type SecurityAlert, type SecurityReport } from "../api";
  import { toast } from "../state.svelte";
  import { ago, copyText, count } from "../format";

  let r = $state<SecurityReport | null>(null);
  let loading = $state(true);
  let running = $state<"" | "check" | "clamav">("");
  let step = $state("");
  let error = $state("");
  let open = $state<string | null>(null);
  let startup = $state<"other" | "new" | "all">("other");
  let showTrusted = $state(false);
  let allPorts = $state(false);
  let clam = $state<SecurityAlert[] | null>(null);

  onMount(() => {
    const stop = [events.securityStep((s) => (step = s)), events.securityNews(() => check())];
    api
      .securityReport()
      .then((x) => (r = x))
      .catch((e) => (error = String(e)))
      .finally(() => (loading = false));
    return () => stop.forEach((p) => p.then((f) => f()));
  });

  async function check() {
    if (running) return;
    running = "check";
    step = "";
    error = "";
    try {
      r = await api.securityCheck();
      startup = r.startup.some((s) => s.new) ? "new" : "other";
    } catch (e) {
      error = String(e);
    } finally {
      running = "";
    }
  }
  async function scanClam() {
    if (running) return;
    running = "clamav";
    error = "";
    try {
      clam = await api.clamavScan();
      toast(clam.length ? `ClamAV recognised ${clam.length} file(s)` : "ClamAV found nothing");
    } catch (e) {
      error = String(e);
    } finally {
      running = "";
    }
  }
  async function trust(a: SecurityAlert, on: boolean) {
    await api.securityTrust(a.id, on);
    a.trusted = on;
    toast(on ? "It will not be reported again" : "It will be reported again");
  }
  async function seen() {
    await api.securityStartupSeen();
    for (const s of r?.startup ?? []) s.new = false;
    startup = "other";
  }
  async function copy(t: string, msg: string) {
    if (await copyText(t)) toast(msg);
  }

  const LABEL: Record<Confidence, string> = { high: "Act on this", medium: "Look closer", low: "Probably fine" };
  const CLASS: Record<Confidence, string> = { high: "risky", medium: "review", low: "info" };
  const STATE = { on: ["✓", "On"], off: ["!", "Off"], unknown: ["?", "Unknown"] } as const;

  let all = $derived([...(clam ?? []), ...(r?.alerts ?? [])]);
  let alerts = $derived(all.filter((a) => !a.trusted));
  let trusted = $derived(all.filter((a) => a.trusted));
  let fresh = $derived(r?.startup.filter((s) => s.new) ?? []);
  let started = $derived((r?.startup ?? []).filter((s) => (startup === "all" ? true : startup === "new" ? s.new : !s.packaged)));
  let reachable = $derived(r?.listeners.filter((l) => l.exposed) ?? []);
  let ports = $derived(allPorts ? (r?.listeners ?? []) : reachable.slice(0, 15));
  let serious = $derived(alerts.filter((a) => a.confidence !== "low").length);
  let off = $derived(r?.protection.filter((p) => p.state === "off").length ?? 0);
</script>

{#snippet alertRow(a: SecurityAlert)}
  <div class="item" class:open={open === a.id}>
    <button class="ghost ahead" aria-expanded={open === a.id} onclick={() => (open = open === a.id ? null : a.id)}>
      <span class="badge {CLASS[a.confidence]}">{LABEL[a.confidence]}</span>
      <span class="ellipsis"><b>{a.title}</b></span>
      <span class="faint">{open === a.id ? "▾" : "▸"}</span>
    </button>
    {#if open === a.id}
      <div class="detail">
        <p>{a.why}</p>
        <dl>
          {#each a.evidence as [k, v]}
            <dt>{k}</dt>
            <dd class="mono">{v}
              {#if k === "SHA-256"}<button class="ghost link small" title="To look the file up in your browser. Fathom sends nothing." onclick={() => copy(`https://www.virustotal.com/gui/file/${v}`, "Link copied. Opening it tells VirusTotal only this fingerprint, not the file.")}>Copy VirusTotal link</button>{/if}
            </dd>
          {/each}
        </dl>
        {#if a.inspect}<div class="cmdline"><span class="muted small">Look closer</span><pre class="cmd">{a.inspect}</pre><button onclick={() => copy(a.inspect!, "Command copied")}>Copy</button></div>{/if}
        {#if a.remove}<div class="cmdline"><span class="muted small">If you do not want it</span><pre class="cmd">{a.remove}</pre><button onclick={() => copy(a.remove!, "Command copied. Make sure you know what it is before running it.")}>Copy</button></div>{/if}
        <button class="ghost link" onclick={() => trust(a, !a.trusted)}>{a.trusted ? "Report it again" : "I know this and trust it"}</button>
      </div>
    {/if}
  </div>
{/snippet}

{#if loading}
  <div class="empty">Loading…</div>
{:else}
  <div class="wrap">
    <div class="panel row lead">
      <div class="grow">
        {#if running}
          <b>{running === "clamav" ? "ClamAV is scanning Downloads, Desktop and temporary files. This can take minutes." : `Checking… ${step}`}</b>
        {:else if !r}
          <h2>A second look at this computer</h2>
          <p class="muted">Looks at running programs, what starts by itself, open ports, files in unusual places and whether the built-in protection is on. It takes a few seconds, changes nothing and sends nothing.</p>
        {:else}
          <h2>{serious ? `${serious} ${serious === 1 ? "thing needs" : "things need"} a closer look` : "Nothing suspicious found"}</h2>
          <div class="muted">
            {count(r.processes)} programs and {count(r.startup.length)} startup entries {[`checked ${ago(r.checked_at)}`, off && `${off} ${off === 1 ? "protection is" : "protections are"} off`, fresh.length && `${fresh.length} new at startup`].filter(Boolean).join(" · ")}
          </div>
        {/if}
        {#if error}<div style="color: var(--risky)">{error}</div>{/if}
      </div>
      {#if running}
        <button onclick={() => api.securityCancel()}>Stop</button>
      {:else}
        {#if r?.clamav}<button onclick={scanClam} title="Uses the ClamAV you installed, on Downloads, Desktop, ~/.local/bin and temporary files">Scan files with ClamAV</button>{/if}
        <button class="primary" onclick={check}>{r ? "Check again" : "Check now"}</button>
      {/if}
    </div>

    {#if r}
      {#if alerts.length}
        <section class="panel list">
          {#each alerts as a (a.id)}{@render alertRow(a)}{/each}
        </section>
      {/if}
      {#if trusted.length}
        <div>
          <button class="ghost link" aria-expanded={showTrusted} onclick={() => (showTrusted = !showTrusted)}>{showTrusted ? "Hide" : "Show"} {trusted.length} you trust</button>
          {#if showTrusted}<section class="panel list">{#each trusted as a (a.id)}{@render alertRow(a)}{/each}</section>{/if}
        </div>
      {/if}

      <section class="panel">
        <h3>Built-in protection</h3>
        <div class="prot">
          {#each r.protection as p}
            <div class="tile {p.state}">
              <span class="mark" aria-hidden="true">{STATE[p.state][0]}</span>
              <div class="grow">
                <div><b>{p.name}</b> <span class="muted small">{STATE[p.state][1]}</span></div>
                <div class="muted small">{p.detail}</div>
                {#if p.advice}<div class="small adv">{p.advice}</div>{/if}
              </div>
            </div>
          {/each}
        </div>
      </section>

      <section class="panel">
        <div class="row">
          <h3>Starts by itself</h3><span class="spacer"></span>
          {#if fresh.length}<button onclick={seen}>I have looked at the {fresh.length} new</button>{/if}
          <select bind:value={startup} aria-label="Which startup entries">
            <option value="new">New since last time ({fresh.length})</option>
            <option value="other">Not part of the system ({r.startup.filter((s) => !s.packaged).length})</option>
            <option value="all">Everything ({r.startup.length})</option>
          </select>
        </div>
        <p class="muted small">Unwanted software has to start again after a restart, so this is where it shows. Passwords in commands are hidden.</p>
        <div class="tablewrap">
          <table>
            <thead><tr><th>Name</th><th>Kind</th><th>What it runs</th><th>Since</th></tr></thead>
            <tbody>
              {#each started as s (s.id)}
                <tr>
                  <td><b>{s.name}</b>{#if s.new} <span class="badge review">new</span>{/if}{#if s.signed}<div class="faint small">{s.signed}</div>{/if}</td>
                  <td class="muted">{s.kind}<div class="faint small">{s.system_wide ? "whole computer" : "only you"}</div></td>
                  <td class="cmdcell"><div class="mono">{s.command || "–"}</div><div class="faint small mono">{s.defined_in}</div></td>
                  <td class="muted nowrap">{s.modified ? ago(s.modified) : "–"}</td>
                </tr>
              {:else}<tr><td colspan="4" class="muted">Nothing here.</td></tr>{/each}
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <h3>Open ports</h3>
        <p class="muted small">Programs waiting for connections. Those reachable from your network matter most, unless a firewall blocks them.</p>
        <div class="tablewrap">
          <table>
            <thead><tr><th>Port</th><th>Program</th><th>Usually</th><th>Who can reach it</th></tr></thead>
            <tbody>
              {#each ports as l}
                <tr><td class="mono">{l.proto} {l.port}</td><td>{l.program ?? "Another user's program"}{#if l.pid} <span class="faint mono">{l.pid}</span>{/if}</td>
                  <td class="muted">{l.about ?? "–"}</td><td>{l.exposed ? "Your network" : "Only this computer"}</td></tr>
              {:else}<tr><td colspan="4" class="muted">None are reachable from your network.</td></tr>{/each}
            </tbody>
          </table>
        </div>
        {#if r.listeners.length > ports.length || allPorts}
          <button class="ghost link" onclick={() => (allPorts = !allPorts)}>{allPorts ? "Show fewer" : `Show all ${r.listeners.length}`}</button>
        {/if}
      </section>

      <section class="panel">
        <h3>What this check cannot see</h3>
        <ul class="muted small">
          {#each r.limits as l}<li>{l}</li>{/each}
          {#if !r.clamav}<li>ClamAV, a free virus scanner, is not installed. If you install it, Fathom can run it on your downloads.</li>{/if}
        </ul>
      </section>
    {/if}
  </div>
{/if}

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 14px;
    max-width: 1100px;
  }
  .small {
    font-size: 12px;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .lead {
    gap: 14px;
  }
  .lead p {
    margin: 4px 0 0;
  }
  .list {
    padding: 0;
  }
  .item {
    border-bottom: 1px solid var(--line);
  }
  .item:last-child {
    border-bottom: 0;
  }
  .item.open {
    background: color-mix(in srgb, var(--panel-2) 50%, transparent);
  }
  .ahead {
    width: 100%;
    display: grid;
    grid-template-columns: 110px 1fr 16px;
    gap: 12px;
    align-items: center;
    text-align: left;
    padding: 11px 14px;
    border-radius: 0;
  }
  .badge {
    justify-self: start;
  }
  .detail {
    padding: 0 14px 14px 136px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    align-items: flex-start;
  }
  .detail p {
    margin: 0;
  }
  dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 3px 14px;
    margin: 0;
  }
  dt {
    color: var(--muted);
    font-size: 12px;
  }
  dd {
    margin: 0;
    word-break: break-all;
  }
  .cmdline {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 4px 8px;
    width: 100%;
    align-items: start;
  }
  .cmdline span {
    grid-column: 1 / -1;
  }
  .link {
    color: var(--accent);
    padding: 2px 4px;
  }
  .prot {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px 24px;
    margin-top: 12px;
  }
  .tile {
    display: flex;
    gap: 10px;
  }
  .mark {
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
  .tile.on .mark {
    color: var(--safe);
  }
  .tile.off .mark {
    color: var(--review);
  }
  .adv {
    margin-top: 2px;
  }
  section > p {
    margin: 4px 0 8px;
  }
  .tablewrap {
    max-height: 420px;
    overflow: auto;
  }
  td {
    vertical-align: top;
  }
  .cmdcell {
    word-break: break-all;
    min-width: 260px;
  }
  .nowrap {
    white-space: nowrap;
  }
  ul {
    padding-left: 18px;
    margin: 8px 0 0;
  }
  @media (max-width: 900px) {
    .prot {
      grid-template-columns: 1fr;
    }
  }
</style>
