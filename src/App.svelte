<script lang="ts">
  import { onMount } from "svelte";
  import { api } from "./lib/api";
  import { app, init, startScan, type View } from "./lib/state.svelte";
  import { bytes, count, dateTime } from "./lib/format";
  import Overview from "./lib/views/Overview.svelte";
  import Explore from "./lib/views/Explore.svelte";
  import Findings from "./lib/views/Findings.svelte";
  import History from "./lib/views/History.svelte";
  import Performance from "./lib/views/Performance.svelte";
  import Security from "./lib/views/Security.svelte";
  import Analysis from "./lib/views/Analysis.svelte";
  import SettingsView from "./lib/views/Settings.svelte";

  let ready = $state(false);
  let loadError = $state("");
  let elapsed = $state(0);

  onMount(() => {
    init()
      .then(() => (ready = true))
      .catch((e) => (loadError = String(e)));
    const t = setInterval(() => {
      if (app.running) elapsed = Math.floor((Date.now() - app.startedAt) / 1000);
    }, 500);
    return () => clearInterval(t);
  });

  const nav: { id: View; label: string; icon: string }[] = [
    { id: "overview", label: "Overview", icon: "◎" },
    { id: "explore", label: "Explore", icon: "▦" },
    { id: "findings", label: "Findings", icon: "✓" },
    { id: "history", label: "History", icon: "↺" },
    { id: "performance", label: "Performance", icon: "∿" },
    { id: "security", label: "Security", icon: "◈" },
    { id: "ai", label: "AI analysis", icon: "✦" },
    { id: "settings", label: "Settings", icon: "⚙" },
  ];

  let findingCount = $derived(app.snapshot?.findings.filter((f) => f.safety !== "info").length ?? 0);
  let safeBytes = $derived(
    app.snapshot?.findings.filter((f) => f.safety === "safe").reduce((a, f) => a + f.reclaimable, 0) ?? 0,
  );
</script>

<div class="shell">
  <aside>
    <div class="brand">
      <svg width="26" height="26" viewBox="0 0 64 64" aria-hidden="true">
        <rect x="2" y="2" width="60" height="60" rx="14" fill="#12202f" />
        <path d="M10 34a22 22 0 0 1 44 0" stroke="#38bdf8" stroke-width="4" fill="none" stroke-linecap="round" />
        <path d="M18 34a14 14 0 0 1 28 0" stroke="#2dd4bf" stroke-width="4" fill="none" stroke-linecap="round" />
        <rect x="13" y="40" width="20" height="14" rx="3" fill="#38bdf8" />
        <rect x="35" y="40" width="10" height="14" rx="3" fill="#2dd4bf" />
        <rect x="47" y="40" width="5" height="6" rx="2" fill="#fbbf24" />
      </svg>
      <div>
        <div class="name">Fathom</div>
        <div class="tag faint">recommends, never deletes</div>
      </div>
    </div>
    <nav>
      {#each nav as n}
        <button class="ghost navbtn" class:active={app.view === n.id} onclick={() => (app.view = n.id)}>
          <span class="ico">{n.icon}</span>{n.label}
          {#if n.id === "findings" && findingCount}<span class="count">{findingCount}</span>{/if}
        </button>
      {/each}
    </nav>
    <div class="spacer"></div>
    {#if app.snapshot}
      <div class="last faint">
        Last scan<br /><span class="muted">{dateTime(app.snapshot.finished_at)}</span>
        {#if safeBytes}<br /><span style="color: var(--safe)">{bytes(safeBytes)} safe to reclaim</span>{/if}
      </div>
    {/if}
  </aside>

  <main>
    <header>
      {#if app.running}
        <div class="progress">
          <div class="spinner"></div>
          <div class="ptext">
            {#if app.walk && !app.probe}
              <div>
                Walking <b>{app.walk.root}</b>{app.elevated ? " as root" : ""}: {count(app.walk.files)} files, {bytes(app.walk.bytes)}
                {#if app.walk.denied}<span class="faint"> · {count(app.walk.denied)} not readable</span>{/if}
                <span class="faint"> · {elapsed}s</span>
              </div>
              <div class="faint ellipsis mono">{app.walk.current}</div>
            {:else if app.probe}
              <div>Checking {app.probe}… <span class="faint">{elapsed}s</span></div>
            {:else}
              <div>{app.message || "Starting scan…"} <span class="faint">{elapsed}s</span></div>
            {/if}
          </div>
          <button onclick={() => api.cancelScan()}>Cancel</button>
        </div>
      {:else}
        <div class="row" style="flex:1">
          <button class="primary" onclick={() => startScan(false)}>Scan now</button>
          {#if app.env?.can_elevate}
            <button
              onclick={() => startScan(true)}
              title="Runs the read-only fathom-helper through pkexec to measure folders only root can read"
              >Scan as root…</button
            >
          {/if}
          {#if app.error}<span class="err ellipsis" title={app.error}>⚠ {app.error}</span>{/if}
        </div>
      {/if}
    </header>

    <section class="content">
      {#if loadError}
        <div class="empty"><div><h2>Could not start</h2><p class="mono">{loadError}</p></div></div>
      {:else if !ready}
        <div class="empty">Loading…</div>
      {:else if app.view === "overview"}
        <Overview />
      {:else if app.view === "explore"}
        <Explore />
      {:else if app.view === "findings"}
        <Findings />
      {:else if app.view === "history"}
        <History />
      {:else if app.view === "performance"}
        <Performance />
      {:else if app.view === "security"}
        <Security />
      {:else if app.view === "ai"}
        <Analysis />
      {:else}
        <SettingsView />
      {/if}
    </section>
  </main>

  {#if app.toast}<div class="toast">{app.toast}</div>{/if}
</div>

<style>
  .shell {
    display: grid;
    grid-template-columns: 210px 1fr;
    height: 100%;
  }
  aside {
    background: var(--panel);
    border-right: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    padding: 14px 10px;
    gap: 14px;
  }
  .brand {
    display: flex;
    gap: 10px;
    align-items: center;
    padding: 2px 6px 6px;
  }
  .name {
    font-weight: 700;
    font-size: 16px;
  }
  .tag {
    font-size: 11px;
  }
  nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .navbtn {
    text-align: left;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 8px 10px;
    color: var(--muted);
  }
  .navbtn.active {
    background: var(--panel-2);
    border-color: var(--line);
    color: var(--text);
  }
  .ico {
    width: 16px;
    text-align: center;
    opacity: 0.85;
  }
  .count {
    margin-left: auto;
    font-size: 11px;
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 999px;
    padding: 0 7px;
  }
  .last {
    font-size: 12px;
    padding: 0 8px;
  }
  main {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
  }
  header {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 20px;
    border-bottom: 1px solid var(--line);
    min-height: 62px;
  }
  .progress {
    display: flex;
    align-items: center;
    gap: 14px;
    flex: 1;
    min-width: 0;
  }
  .ptext {
    flex: 1;
    min-width: 0;
  }
  .ptext .mono {
    font-size: 11.5px;
  }
  .spinner {
    width: 18px;
    height: 18px;
    border: 2px solid var(--line);
    border-top-color: var(--accent);
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
    flex: none;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
  .err {
    color: var(--risky);
    max-width: 60%;
    margin-left: 8px;
  }
  .content {
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: 20px;
  }
  .toast {
    position: fixed;
    bottom: 18px;
    right: 18px;
    background: var(--panel-2);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 10px 14px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);
  }
</style>
