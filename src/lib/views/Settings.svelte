<script lang="ts">
  import { onMount } from "svelte";
  import { api, type Environment, type MountView, type Provider, type Settings } from "../api";
  import { app, toast } from "../state.svelte";
  import { bytes, copyText } from "../format";

  let s = $state<Settings | null>(null);
  let mounts = $state<MountView[]>([]);
  let env = $state<Environment | null>(null);
  let keyInput = $state("");
  let keyStored = $state<boolean | null>(null);
  let keyError = $state("");
  let saving = $state(false);

  const DEFAULT_MODEL: Record<Provider, string> = {
    anthropic: "claude-opus-5-5",
    open_ai_compatible: "",
    ollama: "llama3.1",
  };

  onMount(async () => {
    s = structuredClone($state.snapshot(app.settings)) ?? (await api.settings());
    [mounts, env] = await Promise.all([api.mounts(), api.environment()]);
  });

  $effect(() => {
    const p = s?.llm.provider;
    if (!p) return;
    keyStored = null;
    keyError = "";
    if (p === "ollama") return;
    api.apiKeyStatus(p).then((v) => (keyStored = v)).catch((e) => (keyError = String(e)));
  });

  function setProvider(p: Provider) {
    if (!s) return;
    const wasDefault = Object.values(DEFAULT_MODEL).includes(s.llm.model) || !s.llm.model;
    s.llm.provider = p;
    if (wasDefault) s.llm.model = DEFAULT_MODEL[p];
  }

  function toggleRoot(mp: string, on: boolean) {
    if (!s) return;
    const all = mounts.map((m) => m.mount_point);
    let cur = s.roots.length ? [...s.roots] : [...all];
    cur = on ? [...new Set([...cur, mp])] : cur.filter((r) => r !== mp);
    s.roots = cur.length === all.length ? [] : cur;
  }
  function selected(mp: string) {
    return !s || s.roots.length === 0 || s.roots.includes(mp);
  }

  async function save() {
    if (!s) return;
    saving = true;
    try {
      await api.saveSettings($state.snapshot(s));
      app.settings = structuredClone($state.snapshot(s));
      toast("Settings saved");
    } catch (e) {
      toast(`Could not save: ${e}`);
    } finally {
      saving = false;
    }
  }

  async function storeKey() {
    if (!s || !keyInput.trim()) return;
    keyError = "";
    try {
      await api.setApiKey(s.llm.provider, keyInput);
      keyInput = "";
      keyStored = true;
      toast("API key stored in the system keyring");
    } catch (e) {
      keyError = String(e);
    }
  }

  async function forgetKey() {
    if (!s) return;
    await api.deleteApiKey(s.llm.provider);
    keyStored = false;
  }
</script>

{#if !s}
  <div class="empty">Loading…</div>
{:else}
  <div class="wrap">
    <section class="panel">
      <h3>What to scan</h3>
      <p class="muted small">Each filesystem is walked on its own; the walk never crosses into another mount.</p>
      {#each mounts as m}
        <label class="mount">
          <input type="checkbox" checked={selected(m.mount_point)} onchange={(e) => toggleRoot(m.mount_point, (e.target as HTMLInputElement).checked)} />
          <span class="mono">{m.mount_point}</span>
          <span class="faint">{m.fstype} · {m.source} · {bytes(m.used)} used of {bytes(m.total)}</span>
        </label>
      {/each}
      <div class="grid">
        <label>Keep folder totals above (MB)<input type="number" min="1" bind:value={s.min_dir_mb} /></label>
        <label>Large file threshold (GB)<input type="number" min="0.1" step="0.5" bind:value={s.large_file_gb} /></label>
        <label>Old downloads after (days)<input type="number" min="1" bind:value={s.old_days} /></label>
        <label>Build folders count as stale after (days)<input type="number" min="1" bind:value={s.stale_days} /></label>
        <label>Scans to keep in history<input type="number" min="2" bind:value={s.keep_scans} /></label>
        <label>Background scan while the app is open
          <select bind:value={s.schedule_hours}>
            <option value={0}>Off</option>
            <option value={6}>Every 6 hours</option>
            <option value={24}>Daily</option>
            <option value={168}>Weekly</option>
          </select>
        </label>
      </div>
    </section>

    <section class="panel">
      <h3>AI analysis (optional)</h3>
      <label class="check">
        <input type="checkbox" bind:checked={s.llm.enabled} /> Allow sending a scan summary to a language model when I ask for it
      </label>
      <div class="grid" class:off={!s.llm.enabled}>
        <label>Provider
          <select value={s.llm.provider} onchange={(e) => setProvider((e.target as HTMLSelectElement).value as Provider)}>
            <option value="anthropic">Anthropic API</option>
            <option value="open_ai_compatible">OpenAI-compatible API</option>
            <option value="ollama">Ollama (local, offline)</option>
          </select>
        </label>
        <label>Model<input bind:value={s.llm.model} placeholder="model id" /></label>
        <label>Base URL
          <input bind:value={s.llm.base_url}
            placeholder={s.llm.provider === "ollama" ? "http://localhost:11434" : s.llm.provider === "anthropic" ? "https://api.anthropic.com" : "https://api.example.com/v1"} />
        </label>
        <label>Path privacy
          <select bind:value={s.llm.redaction}>
            <option value="off">Off: send paths as they are</option>
            <option value="home">Home: ~ for the home folder, hide user name</option>
            <option value="strict">Strict: also hash folder and file names under ~</option>
          </select>
        </label>
        <label>Items per category<input type="number" min="3" max="50" bind:value={s.llm.top_n} /></label>
      </div>
      {#if s.llm.provider !== "ollama"}
        <div class="key" class:off={!s.llm.enabled}>
          <div class="muted small">
            API key: stored in the OS keyring ({env?.os === "macos" ? "Keychain" : env?.os === "windows" ? "Credential Manager" : "Secret Service"}), never in a config file.
            {#if keyStored === true}<b style="color: var(--safe)">A key is stored.</b>{:else if keyStored === false}<b>No key stored.</b>{/if}
          </div>
          <div class="row">
            <input type="password" placeholder="Paste API key" bind:value={keyInput} style="flex: 1" autocomplete="off" />
            <button onclick={storeKey} disabled={!keyInput.trim()}>Store key</button>
            {#if keyStored}<button class="danger" onclick={forgetKey}>Remove key</button>{/if}
          </div>
          {#if keyError}<div class="small" style="color: var(--risky)">{keyError}</div>{/if}
        </div>
      {:else}
        <p class="muted small">Ollama runs on this machine: nothing leaves it. Start it with <code>ollama serve</code> and pull a model first.</p>
      {/if}
    </section>

    <div class="row">
      <button class="primary" onclick={save} disabled={saving}>Save settings</button>
    </div>

    {#if env}
      <section class="panel">
        <h3>Read-only by design</h3>
        <ul class="muted small">
          <li>The app runs as you. It has no shell plugin and no filesystem write scope, so even a frontend bug cannot delete anything.</li>
          {#if env.can_elevate}
            <li>
              Root scans use <code>fathom-helper</code> via pkexec: it reads sizes and prints JSON, nothing else.
              {#if env.helper}Helper: <code>{env.helper}</code>{env.helper_installed ? "" : " (development build)"}.{:else}<b style="color: var(--review)">Helper not found: install the .deb or run <code>cargo build -p fathom-helper</code>.</b>{/if}
            </li>
          {/if}
          <li>Suggested commands are text. Fathom never runs them.</li>
          <li>Fathom writes only its own data: <code>{env.db_path}</code>, <code>{env.settings_path}</code>, and JSON exports in <code>{env.export_dir}</code>.</li>
        </ul>
      </section>

      <section class="panel">
        <div class="row"><h3>Scheduled scans with {env.schedule_label}</h3><span class="spacer"></span>
          <button onclick={async () => (await copyText(env!.schedule_hint)) && toast("Copied")}>Copy</button></div>
        <p class="muted small">
          To scan even when the app is closed, set this up yourself. Fathom does not install it.
        </p>
        <pre class="cmd">{env.schedule_hint}</pre>
      </section>
    {/if}
  </div>
{/if}

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 16px;
    max-width: 900px;
  }
  .small {
    font-size: 12px;
  }
  .mount {
    display: flex;
    gap: 10px;
    align-items: center;
    padding: 4px 0;
  }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px 18px;
    margin-top: 14px;
  }
  .grid label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .check {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-top: 10px;
  }
  .off {
    opacity: 0.5;
    pointer-events: none;
  }
  .key {
    margin-top: 14px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  ul {
    padding-left: 18px;
    margin: 8px 0 0;
  }
  li {
    margin: 4px 0;
  }
  section h3 + p {
    margin: 4px 0 8px;
  }
</style>
