<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { api, type Environment, type MountView, type Provider, type Settings } from "../api";
  import { PROVIDERS, providerInfo } from "../providers";
  import { app, toast } from "../state.svelte";
  import { bytes, copyText } from "../format";

  let s = $state<Settings | null>(null);
  let mounts = $state<MountView[]>([]);
  let env = $state<Environment | null>(null);
  let keyInput = $state("");
  let keyStored = $state<boolean | null>(null);
  let keyError = $state("");
  let saving = $state(false);

  const OTHER = "__other__";
  let info = $derived(s ? providerInfo(s.llm.provider) : PROVIDERS[0]);
  /** Lists fetched from the providers, kept while this page is open. */
  let fetched = $state<Partial<Record<Provider, string[]>>>({});
  let loadingModels = $state(false);
  let modelError = $state("");
  let customModel = $state(false);
  /** What was set for each provider, so switching back and forth loses nothing. */
  const remembered: Partial<Record<Provider, { model: string; base_url: string }>> = {};

  let models = $derived(fetched[info.value] ?? info.models);
  // Keep a saved model visible even if the list does not have it.
  let options = $derived(s?.llm.model && !models.includes(s.llm.model) ? [s.llm.model, ...models] : models);

  onMount(async () => {
    s = structuredClone($state.snapshot(app.settings)) ?? (await api.settings());
    [mounts, env] = await Promise.all([api.mounts(), api.environment()]);
  });

  $effect(() => {
    const p = s?.llm.provider;
    if (!p) return;
    keyStored = null;
    keyError = "";
    modelError = "";
    keyInput = "";
    if (p === "ollama") {
      // Local, so it can be asked right away. Cloud providers are only contacted on a click.
      if (untrack(() => s?.llm.enabled)) untrack(loadModels);
      return;
    }
    api
      .apiKeyStatus(p)
      .then((v) => s?.llm.provider === p && (keyStored = v))
      .catch((e) => s?.llm.provider === p && (keyError = String(e)));
  });

  function setProvider(p: Provider) {
    if (!s) return;
    remembered[s.llm.provider] = { model: s.llm.model, base_url: s.llm.base_url };
    // The base URL belongs to the old provider: keeping it would send the new key there.
    const next = remembered[p] ?? { model: providerInfo(p).models[0] ?? "", base_url: "" };
    s.llm.model = next.model;
    s.llm.base_url = next.base_url;
    customModel = false;
    s.llm.provider = p;
  }

  function pickModel(value: string) {
    if (!s) return;
    customModel = value === OTHER;
    if (!customModel) s.llm.model = value;
  }

  async function loadModels() {
    if (!s) return;
    const p = s.llm.provider;
    loadingModels = true;
    modelError = "";
    try {
      const list = await api.listModels(p, s.llm.base_url);
      if (!list.length) {
        if (s.llm.provider === p) modelError = p === "ollama" ? "No models installed yet. Try: ollama pull llama3.1" : "The provider returned no models.";
        return;
      }
      fetched[p] = list;
      if (s.llm.provider === p && !s.llm.model) s.llm.model = list[0];
    } catch (e) {
      if (s.llm.provider === p) modelError = String(e);
    } finally {
      loadingModels = false;
    }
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

  async function clearHistory() {
    await api.clearPerfHistory();
    toast("Saved performance history deleted");
  }

  async function storeKey() {
    if (!s || !keyInput.trim()) return;
    keyError = "";
    try {
      await api.setApiKey(s.llm.provider, keyInput);
      keyInput = "";
      keyStored = true;
      toast("API key stored in the system keyring");
      loadModels();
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
        <label>Files and projects count as unused after (months)<input type="number" min="1" bind:value={s.unused_months} /></label>
        <label>Background scan while the app is open
          <select bind:value={s.schedule_hours}>
            <option value={0}>Off</option>
            <option value={6}>Every 6 hours</option>
            <option value={24}>Daily</option>
            <option value={168}>Weekly</option>
          </select>
        </label>
      </div>
      <label class="check"><input type="checkbox" bind:checked={s.find_duplicates} /> Look for duplicate files: compares the content of files over 10 MB in your home folder, which makes scans slower</label>
    </section>

    <section class="panel">
      <h3>Performance and security</h3>
      <label class="check"><input type="checkbox" bind:checked={s.perf_history} /> Keep a week of performance history while the app is open</label>
      <p class="muted small indent">Two readings a minute: totals and the names of the biggest programs. Stored only on this computer and never part of an AI analysis.
        <button class="ghost link" onclick={clearHistory}>Delete saved history</button></p>
      <label class="check"><input type="checkbox" bind:checked={s.security_watch} /> Notify me about new security alerts while the app is open</label>
      <p class="muted small indent">Every 15 minutes, looks at running programs and what starts by itself. It only tells you; it never stops or removes anything.</p>
    </section>

    <section class="panel">
      <h3>AI analysis (optional)</h3>
      <label class="check">
        <input type="checkbox" bind:checked={s.llm.enabled} /> Allow sending a scan summary to a language model when I ask for it
      </label>
      <div class="grid" class:off={!s.llm.enabled}>
        <label>Provider
          <select value={s.llm.provider} onchange={(e) => setProvider((e.target as HTMLSelectElement).value as Provider)}>
            {#each PROVIDERS as p}<option value={p.value}>{p.label}</option>{/each}
          </select>
        </label>
        <div class="field">
          <label for="llm-model">Model</label>
          <div class="row">
            <select id="llm-model" class="grow" value={customModel ? OTHER : s.llm.model} onchange={(e) => pickModel((e.target as HTMLSelectElement).value)}>
              {#if !s.llm.model && !customModel}<option value="" disabled>Choose a model</option>{/if}
              {#each options as m (m)}<option value={m}>{m}</option>{/each}
              <option value={OTHER}>Other (type the name)…</option>
            </select>
            <button onclick={loadModels} disabled={loadingModels || (!!info.keyUrl && !keyStored)}
              title={info.keyUrl && !keyStored ? "Store an API key first" : `Get the current model list from ${info.label}`}>
              {loadingModels ? "Loading…" : "Load models"}
            </button>
          </div>
          {#if customModel}<input bind:value={s.llm.model} placeholder="Exact model name" aria-label="Model name" />{/if}
          {#if modelError}<div style="color: var(--risky)">{modelError}</div>{/if}
        </div>
        <label>Base URL
          <input bind:value={s.llm.base_url} placeholder={info.baseUrl} />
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
          {#if info.keyUrl}<div class="muted small">Get a key at <code>{info.keyUrl}</code></div>{/if}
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
  .grid label,
  .field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .check {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-top: 10px;
  }
  .indent {
    margin: 2px 0 0 22px;
  }
  .link {
    color: var(--accent);
    padding: 0 4px;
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
