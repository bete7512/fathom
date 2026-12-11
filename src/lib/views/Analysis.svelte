<script lang="ts">
  import { marked } from "marked";
  import DOMPurify from "dompurify";
  import { api, type Analysis } from "../api";
  import { app } from "../state.svelte";
  import { dateTime } from "../format";

  let snap = $derived(app.snapshot);
  let llm = $derived(app.settings?.llm);
  let preview = $state("");
  let showPreview = $state(false);
  let history = $state<Analysis[]>([]);
  let busy = $state(false);
  let error = $state("");

  $effect(() => {
    const id = snap?.id;
    preview = "";
    showPreview = false;
    if (id != null) api.analyses(id).then((a) => (history = a));
  });

  async function togglePreview() {
    if (!snap?.id) return;
    if (!preview) preview = await api.llmPreview(snap.id);
    showPreview = !showPreview;
  }

  async function run() {
    if (snap?.id == null) return;
    busy = true;
    error = "";
    try {
      const a = await api.llmAnalyze(snap.id);
      history = [a, ...history];
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  function html(md: string) {
    return DOMPurify.sanitize(marked.parse(md, { async: false }) as string, { FORBID_TAGS: ["img", "style", "iframe"] });
  }

  const PROVIDER: Record<string, string> = {
    anthropic: "Anthropic API",
    open_ai_compatible: "OpenAI-compatible API",
    ollama: "Ollama (local)",
  };
</script>

{#if !snap}
  <div class="empty">Run a scan first.</div>
{:else}
  <div class="wrap">
    <div class="panel intro">
      <div class="row">
        <h3>AI analysis</h3>
        <span class="spacer"></span>
        {#if llm?.enabled}
          <span class="muted small">{PROVIDER[llm.provider]} · <code>{llm.model}</code> · redaction: {llm.redaction}</span>
        {/if}
      </div>
      <p class="muted">
        Optional. The model receives a summary of this saved scan: totals, the top items per category, sizes and ages.
        It never sees file contents, never touches the filesystem and has no tools. It reads the summary and replies
        with text.
      </p>
      <div class="row">
        {#if llm?.enabled}
          <button class="primary" onclick={run} disabled={busy}>{busy ? "Analyzing…" : "Analyze this scan"}</button>
        {:else}
          <button class="primary" onclick={() => (app.view = "settings")}>Turn on in Settings</button>
        {/if}
        <button onclick={togglePreview}>{showPreview ? "Hide" : "Show"} exactly what would be sent</button>
      </div>
      {#if error}<p class="err">{error}</p>{/if}
      {#if showPreview}
        <pre class="cmd preview">{preview}</pre>
      {/if}
    </div>

    {#each history as a (a.id)}
      <div class="panel">
        <div class="row faint small">
          <span>{dateTime(a.created_at)}</span><span>·</span><span>{PROVIDER[a.provider] ?? a.provider}</span><span>·</span><code>{a.model}</code>
        </div>
        <div class="md">{@html html(a.text)}</div>
      </div>
    {/each}
  </div>
{/if}

<style>
  .wrap {
    display: flex;
    flex-direction: column;
    gap: 16px;
    max-width: 960px;
  }
  .intro p {
    margin: 8px 0 12px;
  }
  .small {
    font-size: 12px;
  }
  .err {
    color: var(--risky);
  }
  .preview {
    margin-top: 12px;
    max-height: 420px;
    overflow: auto;
  }
  .md :global(h1),
  .md :global(h2),
  .md :global(h3) {
    font-size: 15px;
    margin: 16px 0 6px;
  }
  .md :global(p),
  .md :global(li) {
    line-height: 1.55;
  }
  .md :global(code) {
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 4px;
    padding: 0 4px;
  }
  .md :global(pre) {
    background: var(--bg);
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 8px 10px;
    overflow: auto;
  }
  .md :global(pre code) {
    border: none;
    padding: 0;
  }
</style>
