<script lang="ts">
  import { onMount } from "svelte";
  import {
    api,
    IMPORT_FORMATS,
    kindInfo,
    type ImportFormat,
    type ImportPreview,
    type ImportSummary,
    type PickedFile,
  } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let { onClose, onImported }: { onClose: () => void; onImported: () => void } = $props();

  let step = $state<"picking" | "options" | "preview" | "done">("picking");
  let file = $state<PickedFile | null>(null);
  let format = $state<ImportFormat | "">("");
  let password = $state("");
  let profile = $state("");
  let preview = $state<ImportPreview | null>(null);
  let token = $state(0);
  let summary = $state<ImportSummary | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let shredded = $state(false);

  const counts = $derived({
    new: preview?.items.filter((i) => i.status === "new").length ?? 0,
    renamed: preview?.items.filter((i) => i.status === "renamed").length ?? 0,
    duplicate: preview?.items.filter((i) => i.status === "duplicate").length ?? 0,
  });
  const importable = $derived(counts.new + counts.renamed);

  onMount(async () => {
    try {
      file = await api.pickImportFile();
      if (!file) return onClose();
      format = file.format ?? "";
      step = "options";
    } catch (e) {
      toast((e as Error).message, "error");
      onClose();
    }
  });

  async function runPreview(e: SubmitEvent) {
    e.preventDefault();
    if (!file || !format) return;
    busy = true;
    error = null;
    try {
      const result = await api.importPreview(
        file.path,
        format,
        format === "hide" ? password : null,
        format === "dotenv" ? profile || null : null,
      );
      preview = result.preview;
      token = result.token;
      step = "preview";
    } catch (err) {
      error = (err as Error).message;
    } finally {
      busy = false;
    }
  }

  async function apply() {
    busy = true;
    error = null;
    try {
      summary = await api.importApply(token);
      step = "done";
      onImported();
    } catch (err) {
      error = (err as Error).message;
    } finally {
      busy = false;
    }
  }

  async function shred() {
    try {
      await api.shredImportSource();
      shredded = true;
      toast(`Deleted ${file?.name}`);
    } catch (err) {
      toast((err as Error).message, "error");
    }
  }

  function close() {
    if (step !== "done") api.importCancel().catch(() => {});
    onClose();
  }

  const STATUS = {
    new: { label: "New", cls: "" },
    renamed: { label: "Renamed", cls: "warn" },
    duplicate: { label: "Already here", cls: "muted" },
  };
</script>

{#if step !== "picking"}
  <Modal title="Import" onClose={close} width={540}>
    {#if step === "options" && file}
      <form id="import-form" class="form" onsubmit={runPreview}>
        <div class="file">
          <Icon name="file" size={18} />
          <span class="mono" title={file.path}>{file.name}</span>
        </div>
        <label class="field">
          <span>Format</span>
          <select class="input" bind:value={format}>
            <option value="" disabled>Choose the format…</option>
            {#each IMPORT_FORMATS as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
          </select>
          {#if file.format}<small>Detected automatically.</small>{/if}
        </label>
        {#if format === "hide"}
          <label class="field">
            <span>Backup password</span>
            <!-- svelte-ignore a11y_autofocus -->
            <input class="input mono" type="password" bind:value={password} autofocus />
          </label>
        {:else if format === "dotenv"}
          <label class="field">
            <span>Also create a profile (optional)</span>
            <input class="input mono" bind:value={profile} placeholder="my-project" spellcheck="false" />
            <small>Only variables that look like secrets are imported. A profile lets you run <code>hide run --profile …</code> instead of keeping the .env file.</small>
          </label>
        {:else if format === "bitwarden"}
          <p class="hint">Use Bitwarden's “.json” export, not “.json (Encrypted)”.</p>
        {:else if format === "apple_csv"}
          <p class="hint">2FA codes from Apple's OTPAuth column become each login's 2FA. A login saved for several websites becomes one entry.</p>
        {/if}
        {#if error}<p class="error-text" role="alert">{error}</p>{/if}
      </form>
    {:else if step === "preview" && preview}
      <div class="summary">
        <span><strong>{counts.new}</strong> new</span>
        {#if counts.renamed}<span><strong>{counts.renamed}</strong> renamed</span>{/if}
        {#if counts.duplicate}<span><strong>{counts.duplicate}</strong> already in your vault</span>{/if}
        {#if preview.skipped.length}<span><strong>{preview.skipped.length}</strong> skipped</span>{/if}
      </div>
      <div class="list">
        {#each preview.items as item, i (i)}
          <div class="item" class:dim={item.status === "duplicate"}>
            <span class="avatar" style:--c="var(--kind-{item.kind})"><Icon name={kindInfo(item.kind).icon} size={13} /></span>
            <span class="title">{item.title}</span>
            {#if item.status !== "new"}<span class="chip {STATUS[item.status].cls}">{STATUS[item.status].label}</span>{/if}
          </div>
        {/each}
        {#each preview.profiles as p (p)}
          <div class="item">
            <span class="avatar" style:--c="var(--accent)"><Icon name="terminal" size={13} /></span>
            <span class="title mono">{p}</span>
            <span class="chip">Profile</span>
          </div>
        {/each}
      </div>
      {#if preview.skipped.length}
        <details>
          <summary>Skipped ({preview.skipped.length})</summary>
          <ul>{#each preview.skipped as s, i (i)}<li>{s}</li>{/each}</ul>
        </details>
      {/if}
      {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    {:else if step === "done" && summary}
      <div class="done">
        <Icon name="check" size={28} />
        <p>
          Imported <strong>{summary.added}</strong> entr{summary.added === 1 ? "y" : "ies"}{#if summary.profiles} and {summary.profiles} profile{summary.profiles === 1 ? "" : "s"}{/if}.
        </p>
      </div>
      {#if format !== "hide"}
        <div class="warn-card">
          <Icon name="alert" size={16} />
          <div>
            <strong>{file?.name} still holds your passwords in plain text.</strong>
            <span>Delete it now that they're safe in HideOS. Remember to empty other copies, like your Downloads folder or cloud sync.</span>
          </div>
          {#if shredded}
            <span class="chip"><Icon name="check" size={11} /> Deleted</span>
          {:else}
            <button class="btn small danger" onclick={shred}>Delete it</button>
          {/if}
        </div>
      {/if}
    {/if}

    {#snippet footer()}
      {#if step === "options"}
        <button class="btn" onclick={close}>Cancel</button>
        <button class="btn primary" type="submit" form="import-form" disabled={busy || !format || (format === "hide" && !password)}>
          {busy ? "Reading…" : "Preview"}
        </button>
      {:else if step === "preview"}
        <button class="btn" onclick={() => (step = "options")}>Back</button>
        <button class="btn primary" onclick={apply} disabled={busy || importable === 0}>
          {busy ? "Importing…" : importable === 0 ? "Nothing new to import" : `Import ${importable}`}
        </button>
      {:else}
        <button class="btn primary" onclick={onClose}>Done</button>
      {/if}
    {/snippet}
  </Modal>
{/if}

<style>
  .form {
    display: grid;
    gap: 14px;
  }
  .file {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    color: var(--text-2);
  }
  .file span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .hint {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  code {
    font-family: var(--mono);
    font-size: 11.5px;
  }
  .summary {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 16px;
    margin-bottom: 12px;
    color: var(--text-2);
  }
  .list {
    max-height: 280px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius);
  }
  .item {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 7px 12px;
    border-bottom: 1px solid var(--border);
  }
  .item:last-child {
    border-bottom: 0;
  }
  .item.dim {
    opacity: 0.55;
  }
  .avatar {
    flex: none;
    display: grid;
    place-items: center;
    width: 24px;
    height: 24px;
    border-radius: 6px;
    color: var(--c);
    background: color-mix(in srgb, var(--c) 14%, transparent);
  }
  .title {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .chip.muted {
    opacity: 0.8;
  }
  details {
    margin-top: 10px;
    color: var(--muted);
    font-size: 12.5px;
  }
  details ul {
    margin: 6px 0 0;
    padding-left: 18px;
  }
  .done {
    display: grid;
    justify-items: center;
    gap: 6px;
    padding: 6px 0 14px;
    color: var(--ok);
  }
  .done p {
    margin: 0;
    color: var(--text);
  }
  .warn-card {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    border-radius: var(--radius);
    background: var(--warn-soft);
    color: var(--warn);
  }
  .warn-card div {
    flex: 1;
    display: grid;
    gap: 2px;
    font-size: 12.5px;
  }
  .warn-card strong {
    font-size: 13px;
  }
  .error-text {
    margin: 10px 0 0;
  }
</style>
