<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, KEY_FILE_DEFAULT_NAME, type KeyFileStatus } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import Modal from "../Modal.svelte";

  /**
   * A key file the vault needs besides the master password (desktop only).
   * Adding or removing one gives the vault a new key, which turns off PIN
   * and Windows Hello unlock: `onChanged` lets the page show that.
   */
  let { onError, onChanged }: { onError: (e: unknown) => void; onChanged: () => void } = $props();

  let status = $state<KeyFileStatus | null>(null);
  let ask = $state<"add" | "remove" | null>(null);
  let recovery = $state(false);
  let password = $state("");
  let busy = $state(false);
  let pwError = $state<string | null>(null);
  /** Just added on the vault's own drive: worth a nudge. */
  let sameDrive = $state(false);

  async function load() {
    try {
      status = await api.keyFileStatus();
    } catch (e) {
      onError(e);
    }
  }
  onMount(load);

  async function open(a: "add" | "remove") {
    ask = a;
    password = "";
    pwError = null;
    recovery = await api.recoveryStatus().catch(() => false);
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const a = ask;
    if (!a || !password || busy) return;
    busy = true;
    pwError = null;
    try {
      if (a === "add") {
        const added = await api.keyFileAdd(password);
        if (!added) return;
        sameDrive = added.sameDrive;
        toast("Key file saved. The vault needs it from now on");
      } else {
        await api.keyFileRemove(password);
        sameDrive = false;
        toast("The vault no longer needs a key file");
      }
      ask = null;
      password = "";
      onChanged();
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword")
        pwError = a === "remove" ? "That's not the master password, or not this vault's key file." : "That's not the master password.";
      else if (err instanceof ApiError && err.kind !== "locked") pwError = err.message;
      else {
        ask = null;
        onError(err);
      }
    } finally {
      busy = false;
    }
  }

  const fileName = (path: string) => path.split(/[\\/]/).pop() || path;
</script>

<div class="setting">
  <span class="tile raised round"><Icon name="file-lock" size={16} /></span>
  <span class="setting-text">
    {#if !status}
      <strong>Key file</strong>
      <span>Checking…</span>
    {:else if status.on}
      <strong>Key file is on</strong>
      {#if status.path}
        <span>
          Last found at <span class="mono path" title={status.path}>{status.path}</span>{status.found ? "" : ". It isn't there now."}
        </span>
      {:else}
        <span>The vault needs its key file together with your master password.</span>
      {/if}
    {:else}
      <strong>No key file</strong>
      <span>Make the vault need a file as well as your master password, so a stolen password alone opens nothing.</span>
    {/if}
  </span>
  {#if status?.on}
    <button class="btn small pill danger" type="button" onclick={() => open("remove")}>Remove key file…</button>
  {:else if status}
    <button class="btn small pill" type="button" onclick={() => open("add")}>Add a key file…</button>
  {/if}
</div>
{#if sameDrive && status?.on}
  <p class="nudge" role="status">
    <Icon name="alert" size={14} />
    <span>The key file is on the same drive as your vault. Copy it to a USB stick or another drive, so losing one doesn't lose both.</span>
  </p>
{/if}

{#if ask}
  <Modal title={ask === "add" ? "Add a key file" : "Remove the key file"} onClose={() => !busy && (ask = null)} width={460}>
    <form id="keyfile-ask" class="form" onsubmit={submit}>
      {#if ask === "add"}
        <p class="intro">
          HideOS saves a small file, <b>{KEY_FILE_DEFAULT_NAME}</b>, and the vault then opens only with it and your master
          password.
        </p>
        <p class="warn">
          <Icon name="alert" size={15} />
          <span>
            If you lose the key file, the vault can't be opened{recovery ? " except with your recovery code" : ", and without a recovery code everything in it is gone"}.
            Keep it on a USB stick or a drive other than the vault's, and keep a spare copy.
          </span>
        </p>
        <p class="note">PIN and Windows Hello unlock turn off; set them up again afterwards. They don't need the key file.</p>
      {:else}
        <p class="intro">
          The vault will open with your master password alone. PIN and Windows Hello unlock turn off; set them up again
          afterwards.
        </p>
        {#if status?.path}<p class="note">The file at {fileName(status.path)} stops mattering; you can delete it.</p>{/if}
      {/if}
      <label class="field">
        <span>Master password</span>
        <!-- svelte-ignore a11y_autofocus -->
        <input
          class="input mono"
          type="password"
          bind:value={password}
          autocomplete="current-password"
          placeholder="Confirm it's you"
          aria-invalid={!!pwError}
          autofocus
        />
      </label>
      {#if pwError}<p class="error-text" role="alert">{pwError}</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => (ask = null)} disabled={busy}>Cancel</button>
      <button class={ask === "remove" ? "btn danger solid" : "btn primary"} type="submit" form="keyfile-ask" disabled={busy || !password}>
        {#if ask === "add"}
          {busy ? "Saving…" : "Choose where to save"}
        {:else}
          {busy ? "Removing…" : "Remove key file"}
        {/if}
      </button>
    {/snippet}
  </Modal>
{/if}

<style>
  .path {
    font-size: 12px;
    overflow-wrap: anywhere;
  }
  .nudge,
  .warn {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin: 0 0 10px;
    padding: 9px 12px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 13px;
  }
  .nudge :global(svg),
  .warn :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .warn {
    margin: 0;
    color: var(--text);
  }
  .warn :global(svg) {
    color: var(--warn);
  }
  .form {
    display: grid;
    gap: 12px;
  }
  .intro,
  .note {
    margin: 0;
    color: var(--text-2);
  }
  .note {
    color: var(--muted);
    font-size: 12.5px;
  }
  .error-text {
    margin: 0;
  }
</style>
