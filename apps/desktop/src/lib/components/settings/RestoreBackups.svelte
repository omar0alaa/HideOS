<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, relativeTime, type BackupInfo } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import Modal from "../Modal.svelte";

  /**
   * The copies the vault keeps next to itself: one before each of the last
   * saves, and one before the first sync of each day. Restoring needs the
   * master password; the vault as it is now is kept as a backup first.
   */
  let { onError, onRestored }: { onError: (e: unknown) => void; onRestored: () => void } = $props();

  const SHOWN = 5;

  let backups = $state<BackupInfo[] | null>(null);
  let showAll = $state(false);
  let chosen = $state<BackupInfo | null>(null);
  let replace = $state(false);
  let password = $state("");
  let busy = $state(false);
  let pwError = $state<string | null>(null);

  const shown = $derived(backups && !showAll ? backups.slice(0, SHOWN) : (backups ?? []));
  const when = (b: BackupInfo) =>
    b.savedAt
      ? new Date(b.savedAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
      : b.fileName;
  const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

  async function load() {
    try {
      backups = await api.backupsList();
    } catch (e) {
      onError(e);
    }
  }
  onMount(load);

  function open(b: BackupInfo) {
    chosen = b;
    replace = false;
    password = "";
    pwError = null;
  }

  async function restore(e: SubmitEvent) {
    e.preventDefault();
    const b = chosen;
    if (!b || !password || busy) return;
    busy = true;
    pwError = null;
    try {
      const s = await api.backupsRestore(b.fileName, replace, password);
      chosen = null;
      password = "";
      if (replace) {
        const parts = [
          s.restored && `${plural(s.restored, "entry", "entries")} brought back`,
          s.replaced && `${s.replaced} changed back`,
          s.trashed && `${s.trashed} moved to the Trash`,
        ].filter(Boolean);
        toast(parts.length ? `Back to the copy from ${when(b)}: ${parts.join(", ")}` : "Your vault already matches that copy");
      } else {
        toast(s.restored ? `Brought back ${plural(s.restored, "entry", "entries")}` : "Nothing was missing");
      }
      onRestored();
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") pwError = "That's not the master password.";
      else if (err instanceof ApiError && err.kind !== "locked") pwError = err.message;
      else {
        chosen = null;
        onError(err);
      }
    } finally {
      busy = false;
    }
  }
</script>

<section class="glass card">
  <header>
    <h3 class="card-title">Restore from a backup</h3>
    <p class="card-hint">
      HideOS keeps a copy from before each of your last 10 saves, and from before the first sync of each day. Bring back
      entries from one, or put your vault back the way it was.
    </p>
  </header>

  {#if backups === null}
    <p class="card-hint">Loading…</p>
  {:else if backups.length === 0}
    <p class="card-hint">No copies yet. One is kept each time something in your vault changes.</p>
  {:else}
    <div class="rows">
      {#each shown as b (b.fileName)}
        <div class="setting">
          <span class="tile raised round"><Icon name={b.kind === "before_sync" ? "refresh" : "archive"} size={16} /></span>
          <span class="setting-text">
            <strong>{when(b)}</strong>
            <span>
              {b.savedAt ? `${relativeTime(b.savedAt)} · ` : ""}{b.kind === "before_sync" ? "Before a sync" : "Before a save"} ·
              {b.entries === null ? "Needs the password it was saved with" : plural(b.entries, "entry", "entries")}
            </span>
          </span>
          <button class="btn small pill" type="button" onclick={() => open(b)} disabled={b.entries === null}>Restore…</button>
        </div>
      {/each}
    </div>
    {#if backups.length > SHOWN}
      <button class="link more" type="button" onclick={() => (showAll = !showAll)}>
        {showAll ? "Show fewer" : `Show all ${backups.length}`}
        <Icon name={showAll ? "arrow-up" : "chevron-down"} size={13} />
      </button>
    {/if}
  {/if}
</section>

{#if chosen}
  <Modal title="Restore from a backup" onClose={() => !busy && (chosen = null)} width={460}>
    <form id="restore-backup" class="form" onsubmit={restore}>
      <p class="intro">
        The copy from <strong>{when(chosen)}</strong> has {plural(chosen.entries ?? 0, "entry", "entries")}.
      </p>
      <div class="choices" role="radiogroup" aria-label="How to restore">
        <label class="choice" class:on={!replace}>
          <input type="radio" name="mode" checked={!replace} onchange={() => (replace = false)} />
          <span>
            <strong>Bring back what's missing</strong>
            <small>Entries in this copy that aren't in your vault now come back. Nothing else changes.</small>
          </span>
        </label>
        <label class="choice" class:on={replace}>
          <input type="radio" name="mode" checked={replace} onchange={() => (replace = true)} />
          <span>
            <strong>Go back to this copy</strong>
            <small>
              Missing entries come back, entries changed since then get this copy's version, and newer entries go to the
              Trash.
            </small>
          </span>
        </label>
      </div>
      <p class="note">Your vault as it is now is kept as a backup first. Your other devices follow on their next sync.</p>
      <label class="field">
        <span>Master password</span>
        <input
          class="input mono"
          type="password"
          bind:value={password}
          autocomplete="current-password"
          placeholder="Confirm it's you"
          aria-invalid={!!pwError}
        />
      </label>
      {#if pwError}<p class="error-text" role="alert">{pwError}</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => (chosen = null)} disabled={busy}>Cancel</button>
      <button class="btn primary" type="submit" form="restore-backup" disabled={busy || !password}>
        {busy ? "Restoring…" : replace ? "Go back to this copy" : "Bring back missing"}
      </button>
    {/snippet}
  </Modal>
{/if}

<style>
  .card {
    padding: 18px 22px 14px;
  }
  header {
    margin-bottom: 6px;
  }
  .rows {
    display: grid;
  }
  .more {
    margin: 4px 0 6px 50px;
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
  .choices {
    display: grid;
    gap: 8px;
  }
  .choice {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    cursor: pointer;
    transition:
      border-color var(--speed) var(--ease),
      background var(--speed) var(--ease);
  }
  .choice.on {
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    background: var(--accent-soft);
  }
  .choice input {
    flex: none;
    width: 16px;
    height: 16px;
    margin: 2px 0 0;
    accent-color: var(--accent);
  }
  .choice span {
    display: grid;
    gap: 2px;
  }
  .choice strong {
    font-weight: 600;
  }
  .choice small {
    color: var(--muted);
    font-size: 12.5px;
  }
  .error-text {
    margin: 0;
  }

  @media (max-width: 719.98px) {
    .card {
      padding: 16px 16px 12px;
    }
    .more {
      margin-left: 0;
    }
  }
</style>
