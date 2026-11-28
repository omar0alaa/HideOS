<script lang="ts">
  import { api, kindInfo, relativeTime, type TrashItem } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let {
    items,
    loaded,
    onChanged,
    onError,
  }: {
    /** Newest first, as `trashList` returns them. */
    items: TrashItem[];
    loaded: boolean;
    /** Something was restored or deleted: reload entries and the Trash. */
    onChanged: () => Promise<void> | void;
    onError: (e: unknown) => void;
  } = $props();

  const KEEP_DAYS = 30;

  let busy = $state<string | null>(null);
  let confirmDelete = $state<TrashItem | null>(null);
  let confirmEmpty = $state(false);

  const daysLeft = (t: TrashItem) =>
    Math.max(0, KEEP_DAYS - Math.floor((Date.now() - new Date(t.trashedAt).getTime()) / 86_400_000));
  const kindLabel = (t: TrashItem) => kindInfo(t.kind)?.label ?? t.kind;
  const kindIcon = (t: TrashItem) => kindInfo(t.kind)?.icon ?? "file";

  async function restore(t: TrashItem) {
    busy = t.id;
    try {
      const title = await api.trashRestore(t.id);
      toast(title === t.title ? `Restored “${title}”` : `Restored as “${title}”`);
      await onChanged();
    } catch (e) {
      onError(e);
    } finally {
      busy = null;
    }
  }

  async function deleteForever() {
    const t = confirmDelete;
    confirmDelete = null;
    if (!t) return;
    busy = t.id;
    try {
      await api.trashDelete(t.id);
      toast(`Deleted “${t.title}” for good`);
      await onChanged();
    } catch (e) {
      onError(e);
    } finally {
      busy = null;
    }
  }

  async function empty() {
    confirmEmpty = false;
    busy = "all";
    try {
      const n = await api.trashEmpty();
      toast(n === 1 ? "Deleted 1 entry for good" : `Deleted ${n} entries for good`);
      await onChanged();
    } catch (e) {
      onError(e);
    } finally {
      busy = null;
    }
  }
</script>

<div class="trash">
  <section class="glass head">
    <span class="tile raised round xl"><Icon name="trash" size={18} /></span>
    <div class="head-text">
      <h2 class="card-title">Trash</h2>
      <p class="card-hint">
        Entries deleted on this device or removed by a sync stay here for {KEEP_DAYS} days. A restored entry comes back on
        your other devices too.
      </p>
    </div>
    {#if items.length}
      <button class="btn danger pill" onclick={() => (confirmEmpty = true)} disabled={!!busy}>
        <Icon name="trash" size={14} /> Empty trash
      </button>
    {/if}
  </section>

  {#if items.length}
    <section class="glass list">
      {#each items as t (t.id)}
        <div class="row">
          <span class="tile raised round" style:--c="var(--kind-{t.kind})"><Icon name={kindIcon(t)} size={15} /></span>
          <span class="what">
            <span class="title">{t.title}</span>
            <span class="sub">{kindLabel(t)}{t.subtitle ? ` · ${t.subtitle}` : ""}</span>
          </span>
          <span class="when">
            <span class="chip {t.reason === 'removed_by_sync' ? 'warn' : ''}">
              {t.reason === "removed_by_sync" ? "Removed by sync" : "Deleted"}
            </span>
            <span class="ago" title={new Date(t.trashedAt).toLocaleString()}>
              {relativeTime(t.trashedAt)} · {daysLeft(t) === 1 ? "1 day left" : `${daysLeft(t)} days left`}
            </span>
          </span>
          <span class="actions">
            <button class="btn small pill" onclick={() => restore(t)} disabled={!!busy}>
              <Icon name="refresh" size={13} /> {busy === t.id ? "Restoring…" : "Restore"}
            </button>
            <button class="btn small pill ghost danger" onclick={() => (confirmDelete = t)} disabled={!!busy}>
              Delete forever
            </button>
          </span>
        </div>
      {/each}
    </section>
  {:else if loaded}
    <section class="glass empty">
      <span class="tile raised round xl"><Icon name="trash" size={20} /></span>
      <p class="empty-title">The Trash is empty</p>
      <p>When you delete an entry, or a sync with another device removes one, it waits here for {KEEP_DAYS} days.</p>
    </section>
  {/if}
</div>

{#if confirmDelete}
  <Modal title="Delete forever?" onClose={() => (confirmDelete = null)} width={400}>
    <p class="confirm">
      <strong>{confirmDelete.title}</strong> will be deleted for good. This can't be undone.
    </p>
    {#snippet footer()}
      <button class="btn" onclick={() => (confirmDelete = null)}>Cancel</button>
      <button class="btn danger solid" onclick={deleteForever}><Icon name="trash" size={14} /> Delete forever</button>
    {/snippet}
  </Modal>
{/if}

{#if confirmEmpty}
  <Modal title="Empty the Trash?" onClose={() => (confirmEmpty = false)} width={400}>
    <p class="confirm">
      {items.length === 1 ? "The entry" : `All ${items.length} entries`} in the Trash will be deleted for good. This can't be
      undone.
    </p>
    {#snippet footer()}
      <button class="btn" onclick={() => (confirmEmpty = false)}>Cancel</button>
      <button class="btn danger solid" onclick={empty}><Icon name="trash" size={14} /> Empty trash</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .trash {
    display: grid;
    gap: 18px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 20px 22px;
  }
  .head-text {
    flex: 1;
    min-width: 0;
  }
  .head-text .card-hint {
    max-width: 620px;
  }

  .list {
    display: grid;
    padding: 6px 18px;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 14px;
    min-width: 0;
    padding: 12px 0;
  }
  .row + .row {
    border-top: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
  }
  .what {
    flex: 1;
    min-width: 0;
    display: grid;
  }
  .title,
  .sub {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .title {
    font-weight: 600;
  }
  .sub,
  .ago {
    color: var(--muted);
    font-size: 12px;
  }
  .when {
    flex: none;
    display: grid;
    justify-items: end;
    gap: 3px;
    width: 190px;
  }
  .actions {
    flex: none;
    display: flex;
    gap: 6px;
  }

  .empty {
    display: grid;
    justify-items: center;
    gap: 4px;
    padding: 48px 24px;
    text-align: center;
    color: var(--muted);
  }
  .empty p {
    margin: 2px 0;
    max-width: 440px;
  }
  .empty-title {
    margin-top: 10px !important;
    color: var(--text);
    font-weight: 650;
  }

  .confirm {
    margin: 0;
    color: var(--text-2);
  }

  @media (max-width: 900px) and (min-width: 720px) {
    .when {
      width: auto;
    }
    .ago {
      display: none;
    }
  }

  @media (max-width: 719.98px) {
    .trash {
      gap: 14px;
    }
    .head {
      flex-wrap: wrap;
      gap: 12px 14px;
      padding: 16px;
    }
    .head-text {
      flex-basis: calc(100% - 60px);
    }
    .head .btn {
      flex: 1 1 100%;
    }
    .list {
      padding: 4px 16px;
    }
    .row {
      flex-wrap: wrap;
      gap: 8px 12px;
      padding: 14px 0;
    }
    .what {
      flex-basis: calc(100% - 50px);
    }
    .when {
      width: auto;
      display: flex;
      align-items: center;
      gap: 8px;
      margin-left: 46px;
    }
    .actions {
      flex: 1 1 100%;
      margin-left: 46px;
    }
    .actions .btn {
      flex: 1;
      height: 40px;
    }
  }
</style>
