<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, type UsbDrive } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";

  /**
   * Picks the drive that becomes the USB key. The list is read again every
   * 2 seconds, so a stick plugged in now shows up without a click.
   */
  let {
    replacing = false,
    turnsOff = null,
    onEnabled,
    onCancel,
    onLocked,
  }: {
    /** A key is set up already; this one replaces it. */
    replacing?: boolean;
    /** The quick unlock this turns off ("PIN", "Windows Hello"), if any. */
    turnsOff?: string | null;
    onEnabled: () => void;
    onCancel: () => void;
    onLocked: (e: ApiError) => void;
  } = $props();

  let drives = $state<UsbDrive[] | null>(null);
  let chosen = $state<string | null>(null);
  let busy = $state(false);
  let refreshing = $state(false);

  const sticks = $derived(drives?.filter((d) => d.removable) ?? []);
  const others = $derived(drives?.filter((d) => !d.removable) ?? []);

  /** "E:" from "E:\". */
  const letter = (path: string) => path.replace(/[\\/]+$/, "");

  async function load() {
    const list = await api.usbKeyDrives();
    drives = list;
    // Keep the choice while that drive is there; with one stick and no choice yet, take it.
    if (chosen && !list.some((d) => d.path === chosen)) chosen = null;
    const onlyStick = list.filter((d) => d.removable);
    if (!chosen && onlyStick.length === 1) chosen = onlyStick[0].path;
  }

  onMount(() => {
    load().catch((e) => toast((e as Error).message, "error"));
    const timer = setInterval(() => load().catch(() => {}), 2000);
    return () => clearInterval(timer);
  });

  async function refresh() {
    refreshing = true;
    try {
      await load();
    } catch (e) {
      toast((e as Error).message, "error");
    } finally {
      refreshing = false;
    }
  }

  async function enable() {
    if (!chosen || busy) return;
    busy = true;
    try {
      await api.usbKeyEnable(chosen);
      onEnabled();
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") onLocked(e);
      else toast((e as Error).message, "error");
      load().catch(() => {});
    } finally {
      busy = false;
    }
  }
</script>

{#snippet drive(d: UsbDrive)}
  <button
    type="button"
    role="radio"
    aria-checked={chosen === d.path}
    class="drive"
    class:on={chosen === d.path}
    disabled={busy}
    onclick={() => (chosen = d.path)}
  >
    <span class="letter mono">{letter(d.path)}</span>
    <span class="name" class:unnamed={!d.label}>{d.label || (d.removable ? "USB drive" : "Local disk")}</span>
    {#if chosen === d.path}<span class="check"><Icon name="check" size={15} /></span>{/if}
  </button>
{/snippet}

<div class="setup">
  <p class="explain">
    Any USB stick can be your key. While it's plugged in, HideOS unlocks with a click. Without it, you use your master
    password.
  </p>
  <ul class="facts">
    <li><Icon name="monitor" size={14} /> It only works with this PC and this Windows account. A copy of its file on another stick doesn't work.</li>
    <li><Icon name="file" size={14} /> Nothing on the stick is erased or formatted. HideOS adds one small file in a "HideOS key" folder.</li>
    <li><Icon name="clock" size={14} /> Your master password is still needed every 14 days.</li>
  </ul>

  <div class="list-head">
    <strong>Choose a drive</strong>
    <button class="btn small ghost" type="button" onclick={refresh} disabled={refreshing || busy}>
      <Icon name="refresh" size={13} /> Refresh
    </button>
  </div>

  {#if drives === null}
    <p class="hint">Looking for drives…</p>
  {:else}
    {#if sticks.length}
      <div class="drives" role="radiogroup" aria-label="USB sticks">
        {#each sticks as d (d.path)}{@render drive(d)}{/each}
      </div>
    {:else}
      <div class="empty">
        <span class="empty-icon"><Icon name="usb" size={18} /></span>
        <span class="empty-text">
          <strong>Plug in a USB stick</strong>
          <span>It shows up here as soon as it's in.</span>
        </span>
      </div>
    {/if}

    {#if others.length}
      <div class="other-head">
        <span>Other drives</span>
        <p>A USB stick is the usual choice. A drive that stays connected is a key that never leaves the PC.</p>
      </div>
      <div class="drives" role="radiogroup" aria-label="Other drives">
        {#each others as d (d.path)}{@render drive(d)}{/each}
      </div>
    {/if}
  {/if}

  {#if replacing}
    <p class="hint">Your current stick stops working. Its file is removed if it's plugged in.</p>
  {:else if turnsOff}
    <p class="hint">Setting up a USB key turns {turnsOff} unlock off.</p>
  {/if}

  <div class="actions">
    <button class="btn" type="button" onclick={onCancel} disabled={busy}>Cancel</button>
    <button class="btn primary" type="button" onclick={enable} disabled={!chosen || busy}>
      {busy ? "Setting up…" : "Use as key"}
    </button>
  </div>
</div>

<style>
  .setup {
    display: grid;
    gap: 12px;
  }
  .explain {
    margin: 0;
    color: var(--text);
    font-size: 13px;
  }
  .facts {
    display: grid;
    gap: 6px;
    margin: 0;
    padding: 0;
    list-style: none;
    color: var(--text-2);
    font-size: 12.5px;
  }
  .facts li {
    display: flex;
    align-items: flex-start;
    gap: 8px;
  }
  .facts :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--muted);
  }
  .list-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-top: 4px;
    font-size: 13px;
  }
  .list-head strong {
    font-weight: 600;
  }
  .drives {
    display: grid;
    gap: 6px;
  }
  .drive {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    padding: 9px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text);
    font-size: 13px;
    text-align: left;
    cursor: pointer;
    transition:
      background var(--speed) var(--ease),
      border-color var(--speed) var(--ease);
  }
  .drive:hover:not(:disabled) {
    background: var(--surface-hover);
  }
  .drive:disabled {
    cursor: default;
  }
  .drive.on {
    border-color: var(--accent);
    background: var(--accent-soft);
    box-shadow: 0 0 0 3px var(--ring);
  }
  .letter {
    flex: none;
    min-width: 30px;
    padding: 2px 6px;
    border-radius: 6px;
    background: var(--surface-2);
    color: var(--text-2);
    font-size: 12px;
    font-weight: 600;
    text-align: center;
  }
  .on .letter {
    background: var(--surface);
    color: var(--text);
  }
  .name {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-weight: 550;
  }
  .name.unnamed {
    color: var(--muted);
    font-weight: 500;
  }
  .check {
    flex: none;
    display: grid;
    color: var(--accent);
  }
  .empty {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 14px;
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
    color: var(--muted);
    font-size: 12.5px;
  }
  .empty-icon {
    flex: none;
    width: 34px;
    height: 34px;
    display: grid;
    place-items: center;
    border-radius: 50%;
    background: var(--surface);
  }
  .empty-text {
    display: grid;
    gap: 1px;
  }
  .empty-text strong {
    color: var(--text);
    font-size: 13px;
    font-weight: 600;
  }
  .other-head {
    display: grid;
    gap: 2px;
    margin-top: 4px;
    color: var(--muted);
    font-size: 12px;
  }
  .other-head span {
    font-weight: 600;
  }
  .other-head p {
    margin: 0;
  }
  .hint {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 2px;
  }

  @media (max-width: 719.98px) {
    .drive {
      min-height: 48px;
    }
    .actions {
      display: grid;
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
    }
    .actions .btn {
      height: 44px;
    }
  }
</style>
