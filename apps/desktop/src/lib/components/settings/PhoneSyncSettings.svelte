<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, relativeTime, type PhoneSyncStatus } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import Modal from "../Modal.svelte";
  import PhonePair from "../PhonePair.svelte";

  /** The phone's side of Wi-Fi sync: pair with a PC, see how syncing goes, unpair. */
  let { onError }: { onError: (e: unknown) => void } = $props();

  let status = $state<PhoneSyncStatus | null>(null);
  let pairing = $state(false);
  let confirmRemove = $state(false);
  let address = $state("");
  let addressBusy = $state(false);
  let addressError = $state<string | null>(null);
  // Re-render "synced 2 minutes ago" now and then; nothing is fetched.
  let tick = $state(0);

  function apply(s: PhoneSyncStatus) {
    status = s;
    address = s.address ?? "";
  }

  onMount(() => {
    api.phoneSyncStatus().then(apply).catch(onError);
    const off = api.onPhoneSyncStatus((s) => {
      status = s;
      if (!addressBusy && !address) address = s.address ?? "";
    });
    const t = setInterval(() => tick++, 30_000);
    return () => {
      off();
      clearInterval(t);
    };
  });

  const lastSynced = $derived((void tick, status?.lastSyncAt ? relativeTime(status.lastSyncAt) : null));

  async function syncNow() {
    if (!status) return;
    status = { ...status, syncing: true };
    try {
      apply(await api.phoneSyncNow());
      toast("Synced");
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") onError(e);
      else toast((e as Error).message, "error");
      api.phoneSyncStatus().then(apply).catch(() => {});
    }
  }

  async function unpair() {
    confirmRemove = false;
    try {
      await api.phoneUnpair();
      apply(await api.phoneSyncStatus());
      toast("Unpaired. Remove this phone on your PC too: Settings › Devices.");
    } catch (e) {
      onError(e);
    }
  }

  /** "Removed on your PC": forget the PC here too, then pair from scratch. */
  async function pairAgain() {
    try {
      await api.phoneUnpair();
      apply(await api.phoneSyncStatus());
      pairing = true;
    } catch (e) {
      onError(e);
    }
  }

  async function saveAddress(e: SubmitEvent) {
    e.preventDefault();
    addressBusy = true;
    addressError = null;
    try {
      apply(await api.phoneSetAddress(address.trim()));
      toast(address.trim() ? "PC address saved" : "HideOS will look for your PC on the Wi-Fi again");
    } catch (err) {
      addressError = (err as Error).message;
    } finally {
      addressBusy = false;
    }
  }
</script>

{#snippet words(label: string, sub: string, list: string)}
  <div class="fp">
    <span class="fp-label">{label} <span class="fp-sub">{sub}</span></span>
    <span class="fp-words">
      {#each list.split(" ") as w, i (i)}<span class="word mono">{w}</span>{/each}
    </span>
  </div>
{/snippet}

{#if !status}
  <section class="glass group"><p class="card-hint">Loading…</p></section>
{:else if !status.paired || pairing}
  <section class="glass group">
    <header class="head">
      <span class="tile raised round xl"><Icon name="refresh" size={18} /></span>
      <div>
        <h3 class="card-title">Sync with your PC</h3>
        <p class="card-hint">Keep this phone and HideOS on your PC in step over your Wi-Fi. Changes on either side reach the other.</p>
      </div>
    </header>
    {#if pairing}
      <PhonePair
        onCancel={() => (pairing = false)}
        onFinished={() => {
          pairing = false;
          api.phoneSyncStatus().then(apply).catch(onError);
        }}
      />
    {:else}
      <button class="btn primary big wide" onclick={() => (pairing = true)}>
        <Icon name="qr" size={17} /> Pair with your PC
      </button>
    {/if}
  </section>
{:else}
  <section class="glass group">
    <header class="head">
      <span class="tile raised round xl"><Icon name="monitor" size={18} /></span>
      <div class="head-text">
        <h3 class="card-title">{status.desktopName ?? "Your PC"}</h3>
        <p class="state" class:bad={!!status.lastError || status.removed || status.untrusted} role="status">
          {#if status.syncing}
            <span class="spinner" aria-hidden="true"></span> Syncing…
          {:else if status.removed}
            <Icon name="alert" size={14} /> Removed on your PC
          {:else if status.untrusted}
            <Icon name="alert" size={14} /> Pairing not trusted
          {:else if status.lastError}
            <Icon name="alert" size={14} /> The last sync didn't work
          {:else if lastSynced}
            <span class="dot"></span> Synced {lastSynced}
          {:else}
            <span class="dot"></span> Paired
          {/if}
        </p>
      </div>
    </header>

    {#if status.removed}
      <p class="warn-box">This phone was removed from HideOS on your PC. Pair again.</p>
      <button class="btn primary big wide" onclick={pairAgain}><Icon name="qr" size={17} /> Pair again</button>
    {:else if status.untrusted}
      <p class="warn-box">
        The pairing with your PC was changed outside HideOS, so this phone doesn't sync with it. Pair again to fix it.
      </p>
      <button class="btn primary big wide" onclick={pairAgain}><Icon name="qr" size={17} /> Pair again</button>
    {:else}
      {#if status.lastError}
        <p class="warn-box">{status.lastError}</p>
      {/if}
      <p class="note">
        Syncs by itself when you open HideOS and after you change something, whenever this phone and your PC are on the
        same Wi-Fi and HideOS is running on the PC.
      </p>
      <button class="btn primary big wide" onclick={syncNow} disabled={status.syncing}>
        <Icon name="refresh" size={16} />
        {status.syncing ? "Syncing…" : "Sync now"}
      </button>
    {/if}
  </section>

  <section class="glass group">
    <h3 class="card-title">Fingerprints</h3>
    <p class="card-hint tight">Your PC lists this phone with the same words under Settings › Devices.</p>
    <div class="fps">
      {#if status.desktopFingerprint}
        {@render words("This PC", status.desktopName ?? "", status.desktopFingerprint)}
      {/if}
      {@render words("This phone", status.phoneName, status.phoneFingerprint)}
    </div>
  </section>

  <section class="glass group">
    <details class="adv">
      <summary>
        <span class="setting-text">
          <strong>PC address</strong>
          <span>Only needed when this phone can't find your PC on the Wi-Fi.</span>
        </span>
        <Icon name="chevron-down" size={16} />
      </summary>
      <form class="addr" onsubmit={saveAddress}>
        <input
          class="input mono"
          bind:value={address}
          placeholder="192.168.1.23:48217"
          inputmode="url"
          autocomplete="off"
          spellcheck="false"
          aria-label="PC address"
        />
        <button class="btn" type="submit" disabled={addressBusy}>{addressBusy ? "Saving…" : "Save"}</button>
      </form>
      <p class="note">Your PC shows its address in Settings › Devices. Leave it empty to find the PC automatically.</p>
      {#if addressError}<p class="error-text" role="alert">{addressError}</p>{/if}
    </details>
  </section>

  <section class="glass group">
    <div class="setting">
      <span class="setting-text">
        <strong>Remove pairing</strong>
        <span>Stops syncing. The items already on this phone stay.</span>
      </span>
      <button class="btn danger" onclick={() => (confirmRemove = true)}>Remove</button>
    </div>
  </section>
{/if}

{#if confirmRemove && status}
  <Modal title="Remove pairing?" onClose={() => (confirmRemove = false)} width={400}>
    <p class="confirm">
      This phone stops syncing with {status.desktopName ?? "your PC"}. Your items stay on the phone. To pair again later,
      remove this phone on the PC too (Settings › Devices).
    </p>
    {#snippet footer()}
      <button class="btn" onclick={() => (confirmRemove = false)}>Cancel</button>
      <button class="btn danger solid" onclick={unpair}>Remove pairing</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .group {
    display: grid;
    gap: 14px;
    padding: 18px 22px 18px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .head-text {
    min-width: 0;
  }
  .state {
    display: flex;
    align-items: center;
    gap: 7px;
    margin: 2px 0 0;
    color: var(--text-2);
    font-size: 13px;
  }
  .state.bad {
    color: var(--danger);
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--chart-ok);
  }
  .spinner {
    width: 14px;
    height: 14px;
    border-radius: 50%;
    border: 2px solid var(--accent-soft);
    border-top-color: var(--accent);
    animation: spin 0.9s linear infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
  .wide {
    width: 100%;
  }
  .note {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .warn-box {
    margin: 0;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 13px;
  }
  .tight {
    margin-top: -10px;
  }
  .fps {
    display: grid;
    gap: 10px;
  }
  .fp {
    display: grid;
    gap: 8px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .fp-label {
    font-size: 12.5px;
    font-weight: 650;
  }
  .fp-sub {
    margin-left: 4px;
    color: var(--muted);
    font-weight: 500;
  }
  .fp-words {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 6px;
  }
  .word {
    padding: 6px 4px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--surface);
    font-size: 14px;
    font-weight: 600;
    text-align: center;
    overflow-wrap: anywhere;
  }
  .adv {
    display: grid;
    gap: 12px;
  }
  .adv summary {
    display: flex;
    align-items: center;
    gap: 12px;
    min-height: 44px;
    list-style: none;
    cursor: pointer;
  }
  .adv summary::-webkit-details-marker {
    display: none;
  }
  .adv summary :global(svg) {
    flex: none;
    color: var(--muted);
    transition: transform var(--speed) var(--ease);
  }
  .adv[open] summary :global(svg) {
    transform: rotate(180deg);
  }
  .addr {
    display: flex;
    gap: 8px;
    margin-top: 12px;
  }
  .addr .input {
    flex: 1;
    min-width: 0;
  }
  .adv .note {
    margin-top: 8px;
  }
  .error-text {
    margin: 8px 0 0;
  }
  .setting {
    padding: 0;
  }
  .confirm {
    margin: 0;
    color: var(--text-2);
  }

  @media (max-width: 719.98px) {
    .group {
      padding: 16px;
    }
  }
</style>
