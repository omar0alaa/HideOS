<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, relativeTime, type PairedDevice, type PairingCode, type SyncStatus } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import Modal from "../Modal.svelte";

  /**
   * Settings → Devices: the "Sync with phones" switch, the port, pairing a
   * phone with a QR code, and the paired phones.
   */
  let { onError }: { onError: (e: unknown) => void } = $props();

  let status = $state<SyncStatus | null>(null);
  let devices = $state<PairedDevice[]>([]);
  let busy = $state<"toggle" | "port" | "pair" | string | null>(null);
  let portInput = $state("");

  /** The QR code on screen, and when it stops working (local clock). */
  let code = $state<PairingCode | null>(null);
  let deadline = $state(0);
  let now = $state(Date.now());
  const secondsLeft = $derived(code ? Math.max(0, Math.ceil((deadline - now) / 1000)) : 0);
  const countdown = $derived(`${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")}`);

  let renaming = $state<string | null>(null);
  let newName = $state("");

  const fmtDate = (iso: string) =>
    new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });

  const portValue = $derived(Number(portInput));
  const portValid = $derived(Number.isInteger(portValue) && portValue >= 1024 && portValue <= 65535);
  const portChanged = $derived(!!status && portValid && portValue !== status.port);

  function show(s: SyncStatus) {
    status = s;
    portInput = String(s.port);
  }

  async function reload() {
    const [s, d] = await Promise.all([api.syncStatus(), api.syncDevices()]);
    show(s);
    devices = d;
  }

  async function reloadDevices() {
    devices = await api.syncDevices().catch(() => devices);
  }

  onMount(() => {
    reload().catch(onError);
    const tick = setInterval(() => (now = Date.now()), 1000);
    const offs = [
      // A phone scanned the code: the approval dialog takes over.
      api.onDevicePairCodeUsed(() => {
        if (code) {
          code = null;
          toast("Phone connected. Confirm the pairing to continue.");
        }
      }),
      api.onDevicePairDone(() => reloadDevices()),
      api.onVaultSynced(() => reloadDevices()),
    ];
    return () => {
      clearInterval(tick);
      offs.forEach((off) => off());
      if (code) api.syncPairCancel().catch(() => {});
    };
  });

  function fail(err: unknown) {
    if (err instanceof ApiError && err.kind === "locked") onError(err);
    else toast((err as Error).message, "error");
  }

  async function toggle(e: Event) {
    const enabled = (e.currentTarget as HTMLInputElement).checked;
    busy = "toggle";
    try {
      show(await api.syncSetEnabled(enabled));
      if (status?.error) toast(status.error, "error");
      else toast(enabled ? "Paired phones can sync with this PC" : "Sync with phones is off");
    } catch (err) {
      fail(err);
      await reload().catch(() => {});
    } finally {
      busy = null;
    }
  }

  async function savePort() {
    if (!portChanged) return;
    busy = "port";
    try {
      show(await api.syncSetPort(portValue));
      if (status?.error) toast(status.error, "error");
      else toast(`HideOS now listens on port ${portValue}`);
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function pair() {
    busy = "pair";
    try {
      const c = await api.syncPairStart();
      deadline = Date.now() + c.secondsLeft * 1000;
      now = Date.now();
      code = c;
      show(await api.syncStatus());
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  function closeCode() {
    code = null;
    api.syncPairCancel().catch(() => {});
  }

  function startRename(d: PairedDevice) {
    renaming = d.id;
    newName = d.name;
  }

  async function rename(d: PairedDevice) {
    const name = newName.trim();
    if (!name || name === d.name) {
      renaming = null;
      return;
    }
    busy = d.id;
    try {
      await api.syncDeviceRename(d.id, name);
      renaming = null;
      await reloadDevices();
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function remove(d: PairedDevice) {
    busy = d.id;
    try {
      await api.syncDeviceRevoke(d.id);
      devices = devices.filter((x) => x.id !== d.id);
      toast(d.trusted ? `${d.name} can no longer sync with this PC` : `Removed ${d.name}`);
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }
</script>

{#if status}
  <div class="devices">
    <label class="setting">
      <span class="tile raised round"><Icon name="smartphone" size={16} /></span>
      <span class="setting-text">
        <strong>Sync with phones</strong>
        <span>
          Paired phones on the same Wi-Fi keep a copy of your vault in sync, end-to-end encrypted. Windows Firewall asks
          once to allow HideOS on private networks.
        </span>
      </span>
      <input class="switch" type="checkbox" checked={status.enabled} onchange={toggle} disabled={busy === "toggle"} />
    </label>

    <div class="setting">
      <span class="tile raised round"><Icon name="globe" size={16} /></span>
      <span class="setting-text">
        <strong>Port</strong>
        <span>
          Phones connect to this PC on this port{status.address ? ` (${status.address})` : ""}. The default is
          {status.defaultPort}.
        </span>
      </span>
      <form
        class="port"
        onsubmit={(e) => {
          e.preventDefault();
          savePort();
        }}
      >
        <input
          class="input mono"
          inputmode="numeric"
          aria-label="Port"
          bind:value={portInput}
          aria-invalid={!portValid}
          disabled={busy === "port"}
        />
        <button class="btn small pill" type="submit" disabled={!portChanged || busy === "port"}>Save</button>
      </form>
    </div>

    {#if status.error}
      <p class="warning"><Icon name="alert" size={14} /><span>{status.error}</span></p>
    {/if}

    <section>
      <header class="sub-head">
        <div>
          <h3 class="card-title">Paired phones</h3>
          <p class="card-hint">
            {#if status.fingerprint}
              This PC is <span class="mono">{status.fingerprint}</span>.
            {/if}
            Phones sync when HideOS opens on them and after each change.
          </p>
        </div>
        <button class="btn primary pill small" onclick={pair} disabled={busy === "pair"}>
          <Icon name="qr" size={14} />
          {busy === "pair" ? "Preparing…" : "Pair a phone"}
        </button>
      </header>

      {#if devices.length}
        <ul class="rows">
          {#each devices as d (d.id)}
            <li class="row">
              {#if renaming === d.id}
                <form
                  class="rename"
                  onsubmit={(e) => {
                    e.preventDefault();
                    rename(d);
                  }}
                >
                  <!-- svelte-ignore a11y_autofocus -->
                  <input
                    class="input"
                    aria-label="Phone name"
                    maxlength="64"
                    bind:value={newName}
                    autofocus
                    onkeydown={(e) => e.key === "Escape" && (renaming = null)}
                  />
                  <button class="btn small pill primary" type="submit" disabled={busy === d.id}>Save</button>
                  <button class="btn small pill" type="button" onclick={() => (renaming = null)}>Cancel</button>
                </form>
              {:else}
                <span class="row-text">
                  <strong>
                    {d.name}
                    {#if !d.trusted}<span class="chip danger">Not trusted</span>{/if}
                  </strong>
                  {#if d.trusted}
                    <span>
                      Paired {fmtDate(d.pairedAt)} · {d.lastSyncAt ? `last synced ${relativeTime(d.lastSyncAt)}` : "not synced yet"}
                    </span>
                  {:else}
                    <span class="untrusted">
                      Added or changed outside HideOS, so it can't sync. Remove it, then pair the phone again if it's yours.
                    </span>
                  {/if}
                  <span class="mono small">{d.fingerprint}</span>
                </span>
                {#if d.trusted}
                  <button class="btn small pill" onclick={() => startRename(d)} disabled={busy === d.id}>Rename</button>
                {/if}
                <button class="btn danger small pill" onclick={() => remove(d)} disabled={busy === d.id}>Remove</button>
              {/if}
            </li>
          {/each}
        </ul>
      {:else}
        <p class="empty">No phones are paired yet.</p>
      {/if}
    </section>
  </div>
{:else}
  <p class="card-hint">Loading…</p>
{/if}

{#if code}
  <Modal title="Pair a phone" onClose={closeCode} width={440}>
    <div class="pairing">
      {#if secondsLeft > 0}
        <div class="qr" role="img" aria-label="Pairing QR code">
          <!-- Made by the app from its own pairing URI; nothing user-supplied. -->
          {@html code.svg}
        </div>
        <p class="timer">
          <Icon name="clock" size={14} /> Works once, for <strong class="mono">{countdown}</strong>
        </p>
      {:else}
        <div class="qr expired">
          <p>This code expired.</p>
          <button class="btn primary pill" onclick={pair} disabled={busy === "pair"}>New code</button>
        </div>
      {/if}
      <ol class="steps">
        <li>Open HideOS on your phone</li>
        <li>Sync with PC</li>
        <li>Scan</li>
      </ol>
      <p class="card-hint">
        Your phone then asks you to confirm {code.desktopName}
        (<span class="mono">{code.fingerprint}</span>), and this PC asks you to approve the phone.
      </p>
    </div>
    {#snippet footer()}
      <span class="spacer"></span>
      <button class="btn pill" onclick={closeCode}>Close</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .devices {
    display: grid;
    gap: 14px;
  }
  .setting .tile {
    flex: none;
  }
  section {
    display: grid;
    gap: 10px;
  }
  .port {
    flex: none;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .port .input {
    width: 92px;
    min-height: 32px;
    padding: 5px 10px;
    text-align: center;
  }
  .port .input[aria-invalid="true"] {
    border-color: var(--danger);
  }
  .sub-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .sub-head > button {
    flex: none;
  }
  .warning {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin: 0;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }
  .warning :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .rows {
    margin: 0;
    padding: 0;
    list-style: none;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 12px;
  }
  .row + .row {
    border-top: 1px solid var(--border);
  }
  .row-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .row-text strong {
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
    overflow-wrap: anywhere;
  }
  .row-text .small {
    font-size: 11.5px;
  }
  .row-text strong .chip {
    margin-left: 6px;
    vertical-align: 1px;
  }
  .untrusted {
    color: var(--danger);
  }
  .rename {
    flex: 1;
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .rename .input {
    flex: 1;
    min-height: 32px;
    padding: 5px 10px;
  }
  .empty {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .pairing {
    display: grid;
    justify-items: center;
    gap: 12px;
    text-align: center;
  }
  .qr {
    width: min(300px, 100%);
    aspect-ratio: 1;
    padding: 12px;
    border-radius: var(--radius);
    background: #fff;
    border: 1px solid var(--border);
  }
  .qr :global(svg) {
    display: block;
    width: 100%;
    height: 100%;
  }
  .qr.expired {
    display: grid;
    place-content: center;
    gap: 10px;
    background: var(--surface-2);
    color: var(--muted);
  }
  .qr.expired p {
    margin: 0;
  }
  .timer {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .timer strong {
    color: var(--text);
    font-variant-numeric: tabular-nums;
  }
  .steps {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: 6px;
    margin: 0;
    padding: 0;
    list-style: none;
    font-size: 13px;
    font-weight: 600;
  }
  .steps li + li::before {
    content: "→";
    margin-right: 6px;
    color: var(--muted);
    font-weight: 400;
  }
  .spacer {
    flex: 1;
  }
</style>
