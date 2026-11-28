<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, type FingerprintStatus, type PinStatus } from "$lib/api";
  import { biometric, biometricName, platform } from "$lib/platform.svelte";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import PinSetup from "../PinSetup.svelte";

  /**
   * One quick-unlock method at a time: off, a 6-digit PIN or Windows Hello
   * (the fingerprint on Android).
   * The backend enforces it too (turning one on turns the other off).
   */
  let { onError }: { onError: (e: unknown) => void } = $props();

  type Method = "off" | "pin" | "hello";

  let hello = $state<FingerprintStatus | null>(null);
  const bio = $derived(biometricName());
  let pin = $state<PinStatus | null>(null);
  let busy = $state<Method | null>(null);
  let settingUp = $state(false);

  const current = $derived<Method>(
    pin?.enrolled ? "pin" : hello?.enrolled && !hello.expired ? "hello" : "off",
  );

  const fmtDate = (iso: string) =>
    new Date(iso).toLocaleString(undefined, { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });

  async function reload() {
    [hello, pin] = await Promise.all([biometric.status().catch(() => null), api.pinStatus()]);
  }

  onMount(() => {
    reload().catch(onError);
  });

  function fail(err: unknown) {
    if (err instanceof ApiError && err.kind === "locked") onError(err);
    else toast((err as Error).message, "error");
  }

  async function choose(method: Method) {
    if (busy || method === current) return;
    if (method === "pin") {
      settingUp = true;
      return;
    }
    settingUp = false;
    busy = method;
    try {
      if (method === "hello") {
        await biometric.enable();
        toast(`${bio} unlock is on`);
      } else {
        if (current === "pin") await api.pinDisable();
        if (current === "hello") await biometric.disable();
        toast("Quick unlock is off");
      }
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
      await reload().catch(onError);
    }
  }

  async function pinEnabled() {
    const replaced = current;
    settingUp = false;
    await reload().catch(onError);
    toast(replaced === "pin" ? "PIN changed" : "PIN unlock is on");
  }

  const OPTIONS: { id: Method; title: string; icon: "lock" | "grid" | "fingerprint" }[] = $derived([
    { id: "off", title: "Off", icon: "lock" },
    { id: "pin", title: "6-digit PIN", icon: "grid" },
    { id: "hello", title: bio, icon: "fingerprint" },
  ]);
</script>

<div class="quick">
  <div class="head">
    <strong>Quick unlock</strong>
    <span>Pick one way to unlock without typing your master password.</span>
  </div>

  <div class="options" role="radiogroup" aria-label="Quick unlock method">
    {#each OPTIONS as o (o.id)}
      {@const unavailable = o.id === "hello" && hello !== null && !hello.available}
      <button
        type="button"
        role="radio"
        aria-checked={current === o.id}
        class="option"
        class:on={current === o.id}
        class:pending={o.id === "pin" && settingUp}
        disabled={!!busy || unavailable || (hello === null && pin === null)}
        onclick={() => choose(o.id)}
      >
        <span class="tile sm"><Icon name={o.icon} size={15} /></span>
        <span class="option-title">{busy === o.id && o.id === "hello" ? "Waiting…" : o.title}</span>
      </button>
    {/each}
  </div>

  {#if settingUp}
    <div class="panel">
      <PinSetup onEnabled={pinEnabled} onCancel={() => (settingUp = false)} onLocked={onError} />
      {#if current === "hello"}
        <p class="hint center">Setting a PIN turns {bio} unlock off.</p>
      {/if}
    </div>
  {:else if current === "pin" && pin}
    <div class="panel row">
      <div class="text">
        <span class="status"><span class="dot"></span> On · master password needed every 3 days</span>
        <span>
          {#if pin.passwordDue}
            The 3 days are up: enter your master password at the next unlock to keep using your PIN.
          {:else if pin.passwordDueAt}
            The PIN works until {fmtDate(pin.passwordDueAt)}, then your master password renews it.
          {/if}
          5 wrong PINs in a row turn PIN unlock off and require the master password.
          {#if pin.hardware}This PC's security chip also limits how fast PINs can be tried.{/if}
        </span>
      </div>
      <div class="buttons">
        <button class="btn small" type="button" onclick={() => (settingUp = true)}>Change PIN</button>
        <button class="btn small" type="button" onclick={() => choose("off")} disabled={!!busy}>Turn off</button>
      </div>
    </div>
  {:else if current === "hello" && hello?.expiresAt}
    <div class="panel row">
      <div class="text">
        <span class="status"><span class="dot"></span> On until {new Date(hello.expiresAt).toLocaleDateString()}</span>
        <span>
          {#if platform.mobile}
            Unlock with a fingerprint enrolled on this phone. Your master password is needed every 14 days.
          {:else}
            Unlock with your Windows Hello PIN, fingerprint or face. Your master password is needed every 14 days.
          {/if}
        </span>
      </div>
      <div class="buttons">
        <button class="btn small" type="button" onclick={() => choose("off")} disabled={!!busy}>Turn off</button>
      </div>
    </div>
  {:else}
    <p class="hint">
      {#if hello?.invalidated}
        A fingerprint was added or removed on this phone, so fingerprint unlock was turned off. Choose it again to turn it back on.
      {:else if hello?.expired}
        {bio} unlock expired. Choose it again to renew it.
      {:else}
        You'll unlock with your master password only.
      {/if}
      A PIN needs the master password every 3 days and allows 5 wrong tries. {bio} needs it every 14 days.
    </p>
  {/if}

  {#if hello && !hello.available}
    <p class="hint">
      <Icon name="alert" size={13} />
      {#if !platform.mobile}
        Windows Hello isn't set up on this PC. Add a PIN, fingerprint or face in Windows Settings › Accounts › Sign-in options to use it here.
      {:else if hello.reason === "noHardware"}
        This phone has no fingerprint sensor HideOS can use.
      {:else if hello.reason === "noneEnrolled"}
        Add a fingerprint in Android Settings › Security first.
      {:else}
        Fingerprint unlock isn't available on this phone right now.
      {/if}
    </p>
  {/if}
</div>

<style>
  .quick {
    border-bottom: 1px solid var(--border);
    display: grid;
    gap: 10px;
    padding: 10px 0;
  }
  .head {
    display: grid;
    gap: 1px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .head strong {
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .options {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
  }
  .option {
    display: grid;
    justify-items: center;
    gap: 6px;
    min-width: 0;
    padding: 10px 8px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    color: var(--text-2);
    font-size: 13px;
    font-weight: 550;
    text-align: center;
    cursor: pointer;
    transition:
      background var(--speed) var(--ease),
      border-color var(--speed) var(--ease);
  }
  .option:hover:not(:disabled) {
    background: var(--surface-hover);
    color: var(--text);
  }
  .option:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .option.on,
  .option.pending {
    border-color: var(--accent);
    background: var(--accent-soft);
    color: var(--text);
    box-shadow: 0 0 0 3px var(--ring);
  }
  .option-title {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .panel {
    padding: 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .panel.row {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 3px;
    color: var(--text-2);
    font-size: 12.5px;
  }
  .status {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    color: var(--text);
    font-size: 13px;
    font-weight: 600;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--ok);
  }
  .buttons {
    display: grid;
    gap: 6px;
  }
  .hint {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .hint :global(svg) {
    vertical-align: -2px;
  }
  .center {
    margin-top: 10px;
    text-align: center;
  }

  @media (max-width: 719.98px) {
    .option {
      min-height: 72px;
      align-content: center;
    }
    .panel.row {
      flex-direction: column;
      align-items: stretch;
    }
    .buttons {
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
    }
    .buttons .btn {
      height: 44px;
    }
  }
</style>
