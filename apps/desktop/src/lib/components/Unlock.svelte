<script lang="ts">
  import { onMount, tick } from "svelte";
  import { api, ApiError, PIN_OFFER_DISMISSED_KEY, type HelloStatus, type PinStatus, type Status } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import PinPad from "./PinPad.svelte";
  import PinSetup from "./PinSetup.svelte";

  let {
    status,
    notice = null,
    onUnlocked,
  }: { status: Status; notice?: string | null; onUnlocked: () => void } = $props();

  const creating = $derived(!status.exists);
  let password = $state("");
  let confirm = $state("");
  let show = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let capsLock = $state(false);
  let passwordEl = $state<HTMLInputElement>();
  let hello = $state<HelloStatus | null>(null);
  let pin = $state<PinStatus | null>(null);
  // svelte-ignore state_referenced_locally
  let ready = $state(!status.exists);
  /** The user chose the master password over their quick-unlock method. */
  let usePassword = $state(false);
  let pinValue = $state("");
  let shake = $state(0);
  /** After a password unlock: offering a PIN, or setting one up. */
  let offer = $state<"ask" | "setup" | null>(null);

  const canHello = $derived(!creating && !!hello?.enrolled && !hello.expired);
  const canPin = $derived(!creating && !!pin?.enrolled && !pin.passwordDue);
  const quick = $derived<"pin" | "hello" | null>(canPin ? "pin" : canHello ? "hello" : null);
  const view = $derived(offer ?? (!usePassword && quick ? quick : "password"));
  const pinDue = $derived(!creating && !!pin?.enrolled && pin.passwordDue);

  onMount(() => {
    if (!status.exists) return;
    Promise.all([
      api.helloStatus().catch(() => null),
      api.pinStatus().catch(() => null),
    ]).then(([h, p]) => {
      hello = h;
      pin = p;
      ready = true;
    });
  });

  async function focusPassword() {
    await tick();
    passwordEl?.focus();
  }

  function switchToPassword() {
    usePassword = true;
    error = null;
    focusPassword();
  }

  async function unlockWithHello() {
    busy = true;
    error = null;
    try {
      await api.helloUnlock();
      onUnlocked();
    } catch (err) {
      error = (err as Error).message;
      hello = await api.helloStatus().catch(() => null);
      busy = false;
      if (!canHello) focusPassword();
    }
  }

  async function unlockWithPin(value: string) {
    busy = true;
    error = null;
    try {
      await api.pinUnlock(value);
      onUnlocked();
    } catch (err) {
      error = (err as Error).message;
      shake++;
      pin = await api.pinStatus().catch(() => null);
      // Let the dots shake while still filled, then clear them.
      setTimeout(() => (pinValue = ""), 380);
      busy = false;
      if (!canPin) focusPassword();
    }
  }

  function offerDismissed(): boolean {
    try {
      return localStorage.getItem(PIN_OFFER_DISMISSED_KEY) === "1";
    } catch {
      return true;
    }
  }

  function dismissOffer() {
    try {
      localStorage.setItem(PIN_OFFER_DISMISSED_KEY, "1");
    } catch {
      // Storage unavailable: the offer may show again, which is harmless.
    }
  }

  /** Offer a PIN once, if no quick-unlock method is set up yet. */
  async function shouldOffer(): Promise<boolean> {
    if (offerDismissed()) return false;
    const [p, h] = await Promise.all([api.pinStatus().catch(() => null), api.helloStatus().catch(() => null)]);
    return !!p && !p.enrolled && !h?.enrolled;
  }

  function finishOffer() {
    dismissOffer();
    offer = null;
    onUnlocked();
  }

  const tooShort = $derived(creating && password.length > 0 && password.length < 8);
  const mismatch = $derived(creating && confirm.length > 0 && confirm !== password);
  const canSubmit = $derived(
    !busy && password.length > 0 && (!creating || (password.length >= 8 && confirm === password)),
  );

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    busy = true;
    error = null;
    try {
      if (creating) await api.createVault(password);
      else await api.unlock(password);
      password = confirm = "";
      if (await shouldOffer()) {
        offer = "ask";
        return;
      }
      onUnlocked();
    } catch (err) {
      error =
        err instanceof ApiError && err.kind === "wrongPassword"
          ? "That's not the master password."
          : (err as Error).message;
      password = creating ? password : "";
      busy = false;
      // The field was disabled while checking, which dropped focus.
      focusPassword();
    } finally {
      busy = false;
    }
  }

  function trackCaps(e: KeyboardEvent) {
    capsLock = e.getModifierState?.("CapsLock") ?? false;
  }
</script>

<main>
  <div class="card glass">
    <div class="logo"><Icon name={view === "ask" || view === "setup" ? "grid" : "shield"} size={28} /></div>

    {#if view === "ask"}
      <h1>Unlock faster with a 6-digit PIN</h1>
      <p class="lead">Next time, type a PIN instead of your master password. You'll still enter the master password every 3 days.</p>
      <div class="offer-buttons">
        <button class="btn primary big" type="button" onclick={() => (offer = "setup")}>Set up PIN</button>
        <button class="btn big" type="button" onclick={finishOffer}>Not now</button>
      </div>
    {:else if view === "setup"}
      <h1>Set up PIN unlock</h1>
      <PinSetup
        onEnabled={() => {
          toast("PIN unlock is on");
          finishOffer();
        }}
        onCancel={finishOffer}
        onLocked={finishOffer}
      />
    {:else if !ready}
      <h1>Unlock HideOS</h1>
      <p class="lead">Checking how to unlock…</p>
    {:else if view === "pin"}
      <h1>Unlock HideOS</h1>
      <p class="lead">Enter your PIN.</p>
      {#if notice}
        <p class="notice"><Icon name="clock" size={14} /> {notice}</p>
      {/if}
      <PinPad
        bind:value={pinValue}
        {shake}
        disabled={busy}
        leftKey={{ label: "Use password", onClick: switchToPassword }}
        onComplete={unlockWithPin}
      />
      {#if error}<p class="error-text center" role="alert">{error}</p>{/if}
      <button class="link center" type="button" onclick={switchToPassword}>Use master password instead</button>
    {:else if view === "hello"}
      <h1>Unlock HideOS</h1>
      <p class="lead">Use your Windows Hello PIN, fingerprint or face.</p>
      {#if notice}
        <p class="notice"><Icon name="clock" size={14} /> {notice}</p>
      {/if}
      <!-- svelte-ignore a11y_autofocus -->
      <button class="btn primary submit" type="button" onclick={unlockWithHello} disabled={busy} autofocus>
        <Icon name="fingerprint" size={16} />
        {busy ? "Waiting for Windows Hello…" : "Unlock with Windows Hello"}
      </button>
      {#if error}<p class="error-text center" role="alert">{error}</p>{/if}
      <button class="link center" type="button" onclick={switchToPassword}>Use master password instead</button>
    {:else}
      <h1>{creating ? "Create your vault" : "Unlock HideOS"}</h1>
      <p class="lead">
        {#if creating}
          Choose a master password. It encrypts everything, and it can't be recovered, so store it somewhere safe.
        {:else}
          Enter your master password to open the vault.
        {/if}
      </p>

      {#if notice}
        <p class="notice"><Icon name="clock" size={14} /> {notice}</p>
      {/if}
      {#if pinDue}
        <p class="info"><Icon name="clock" size={14} /> It's been 3 days. Enter your master password to keep using your PIN.</p>
      {/if}

      <form class="pwform" onsubmit={submit}>
        <label class="field">
          <span>Master password</span>
          <div class="pw">
            <!-- svelte-ignore a11y_autofocus -->
            <input
              bind:this={passwordEl}
              class="input mono"
              type={show ? "text" : "password"}
              bind:value={password}
              onkeydown={trackCaps}
              onkeyup={trackCaps}
              autocomplete={creating ? "new-password" : "current-password"}
              spellcheck="false"
              autofocus
              disabled={busy}
            />
            <button type="button" class="icon-btn" onclick={() => (show = !show)} aria-label={show ? "Hide password" : "Show password"}>
              <Icon name={show ? "eye-off" : "eye"} />
            </button>
          </div>
          {#if tooShort}<small class="error-text">Use at least 8 characters.</small>{/if}
        </label>

        {#if creating}
          <label class="field">
            <span>Confirm password</span>
            <input
              class="input mono"
              type={show ? "text" : "password"}
              bind:value={confirm}
              onkeydown={trackCaps}
              autocomplete="new-password"
              spellcheck="false"
              disabled={busy}
            />
            {#if mismatch}<small class="error-text">Passwords don't match.</small>{/if}
          </label>
        {/if}

        {#if capsLock}<p class="caps"><Icon name="alert" size={14} /> Caps Lock is on</p>{/if}
        {#if error}<p class="error-text" role="alert">{error}</p>{/if}

        <button class="btn primary submit" type="submit" disabled={!canSubmit}>
          {#if busy}
            {creating ? "Creating…" : "Unlocking…"}
          {:else}
            <Icon name={creating ? "check" : "lock"} size={15} />
            {creating ? "Create vault" : "Unlock"}
          {/if}
        </button>
      </form>

      {#if quick}
        <button class="link center" type="button" onclick={() => ((usePassword = false), (error = null))}>
          {quick === "pin" ? "Use your PIN instead" : "Use Windows Hello instead"}
        </button>
      {:else if hello?.expired}
        <p class="hint">Windows Hello unlock expired. Enter your master password, then turn it on again in Settings.</p>
      {/if}
    {/if}

    {#if view !== "ask" && view !== "setup"}
      <p class="path" title={status.path}>{status.path}</p>
    {/if}
  </div>
</main>

<style>
  main {
    height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    overflow: auto;
    background:
      radial-gradient(900px 480px at 50% -10%, color-mix(in srgb, var(--accent) 16%, transparent), transparent 65%),
      var(--canvas);
  }
  .card {
    width: 380px;
    max-width: 100%;
    display: grid;
    gap: 16px;
    padding: 36px 32px 24px;
    background: color-mix(in srgb, var(--surface) 90%, transparent);
  }
  .pwform {
    display: grid;
    gap: 16px;
  }
  .logo {
    width: 52px;
    height: 52px;
    display: grid;
    place-items: center;
    margin: 0 auto 2px;
    border-radius: 16px;
    background: linear-gradient(135deg, color-mix(in srgb, var(--accent) 75%, #fff), var(--accent));
    color: var(--accent-text);
    box-shadow: var(--glow);
  }
  h1 {
    margin: 0;
    text-align: center;
    font-size: 20px;
    font-weight: 650;
  }
  .lead {
    margin: -8px 0 4px;
    text-align: center;
    color: var(--text-2);
    font-size: 13px;
  }
  .notice,
  .caps,
  .info {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 0;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 13px;
  }
  .info {
    align-items: flex-start;
    background: var(--accent-soft);
    color: var(--text);
  }
  .info :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--accent);
  }
  .pw {
    position: relative;
  }
  .pw .input {
    padding-right: 40px;
  }
  .pw .icon-btn {
    position: absolute;
    right: 3px;
    top: 3px;
  }
  .error-text {
    margin: 0;
  }
  .center {
    justify-self: center;
    text-align: center;
  }
  .submit {
    height: 40px;
    margin-top: 4px;
  }
  .offer-buttons {
    display: grid;
    gap: 8px;
  }
  .hint {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
    text-align: center;
  }
  .path {
    margin: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    text-align: center;
    color: var(--muted);
    font-size: 11.5px;
  }
</style>
