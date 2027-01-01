<script lang="ts">
  import { onMount, tick } from "svelte";
  import {
    api,
    ApiError,
    PIN_OFFER_DISMISSED_KEY,
    RECOVERY_OFFER_DISMISSED_KEY,
    type FingerprintStatus,
    type IconName,
    type PinStatus,
    type Status,
    type UnlockOptions,
    type UsbKeyStatus,
  } from "$lib/api";
  import { biometric, biometricName, platform } from "$lib/platform.svelte";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import PhonePair from "./PhonePair.svelte";
  import PinPad from "./PinPad.svelte";
  import PinSetup from "./PinSetup.svelte";
  import RecoveryOffer from "./RecoveryOffer.svelte";
  import RecoveryUnlock from "./RecoveryUnlock.svelte";
  import StartOver from "./StartOver.svelte";

  let {
    status,
    notice = null,
    noticeIcon = "clock",
    onUnlocked,
    onStatusChanged,
  }: {
    status: Status;
    notice?: string | null;
    noticeIcon?: IconName;
    onUnlocked: () => void;
    /** The vault was set aside or brought back: there is or isn't one now. */
    onStatusChanged: () => void;
  } = $props();

  const creating = $derived(!status.exists);
  let password = $state("");
  let confirm = $state("");
  let show = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let capsLock = $state(false);
  let passwordEl = $state<HTMLInputElement>();
  /** Windows Hello on the PC, the fingerprint on the phone. */
  let hello = $state<FingerprintStatus | null>(null);
  const bio = $derived(biometricName());
  /** Phone with no vault yet: copying the vault from the PC instead of starting empty. */
  let fromPc = $state(false);
  let pin = $state<PinStatus | null>(null);
  /** USB key unlock, PC only; `present` follows the key being plugged in and pulled out. */
  let usb = $state<UsbKeyStatus | null>(null);
  let usbButton = $state<HTMLButtonElement>();
  // svelte-ignore state_referenced_locally
  let ready = $state(!status.exists);
  /** The user chose the master password over their quick-unlock method. */
  let usePassword = $state(false);
  let pinValue = $state("");
  let shake = $state(0);
  /** After a password unlock: offering a recovery code, then a PIN (or the fingerprint, on the phone), or setting a PIN up. */
  let offer = $state<"recovery" | "ask" | "setup" | null>(null);
  /** The phone's offer is the fingerprint, if it has one enrolled. */
  let offerFingerprint = $state(false);
  /** A recovery code to fall back on, and a key file the vault needs. */
  let options = $state<UnlockOptions | null>(null);
  let keyFile = $state<string | null>(null);
  let recovering = $state(false);
  /** "Forgot your master password?": the ways forward, starting over among them. */
  let forgot = $state(false);
  const needsKeyFile = $derived(!creating && !!options?.keyFile);

  const canHello = $derived(!creating && !!hello?.enrolled && !hello.expired);
  const canPin = $derived(!creating && !!pin?.enrolled && !pin.passwordDue);
  const canUsb = $derived(!creating && !!usb?.enrolled && !usb.passwordDue);
  const quick = $derived<"pin" | "hello" | "usbkey" | null>(
    canPin ? "pin" : canHello ? "hello" : canUsb ? "usbkey" : null,
  );
  const view = $derived(offer ?? (!usePassword && quick ? quick : "password"));
  const pinDue = $derived(!creating && !!pin?.enrolled && pin.passwordDue);
  const usbDue = $derived(!creating && !!usb?.enrolled && usb.passwordDue);

  onMount(() => {
    if (!status.exists) return;
    Promise.all([
      biometric.status().catch(() => null),
      api.pinStatus().catch(() => null),
      api.unlockOptions().catch(() => null),
      platform.mobile ? null : api.usbKeyStatus().catch(() => null),
    ]).then(([h, p, o, u]) => {
      hello = h;
      pin = p;
      options = o;
      keyFile = o?.keyFilePath ?? null;
      usb = u;
      ready = true;
    });
    if (platform.mobile) return;
    return api.onUsbKeyChanged((present) => {
      if (usb?.enrolled) usb = { ...usb, present };
    });
  });

  // Once the key is in, Enter unlocks.
  $effect(() => {
    if (view === "usbkey" && usb?.present && !busy) tick().then(() => usbButton?.focus());
  });

  async function chooseKeyFile() {
    error = null;
    try {
      const picked = await api.keyFilePick();
      if (picked) keyFile = picked;
    } catch (err) {
      error = (err as Error).message;
    }
  }

  const fileName = (path: string) => path.split(/[\\/]/).pop() || path;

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
      await biometric.unlock();
      onUnlocked();
    } catch (err) {
      error = (err as Error).message;
      hello = await biometric.status().catch(() => null);
      busy = false;
      if (!canHello) focusPassword();
    }
  }

  async function unlockWithUsb() {
    busy = true;
    error = null;
    try {
      await api.usbKeyUnlock();
      onUnlocked();
    } catch (err) {
      error = (err as Error).message;
      usb = await api.usbKeyStatus().catch(() => null);
      busy = false;
      if (!canUsb) focusPassword();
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
    const [p, h, u] = await Promise.all([
      api.pinStatus().catch(() => null),
      biometric.status().catch(() => null),
      platform.mobile ? null : api.usbKeyStatus().catch(() => null),
    ]);
    offerFingerprint = platform.mobile && !!h?.available;
    return !!p && !p.enrolled && !h?.enrolled && !u?.enrolled;
  }

  async function enableFingerprint() {
    busy = true;
    error = null;
    try {
      await biometric.enable();
      toast("Fingerprint unlock is on");
      finishOffer();
    } catch (err) {
      error = (err as Error).message;
    } finally {
      busy = false;
    }
  }

  function finishOffer() {
    dismissOffer();
    offer = null;
    onUnlocked();
  }

  /** A new vault is always offered a recovery code; one without a code once, until "Not now". */
  function shouldOfferRecovery(): boolean {
    if (creating) return true;
    if (!options || options.recovery) return false;
    try {
      return localStorage.getItem(RECOVERY_OFFER_DISMISSED_KEY) !== "1";
    } catch {
      return false;
    }
  }

  async function afterRecoveryOffer(saved: boolean) {
    password = confirm = "";
    if (!saved) {
      try {
        localStorage.setItem(RECOVERY_OFFER_DISMISSED_KEY, "1");
      } catch {
        // Storage unavailable: the offer may show again, which is harmless.
      }
    }
    if (await shouldOffer()) offer = "ask";
    else {
      offer = null;
      onUnlocked();
    }
  }

  const quickWords = $derived(
    quick === "pin"
      ? "your PIN"
      : quick === "usbkey"
        ? "your USB key"
        : quick === "hello"
          ? platform.mobile
            ? "your fingerprint"
            : "Windows Hello"
          : null,
  );

  async function bringBack() {
    busy = true;
    error = null;
    try {
      await api.startOverUndo();
      onStatusChanged();
    } catch (err) {
      error = (err as Error).message;
      busy = false;
    }
  }

  const tooShort = $derived(creating && password.length > 0 && password.length < 8);
  const mismatch = $derived(creating && confirm.length > 0 && confirm !== password);
  const canSubmit = $derived(
    !busy &&
      password.length > 0 &&
      (!creating || (password.length >= 8 && confirm === password)) &&
      (!needsKeyFile || !!keyFile),
  );

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    busy = true;
    error = null;
    try {
      if (creating) await api.createVault(password);
      else if (needsKeyFile && keyFile) await api.unlockWithKeyFile(password, keyFile);
      else await api.unlock(password);
      // The recovery code is made with the password just typed.
      if (shouldOfferRecovery()) {
        offer = "recovery";
        return;
      }
      password = confirm = "";
      if (await shouldOffer()) {
        offer = "ask";
        return;
      }
      onUnlocked();
    } catch (err) {
      error =
        err instanceof ApiError && err.kind === "wrongPassword"
          ? needsKeyFile
            ? "That's not the master password, or not this vault's key file."
            : "That's not the master password."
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
    <div class="logo">
      <Icon name={view === "recovery" ? "key-round" : view === "ask" || view === "setup" ? "grid" : "shield"} size={28} />
    </div>

    {#if fromPc}
      <h1>Set up from your PC</h1>
      <p class="lead">Copy your vault from HideOS on your PC to this phone. They keep syncing afterwards.</p>
      <PhonePair setup onCancel={() => (fromPc = false)} onFinished={() => onUnlocked()} />
    {:else if recovering}
      <RecoveryUnlock
        onCancel={() => {
          recovering = false;
          usePassword = true;
          focusPassword();
        }}
        onUnlocked={() => onUnlocked()}
      />
    {:else if forgot}
      <StartOver
        recovery={!!options?.recovery}
        quick={quickWords}
        onRecovery={() => ((forgot = false), (recovering = true))}
        onQuick={() => ((forgot = false), (usePassword = false))}
        onCancel={() => {
          forgot = false;
          usePassword = true;
          focusPassword();
        }}
        onStartedOver={onStatusChanged}
      />
    {:else if view === "recovery"}
      <RecoveryOffer {password} path={status.path} onDone={afterRecoveryOffer} />
    {:else if view === "ask" && offerFingerprint}
      <h1>Unlock faster with your fingerprint</h1>
      <p class="lead">Next time, touch the sensor instead of typing your master password. You'll still enter it every 14 days.</p>
      {#if error}<p class="error-text center" role="alert">{error}</p>{/if}
      <div class="offer-buttons">
        <button class="btn primary big" type="button" onclick={enableFingerprint} disabled={busy}>
          <Icon name="fingerprint" size={17} />
          {busy ? "Waiting for your fingerprint…" : "Use fingerprint"}
        </button>
        <button class="btn big" type="button" onclick={() => (offer = "setup")} disabled={busy}>Use a 6-digit PIN instead</button>
        <button class="btn ghost big" type="button" onclick={finishOffer} disabled={busy}>Not now</button>
      </div>
    {:else if view === "ask"}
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
        <p class="notice"><Icon name={noticeIcon} size={14} /> {notice}</p>
      {/if}
      <PinPad
        bind:value={pinValue}
        {shake}
        disabled={busy}
        onComplete={unlockWithPin}
      />
      {#if error}<p class="error-text center" role="alert">{error}</p>{/if}
      <button class="link center" type="button" onclick={switchToPassword}>Use master password instead</button>
    {:else if view === "hello"}
      <h1>Unlock HideOS</h1>
      <p class="lead">{platform.mobile ? "Touch the fingerprint sensor." : "Use your Windows Hello PIN, fingerprint or face."}</p>
      {#if notice}
        <p class="notice"><Icon name={noticeIcon} size={14} /> {notice}</p>
      {/if}
      <!-- svelte-ignore a11y_autofocus -->
      <button class="btn primary submit" type="button" onclick={unlockWithHello} disabled={busy} autofocus>
        <Icon name="fingerprint" size={16} />
        {#if platform.mobile}
          {busy ? "Waiting for your fingerprint…" : "Unlock with fingerprint"}
        {:else}
          {busy ? "Waiting for Windows Hello…" : "Unlock with Windows Hello"}
        {/if}
      </button>
      {#if error}<p class="error-text center" role="alert">{error}</p>{/if}
      <button class="link center" type="button" onclick={switchToPassword}>Use master password instead</button>
    {:else if view === "usbkey" && usb}
      <h1>Unlock HideOS</h1>
      <p class="lead">Use your USB key.</p>
      {#if notice}
        <p class="notice"><Icon name={noticeIcon} size={14} /> {notice}</p>
      {/if}
      <div class="usb" class:waiting={!usb.present} aria-live="polite">
        <span class="usb-icon"><Icon name="usb" size={17} /></span>
        <span class="usb-text">
          {#if usb.present}
            <strong>{usb.label || "USB key"}</strong>
            <span><span class="dot"></span> Plugged in</span>
          {:else}
            <strong>Plug in your USB key{usb.label ? ` (${usb.label})` : ""}</strong>
            <span>You can unlock as soon as it's in.</span>
          {/if}
        </span>
      </div>
      <button
        bind:this={usbButton}
        class="btn primary submit"
        type="button"
        onclick={unlockWithUsb}
        disabled={busy || !usb.present}
      >
        <Icon name="usb" size={16} />
        {busy ? "Unlocking…" : "Unlock with your USB key"}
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
        <p class="notice"><Icon name={noticeIcon} size={14} /> {notice}</p>
      {/if}
      {#if pinDue}
        <p class="info"><Icon name="clock" size={14} /> It's been 3 days. Enter your master password to keep using your PIN.</p>
      {/if}
      {#if usbDue}
        <p class="info"><Icon name="clock" size={14} /> It's been 14 days. Enter your master password to keep using your USB key.</p>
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

        {#if needsKeyFile}
          <div class="field">
            <span>Key file</span>
            <div class="keyfile" class:missing={!keyFile}>
              <Icon name="file-lock" size={15} />
              {#if keyFile}
                <span class="kf-text mono" title={keyFile}>{fileName(keyFile)}</span>
                <button type="button" class="btn small" onclick={chooseKeyFile} disabled={busy}>Change</button>
              {:else}
                <span class="kf-text">Connect the drive it's on, then choose it.</span>
                <button type="button" class="btn small" onclick={chooseKeyFile} disabled={busy}>Choose…</button>
              {/if}
            </div>
          </div>
        {/if}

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

      {#if !creating}
        <button class="link center quiet" type="button" onclick={() => ((forgot = true), (error = null))} disabled={busy}>
          Forgot your master password?
        </button>
      {/if}

      {#if creating && status.oldVaultDays}
        <p class="info old">
          <Icon name="clock" size={14} />
          <span>
            Your earlier vault is kept for {status.oldVaultDays} more {status.oldVaultDays === 1 ? "day" : "days"}. Remembered
            its password?
            <button class="link" type="button" onclick={bringBack} disabled={busy}>Bring it back</button>
          </span>
        </p>
      {/if}

      {#if creating && platform.mobile}
        <div class="or" aria-hidden="true"><span>or</span></div>
        <button class="btn big from-pc" type="button" onclick={() => (fromPc = true)} disabled={busy}>
          <Icon name="monitor" size={16} /> Set up from your PC
        </button>
        <p class="hint">Already use HideOS on your PC? Copy your vault to this phone instead of starting empty.</p>
      {/if}

      {#if quick}
        <button class="link center" type="button" onclick={() => ((usePassword = false), (error = null))}>
          {quick === "pin"
            ? "Use your PIN instead"
            : quick === "usbkey"
              ? "Use your USB key instead"
              : platform.mobile
                ? "Use your fingerprint instead"
                : "Use Windows Hello instead"}
        </button>
      {:else if hello?.invalidated}
        <p class="info">
          <Icon name="fingerprint" size={14} /> A fingerprint was added or removed on this phone, so fingerprint unlock was turned
          off. Unlock with your master password, then turn it on again in Settings.
        </p>
      {:else if hello?.expired}
        <p class="hint">{bio} unlock expired. Enter your master password, then turn it on again in Settings.</p>
      {/if}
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
  .info.old .link {
    display: inline;
    min-height: 0;
  }
  .info :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--accent);
  }
  .usb {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .usb.waiting {
    border-style: dashed;
  }
  .usb-icon {
    flex: none;
    width: 34px;
    height: 34px;
    display: grid;
    place-items: center;
    border-radius: 50%;
    background: var(--ok-soft);
    color: var(--ok);
  }
  .waiting .usb-icon {
    background: var(--surface);
    color: var(--muted);
  }
  .usb-text {
    min-width: 0;
    display: grid;
    gap: 1px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .usb-text strong {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .usb-text > span {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--ok);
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
  .keyfile {
    display: flex;
    align-items: center;
    gap: 9px;
    min-height: 40px;
    padding: 4px 4px 4px 12px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    color: var(--muted);
  }
  .keyfile.missing {
    border-style: dashed;
  }
  .kf-text {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text);
    font-size: 13px;
  }
  .missing .kf-text {
    color: var(--muted);
    font-size: 12.5px;
    white-space: normal;
  }
  .quiet {
    margin-top: -4px;
    color: var(--muted);
    font-size: 12.5px;
    font-weight: 500;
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
  .or {
    display: flex;
    align-items: center;
    gap: 12px;
    color: var(--muted);
    font-size: 12px;
  }
  .or::before,
  .or::after {
    content: "";
    flex: 1;
    height: 1px;
    background: var(--border);
  }

  /* Phones: no floating card, everything sized for thumbs, clear of the system bars. */
  @media (max-width: 719.98px) {
    main {
      height: 100dvh;
      padding: calc(env(safe-area-inset-top, 0px) + 20px) max(20px, env(safe-area-inset-right, 0px))
        calc(env(safe-area-inset-bottom, 0px) + 20px) max(20px, env(safe-area-inset-left, 0px));
    }
    .card {
      width: 100%;
      max-width: 440px;
      gap: 18px;
      padding: 8px 0;
      border: 0;
      background: transparent;
      box-shadow: none;
      backdrop-filter: none;
    }
    .logo {
      width: 64px;
      height: 64px;
      border-radius: 20px;
    }
    h1 {
      font-size: 23px;
    }
    .lead {
      font-size: 14.5px;
    }
    .pw .input {
      padding-right: 50px;
    }
    .pw .icon-btn {
      top: 1px;
      right: 1px;
    }
    .submit {
      height: 50px;
      font-size: 15px;
    }
    .hint {
      font-size: 13px;
    }
  }
</style>
