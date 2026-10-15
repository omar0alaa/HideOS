<script lang="ts">
  import { onMount, tick } from "svelte";
  import { api, ApiError, type HelloStatus, type Status } from "$lib/api";
  import Icon from "./Icon.svelte";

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
  const canHello = $derived(!creating && !!hello?.enrolled && !hello.expired);

  onMount(() => {
    if (status.exists) api.helloStatus().then((h) => (hello = h)).catch(() => {});
  });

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
      await tick();
      passwordEl?.focus();
    }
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
      onUnlocked();
    } catch (err) {
      error =
        err instanceof ApiError && err.kind === "wrongPassword"
          ? "That's not the master password."
          : (err as Error).message;
      password = creating ? password : "";
      busy = false;
      // The field was disabled while checking, which dropped focus.
      await tick();
      passwordEl?.focus();
    } finally {
      busy = false;
    }
  }

  function trackCaps(e: KeyboardEvent) {
    capsLock = e.getModifierState?.("CapsLock") ?? false;
  }
</script>

<main>
  <form class="card glass" onsubmit={submit}>
    <div class="logo"><Icon name="shield" size={28} /></div>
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

    {#if canHello}
      <div class="or"><span>or</span></div>
      <button class="btn hello" type="button" onclick={unlockWithHello} disabled={busy}>
        <Icon name="fingerprint" size={16} /> Unlock with Windows Hello
      </button>
    {:else if hello?.expired}
      <p class="hint">Windows Hello unlock expired. Enter your master password, then turn it on again in Settings.</p>
    {/if}

    <p class="path" title={status.path}>{status.path}</p>
  </form>
</main>

<style>
  main {
    height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    background:
      radial-gradient(900px 480px at 50% -10%, color-mix(in srgb, var(--accent) 16%, transparent), transparent 65%),
      var(--canvas);
  }
  .card {
    width: 380px;
    display: grid;
    gap: 16px;
    padding: 36px 32px 24px;
    background: color-mix(in srgb, var(--surface) 90%, transparent);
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
  .caps {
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
  .submit {
    height: 40px;
    margin-top: 4px;
  }
  .or {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: -4px 0;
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
  .hello {
    height: 40px;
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
