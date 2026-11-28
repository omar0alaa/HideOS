<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { api, formatRecoveryCode } from "$lib/api";
  import { platform } from "$lib/platform.svelte";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";

  /**
   * "Forgot your master password?": the recovery code, then a new master
   * password, then the vault is open. Lives inside the unlock card.
   */
  let { onCancel, onUnlocked }: { onCancel: () => void; onUnlocked: () => void } = $props();

  let step = $state<"code" | "password" | "done">("code");
  let code = $state("");
  let password = $state("");
  let confirm = $state("");
  let show = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let codeEl = $state<HTMLInputElement>();
  let passwordEl = $state<HTMLInputElement>();
  let opened = false;

  const bare = $derived(code.replace(/-/g, ""));
  const quick = $derived(platform.mobile ? "PIN and fingerprint unlock were" : "PIN, Windows Hello and any key file were");
  const tooShort = $derived(password.length > 0 && password.length < 8);
  const mismatch = $derived(confirm.length > 0 && confirm !== password);

  function onCodeInput(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    // Keep the caret where it was, counted in characters that aren't dashes.
    const before = input.value.slice(0, input.selectionStart ?? input.value.length).replace(/[^0-9a-z]/gi, "").length;
    code = formatRecoveryCode(input.value);
    input.value = code;
    let pos = 0;
    for (let seen = 0; pos < code.length && seen < before; pos++) if (code[pos] !== "-") seen++;
    input.setSelectionRange(pos, pos);
    error = null;
  }

  async function checkCode(e: SubmitEvent) {
    e.preventDefault();
    if (bare.length !== 30 || busy) return;
    busy = true;
    error = null;
    try {
      await api.recoveryCheck(code);
      step = "password";
      await tick();
      passwordEl?.focus();
    } catch (err) {
      error = (err as Error).message;
      await tick();
      codeEl?.focus();
    } finally {
      busy = false;
    }
  }

  async function setPassword(e: SubmitEvent) {
    e.preventDefault();
    if (busy || password.length < 8 || password !== confirm) return;
    busy = true;
    error = null;
    try {
      await api.recoveryUnlock(code, password);
      code = password = confirm = "";
      step = "done";
    } catch (err) {
      error = (err as Error).message;
    } finally {
      busy = false;
    }
  }

  function open() {
    opened = true;
    onUnlocked();
  }

  // The app may move on to the vault by itself (the phone listens for any
  // unlock); then the notice comes as a toast instead.
  onDestroy(() => {
    if (step === "done" && !opened) toast(`Master password replaced. ${quick} turned off.`);
  });
</script>

{#if step === "code"}
  <h1>Use your recovery code</h1>
  <p class="lead">It's on your emergency kit: six groups of five letters and digits.</p>
  <form class="form" onsubmit={checkCode}>
    <label class="field">
      <span>Recovery code</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        bind:this={codeEl}
        class="input mono code"
        value={code}
        oninput={onCodeInput}
        placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"
        autocomplete="off"
        autocapitalize="characters"
        spellcheck="false"
        aria-invalid={!!error}
        disabled={busy}
        autofocus
      />
      <small>{bare.length} of 30 · capitals, spaces and dashes don't matter</small>
    </label>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn primary submit" type="submit" disabled={busy || bare.length !== 30}>
      {busy ? "Checking…" : "Continue"}
    </button>
  </form>
  <button class="link center" type="button" onclick={onCancel} disabled={busy}>Back to master password</button>
{:else if step === "password"}
  <h1>Choose a new master password</h1>
  <p class="lead">It replaces the one you forgot. Everything in your vault stays as it is.</p>
  <form class="form" onsubmit={setPassword}>
    <label class="field">
      <span>New master password</span>
      <div class="pw">
        <input
          bind:this={passwordEl}
          class="input mono"
          type={show ? "text" : "password"}
          bind:value={password}
          autocomplete="new-password"
          spellcheck="false"
          disabled={busy}
        />
        <button type="button" class="icon-btn" onclick={() => (show = !show)} aria-label={show ? "Hide password" : "Show password"}>
          <Icon name={show ? "eye-off" : "eye"} />
        </button>
      </div>
      {#if tooShort}<small class="error-text">Use at least 8 characters.</small>{/if}
    </label>
    <label class="field">
      <span>Confirm password</span>
      <input
        class="input mono"
        type={show ? "text" : "password"}
        bind:value={confirm}
        autocomplete="new-password"
        spellcheck="false"
        disabled={busy}
      />
      {#if mismatch}<small class="error-text">Passwords don't match.</small>{/if}
    </label>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn primary submit" type="submit" disabled={busy || password.length < 8 || password !== confirm}>
      {busy ? "Setting it…" : "Set password and unlock"}
    </button>
  </form>
  <button class="link center" type="button" onclick={onCancel} disabled={busy}>Back to master password</button>
{:else}
  <h1>You're back in</h1>
  <p class="lead">Your new master password is set.</p>
  <p class="info">
    <Icon name="check" size={14} />
    <span>{quick} turned off, because the vault has a new key. Set them up again in Settings › Security.</span>
  </p>
  <p class="info warn">
    <Icon name="alert" size={14} />
    <span>Your recovery code still works. If someone else may have seen it, replace it in Settings › Security.</span>
  </p>
  <!-- svelte-ignore a11y_autofocus -->
  <button class="btn primary submit" type="button" onclick={open} autofocus>Open my vault</button>
{/if}

<style>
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
  .form {
    display: grid;
    gap: 16px;
  }
  .code {
    font-size: 14px;
    text-transform: uppercase;
  }
  .code::placeholder {
    opacity: 0.6;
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
  .center {
    justify-self: center;
    text-align: center;
  }
  .info {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin: 0;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--accent-soft);
    font-size: 13px;
  }
  .info :global(svg) {
    flex: none;
    margin-top: 2px;
    color: var(--accent);
  }
  .info.warn {
    background: var(--warn-soft);
  }
  .info.warn :global(svg) {
    color: var(--warn);
  }

  @media (max-width: 719.98px) {
    h1 {
      font-size: 23px;
    }
    .lead {
      font-size: 14.5px;
    }
    .code {
      padding-inline: 10px;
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
  }
</style>
