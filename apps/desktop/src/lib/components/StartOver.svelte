<script lang="ts">
  import { api } from "$lib/api";
  import { platform } from "$lib/platform.svelte";
  import Icon from "./Icon.svelte";

  /**
   * "Forgot your master password?": the recovery code if the vault has one,
   * a quick unlock that still works, or starting over with an empty vault.
   * Lives inside the unlock card.
   */
  let {
    recovery,
    quick,
    onRecovery,
    onQuick,
    onCancel,
    onStartedOver,
  }: {
    /** The vault has a recovery code. */
    recovery: boolean;
    /** A quick unlock that works right now, in words ("your PIN"). */
    quick: string | null;
    onRecovery: () => void;
    onQuick: () => void;
    onCancel: () => void;
    onStartedOver: () => void;
  } = $props();

  const WORD = "ERASE";
  let confirming = $state(false);
  let typed = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);

  const again = $derived(
    platform.mobile
      ? "You'll set up fingerprint or PIN unlock and pair with your PC again."
      : "You'll set up quick unlock and pair your browsers and phones again.",
  );

  async function startOver(e: SubmitEvent) {
    e.preventDefault();
    if (busy || typed.trim().toUpperCase() !== WORD) return;
    busy = true;
    error = null;
    try {
      await api.startOver();
      onStartedOver();
    } catch (err) {
      error = (err as Error).message;
      busy = false;
    }
  }
</script>

{#if !confirming}
  <h1>Forgot your master password?</h1>
  <p class="lead">HideOS can't open your vault without it, and neither can anyone else. These are the ways forward.</p>

  <div class="ways">
    {#if recovery}
      <button class="way" type="button" onclick={onRecovery}>
        <span class="way-icon ok"><Icon name="key-round" size={16} /></span>
        <span class="way-text">
          <strong>Use your recovery code</strong>
          <span>Choose a new master password and keep everything.</span>
        </span>
      </button>
    {/if}
    {#if quick}
      <button class="way" type="button" onclick={onQuick}>
        <span class="way-icon ok"><Icon name="lock" size={16} /></span>
        <span class="way-text">
          <strong>Unlock with {quick}</strong>
          <span>It still works for now. Get in and copy out what you need.</span>
        </span>
      </button>
    {/if}
    <button class="way" type="button" onclick={() => (confirming = true)}>
      <span class="way-icon danger"><Icon name="trash" size={16} /></span>
      <span class="way-text">
        <strong>Start over with an empty vault</strong>
        <span>Everything in the vault is lost.</span>
      </span>
    </button>
  </div>

  <button class="link center" type="button" onclick={onCancel}>Back to master password</button>
{:else}
  <h1>Start over with an empty vault?</h1>
  <p class="lead">You'll choose a new master password and begin with nothing saved.</p>

  <ul class="facts">
    <li>Every password, key and note in this vault will be gone.</li>
    <li>
      The old vault stays on this device for 30 days, still locked, in case you remember the password. Then it's deleted.
    </li>
    <li>{again}</li>
  </ul>

  <form class="form" onsubmit={startOver}>
    <label class="field">
      <span>Type {WORD} to confirm</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="input mono"
        bind:value={typed}
        autocomplete="off"
        autocapitalize="characters"
        spellcheck="false"
        disabled={busy}
        autofocus
      />
    </label>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn danger solid submit" type="submit" disabled={busy || typed.trim().toUpperCase() !== WORD}>
      {busy ? "Starting over…" : "Start over"}
    </button>
  </form>
  <button class="link center" type="button" onclick={() => ((confirming = false), (typed = ""), (error = null))} disabled={busy}>
    Back
  </button>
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
  .ways,
  .form {
    display: grid;
    gap: 10px;
  }
  .form {
    gap: 14px;
  }
  .way {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface-2);
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
  }
  .way:hover {
    border-color: var(--accent);
  }
  .way-icon {
    flex: none;
    width: 34px;
    height: 34px;
    display: grid;
    place-items: center;
    border-radius: 50%;
  }
  .way-icon.ok {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .way-icon.danger {
    background: color-mix(in srgb, var(--danger) 14%, transparent);
    color: var(--danger);
  }
  .way-text {
    min-width: 0;
    display: grid;
    gap: 1px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .way-text strong {
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .facts {
    display: grid;
    gap: 6px;
    margin: 0;
    padding: 10px 12px 10px 28px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--text);
    font-size: 13px;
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
  }
  @media (max-width: 719.98px) {
    h1 {
      font-size: 23px;
    }
    .lead {
      font-size: 14.5px;
    }
    .way-text {
      font-size: 13.5px;
    }
    .way-text strong {
      font-size: 15px;
    }
    .facts {
      font-size: 14px;
    }
    .submit {
      height: 50px;
      font-size: 15px;
    }
  }
</style>
