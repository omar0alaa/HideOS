<script lang="ts">
  import { api } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import EmergencyKit from "./EmergencyKit.svelte";
  import Icon from "./Icon.svelte";

  /**
   * Right after the master password was typed (a new vault, or one without
   * a recovery code): offers the code that can replace a forgotten password.
   * Lives inside the unlock card.
   */
  let {
    password,
    path,
    onDone,
  }: {
    /** The master password just used; making the code asks for it. */
    password: string;
    path: string;
    /** `saved` is false for "Not now". */
    onDone: (saved: boolean) => void;
  } = $props();

  let code = $state<string | null>(null);
  let stored = $state(false);
  let kit = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);

  async function make() {
    busy = true;
    error = null;
    try {
      code = await api.recoveryEnable(password);
    } catch (err) {
      error = (err as Error).message;
    } finally {
      busy = false;
    }
  }

  async function copy() {
    if (!code) return;
    try {
      await api.copyText(code);
      toast("Recovery code copied");
    } catch (err) {
      toast((err as Error).message, "error");
    }
  }
</script>

{#if code && kit}
  <EmergencyKit {code} {path} onClose={() => (kit = false)} />
{/if}

{#if !code}
  <h1>Save a recovery code</h1>
  <p class="lead">
    If you ever forget your master password, this code lets you choose a new one and keep everything. Without it, the only
    way forward is an empty vault.
  </p>
  {#if error}<p class="error-text center" role="alert">{error}</p>{/if}
  <div class="buttons">
    <button class="btn primary big" type="button" onclick={make} disabled={busy}>
      <Icon name="key-round" size={16} />
      {busy ? "Making it…" : "Get my recovery code"}
    </button>
    <button class="btn ghost big" type="button" onclick={() => onDone(false)} disabled={busy}>Not now</button>
  </div>
{:else}
  <h1>Your recovery code</h1>
  <p class="lead">Print the emergency kit or write the code down, and keep it away from this device.</p>
  <div class="code-box">
    <span class="code mono">{code}</span>
    <button class="icon-btn" type="button" onclick={copy} title="Copy" aria-label="Copy recovery code"><Icon name="copy" /></button>
  </div>
  <button class="btn big" type="button" onclick={() => (kit = true)}><Icon name="file" size={15} /> Print emergency kit</button>
  <label class="check">
    <input type="checkbox" bind:checked={stored} />
    <span>I've stored it somewhere safe</span>
  </label>
  <button class="btn primary big" type="button" onclick={() => onDone(true)} disabled={!stored}>Continue</button>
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
  .buttons {
    display: grid;
    gap: 8px;
  }
  .error-text {
    margin: 0;
  }
  .center {
    text-align: center;
  }
  .code-box {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 14px 10px 14px 16px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .code {
    flex: 1;
    font-size: 16px;
    font-weight: 600;
    letter-spacing: 0.02em;
    overflow-wrap: anywhere;
    user-select: all;
  }
  .check {
    font-weight: 500;
  }
  @media (max-width: 719.98px) {
    h1 {
      font-size: 23px;
    }
    .lead {
      font-size: 14.5px;
    }
  }
</style>
