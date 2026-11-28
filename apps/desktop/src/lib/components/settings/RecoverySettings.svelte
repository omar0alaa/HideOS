<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import EmergencyKit from "../EmergencyKit.svelte";
  import Icon from "../Icon.svelte";
  import Modal from "../Modal.svelte";

  /**
   * The recovery code: set it up, show it again, replace it or turn it off.
   * Each asks for the master password. A new code is shown once, with the
   * emergency kit, and can't be closed until the user says it's stored.
   */
  let { path, onError }: { path: string; onError: (e: unknown) => void } = $props();

  type Ask = "setup" | "show" | "replace" | "off";
  const ASK: Record<Ask, { title: string; intro: string; button: string; busy: string }> = {
    setup: {
      title: "Set up a recovery code",
      intro: "You'll see the code once. Print it or write it down, and keep it away from this computer.",
      button: "Show my code",
      busy: "Making it…",
    },
    show: {
      title: "Show the recovery code",
      intro: "Make sure nobody can see your screen.",
      button: "Show",
      busy: "Checking…",
    },
    replace: {
      title: "Replace the recovery code",
      intro: "You get a new code and the old one stops working. Use this if someone may have seen it.",
      button: "Make a new code",
      busy: "Making it…",
    },
    off: {
      title: "Turn off the recovery code",
      intro: "Without it, a forgotten master password means everything in the vault is lost.",
      button: "Turn off",
      busy: "Turning off…",
    },
  };

  let on = $state<boolean | null>(null);
  let ask = $state<Ask | null>(null);
  let password = $state("");
  let busy = $state(false);
  let pwError = $state<string | null>(null);
  /** The code on screen, and whether it's new (then it must be confirmed stored). */
  let shown = $state<{ code: string; fresh: boolean } | null>(null);
  let stored = $state(false);
  let kit = $state(false);

  async function load() {
    try {
      on = await api.recoveryStatus();
    } catch (e) {
      onError(e);
    }
  }
  onMount(load);

  function open(a: Ask) {
    ask = a;
    password = "";
    pwError = null;
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const a = ask;
    if (!a || !password || busy) return;
    busy = true;
    pwError = null;
    try {
      if (a === "off") {
        await api.recoveryDisable(password);
        toast("Recovery code turned off");
      } else {
        const code = a === "show" ? await api.recoveryShow(password) : await api.recoveryEnable(password);
        shown = { code, fresh: a !== "show" };
        stored = false;
      }
      ask = null;
      password = "";
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") pwError = "That's not the master password.";
      else if (err instanceof ApiError && err.kind !== "locked") pwError = err.message;
      else {
        ask = null;
        onError(err);
      }
    } finally {
      busy = false;
    }
  }

  function closeCode() {
    if (shown?.fresh && !stored) return;
    shown = null;
  }

  async function copy() {
    if (!shown) return;
    try {
      await api.copyText(shown.code);
      toast("Recovery code copied");
    } catch (e) {
      onError(e);
    }
  }
</script>

<div class="setting">
  <span class="tile raised round"><Icon name="key-round" size={16} /></span>
  <span class="setting-text">
    {#if on === null}
      <strong>Recovery code</strong>
      <span>Checking…</span>
    {:else if on}
      <strong>Recovery code is set up</strong>
      <span>If you forget your master password, it lets you choose a new one. It keeps working after you change your password.</span>
    {:else}
      <strong>No recovery code</strong>
      <span>If you forget your master password, a recovery code lets you choose a new one. Without it, the vault can't be opened.</span>
    {/if}
  </span>
  {#if on === false}
    <button class="btn small pill" type="button" onclick={() => open("setup")}>Set up…</button>
  {:else if on}
    <span class="buttons">
      <button class="btn small pill" type="button" onclick={() => open("show")}>Show</button>
      <button class="btn small pill" type="button" onclick={() => open("replace")}>Replace</button>
      <button class="btn small pill danger" type="button" onclick={() => open("off")}>Turn off</button>
    </span>
  {/if}
</div>

{#if ask}
  {@const a = ASK[ask]}
  <Modal title={a.title} onClose={() => !busy && (ask = null)} width={440}>
    <form id="recovery-ask" class="form" onsubmit={submit}>
      <p class="intro">{a.intro}</p>
      <label class="field">
        <span>Master password</span>
        <!-- svelte-ignore a11y_autofocus -->
        <input
          class="input mono"
          type="password"
          bind:value={password}
          autocomplete="current-password"
          placeholder="Confirm it's you"
          aria-invalid={!!pwError}
          autofocus
        />
      </label>
      {#if pwError}<p class="error-text" role="alert">{pwError}</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => (ask = null)} disabled={busy}>Cancel</button>
      <button class={ask === "off" ? "btn danger solid" : "btn primary"} type="submit" form="recovery-ask" disabled={busy || !password}>
        {busy ? a.busy : a.button}
      </button>
    {/snippet}
  </Modal>
{/if}

{#if shown && kit}
  <EmergencyKit code={shown.code} {path} onClose={() => (kit = false)} />
{:else if shown}
  <Modal title={shown.fresh ? "Your recovery code" : "Recovery code"} onClose={closeCode} width={520}>
    <div class="form">
      <p class="intro">
        {shown.fresh
          ? "This is the only time HideOS shows it without asking for your master password. Print the emergency kit or write the code down."
          : "Anyone with this code and your vault file can set a new master password."}
      </p>
      <div class="code-box">
        <span class="code mono">{shown.code}</span>
        <button class="icon-btn" type="button" onclick={copy} title="Copy" aria-label="Copy recovery code"><Icon name="copy" /></button>
      </div>
      <button class="btn kit-btn" type="button" onclick={() => (kit = true)}><Icon name="file" size={15} /> Print emergency kit</button>
      {#if shown.fresh}
        <label class="check stored">
          <input type="checkbox" bind:checked={stored} />
          <span>I've stored it somewhere safe</span>
        </label>
      {/if}
    </div>
    {#snippet footer()}
      <button class="btn primary" type="button" onclick={closeCode} disabled={shown?.fresh && !stored}>Done</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .buttons {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    justify-content: flex-end;
  }
  .form {
    display: grid;
    gap: 12px;
  }
  .intro {
    margin: 0;
    color: var(--text-2);
  }
  .error-text {
    margin: 0;
  }
  .code-box {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 16px 12px 16px 18px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .code {
    flex: 1;
    font-size: 18px;
    font-weight: 600;
    letter-spacing: 0.02em;
    overflow-wrap: anywhere;
    user-select: all;
  }
  .kit-btn {
    justify-self: start;
  }
  .stored {
    margin-top: 2px;
    font-weight: 500;
  }
  @media (max-width: 719.98px) {
    .buttons {
      justify-content: stretch;
    }
    .buttons > .btn {
      flex: 1;
    }
    .code {
      font-size: 16px;
    }
    .kit-btn {
      justify-self: stretch;
    }
  }
</style>
