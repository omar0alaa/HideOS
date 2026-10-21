<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { api, ApiError, type PairPreview, type PairResult } from "$lib/api";
  import { CameraDenied, canScan, openAppSettings, scanQrCode } from "$lib/scan.svelte";
  import Icon from "./Icon.svelte";

  /**
   * Pairs this phone with HideOS on a PC: scan (or paste) the QR code the PC
   * shows, compare the fingerprint words, wait for "Pair" on the PC, then
   * (with no vault yet) choose this phone's master password.
   */
  let {
    setup = false,
    onCancel,
    onFinished,
  }: {
    /** No vault on the phone yet: the first screen after install. */
    setup?: boolean;
    /** Leaves the flow; omitted when there's nowhere to go back to. */
    onCancel?: () => void;
    /** "Done" on the last screen. The vault is unlocked by then. */
    onFinished: (result: PairResult) => void;
  } = $props();

  type Step =
    | { name: "start" }
    | { name: "preview"; uri: string; preview: PairPreview }
    | { name: "waiting"; preview: PairPreview }
    | { name: "password"; result: PairResult }
    | { name: "done"; result: PairResult };

  let step = $state<Step>({ name: "start" });
  let error = $state<string | null>(null);
  let cameraDenied = $state(false);
  let busy = $state(false);
  let pasting = $state(!canScan());
  let pasted = $state("");
  let pasteEl = $state<HTMLTextAreaElement>();
  /** Bumped when the user gives up waiting, so a late answer is ignored. */
  let attempt = 0;
  /** A vault received from the PC that hasn't been saved with a password yet. */
  let holding = false;

  let password = $state("");
  let confirm = $state("");
  let show = $state(false);
  const tooShort = $derived(password.length > 0 && password.length < 8);
  const mismatch = $derived(confirm.length > 0 && confirm !== password);
  const canFinish = $derived(!busy && password.length >= 8 && confirm === password);

  const camera = canScan();

  onDestroy(() => {
    attempt++;
    if (holding) api.phonePairAbandon().catch(() => {});
  });

  async function scan() {
    error = null;
    cameraDenied = false;
    busy = true;
    try {
      const content = await scanQrCode("pair");
      if (content !== null) await preview(content);
    } catch (e) {
      if (e instanceof CameraDenied) cameraDenied = true;
      error = (e as Error).message;
      pasting = true;
    } finally {
      busy = false;
    }
  }

  async function showPaste() {
    pasting = true;
    await tick();
    pasteEl?.focus();
  }

  async function preview(uri: string) {
    error = null;
    busy = true;
    try {
      const p = await api.phonePairPreview(uri.trim());
      step = { name: "preview", uri: uri.trim(), preview: p };
    } catch (e) {
      error = (e as Error).message;
    } finally {
      busy = false;
    }
  }

  async function pair(uri: string, p: PairPreview) {
    error = null;
    const mine = ++attempt;
    step = { name: "waiting", preview: p };
    try {
      const result = await api.phonePair(uri);
      if (mine !== attempt) {
        // The user stopped waiting; don't keep a vault nobody will name a password for.
        if (result.needsPassword) api.phonePairAbandon().catch(() => {});
        return;
      }
      if (result.needsPassword) {
        holding = true;
        step = { name: "password", result };
      } else {
        step = { name: "done", result };
      }
    } catch (e) {
      if (mine !== attempt) return;
      error = (e as Error).message;
      step = { name: "start" };
    }
  }

  function stopWaiting() {
    attempt++;
    step = { name: "start" };
  }

  async function backOutOfPassword() {
    holding = false;
    await api.phonePairAbandon().catch(() => {});
    password = confirm = "";
    step = { name: "start" };
  }

  async function finish(e: SubmitEvent) {
    e.preventDefault();
    if (step.name !== "password" || !canFinish) return;
    const result = step.result;
    busy = true;
    error = null;
    try {
      await api.phonePairFinish(password);
      holding = false;
      password = confirm = "";
      step = { name: "done", result };
    } catch (err) {
      error = err instanceof ApiError ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  const items = (n: number) => `${n} item${n === 1 ? "" : "s"}`;
</script>

{#snippet words(label: string, sub: string, list: string[])}
  <div class="fp">
    <span class="fp-label">{label} <span class="fp-sub">{sub}</span></span>
    <span class="fp-words">
      {#each list as w, i (i)}<span class="word mono">{w}</span>{/each}
    </span>
  </div>
{/snippet}

<div class="pair">
  {#if step.name === "start"}
    <ol class="steps">
      <li>
        <span class="n">1</span>
        <span>On your PC, open HideOS and go to <strong>Settings › Devices › Pair a phone</strong>.</span>
      </li>
      <li>
        <span class="n">2</span>
        <span>{camera ? "Scan the QR code it shows with this phone." : "Copy the pairing code it shows and paste it here."}</span>
      </li>
      <li>
        <span class="n">3</span>
        <span>Check that both screens show the same words, then choose Pair on the PC.</span>
      </li>
    </ol>
    <p class="note">Both devices need to be on the same Wi-Fi. Nothing goes through the internet.</p>

    {#if error}
      <p class="error" role="alert"><Icon name="alert" size={14} /> {error}</p>
      {#if cameraDenied}
        <button class="link" type="button" onclick={() => openAppSettings()}>Open Android settings</button>
      {/if}
    {/if}

    {#if camera}
      <button class="btn primary big wide" type="button" onclick={scan} disabled={busy}>
        <Icon name="qr" size={17} />
        {busy && !pasting ? "Opening the camera…" : "Scan QR code"}
      </button>
    {/if}

    {#if pasting}
      <form
        class="paste"
        onsubmit={(e) => {
          e.preventDefault();
          if (pasted.trim()) preview(pasted);
        }}
      >
        <label class="field">
          <span>Pairing code</span>
          <textarea
            bind:this={pasteEl}
            class="input mono"
            rows="3"
            bind:value={pasted}
            placeholder="hideos-pair:1?h=…"
            spellcheck="false"
            autocomplete="off"
          ></textarea>
        </label>
        <button class="btn wide" class:primary={!camera} type="submit" disabled={busy || !pasted.trim()}>
          {busy ? "Reading…" : "Continue"}
        </button>
      </form>
    {:else}
      <button class="link center" type="button" onclick={showPaste}>Paste the code instead</button>
    {/if}

    {#if onCancel}
      <button class="btn ghost wide" type="button" onclick={onCancel}>
        {setup ? "Back" : "Cancel"}
      </button>
    {/if}
  {:else if step.name === "preview"}
    {@const p = step.preview}
    {@const uri = step.uri}
    <div class="pc">
      <span class="tile raised round lg"><Icon name="monitor" size={20} /></span>
      <span class="pc-text">
        <strong>{p.desktopName}</strong>
        <span class="mono">{p.address}</span>
      </span>
    </div>
    <p class="lead">Check that your PC shows these same words. If they're different, don't pair.</p>
    <div class="fps">
      {@render words("This PC", p.desktopName, p.desktopFingerprint)}
      {@render words("This phone", p.phoneName, p.phoneFingerprint)}
    </div>
    {#if error}<p class="error" role="alert"><Icon name="alert" size={14} /> {error}</p>{/if}
    <div class="buttons">
      <button class="btn big" type="button" onclick={() => (step = { name: "start" })}>Cancel</button>
      <button class="btn primary big" type="button" onclick={() => pair(uri, p)}>Pair</button>
    </div>
  {:else if step.name === "waiting"}
    {@const p = step.preview}
    <div class="wait">
      <span class="spinner" aria-hidden="true"></span>
      <p class="wait-title" role="status">Confirm on your PC…</p>
      <p class="lead">
        {p.desktopName} is asking whether to pair with {p.phoneName}. Choose <strong>Pair</strong> there. This can take a
        couple of minutes.
      </p>
      <div class="fps">
        {@render words("This PC", p.desktopName, p.desktopFingerprint)}
        {@render words("This phone", p.phoneName, p.phoneFingerprint)}
      </div>
    </div>
    <button class="btn big wide" type="button" onclick={stopWaiting}>Cancel</button>
  {:else if step.name === "password"}
    {@const r = step.result}
    <div class="ok-line">
      <span class="tile raised round" style:--c="var(--ok)"><Icon name="check" size={16} /></span>
      <span>Paired with {r.desktopName}. {items(r.received)} are ready to save on this phone.</span>
    </div>
    <form class="pwform" onsubmit={finish}>
      <p class="pw-title">Choose a master password for this phone</p>
      <p class="note">Using the same one as on your PC is easiest. It encrypts this phone's copy of your vault and can't be recovered.</p>
      <label class="field">
        <span>Master password</span>
        <div class="pw">
          <input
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
      {#if error}<p class="error" role="alert"><Icon name="alert" size={14} /> {error}</p>{/if}
      <button class="btn primary big wide" type="submit" disabled={!canFinish}>
        {busy ? "Saving…" : "Save and open my vault"}
      </button>
      <button class="btn ghost wide" type="button" onclick={backOutOfPassword} disabled={busy}>Cancel</button>
    </form>
  {:else}
    {@const r = step.result}
    <div class="done">
      <span class="tile raised round lg" style:--c={r.syncError ? "var(--warn)" : "var(--ok)"}>
        <Icon name={r.syncError ? "alert" : "check"} size={22} />
      </span>
      {#if r.syncError}
        <p class="wait-title">Paired with {r.desktopName}</p>
        <p class="lead">The first sync didn't finish: {r.syncError} It will sync automatically.</p>
      {:else}
        <p class="wait-title">Synced {items(r.received)} from {r.desktopName}</p>
        <p class="lead">From now on this phone and your PC sync by themselves when they're on the same Wi-Fi.</p>
      {/if}
    </div>
    <button class="btn primary big wide" type="button" onclick={() => onFinished(r)}>
      {setup ? "Open my vault" : "Done"}
    </button>
  {/if}
</div>

<style>
  .pair {
    display: grid;
    gap: 14px;
  }
  .steps {
    display: grid;
    gap: 12px;
    margin: 0;
    padding: 0;
    list-style: none;
    color: var(--text-2);
    font-size: 14px;
  }
  .steps li {
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }
  .n {
    flex: none;
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    border-radius: 50%;
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 13px;
    font-weight: 700;
  }
  .steps strong {
    color: var(--text);
    font-weight: 600;
  }
  .note {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .lead {
    margin: 0;
    color: var(--text-2);
    font-size: 13.5px;
  }
  .error {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    margin: 0;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--danger-soft);
    color: var(--danger);
    font-size: 13px;
  }
  .error :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .error-text {
    margin: 0;
  }
  .wide {
    width: 100%;
  }
  .center {
    justify-self: center;
  }
  .paste {
    display: grid;
    gap: 10px;
  }
  .paste textarea {
    min-height: 0;
    resize: none;
    font-size: 13px;
    overflow-wrap: anywhere;
  }

  .pc {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .pc-text {
    display: grid;
    min-width: 0;
  }
  .pc-text strong {
    font-size: 16px;
  }
  .pc-text .mono {
    color: var(--muted);
    font-size: 12.5px;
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
    color: var(--text);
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
    border-radius: 8px;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
    text-align: center;
    overflow-wrap: anywhere;
  }
  .buttons {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .wait,
  .done {
    display: grid;
    justify-items: center;
    gap: 10px;
    text-align: center;
  }
  .wait .fps {
    width: 100%;
    margin-top: 6px;
    text-align: left;
  }
  .wait-title {
    margin: 4px 0 0;
    font-size: 17px;
    font-weight: 650;
  }
  .spinner {
    width: 40px;
    height: 40px;
    border-radius: 50%;
    border: 3px solid var(--accent-soft);
    border-top-color: var(--accent);
    animation: spin 0.9s linear infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }

  .ok-line {
    display: flex;
    align-items: center;
    gap: 10px;
    color: var(--text-2);
    font-size: 13.5px;
  }
  .pwform {
    display: grid;
    gap: 12px;
  }
  .pw-title {
    margin: 4px 0 0;
    font-size: 16px;
    font-weight: 650;
  }
  .pw {
    position: relative;
  }
  .pw .input {
    padding-right: 48px;
  }
  .pw .icon-btn {
    position: absolute;
    right: 2px;
    top: 50%;
    transform: translateY(-50%);
  }
</style>
