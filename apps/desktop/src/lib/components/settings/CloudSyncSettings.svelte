<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, relativeTime, type CloudStatus, type PickedFolder } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import Modal from "../Modal.svelte";

  /**
   * Settings → Devices → Cloud folder: keep two PCs in step through a folder
   * the user's cloud app syncs. Set up (the first PC), join (the others), and
   * once linked: how syncing goes, Sync now, Show passphrase, Stop.
   */
  let { onError }: { onError: (e: unknown) => void } = $props();

  let status = $state<CloudStatus | null>(null);
  let busy = $state<string | null>(null);
  // Re-render "synced 2 minutes ago" now and then; nothing is fetched.
  let tick = $state(0);

  /** The setup or join dialog. */
  let flow = $state<{ mode: "setup" | "join"; folder: PickedFolder } | null>(null);
  let generated = $state("");
  let own = $state(false);
  let typed = $state("");
  let saved = $state(false);
  let joinPass = $state("");
  let flowError = $state<string | null>(null);

  let reveal = $state<{ password: string; passphrase: string | null; error: string | null } | null>(null);
  let confirmStop = $state(false);
  let newPass = $state("");

  const min = $derived(status?.minPassphraseChars ?? 12);
  const chosen = $derived(own ? typed.trim() : generated);

  /**
   * A rough guess from length and the kinds of characters used. The file can
   * be attacked offline for years, so the bar is set high: seven random words
   * are about 90 bits.
   */
  const strength = $derived.by(() => {
    const s = typed.trim();
    const pool =
      (/[a-z]/.test(s) ? 26 : 0) + (/[A-Z]/.test(s) ? 26 : 0) + (/[0-9]/.test(s) ? 10 : 0) + (/[^a-zA-Z0-9]/.test(s) ? 33 : 0);
    const bits = s.length && pool ? s.length * Math.log2(pool) : 0;
    if (s.length < min) return { bits, label: `At least ${min} characters`, tone: "danger" };
    if (bits < 72) return { bits, label: "Weak", tone: "danger" };
    if (bits < 96) return { bits, label: "Fair", tone: "warn" };
    return { bits, label: "Strong", tone: "ok" };
  });

  const canSetup = $derived(saved && chosen.length >= min && busy !== "setup");

  const lastSynced = $derived((void tick, status?.lastSyncedAt ? relativeTime(status.lastSyncedAt) : null));
  const lastChangeAt = $derived((void tick, status?.lastChangeAt ? relativeTime(status.lastChangeAt) : null));
  const problem = $derived(
    status &&
      !["off", "waiting", "ok"].includes(status.state) &&
      !(status.syncing && ["unreadable", "busy"].includes(status.state)),
  );

  onMount(() => {
    api.cloudStatus().then((s) => (status = s)).catch(onError);
    const off = api.onCloudSyncStatus((s) => (status = s));
    const t = setInterval(() => tick++, 30_000);
    return () => {
      off();
      clearInterval(t);
    };
  });

  function fail(err: unknown) {
    if (err instanceof ApiError && err.kind === "locked") onError(err);
    else toast((err as Error).message, "error");
  }

  async function pick() {
    busy = "pick";
    try {
      const folder = await api.cloudPickFolder();
      if (!folder) return;
      flowError = null;
      saved = false;
      own = false;
      typed = "";
      joinPass = "";
      if (folder.hasFile) {
        flow = { mode: "join", folder };
      } else {
        generated = await api.cloudGeneratePassphrase();
        flow = { mode: "setup", folder };
      }
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function regenerate() {
    try {
      generated = await api.cloudGeneratePassphrase();
      saved = false;
    } catch (err) {
      fail(err);
    }
  }

  async function copy(value: string) {
    try {
      await api.copyText(value);
      toast("Passphrase copied");
    } catch (err) {
      fail(err);
    }
  }

  function closeFlow() {
    if (busy === "setup" || busy === "join") return;
    flow = null;
    generated = "";
    typed = "";
    joinPass = "";
  }

  async function setup(e: SubmitEvent) {
    e.preventDefault();
    if (!flow || !canSetup) return;
    busy = "setup";
    flowError = null;
    try {
      status = await api.cloudSetup(flow.folder.path, chosen);
      flow = null;
      generated = "";
      typed = "";
      toast("This PC now syncs through the folder");
    } catch (err) {
      if (err instanceof ApiError && err.kind === "locked") onError(err);
      else flowError = (err as Error).message;
    } finally {
      busy = null;
    }
  }

  async function join(e: SubmitEvent) {
    e.preventDefault();
    if (!flow || !joinPass.trim() || busy === "join") return;
    busy = "join";
    flowError = null;
    try {
      status = await api.cloudJoin(flow.folder.path, joinPass);
      flow = null;
      joinPass = "";
      toast(status.lastChange?.startsWith("Joined") ? "Joined. If phones sync with this PC, pair them again." : "Joined");
    } catch (err) {
      if (err instanceof ApiError && err.kind === "locked") onError(err);
      else flowError = (err as Error).message;
    } finally {
      busy = null;
    }
  }

  async function syncNow() {
    busy = "sync";
    try {
      status = await api.cloudSyncNow();
      if (status.state === "ok") toast("Synced");
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function recreate() {
    busy = "recreate";
    try {
      status = await api.cloudRecreate();
      toast("Made the sync file again");
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function tryPassphrase(e: SubmitEvent) {
    e.preventDefault();
    if (!newPass.trim()) return;
    busy = "passphrase";
    try {
      status = await api.cloudSetPassphrase(newPass);
      newPass = "";
      toast("Synced with the new passphrase");
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function showPassphrase(e: SubmitEvent) {
    e.preventDefault();
    if (!reveal || !reveal.password || busy === "reveal") return;
    busy = "reveal";
    try {
      const passphrase = await api.cloudShowPassphrase(reveal.password);
      reveal = { password: "", passphrase, error: null };
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") reveal = { ...reveal, error: "That's not the master password." };
      else if (err instanceof ApiError && err.kind !== "locked") reveal = { ...reveal, error: err.message };
      else {
        reveal = null;
        onError(err);
      }
    } finally {
      busy = null;
    }
  }

  async function stop() {
    confirmStop = false;
    busy = "stop";
    try {
      status = await api.cloudStop();
      toast("This PC no longer syncs through the folder");
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }
</script>

{#if status}
  <div class="cloud">
    <header class="sub-head">
      <div>
        <h3 class="card-title">Cloud folder</h3>
        <p class="card-hint">
          Keep this PC in step with your other PCs, wherever they are, through a folder your cloud app syncs: OneDrive,
          Google Drive, Dropbox or Syncthing. HideOS keeps one encrypted file there, locked with its own passphrase.
        </p>
      </div>
      {#if status.configured}
        <button class="btn primary pill small" onclick={syncNow} disabled={busy === "sync" || status.syncing}>
          <Icon name="refresh" size={14} />
          {status.syncing || busy === "sync" ? "Syncing…" : "Sync now"}
        </button>
      {:else}
        <button class="btn primary pill small" onclick={pick} disabled={busy === "pick"}>
          <Icon name="archive" size={14} />
          {busy === "pick" ? "Choosing…" : "Choose a folder"}
        </button>
      {/if}
    </header>

    {#if !status.configured}
      <p class="empty">
        Not set up. Choose a folder your cloud app syncs. On your first PC this makes the sync file; on the others, choose
        the same folder and enter its passphrase.
      </p>
    {:else}
      <div class="linked">
        <span class="tile raised round"><Icon name="refresh" size={16} /></span>
        <span class="linked-text">
          <strong class="mono path">{status.folder}</strong>
          <span>
            {#if status.syncing}
              Syncing…
            {:else if status.state === "ok"}
              <span class="dot ok"></span>Synced {lastSynced}
            {:else if status.state === "waiting"}
              Not synced yet
            {:else if lastSynced}
              Last synced {lastSynced}
            {:else}
              Not synced yet
            {/if}
          </span>
          {#if status.lastChange}
            <span class="change">{status.lastChange} <span class="muted">{lastChangeAt}</span></span>
          {/if}
        </span>
      </div>

      {#if problem && status.message}
        <div class="warning" class:danger={["wrong_passphrase", "different_vault", "refused"].includes(status.state)}>
          <Icon name="alert" size={14} />
          <div class="warning-body">
            <span>{status.message}</span>
            {#if status.state === "wrong_passphrase"}
              <form class="inline" onsubmit={tryPassphrase}>
                <input
                  class="input mono"
                  type="password"
                  aria-label="New passphrase"
                  placeholder="New passphrase"
                  autocomplete="off"
                  bind:value={newPass}
                />
                <button class="btn small pill primary" type="submit" disabled={!newPass.trim() || busy === "passphrase"}>
                  {busy === "passphrase" ? "Trying…" : "Try it"}
                </button>
              </form>
            {:else if status.state === "file_missing"}
              <div class="inline">
                <button class="btn small pill" onclick={recreate} disabled={busy === "recreate"}>
                  {busy === "recreate" ? "Making it…" : "Make it again"}
                </button>
              </div>
            {/if}
          </div>
        </div>
      {/if}

      <div class="actions">
        <button class="btn small pill" onclick={() => (reveal = { password: "", passphrase: null, error: null })}>
          <Icon name="key" size={14} /> Show passphrase
        </button>
        <button class="btn small pill danger" onclick={() => (confirmStop = true)} disabled={busy === "stop"}>
          Stop using this folder
        </button>
      </div>
    {/if}
  </div>
{:else}
  <p class="card-hint">Loading…</p>
{/if}

{#if flow?.mode === "setup"}
  <Modal title="Sync through this folder" onClose={closeFlow} width={500}>
    <form id="cloud-setup" class="form" onsubmit={setup}>
      <p class="folder"><Icon name="archive" size={14} /><span class="mono">{flow.folder.path}</span></p>
      <p class="intro">
        HideOS puts <strong class="mono">{status?.fileName}</strong> in this folder. It's encrypted with a passphrase of
        its own, not your master password. Anyone with the file and the passphrase can read your vault, so keep the
        passphrase somewhere safe outside HideOS. You'll need it on your other PCs.
      </p>
      <div class="choices" role="radiogroup" aria-label="Passphrase">
        <label class="choice" class:on={!own}>
          <input type="radio" name="pass" checked={!own} onchange={() => ((own = false), (saved = false))} />
          <span>
            <strong>Use this passphrase</strong>
            <small>Seven random words. Recommended.</small>
          </span>
        </label>
        {#if !own}
          <div class="passphrase">
            <span class="mono value">{generated}</span>
            <button class="icon-btn" type="button" title="Copy" onclick={() => copy(generated)}><Icon name="copy" /></button>
            <button class="icon-btn" type="button" title="New words" onclick={regenerate}><Icon name="refresh" /></button>
          </div>
        {/if}
        <label class="choice" class:on={own}>
          <input type="radio" name="pass" checked={own} onchange={() => ((own = true), (saved = false))} />
          <span>
            <strong>Type my own</strong>
            <small>At least {min} characters. Longer is stronger.</small>
          </span>
        </label>
        {#if own}
          <div class="own">
            <!-- svelte-ignore a11y_autofocus -->
            <input
              class="input mono"
              type="text"
              aria-label="Passphrase"
              autocomplete="off"
              spellcheck="false"
              bind:value={typed}
              autofocus
            />
            <div class="strength">
              <div class="bar"><div class="fill {strength.tone}" style:width="{Math.min(100, (strength.bits / 128) * 100)}%"></div></div>
              <span class={strength.tone}>{strength.label}</span>
            </div>
          </div>
        {/if}
      </div>
      <label class="check saved">
        <input type="checkbox" bind:checked={saved} disabled={chosen.length < min} />
        I've saved the passphrase somewhere safe
      </label>
      {#if flowError}<p class="error-text" role="alert">{flowError}</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" type="button" onclick={closeFlow} disabled={busy === "setup"}>Cancel</button>
      <button class="btn primary" type="submit" form="cloud-setup" disabled={!canSetup}>
        {busy === "setup" ? "Setting up…" : "Set up"}
      </button>
    {/snippet}
  </Modal>
{/if}

{#if flow?.mode === "join"}
  <Modal title="Join this folder" onClose={closeFlow} width={480}>
    <form id="cloud-join" class="form" onsubmit={join}>
      <p class="folder"><Icon name="archive" size={14} /><span class="mono">{flow.folder.path}</span></p>
      <p class="intro">
        This folder already has a HideOS sync file. Enter its passphrase. On a PC that already syncs, it's under Settings ›
        Devices › Show passphrase.
      </p>
      <label class="field">
        <span>Passphrase</span>
        <!-- svelte-ignore a11y_autofocus -->
        <input
          class="input mono"
          type="password"
          autocomplete="off"
          bind:value={joinPass}
          aria-invalid={!!flowError}
          autofocus
        />
      </label>
      <p class="note">Entries on this PC and in the file are combined, and both stay in step from then on.</p>
      {#if flowError}<p class="error-text" role="alert">{flowError}</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" type="button" onclick={closeFlow} disabled={busy === "join"}>Cancel</button>
      <button class="btn primary" type="submit" form="cloud-join" disabled={!joinPass.trim() || busy === "join"}>
        {busy === "join" ? "Joining…" : "Join"}
      </button>
    {/snippet}
  </Modal>
{/if}

{#if reveal}
  <Modal title="Cloud folder passphrase" onClose={() => busy !== "reveal" && (reveal = null)} width={460}>
    {#if reveal.passphrase === null}
      <form id="cloud-reveal" class="form" onsubmit={showPassphrase}>
        <p class="intro">Enter your master password to see the passphrase of the sync file.</p>
        <label class="field">
          <span>Master password</span>
          <!-- svelte-ignore a11y_autofocus -->
          <input
            class="input mono"
            type="password"
            autocomplete="current-password"
            bind:value={reveal.password}
            aria-invalid={!!reveal.error}
            autofocus
          />
        </label>
        {#if reveal.error}<p class="error-text" role="alert">{reveal.error}</p>{/if}
      </form>
    {:else}
      <div class="form">
        <div class="passphrase">
          <span class="mono value">{reveal.passphrase}</span>
          <button class="icon-btn" type="button" title="Copy" onclick={() => copy(reveal?.passphrase ?? "")}><Icon name="copy" /></button>
        </div>
        <p class="note">
          To add another PC: open HideOS there, go to Settings › Devices › Cloud folder, choose the same folder and enter
          this passphrase.
        </p>
      </div>
    {/if}
    {#snippet footer()}
      {#if reveal?.passphrase === null}
        <button class="btn" type="button" onclick={() => (reveal = null)} disabled={busy === "reveal"}>Cancel</button>
        <button class="btn primary" type="submit" form="cloud-reveal" disabled={!reveal?.password || busy === "reveal"}>
          {busy === "reveal" ? "Checking…" : "Show"}
        </button>
      {:else}
        <span class="spacer"></span>
        <button class="btn pill" type="button" onclick={() => (reveal = null)}>Done</button>
      {/if}
    {/snippet}
  </Modal>
{/if}

{#if confirmStop}
  <Modal title="Stop using this folder?" onClose={() => (confirmStop = false)} width={440}>
    <p class="intro">
      This PC stops syncing through the folder and forgets its passphrase. <strong class="mono">{status?.fileName}</strong>
      stays in the folder, so your other PCs keep syncing; delete it yourself once no PC uses it.
    </p>
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => (confirmStop = false)}>Cancel</button>
      <button class="btn danger solid" type="button" onclick={stop}>Stop using it</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .cloud {
    display: grid;
    gap: 12px;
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
  .empty {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .linked {
    display: flex;
    align-items: flex-start;
    gap: 12px;
  }
  .linked .tile {
    flex: none;
  }
  .linked-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 2px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .path {
    color: var(--text);
    font-size: 13px;
    font-weight: 600;
    overflow-wrap: anywhere;
  }
  .change {
    color: var(--text-2);
  }
  .muted {
    color: var(--muted);
  }
  .dot {
    display: inline-block;
    width: 7px;
    height: 7px;
    margin-right: 6px;
    border-radius: 50%;
    vertical-align: 1px;
  }
  .dot.ok {
    background: var(--ok);
  }
  .warning {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }
  .warning.danger {
    background: var(--danger-soft);
    color: var(--danger);
  }
  .warning > :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .warning-body {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 8px;
  }
  .inline {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
  .inline .input {
    flex: 1;
    min-width: 160px;
    min-height: 32px;
    padding: 5px 10px;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .form {
    display: grid;
    gap: 12px;
  }
  .intro,
  .note {
    margin: 0;
    color: var(--text-2);
  }
  .note {
    color: var(--muted);
    font-size: 12.5px;
  }
  .folder {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    color: var(--text-2);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }
  .folder :global(svg) {
    flex: none;
  }
  .choices {
    display: grid;
    gap: 8px;
  }
  .choice {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    cursor: pointer;
    transition:
      border-color var(--speed) var(--ease),
      background var(--speed) var(--ease);
  }
  .choice.on {
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    background: var(--accent-soft);
  }
  .choice input {
    flex: none;
    width: 16px;
    height: 16px;
    margin: 2px 0 0;
    accent-color: var(--accent);
  }
  .choice span {
    display: grid;
    gap: 2px;
  }
  .choice strong {
    font-weight: 600;
  }
  .choice small {
    color: var(--muted);
    font-size: 12.5px;
  }
  .passphrase {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 10px 10px 10px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .passphrase .value {
    flex: 1;
    min-width: 0;
    font-size: 15px;
    overflow-wrap: anywhere;
  }
  .own {
    display: grid;
    gap: 8px;
  }
  .strength {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 12px;
    font-weight: 600;
  }
  .bar {
    flex: 1;
    height: 5px;
    border-radius: 9px;
    background: var(--surface-2);
    overflow: hidden;
  }
  .fill {
    height: 100%;
    border-radius: 9px;
    transition: width 0.2s;
  }
  .fill.danger {
    background: var(--danger);
  }
  .fill.warn {
    background: var(--warn);
  }
  .fill.ok {
    background: var(--ok);
  }
  span.danger {
    color: var(--danger);
  }
  span.warn {
    color: var(--warn);
  }
  span.ok {
    color: var(--ok);
  }
  .saved {
    font-weight: 600;
  }
  .error-text {
    margin: 0;
  }
  .spacer {
    flex: 1;
  }
</style>
