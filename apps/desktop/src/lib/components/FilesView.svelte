<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, type DecryptedFile, type EncryptedFile, type FileKeyMatch, type PickedFile } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";

  /**
   * Encrypt a file or folder, or open one again (desktop only). Rust picks,
   * reads and writes the files; this page sees paths, names and sizes, and a
   * password only if the user types one for the file.
   */
  let {
    decryptWith = null,
    onError,
    onOpenEntry,
    onEntriesChanged,
  }: {
    /** Started from a file key's "Decrypt a file with this key…": try it first. */
    decryptWith?: { id: string; title: string } | null;
    onError: (e: unknown) => void;
    onOpenEntry: (id: string) => void;
    /** A new file key was added. */
    onEntriesChanged: () => void;
  } = $props();

  let mode = $state<"encrypt" | "decrypt" | null>(null);

  // ---------------------------------------------------------------- progress
  let running = $state(false);
  let cancelling = $state(false);
  let progress = $state({ done: 0, total: 0 });
  const percent = $derived(progress.total ? Math.min(100, Math.round((progress.done / progress.total) * 100)) : 0);

  function cancel() {
    cancelling = true;
    api.fileCancel().catch(onError);
  }

  // ---------------------------------------------------------------- encrypt
  let source = $state<PickedFile | null>(null);
  let protect = $state<"vault" | "password">("vault");
  let pw = $state("");
  let pw2 = $state("");
  let showPw = $state(false);
  let target = $state<string | null>(null);
  let encError = $state<string | null>(null);
  let encrypted = $state<EncryptedFile | null>(null);

  const strength = $derived.by(() => {
    if (!pw) return null;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
    // Repeats add little: count each distinct character at most twice.
    const bits = Math.min(pw.length, new Set(pw).size * 2) * Math.log2(Math.max(pool, 2));
    if (bits < 45) return { bits, label: "Weak", tone: "danger" };
    if (bits < 70) return { bits, label: "Fair", tone: "warn" };
    if (bits < 100) return { bits, label: "Strong", tone: "ok" };
    return { bits, label: "Very strong", tone: "ok" };
  });
  const canEncrypt = $derived(
    !!source && !!target && !running && (protect === "vault" || (pw.length >= 8 && pw === pw2)),
  );

  function startEncrypt() {
    mode = "encrypt";
    source = null;
    target = null;
    encrypted = null;
    encError = null;
    pw = pw2 = "";
    protect = "vault";
  }

  async function pickSource(folder: boolean) {
    encError = null;
    try {
      const picked = await api.filePickSource(folder);
      if (!picked) return;
      source = picked;
      target = await api.fileDefaultTarget(picked.path);
    } catch (e) {
      onError(e);
    }
  }

  async function changeTarget() {
    if (!target) return;
    try {
      const picked = await api.filePickTarget(target);
      if (picked) target = picked;
    } catch (e) {
      onError(e);
    }
  }

  async function encrypt(e: SubmitEvent) {
    e.preventDefault();
    if (!canEncrypt || !source || !target) return;
    running = true;
    progress = { done: 0, total: source.size };
    encError = null;
    try {
      const result = await api.fileEncrypt(source.path, target, protect === "password" ? pw : null);
      if (!result) {
        toast("Stopped. Nothing was saved");
        return;
      }
      encrypted = result;
      pw = pw2 = "";
      if (result.entryId) onEntriesChanged();
    } catch (err) {
      if (err instanceof ApiError && err.kind !== "locked") encError = err.message;
      else onError(err);
    } finally {
      running = cancelling = false;
    }
  }

  // ---------------------------------------------------------------- decrypt
  let file = $state<PickedFile | null>(null);
  let prefer = $state<string | null>(null);
  let checking = $state(false);
  let match = $state<FileKeyMatch | null>(null);
  /** The vault's keys were tried on `file` (and none fit, unless `match`). */
  let keysTried = $state(false);
  let filePw = $state("");
  let showFilePw = $state(false);
  let passwordOk = $state(false);
  let folder = $state<string | null>(null);
  let decError = $state<string | null>(null);
  let decrypted = $state<DecryptedFile | null>(null);

  const needPassword = $derived(!!file && keysTried && !match);
  const canDecrypt = $derived(!!file && !!folder && !running && !checking && (!!match || passwordOk));

  function startDecrypt(preferId: string | null = null) {
    mode = "decrypt";
    prefer = preferId;
    file = null;
    match = null;
    keysTried = false;
    decrypted = null;
    decError = null;
    filePw = "";
    passwordOk = false;
  }

  async function pickFile() {
    decError = null;
    try {
      const picked = await api.filePickEncrypted();
      if (!picked) return;
      file = picked;
      // The backend only writes to folders it handed out, this one included.
      folder = picked.parent;
      match = null;
      keysTried = false;
      filePw = "";
      passwordOk = false;
      checking = true;
      match = await api.fileMatchKey(picked.path, prefer);
      keysTried = true;
    } catch (err) {
      if (err instanceof ApiError && err.kind !== "locked") decError = err.message;
      else onError(err);
    } finally {
      checking = false;
    }
  }

  async function checkPassword(e: SubmitEvent) {
    e.preventDefault();
    if (!file || !filePw || checking) return;
    checking = true;
    decError = null;
    try {
      await api.fileCheckPassword(file.path, filePw);
      passwordOk = true;
    } catch (err) {
      if (err instanceof ApiError && err.kind !== "locked") decError = err.message;
      else onError(err);
    } finally {
      checking = false;
    }
  }

  async function changeFolder() {
    try {
      const picked = await api.filePickFolder(folder);
      if (picked) folder = picked;
    } catch (e) {
      onError(e);
    }
  }

  async function decrypt() {
    if (!canDecrypt || !file || !folder) return;
    running = true;
    progress = { done: 0, total: file.size };
    decError = null;
    try {
      const result = await api.fileDecrypt(file.path, folder, match?.id ?? null, match ? null : filePw);
      if (!result) {
        toast("Stopped. Nothing was saved");
        return;
      }
      decrypted = result;
      filePw = "";
    } catch (err) {
      if (err instanceof ApiError && err.kind !== "locked") decError = err.message;
      else onError(err);
    } finally {
      running = cancelling = false;
    }
  }

  // ---------------------------------------------------------------- shared
  function reveal(path: string) {
    api.fileReveal(path).catch(onError);
  }

  function size(bytes: number) {
    const units = ["bytes", "KB", "MB", "GB", "TB"];
    let n = bytes;
    let u = 0;
    while (n >= 1024 && u < units.length - 1) {
      n /= 1024;
      u++;
    }
    return u === 0 ? `${n} ${n === 1 ? "byte" : "bytes"}` : `${n < 10 ? n.toFixed(1) : Math.round(n)} ${units[u]}`;
  }

  onMount(() => {
    const off = api.onFileProgress((p) => {
      if (running) progress = p;
    });
    if (decryptWith) {
      startDecrypt(decryptWith.id);
      pickFile();
    }
    return off;
  });
</script>

{#snippet progressBar(label: string)}
  <div class="progress" role="status">
    <div class="progress-top">
      <span>{cancelling ? "Stopping…" : label}</span>
      <span class="pct">{percent}%</span>
    </div>
    <div class="track"><div class="fill" style:width="{percent}%"></div></div>
    <div class="progress-foot">
      <span>{size(progress.done)} of {size(progress.total)}</span>
      <button class="btn small" type="button" onclick={cancel} disabled={cancelling}>Cancel</button>
    </div>
  </div>
{/snippet}

{#snippet pickedRow(p: PickedFile, change: () => void, disabled: boolean)}
  <div class="picked">
    <span class="tile raised round"><Icon name={p.folder ? "archive" : "file"} size={16} /></span>
    <span class="picked-text">
      <strong title={p.path}>{p.name}</strong>
      <span>{p.folder ? "Folder" : "File"} · {size(p.size)}</span>
    </span>
    <button class="btn small" type="button" onclick={change} {disabled}>Change</button>
  </div>
{/snippet}

<div class="page">
  <section class="glass head">
    <div class="head-top">
      <span class="tile raised round xl"><Icon name="file-lock" size={18} /></span>
      <div>
        <h2>Files</h2>
        <p class="card-hint">Encrypt a file or folder into one that shows nothing: no name, no type, no contents.</p>
      </div>
    </div>
    <div class="modes">
      <button class="mode" class:active={mode === "encrypt"} type="button" onclick={startEncrypt} disabled={running}>
        <span class="tile raised round"><Icon name="lock" size={16} /></span>
        <span class="mode-text">
          <strong>Encrypt a file or folder</strong>
          <span>Protect it with your vault or a password of its own.</span>
        </span>
      </button>
      <button class="mode" class:active={mode === "decrypt"} type="button" onclick={() => startDecrypt()} disabled={running}>
        <span class="tile raised round"><Icon name="key" size={16} /></span>
        <span class="mode-text">
          <strong>Decrypt a file</strong>
          <span>Open a file HideOS encrypted. Your vault's keys are tried first.</span>
        </span>
      </button>
    </div>
  </section>

  {#if mode === "encrypt"}
    <section class="glass panel">
      {#if encrypted}
        <div class="done">
          <span class="done-mark"><Icon name="check" size={20} /></span>
          <h3>Encrypted</h3>
          <p class="mono done-path" title={encrypted.path}>{encrypted.path}</p>
          <p class="done-text">
            The new file shows no name, type or contents. The original is untouched; delete it yourself once you no longer need
            it.
          </p>
          {#if encrypted.entryId && encrypted.entryTitle}
            <p class="done-text">
              Its key is in your vault as
              <button class="link inline" type="button" onclick={() => encrypted?.entryId && onOpenEntry(encrypted.entryId)}>{encrypted.entryTitle}</button>.
              Without that entry the file can't be opened.
            </p>
          {:else}
            <p class="done-text">Anyone with the password can open it. HideOS doesn't keep the password.</p>
          {/if}
          <div class="actions">
            <button class="btn" type="button" onclick={startEncrypt}>Encrypt another</button>
            <button class="btn primary" type="button" onclick={() => encrypted && reveal(encrypted.path)}>
              <Icon name="external" size={14} /> Show in folder
            </button>
          </div>
        </div>
      {:else}
        <form class="steps" onsubmit={encrypt}>
          <div class="step">
            <h3><span class="num">1</span> What to encrypt</h3>
            {#if source}
              {@render pickedRow(source, () => pickSource(source?.folder ?? false), running)}
            {:else}
              <div class="pick-buttons">
                <button class="btn" type="button" onclick={() => pickSource(false)}><Icon name="file" size={15} /> Choose a file…</button>
                <button class="btn" type="button" onclick={() => pickSource(true)}><Icon name="archive" size={15} /> Choose a folder…</button>
              </div>
            {/if}
          </div>

          <div class="step">
            <h3><span class="num">2</span> How to open it later</h3>
            <div class="choices" role="radiogroup" aria-label="How it's protected">
              <label class="choice" class:on={protect === "vault"}>
                <input type="radio" name="protect" checked={protect === "vault"} onchange={() => (protect = "vault")} disabled={running} />
                <span>
                  <strong>My HideOS vault</strong>
                  <small>No password to remember. HideOS keeps the key in your vault, so only you can open it.</small>
                </span>
              </label>
              <label class="choice" class:on={protect === "password"}>
                <input type="radio" name="protect" checked={protect === "password"} onchange={() => (protect = "password")} disabled={running} />
                <span>
                  <strong>A password for this file</strong>
                  <small>For sharing: whoever has the password can open it. Tell them the password another way.</small>
                </span>
              </label>
            </div>
            {#if protect === "password"}
              <div class="pw-grid">
                <div class="pw">
                  <input
                    class="input mono"
                    type={showPw ? "text" : "password"}
                    bind:value={pw}
                    placeholder="Password (8+ characters)"
                    autocomplete="new-password"
                    spellcheck="false"
                    disabled={running}
                  />
                  <button type="button" class="icon-btn" onclick={() => (showPw = !showPw)} aria-label={showPw ? "Hide password" : "Show password"}>
                    <Icon name={showPw ? "eye-off" : "eye"} />
                  </button>
                </div>
                <input
                  class="input mono"
                  type={showPw ? "text" : "password"}
                  bind:value={pw2}
                  placeholder="Type it again"
                  autocomplete="new-password"
                  spellcheck="false"
                  disabled={running}
                />
              </div>
              {#if strength}
                <div class="strength">
                  <div class="bar"><div class="bar-fill {strength.tone}" style:width="{Math.min(100, (strength.bits / 100) * 100)}%"></div></div>
                  <span class={strength.tone}>{strength.label}</span>
                </div>
              {/if}
              {#if pw && pw.length < 8}<p class="error-text">Use at least 8 characters.</p>{/if}
              {#if pw2 && pw !== pw2}<p class="error-text">Passwords don't match.</p>{/if}
            {/if}
          </div>

          <div class="step">
            <h3><span class="num">3</span> Where to save it</h3>
            {#if target}
              <div class="where">
                <span class="mono where-path" title={target}>{target}</span>
                <button class="btn small" type="button" onclick={changeTarget} disabled={running}>Change…</button>
              </div>
              <p class="note">It gets a neutral name, because a file's name is the one thing encryption can't hide.</p>
            {:else}
              <p class="note">Beside the original, under a neutral name. You can change it once you've chosen what to encrypt.</p>
            {/if}
          </div>

          {#if encError}<p class="error-text" role="alert">{encError}</p>{/if}
          {#if running}
            {@render progressBar("Encrypting…")}
          {:else}
            <div class="actions">
              <button class="btn primary" type="submit" disabled={!canEncrypt}><Icon name="lock" size={14} /> Encrypt</button>
            </div>
          {/if}
        </form>
      {/if}
    </section>
  {:else if mode === "decrypt"}
    <section class="glass panel">
      {#if decrypted}
        <div class="done">
          <span class="done-mark"><Icon name="check" size={20} /></span>
          <h3>Decrypted</h3>
          <p class="mono done-path" title={decrypted.path}>{decrypted.path}</p>
          <p class="done-text">
            {decrypted.folder ? "The folder" : "The file"} is back under its own name. The encrypted copy is still there too.
          </p>
          <div class="actions">
            <button class="btn" type="button" onclick={() => startDecrypt()}>Decrypt another</button>
            <button class="btn primary" type="button" onclick={() => decrypted && reveal(decrypted.path)}>
              <Icon name="external" size={14} /> Show in folder
            </button>
          </div>
        </div>
      {:else}
        <div class="steps">
          <div class="step">
            <h3><span class="num">1</span> The encrypted file</h3>
            {#if file}
              {@render pickedRow(file, pickFile, running || checking)}
            {:else}
              <div class="pick-buttons">
                <button class="btn" type="button" onclick={pickFile}><Icon name="file-lock" size={15} /> Choose a file…</button>
              </div>
              {#if prefer && decryptWith}
                <p class="note">The key “{decryptWith.title}” is tried first.</p>
              {/if}
            {/if}
          </div>

          {#if file}
            <div class="step">
              <h3><span class="num">2</span> How it opens</h3>
              {#if !keysTried && checking}
                <p class="status muted">Trying your vault's keys…</p>
              {:else if match}
                <p class="status ok"><Icon name="check" size={14} /> Opens with <strong>{match.title}</strong> from your vault. No password needed.</p>
              {:else if needPassword && passwordOk}
                <p class="status ok"><Icon name="check" size={14} /> That password opens it.</p>
              {:else if needPassword}
                <p class="note">None of your vault's keys open it, so it has a password of its own.</p>
                <form class="pw-row" onsubmit={checkPassword}>
                  <div class="pw">
                    <!-- svelte-ignore a11y_autofocus -->
                    <input
                      class="input mono"
                      type={showFilePw ? "text" : "password"}
                      bind:value={filePw}
                      oninput={() => (decError = null)}
                      placeholder="The file's password"
                      autocomplete="off"
                      spellcheck="false"
                      aria-invalid={!!decError}
                      disabled={checking}
                      autofocus
                    />
                    <button type="button" class="icon-btn" onclick={() => (showFilePw = !showFilePw)} aria-label={showFilePw ? "Hide password" : "Show password"}>
                      <Icon name={showFilePw ? "eye-off" : "eye"} />
                    </button>
                  </div>
                  <button class="btn" type="submit" disabled={!filePw || checking}>{checking ? "Checking…" : "Check"}</button>
                </form>
              {/if}
            </div>

            <div class="step">
              <h3><span class="num">3</span> Where to put it</h3>
              {#if folder}
                <div class="where">
                  <span class="mono where-path" title={folder}>{folder}</span>
                  <button class="btn small" type="button" onclick={changeFolder} disabled={running}>Change…</button>
                </div>
              {:else}
                <div class="pick-buttons">
                  <button class="btn" type="button" onclick={changeFolder}>Choose a folder…</button>
                </div>
              {/if}
              <p class="note">It comes back under its own name. Nothing there is replaced.</p>
            </div>
          {/if}

          {#if decError}<p class="error-text" role="alert">{decError}</p>{/if}
          {#if running}
            {@render progressBar("Decrypting…")}
          {:else if file}
            <div class="actions">
              <button class="btn primary" type="button" onclick={decrypt} disabled={!canDecrypt}><Icon name="key" size={14} /> Decrypt</button>
            </div>
          {/if}
        </div>
      {/if}
    </section>
  {:else}
    <section class="glass panel facts-panel">
      <ul class="facts">
        <li><Icon name="file-lock" size={14} /> The result is one file that looks like random data. Nobody can tell what it was.</li>
        <li><Icon name="file" size={14} /> The original stays where it is. Delete it yourself once you've checked the encrypted copy.</li>
        <li><Icon name="key" size={14} /> A file protected by your vault opens only with its key, kept as an entry in your vault.</li>
      </ul>
    </section>
  {/if}
</div>

<style>
  .page {
    display: grid;
    gap: 18px;
    max-width: 820px;
  }
  .head {
    display: grid;
    gap: 18px;
    padding: 22px 24px 20px;
  }
  .head-top {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  h2 {
    margin: 0;
    font-size: 22px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .modes {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }
  .mode {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    padding: 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    text-align: left;
    cursor: pointer;
    transition:
      border-color var(--speed) var(--ease),
      background var(--speed) var(--ease);
  }
  .mode:hover:not(:disabled) {
    background: var(--surface-hover);
  }
  .mode.active {
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    background: var(--accent-soft);
  }
  .mode:disabled {
    cursor: default;
    opacity: 0.6;
  }
  .mode-text {
    display: grid;
    gap: 2px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .mode-text strong {
    color: var(--text);
    font-size: 14px;
    font-weight: 600;
  }

  .panel {
    padding: 20px 24px;
  }
  .steps {
    display: grid;
    gap: 20px;
  }
  .step {
    display: grid;
    gap: 10px;
  }
  .step h3 {
    display: flex;
    align-items: center;
    gap: 9px;
    margin: 0;
    font-size: 14px;
    font-weight: 650;
  }
  .num {
    display: grid;
    place-items: center;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 12px;
    font-weight: 700;
  }
  .pick-buttons {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .picked,
  .where {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 8px 8px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .picked-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .picked-text strong {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .where-path {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12.5px;
  }
  .choices {
    display: grid;
    grid-template-columns: 1fr 1fr;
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
  .pw-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .pw {
    position: relative;
    flex: 1;
  }
  .pw .input {
    padding-right: 40px;
  }
  .pw .icon-btn {
    position: absolute;
    right: 3px;
    top: 3px;
  }
  .pw-row {
    display: flex;
    gap: 8px;
  }
  .pw-row .btn {
    height: 36px;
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
    max-width: 260px;
    height: 5px;
    border-radius: 9px;
    background: var(--surface-2);
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    border-radius: 9px;
    transition: width 0.2s;
  }
  .bar-fill.danger {
    background: var(--danger);
  }
  .bar-fill.warn {
    background: var(--warn);
  }
  .bar-fill.ok {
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
  .note {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .status {
    display: flex;
    align-items: center;
    gap: 7px;
    margin: 0;
    font-size: 13px;
  }
  .status.ok :global(svg) {
    color: var(--ok);
  }
  .status.muted {
    color: var(--muted);
  }
  .error-text {
    margin: 0;
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }

  .progress {
    display: grid;
    gap: 8px;
    padding: 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .progress-top,
  .progress-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: 13px;
  }
  .progress-foot {
    color: var(--muted);
    font-size: 12.5px;
  }
  .pct {
    font-variant-numeric: tabular-nums;
    font-weight: 600;
  }
  .track {
    height: 8px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--border) 80%, transparent);
    overflow: hidden;
  }
  .fill {
    height: 100%;
    border-radius: var(--radius-pill);
    background: var(--accent);
    transition: width 0.2s var(--ease);
  }

  .done {
    display: grid;
    justify-items: center;
    gap: 8px;
    padding: 8px 0 4px;
    text-align: center;
  }
  .done-mark {
    display: grid;
    place-items: center;
    width: 44px;
    height: 44px;
    border-radius: 50%;
    background: var(--ok-soft);
    color: var(--ok);
  }
  .done h3 {
    margin: 4px 0 0;
    font-size: 17px;
    font-weight: 650;
  }
  .done-path {
    max-width: 100%;
    margin: 0;
    font-size: 12.5px;
    overflow-wrap: anywhere;
    color: var(--text-2);
  }
  .done-text {
    max-width: 560px;
    margin: 0;
    color: var(--text-2);
    font-size: 13px;
  }
  .done .actions {
    margin-top: 8px;
    justify-content: center;
  }
  .link.inline {
    font-weight: 600;
  }

  .facts {
    display: grid;
    gap: 10px;
    margin: 0;
    padding: 0;
    list-style: none;
    color: var(--text-2);
    font-size: 13px;
  }
  .facts li {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .facts :global(svg) {
    flex: none;
    color: var(--accent);
  }

  @media (max-width: 719.98px) {
    .head {
      padding: 16px;
    }
    .modes,
    .choices,
    .pw-grid {
      grid-template-columns: 1fr;
    }
    .panel {
      padding: 16px;
    }
    .actions > .btn {
      flex: 1;
    }
  }
</style>
