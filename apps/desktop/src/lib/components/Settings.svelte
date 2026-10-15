<script lang="ts">
  import { onMount } from "svelte";
  import {
    api,
    ApiError,
    type AgentStatus,
    type HelloStatus,
    type HotkeyStatus,
    type Status,
    type TrustedProject,
  } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import ThemePicker from "./ThemePicker.svelte";

  let {
    status,
    onClose,
    onCopyText,
    onError,
    onImport,
    startBackup = false,
  }: {
    status: Status;
    onClose: () => void;
    onCopyText: (value: string, label: string) => void;
    onError: (e: unknown) => void;
    onImport: () => void;
    /** Open with the backup form already showing. */
    startBackup?: boolean;
  } = $props();

  let current = $state("");
  let next = $state("");
  let confirm = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);

  let agent = $state<AgentStatus | null>(null);
  let trusted = $state<TrustedProject[]>([]);
  let hotkey = $state<HotkeyStatus | null>(null);
  let hello = $state<HelloStatus | null>(null);
  let helloBusy = $state(false);
  // svelte-ignore state_referenced_locally
  let backupOpen = $state(startBackup);
  let backupPw = $state("");
  let backupPw2 = $state("");
  let backupBusy = $state(false);

  async function backUp(e: SubmitEvent) {
    e.preventDefault();
    if (backupPw.length < 8 || backupPw !== backupPw2) return;
    backupBusy = true;
    try {
      const path = await api.exportBackup(backupPw);
      if (path) {
        toast("Encrypted backup saved");
        backupOpen = false;
        backupPw = backupPw2 = "";
      }
    } catch (err) {
      onError(err);
    } finally {
      backupBusy = false;
    }
  }

  const HOTKEYS = ["ctrl+shift+space", "ctrl+alt+space", "ctrl+shift+k", "ctrl+alt+h", "alt+shift+space"];
  const pretty = (h: string) =>
    h
      .split("+")
      .map((k) => k[0].toUpperCase() + k.slice(1))
      .join(" + ");

  onMount(async () => {
    try {
      [agent, trusted, hotkey] = await Promise.all([
        api.agentStatus(),
        api.listTrustedProjects(),
        api.getHotkey(),
      ]);
      hello = await api.helloStatus();
    } catch (e) {
      onError(e);
    }
  });

  async function changeHotkey(e: Event) {
    const value = (e.currentTarget as HTMLSelectElement).value;
    try {
      hotkey = await api.setHotkey(value);
      toast(`Quick search: ${pretty(value)}`);
    } catch (err) {
      toast((err as Error).message, "error");
      hotkey = await api.getHotkey();
    }
  }

  async function toggleHello(on: boolean) {
    helloBusy = true;
    try {
      if (on) await api.helloEnable();
      else await api.helloDisable();
      hello = await api.helloStatus();
      toast(on ? "Windows Hello unlock is on" : "Windows Hello unlock is off");
    } catch (err) {
      if (err instanceof ApiError && err.kind === "locked") onError(err);
      else toast((err as Error).message, "error");
    } finally {
      helloBusy = false;
    }
  }

  async function untrust(path: string) {
    try {
      await api.untrustProject(path);
      trusted = trusted.filter((t) => t.path !== path);
      toast("Project file no longer trusted");
    } catch (e) {
      onError(e);
    }
  }

  const canChange = $derived(!busy && current.length > 0 && next.length >= 8 && next === confirm);

  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    if (!canChange) return;
    busy = true;
    error = null;
    try {
      await api.changeMasterPassword(current, next);
      current = next = confirm = "";
      toast("Master password changed");
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") error = "The current password is wrong.";
      else if (err instanceof ApiError && err.kind !== "locked") error = err.message;
      else onError(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal title="Settings" {onClose} width={500}>
  <div class="settings">
    <section>
      <h3>Vault</h3>
      <div class="kv">
        <span>File</span>
        <span class="mono path" title={status.path}>{status.path}</span>
        <button class="icon-btn" onclick={() => onCopyText(status.path, "Path")} title="Copy path"><Icon name="copy" /></button>
      </div>
      <p class="hint">
        The CLI uses the same file, so <code>hide list</code> sees everything here. Override it with the
        <code>HIDE_VAULT</code> environment variable.
      </p>
    </section>

    <section>
      <h3>Appearance</h3>
      <ThemePicker />
    </section>

    <section>
      <h3>Backup & import</h3>
      <div class="setting">
        <span class="setting-icon"><Icon name="shield" size={18} /></span>
        <div class="setting-text">
          <strong>Encrypted backup</strong>
          <span>A copy of your entries and profiles, protected by a password you choose. Restore it with Import.</span>
        </div>
        {#if !backupOpen}
          <button class="btn small" onclick={() => (backupOpen = true)}>Back up…</button>
        {/if}
      </div>
      {#if backupOpen}
        <form class="pw-form backup" onsubmit={backUp}>
          <input class="input mono" type="password" bind:value={backupPw} placeholder="Backup password (8+ characters)" autocomplete="new-password" />
          <input class="input mono" type="password" bind:value={backupPw2} placeholder="Confirm backup password" autocomplete="new-password" />
          {#if backupPw2 && backupPw !== backupPw2}<p class="error-text">Passwords don't match.</p>{/if}
          <div class="row-buttons">
            <button class="btn" type="button" onclick={() => (backupOpen = false)}>Cancel</button>
            <button class="btn primary" type="submit" disabled={backupBusy || backupPw.length < 8 || backupPw !== backupPw2}>
              {backupBusy ? "Encrypting…" : "Choose where to save"}
            </button>
          </div>
        </form>
      {/if}
      <div class="setting">
        <span class="setting-icon"><Icon name="layers" size={18} /></span>
        <div class="setting-text">
          <strong>Import</strong>
          <span>From Chrome, Edge, Firefox, Bitwarden, KeePass, a .env file or a HideOS backup.</span>
        </div>
        <button class="btn small" onclick={onImport}>Import…</button>
      </div>
    </section>

    <section>
      <h3>Unlock</h3>
      {#if hello}
        <div class="setting">
          <span class="setting-icon"><Icon name="fingerprint" size={18} /></span>
          <div class="setting-text">
            <strong>Windows Hello</strong>
            <span>
              {#if !hello.available}
                Set up a Windows Hello PIN or fingerprint in Windows Settings to use this.
              {:else if hello.enrolled && !hello.expired}
                On until {new Date(hello.expiresAt!).toLocaleDateString()}. Then you'll enter your master password once to renew it.
              {:else if hello.expired}
                Expired. Turn it on again to keep using it.
              {:else}
                Unlock with your PIN, fingerprint or face. Your master password is still needed every 14 days.
              {/if}
            </span>
          </div>
          {#if hello.available}
            {#if hello.enrolled && !hello.expired}
              <button class="btn small" disabled={helloBusy} onclick={() => toggleHello(false)}>Turn off</button>
            {:else}
              <button class="btn small primary" disabled={helloBusy} onclick={() => toggleHello(true)}>
                {helloBusy ? "Waiting for Windows Hello…" : "Turn on"}
              </button>
            {/if}
          {/if}
        </div>
      {/if}
      {#if hotkey}
        <div class="setting">
          <span class="setting-icon"><Icon name="keyboard" size={18} /></span>
          <div class="setting-text">
            <strong>Quick search</strong>
            <span>
              {#if hotkey.error}
                <span class="error-text">Couldn't register {pretty(hotkey.hotkey)}: {hotkey.error}</span>
              {:else}
                Press it anywhere to search and copy without opening this window.
              {/if}
            </span>
          </div>
          <select class="input hotkey" value={hotkey.hotkey} onchange={changeHotkey} aria-label="Quick search shortcut">
            {#each HOTKEYS.includes(hotkey.hotkey) ? HOTKEYS : [hotkey.hotkey, ...HOTKEYS] as h (h)}
              <option value={h}>{pretty(h)}</option>
            {/each}
          </select>
        </div>
      {/if}
    </section>

    <section>
      <h3>Command line</h3>
      {#if agent}
        <p class="agent" class:bad={!agent.running}>
          <span class="dot"></span>
          {#if agent.running}
            The <code>hide</code> CLI asks this app for secrets while it's unlocked. You approve each request here.
          {:else}
            {agent.error ?? "The CLI agent isn't running."}
          {/if}
        </p>
      {/if}
      <div class="trusted">
        <div class="trusted-head">Trusted project files</div>
        {#each trusted as t (t.path)}
          <div class="trusted-row">
            <span class="mono path" title={t.path}>{t.path}</span>
            <button class="btn small" onclick={() => untrust(t.path)}>Revoke</button>
          </div>
        {:else}
          <p class="hint none">None yet. <code>hide project trust</code> lets the CLI use a <code>.hideos</code> file without asking.</p>
        {/each}
      </div>
    </section>

    <section>
      <h3>Security</h3>
      <ul>
        <li><Icon name="clock" size={14} /> Locks after {Math.round(status.autoLockSecs / 60)} minutes of inactivity.</li>
        <li><Icon name="copy" size={14} /> Copied secrets clear after 30 s and stay out of Windows clipboard history.</li>
        <li><Icon name="shield" size={14} /> Argon2id key derivation, XChaCha20-Poly1305 encryption.</li>
      </ul>
    </section>

    <section>
      <h3>Change master password</h3>
      <form class="pw-form" onsubmit={changePassword}>
        <input class="input mono" type="password" bind:value={current} placeholder="Current password" autocomplete="current-password" />
        <input class="input mono" type="password" bind:value={next} placeholder="New password (8+ characters)" autocomplete="new-password" />
        <input class="input mono" type="password" bind:value={confirm} placeholder="Confirm new password" autocomplete="new-password" />
        {#if confirm && next !== confirm}<p class="error-text">Passwords don't match.</p>{/if}
        {#if error}<p class="error-text" role="alert">{error}</p>{/if}
        <button class="btn primary" type="submit" disabled={!canChange}>{busy ? "Changing…" : "Change password"}</button>
      </form>
    </section>
  </div>
</Modal>

<style>
  .settings {
    display: grid;
    gap: 22px;
  }
  h3 {
    margin: 0 0 10px;
    font-size: 12px;
    font-weight: 650;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .kv {
    display: grid;
    grid-template-columns: auto 1fr auto;
    align-items: center;
    gap: 10px;
    padding: 6px 6px 6px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface-2);
  }
  .kv > span:first-child {
    color: var(--muted);
    font-size: 12.5px;
  }
  .path {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
  }
  .hint {
    margin: 8px 0 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  code {
    font-family: var(--mono);
    font-size: 12px;
    padding: 1px 4px;
    border-radius: 4px;
    background: var(--surface-2);
  }
  ul {
    display: grid;
    gap: 8px;
    margin: 0;
    padding: 0;
    list-style: none;
    color: var(--text-2);
    font-size: 13px;
  }
  li {
    display: flex;
    align-items: center;
    gap: 9px;
  }
  .setting {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 0;
  }
  .setting + .setting {
    border-top: 1px solid var(--border);
  }
  .setting-icon {
    flex: none;
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
    border-radius: 9px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .setting-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .setting-text strong {
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .hotkey {
    width: auto;
    min-height: 32px;
    padding: 4px 8px;
    font-size: 13px;
  }
  .agent {
    display: flex;
    align-items: baseline;
    gap: 9px;
    margin: 0 0 10px;
    color: var(--text-2);
    font-size: 13px;
  }
  .dot {
    flex: none;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--ok);
    transform: translateY(-1px);
  }
  .agent.bad {
    color: var(--danger);
  }
  .agent.bad .dot {
    background: var(--danger);
  }
  .trusted {
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    overflow: hidden;
  }
  .trusted-head {
    padding: 7px 12px;
    background: var(--surface-2);
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
  }
  .trusted-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 6px 6px 12px;
    border-top: 1px solid var(--border);
  }
  .trusted-row .path {
    flex: 1;
  }
  .none {
    margin: 0;
    padding: 9px 12px;
    border-top: 1px solid var(--border);
  }
  .backup {
    margin: 2px 0 10px 46px;
  }
  .row-buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .pw-form {
    display: grid;
    gap: 8px;
  }
  .pw-form .btn {
    justify-self: start;
    margin-top: 4px;
  }
  .error-text {
    margin: 0;
  }
</style>
