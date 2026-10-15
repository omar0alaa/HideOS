<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, type AgentStatus, type Status, type TrustedProject } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let {
    status,
    onClose,
    onCopyText,
    onError,
  }: {
    status: Status;
    onClose: () => void;
    onCopyText: (value: string, label: string) => void;
    onError: (e: unknown) => void;
  } = $props();

  let current = $state("");
  let next = $state("");
  let confirm = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);

  let agent = $state<AgentStatus | null>(null);
  let trusted = $state<TrustedProject[]>([]);

  onMount(async () => {
    try {
      [agent, trusted] = await Promise.all([api.agentStatus(), api.listTrustedProjects()]);
    } catch (e) {
      onError(e);
    }
  });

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
