<script lang="ts">
  import { onMount } from "svelte";
  import { api, type SshAgentStatus } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";

  /** The built-in SSH agent: ssh and git sign with the vault's SSH keys. Windows only. */
  let { onCopyText, onError }: { onCopyText: (value: string, label: string) => void; onError: (e: unknown) => void } =
    $props();

  let status = $state<SshAgentStatus | null>(null);
  let busy = $state(false);

  onMount(() => {
    api
      .sshAgentStatus()
      .then((s) => (status = s))
      .catch(onError);
  });

  async function change(e: Event) {
    const enabled = (e.currentTarget as HTMLInputElement).checked;
    busy = true;
    try {
      status = await api.sshAgentSetEnabled(enabled);
      toast(enabled ? "SSH agent is on" : "SSH agent is off");
    } catch (err) {
      toast((err as Error).message, "error");
      status = await api.sshAgentStatus().catch(() => status);
    } finally {
      busy = false;
    }
  }

  const SSH = "C:/Windows/System32/OpenSSH/ssh.exe";
  const KEYGEN = "C:/Windows/System32/OpenSSH/ssh-keygen.exe";
  const setx = $derived(status ? `setx SSH_AUTH_SOCK ${status.pipe}` : "");
  // ssh_config reads a backslash as an escape, so each one is doubled.
  const config = $derived(status ? `Host *\n  IdentityAgent ${status.pipe.replaceAll("\\", "\\\\")}` : "");
  const keys = (n: number) => (n === 1 ? "1 key" : `${n} keys`);
</script>

{#if status?.supported}
  <label class="setting">
    <span class="tile raised round"><Icon name="terminal-square" size={16} /></span>
    <span class="setting-text">
      <strong>SSH agent</strong>
      <span>
        Lets ssh and git sign in with the SSH keys in your vault. The private keys never leave HideOS, and you approve
        each program the first time it uses a key.
      </span>
    </span>
    <input class="switch" type="checkbox" checked={status.enabled} onchange={change} disabled={busy} aria-label="SSH agent" />
  </label>

  {#if status.enabled}
    <div class="ssh">
      {#if status.error}
        <p class="state bad"><span class="dot"></span>{status.error}</p>
      {:else if status.pipes.length}
        <p class="state">
          <span class="dot"></span>
          {status.keys === null ? "Running. Unlock HideOS to offer your keys." : `Running, offering ${keys(status.keys)}.`}
        </p>
      {/if}

      {#if status.pipes.length}
        <ul class="pipes">
          {#each status.pipes as pipe (pipe)}
            <li>
              <code>{pipe}</code>
              <span>{pipe === status.opensshPipe ? "Windows' ssh finds HideOS here without any setup." : "HideOS's own pipe."}</span>
            </li>
          {/each}
        </ul>
      {/if}

      {#if status.opensshTaken}
        <div class="warning">
          <Icon name="alert" size={14} />
          <div>
            Windows' OpenSSH Authentication Agent is running and has <code>{status.opensshPipe}</code>, so ssh won't find
            HideOS on its own. Point it at HideOS's pipe in one of two ways:
            <div class="snippet">
              <code>{setx}</code>
              <button class="icon-btn" title="Copy" aria-label="Copy" onclick={() => onCopyText(setx, "Command")}><Icon name="copy" size={14} /></button>
            </div>
            <span class="or">
              then open a new terminal; or add this to <code>~/.ssh/config</code> (the doubled backslashes are needed):
            </span>
            <div class="snippet">
              <pre>{config}</pre>
              <button class="icon-btn" title="Copy" aria-label="Copy" onclick={() => onCopyText(config, "Setting")}><Icon name="copy" size={14} /></button>
            </div>
          </div>
        </div>
      {/if}

      <ul class="how">
        <li><strong>Test it:</strong> in PowerShell, <code>ssh-add -L</code> should list your keys.</li>
        <li>
          <strong>Git:</strong> <code>git config --global core.sshCommand {SSH}</code>. Git's own ssh can't reach HideOS.
        </li>
        <li>
          <strong>Signing commits:</strong> <code>git config --global gpg.format ssh</code>, <code>gpg.ssh.program {KEYGEN}</code>
          and <code>user.signingkey "key::ssh-ed25519 AAAA…"</code> with the key's public key.
        </li>
      </ul>
    </div>
  {/if}
{/if}

<style>
  .ssh {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    min-width: 0;
    gap: 12px;
    margin: 4px 0 4px 46px;
    font-size: 13px;
    color: var(--text-2);
  }
  .state {
    display: flex;
    align-items: baseline;
    gap: 9px;
    margin: 0;
  }
  .state.bad {
    color: var(--danger);
  }
  .dot {
    flex: none;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--chart-ok);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--chart-ok) 25%, transparent);
    transform: translateY(-1px);
  }
  .state.bad .dot {
    background: var(--danger);
    box-shadow: none;
  }
  ul {
    display: grid;
    gap: 8px;
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .pipes li {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 4px 10px;
  }
  .pipes span {
    color: var(--muted);
    font-size: 12.5px;
  }
  .how li {
    overflow-wrap: anywhere;
    line-height: 1.6;
  }
  .how strong {
    color: var(--text);
    font-weight: 600;
  }
  code,
  pre {
    font-family: var(--mono);
    font-size: 12px;
    padding: 1px 5px;
    border-radius: 5px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--text);
  }
  pre {
    margin: 0;
    padding: 6px 9px;
    white-space: pre;
    overflow-x: auto;
  }
  .warning {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 12.5px;
    line-height: 1.55;
    overflow-wrap: anywhere;
  }
  .warning > :global(svg) {
    flex: none;
    margin-top: 3px;
  }
  .warning > div {
    min-width: 0;
  }
  .snippet {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 6px 0;
  }
  .snippet > :first-child {
    min-width: 0;
  }
  .or {
    display: block;
  }
  @media (max-width: 719.98px) {
    .ssh {
      margin-left: 0;
    }
  }
</style>
