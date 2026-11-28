<script lang="ts">
  import type { ApprovalRequest, Decision } from "$lib/api";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let {
    request,
    queued,
    onDecide,
  }: { request: ApprovalRequest; queued: number; onDecide: (decision: Decision) => void } = $props();

  const exeName = $derived(request.clientExe?.split(/[\\/]/).pop() ?? "Unknown program");
  const isCli = $derived(exeName.toLowerCase() === "hide.exe");
  /** A program asking the SSH agent for a signature. */
  const ssh = $derived(request.ssh);
  let denyButton = $state<HTMLButtonElement>();

  // Deny is the default: focusing it means Enter can't approve by accident.
  $effect(() => {
    void request.id;
    denyButton?.focus();
  });
</script>

<Modal title={ssh ? "Allow SSH sign-in?" : "Allow access to secrets?"} onClose={() => onDecide("deny")} width={520}>
  <div class="approval">
    <div class="who">
      <span class="icon" class:warn={!isCli && !ssh}><Icon name={ssh ? "terminal-square" : "terminal"} size={18} /></span>
      <div class="who-text">
        <strong>{exeName}</strong>
        <span class="path" title={request.clientExe ?? ""}>
          {request.clientExe ?? "Windows couldn't identify the program"}{request.clientPid ? ` · PID ${request.clientPid}` : ""}
        </span>
      </div>
    </div>

    {#if ssh}
      <p class="ask">Allow <strong>{exeName}</strong> to sign in with <strong>{ssh.key}</strong>?</p>
      <dl>
        <dt>Key</dt>
        <dd>{ssh.key}</dd>
        <dt>Fingerprint</dt>
        <dd class="mono">{ssh.fingerprint}</dd>
      </dl>
    {:else}
      {#if !isCli}
        <p class="warning">
          <Icon name="alert" size={14} />
          This isn't the hide CLI. Only allow it if you started this program yourself.
        </p>
      {/if}

      <dl>
        {#if request.cwd}
          <dt>Folder</dt>
          <dd class="mono" title={request.cwd}>{request.cwd}</dd>
        {/if}
        {#if request.command}
          <dt>Command</dt>
          <dd class="mono" title="Reported by the program">{request.command}</dd>
        {/if}
        <dt>From</dt>
        <dd>{request.source}</dd>
      </dl>

      <div class="items">
        <div class="items-head">It will receive</div>
        {#each request.items as item (item.name + item.entry)}
          <div class="item">
            <span class="mono name">{item.name}</span>
            <span class="arrow">←</span>
            <span class="entry">{item.entry}</span>
          </div>
        {/each}
      </div>
    {/if}

    <p class="hint">
      {#if ssh}The key stays in HideOS: the program only gets a signature. {/if}
      {#if queued > 0}{queued} more request{queued === 1 ? "" : "s"} waiting. {/if}Unanswered requests are
      denied after 2 minutes.
    </p>
  </div>

  {#snippet footer()}
    <button class="btn" bind:this={denyButton} onclick={() => onDecide("deny")}>Deny</button>
    <span class="spacer"></span>
    {#if ssh}
      <button class="btn" onclick={() => onDecide("once")}>Once</button>
      <button class="btn primary" onclick={() => onDecide("session")} title="This program and this key, until HideOS locks">
        Until HideOS locks
      </button>
    {:else}
      <button class="btn" onclick={() => onDecide("once")}>Allow once</button>
      <button class="btn primary" onclick={() => onDecide("session")} title="Same program and same request, until HideOS locks">
        Allow until locked
      </button>
    {/if}
  {/snippet}
</Modal>

<style>
  .approval {
    display: grid;
    gap: 14px;
  }
  .who {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .icon {
    flex: none;
    display: grid;
    place-items: center;
    width: 40px;
    height: 40px;
    border-radius: 11px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .icon.warn {
    background: var(--warn-soft);
    color: var(--warn);
  }
  .who-text {
    display: grid;
    min-width: 0;
  }
  .who-text strong {
    font-size: 15px;
  }
  .path {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--muted);
    font-size: 12px;
  }
  .ask {
    margin: 0;
    font-size: 14px;
    overflow-wrap: anywhere;
  }
  .warning {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 13px;
  }
  dl {
    display: grid;
    grid-template-columns: 74px 1fr;
    gap: 6px 12px;
    margin: 0;
    font-size: 13px;
  }
  dt {
    color: var(--muted);
    font-weight: 550;
  }
  dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  dd.mono {
    font-size: 12.5px;
  }
  .items {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .items-head {
    padding: 7px 12px;
    background: var(--surface-2);
    color: var(--muted);
    font-size: 11.5px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .item {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);
    align-items: center;
    gap: 10px;
    padding: 8px 12px;
    border-top: 1px solid var(--border);
  }
  .name {
    overflow-wrap: anywhere;
  }
  .arrow {
    color: var(--muted);
  }
  .entry {
    font-weight: 550;
  }
  .hint {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .spacer {
    flex: 1;
  }
</style>
