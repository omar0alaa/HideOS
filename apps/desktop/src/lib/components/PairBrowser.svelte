<script lang="ts">
  import type { PairRequest } from "$lib/api";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let { request, onDecide }: { request: PairRequest; onDecide: (approve: boolean) => void } = $props();

  /** "482913" -> ["482", "913"], read in two groups like the extension shows it. */
  const groups = $derived([request.code.slice(0, 3), request.code.slice(3)]);
  let denyButton = $state<HTMLButtonElement>();

  // Deny is the default: focusing it means Enter can't pair by accident.
  $effect(() => {
    void request.requestId;
    denyButton?.focus();
  });
</script>

<Modal title="Pair {request.browser} with HideOS?" onClose={() => onDecide(false)} width={460}>
  <div class="pair">
    <div class="who">
      <span class="icon"><Icon name="globe" size={18} /></span>
      <div class="who-text">
        <strong>{request.browser}</strong>
        <span>wants to connect to your vault</span>
      </div>
    </div>

    <dl>
      <dt>Started by</dt>
      <dd class="mono" title="Checked by Windows. Later requests must come from this program.">{request.program}</dd>
      <dt>Extension</dt>
      <dd class="mono">{request.origin}</dd>
    </dl>
    <p class="claimed">
      The name {request.browser} and the extension address are what the request claims; HideOS can't verify them. The
      program above is what Windows reports.
    </p>

    <div class="code-box">
      <span class="label">Make sure the browser shows</span>
      <div class="code mono" aria-label="Pairing code {request.code.split('').join(' ')}">
        {#each groups as group, i (i)}
          <span class="group">{group}</span>
        {/each}
      </div>
    </div>

    <p class="explain">
      Pairing lets the HideOS extension in this browser list, fill and save logins on the sites they
      belong to. It can't see anything else in your vault, and you can revoke it in Settings → Browser.
    </p>

    <p class="warning">
      <Icon name="alert" size={14} />
      If the codes don't match, or you didn't just click Pair in the extension, choose Deny.
    </p>

    <p class="hint">Unanswered requests are denied after 2 minutes.</p>
  </div>

  {#snippet footer()}
    <button class="btn pill" bind:this={denyButton} onclick={() => onDecide(false)}>Deny</button>
    <span class="spacer"></span>
    <button class="btn primary pill" onclick={() => onDecide(true)}>
      <Icon name="check" size={15} /> Pair
    </button>
  {/snippet}
</Modal>

<style>
  .pair {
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
  .who-text {
    display: grid;
    min-width: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .who-text strong {
    color: var(--text);
    font-size: 15px;
    overflow-wrap: anywhere;
  }
  .code-box {
    display: grid;
    justify-items: center;
    gap: 8px;
    padding: 16px 12px 18px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .label {
    color: var(--muted);
    font-size: 11.5px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .code {
    display: flex;
    gap: 0.6em;
    font-size: 34px;
    font-weight: 650;
    letter-spacing: 0.18em;
    line-height: 1.1;
    color: var(--text);
    font-variant-numeric: tabular-nums;
  }
  .group {
    /* letter-spacing adds trailing space after the last digit; even it out. */
    margin-right: -0.18em;
  }
  .explain {
    margin: 0;
    font-size: 13px;
    line-height: 1.5;
  }
  dl {
    display: grid;
    grid-template-columns: 80px 1fr;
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
    font-size: 12px;
    word-break: break-all;
  }
  .claimed {
    margin: -6px 0 0;
    color: var(--muted);
    font-size: 12px;
    line-height: 1.45;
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
    font-size: 12.5px;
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
